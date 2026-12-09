"""SCCMAudit — Microsoft Configuration Manager (SCCM / MECM) attack surface: site systems published in Active Directory
and who may publish more, management points (site code, version, support status, CVE-2024-43468), distribution points
that list their packages anonymously, the AdminService NTLM relay target, PXE, SMB signing on site systems, and
SCCM-looking service accounts in privileged groups.

Read-only: LDAP searches, HTTP GETs of the anonymous MP / DP endpoints, SMB share listing and one TFTP request."""
from __future__ import annotations

import functools
import ipaddress
import re
import socket
import struct

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _dns as dns
from . import _http as http
from . import _ldap as L
from . import _sd as SD
from . import _smb as smb

SMS_CONTAINER = "CN=System Management,CN=System,"
# Current Branch: build -> (version, released); each version gets security fixes for 18 months
BUILDS = {9049: ("2103", "2021-04"), 9058: ("2107", "2021-08"), 9068: ("2111", "2021-12"), 9078: ("2203", "2022-04"),
          9088: ("2207", "2022-08"), 9096: ("2211", "2022-12"), 9106: ("2303", "2023-04"), 9122: ("2309", "2023-10"),
          9128: ("2403", "2024-04"), 9132: ("2409", "2024-10"), 9135: ("2503", "2025-04")}
LAST_UNSUPPORTED = 9132        # 2409 left support in spring 2026
CVE_43468_FIXED_AFTER = 9128   # 2303 / 2309 / 2403 need hotfix KB29166583; older builds never got it
ACCOUNT_RX = re.compile(r"(sccm|mecm|configmgr|cmpush|clientpush|client_push|naa\b|_naa|naa_|sms_?admin|smsadmin|cm_?naa)", re.I)
WRITE = SD.GENERIC_ALL | SD.GENERIC_WRITE | SD.WRITE_DAC | SD.WRITE_OWNER | SD.WRITE_PROP | SD.CREATE_CHILD


def version_of(build: int) -> tuple[str, str]:
    """-> (label, status: out-of-support | ends-soon | supported | unknown)"""
    if build in BUILDS:
        v = BUILDS[build][0]
        return "%s (build %d)" % (v, build), "out-of-support" if build <= LAST_UNSUPPORTED else "ends-soon"
    if build and build < min(BUILDS):
        return "older than 2103 (build %d)" % build, "out-of-support"
    return ("build %d" % build if build else "?"), "unknown"


class Audit:
    def __init__(self, args) -> None:
        self.args = args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.site_servers: dict = {}     # fqdn (lower) -> how we know
        self.mps: dict = {}              # fqdn (lower) -> {site, version}
        self.dc = ""

    def find(self, host, port, check, title, sev, detail, fix, ev=None):
        self.findings.append(core.Finding(host, port, check, title, sev, detail, ev or {}, fix))

    def row(self, host, kind, name, detail, status="", **kw):
        r = {"host": host, "kind": kind, "name": name, "detail": detail, "status": status}
        r.update(kw)
        self.rows.append(r)

    # -- Active Directory ----------------------------------------------------------------------------------------
    def directory(self, host: str) -> None:
        try:
            c, d = ad.open_domain(host, self.args)
        except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
            core.debug("%s: LDAP: %s" % (host, e))
            self.row(host, "ad", "LDAP", "bind failed — AD discovery skipped", "error")
            return
        self.dc = host
        try:
            self._container(c, d, host)
            self._accounts(c, d, host)
        except L.LDAPError as e:
            core.debug("%s: %s" % (host, e))
        finally:
            c.close()

    def _container(self, c, d, host) -> None:
        base = SMS_CONTAINER + d.base
        try:
            cont = c.search(base, "(objectClass=*)", ["nTSecurityDescriptor"], L.BASE, 0, sd_flags=0x5)
        except L.LDAPError:
            cont = []
        if not cont:
            self.row(host, "ad", "System Management", "container not found: SCCM not published in AD (it may still exist)", "info")
            return
        names: dict = {}
        writers = []
        raw = cont[0].bytes("nTSecurityDescriptor")
        if raw:
            try:
                sd = SD.parse(raw)
            except ValueError:
                sd = None
            for a in (sd.dacl or []) if sd else []:
                if not a.allow or a.inherit_only or SD.is_privileged(a.sid, d.sid) or a.sid in ("S-1-5-10", "S-1-3-0"):
                    continue
                if not a.mask & WRITE:
                    continue
                kind, nm, fqdn = principal(c, d, a.sid)
                if kind == "computer" and a.mask & (SD.GENERIC_ALL | SD.CREATE_CHILD):
                    if (fqdn or nm).lower() not in self.site_servers:
                        self.site_servers[(fqdn or nm).lower()] = "full control on System Management"
                        self.row(host, "site server", fqdn or nm, "full control on CN=System Management (site server account)", "info")
                else:
                    writers.append(SD.sid_name(a.sid, d.sid, names) if not nm else nm)
        if writers:
            self.find(host, 389, "sccm-container-write", "Non-site-server principals can write CN=System Management", "high",
                      "%s can create or change objects in CN=System Management, where clients look up their management "
                      "points: publishing a rogue management point there hands out client policy and collects client "
                      "authentication." % ", ".join(sorted(set(writers))),
                      "Leave full control on the container to the site server computer accounts and admins only.",
                      {"principals": sorted(set(writers))})
        # objects are named SMS-MP-<site>-<FQDN> / SMS-Site-<site>: the names still tell the story when the attributes
        # (or objectClass itself) are not readable by the audit account
        for e in c.search(base, "(objectClass=*)", ["objectClass", "dNSHostName", "mSSMSMPName", "mSSMSSiteCode", "mSSMSDefaultMP"],
                          L.ONELEVEL):
            cn = e.dn.split(",")[0][3:]
            cls = [x.lower() for x in e.all("objectClass")]
            m = re.match(r"SMS-MP-([A-Z0-9]{3})-(.+)$", cn, re.I)
            if "mssmsmanagementpoint" in cls or m:
                fqdn = (e.get("dNSHostName") or e.get("mSSMSMPName") or (m.group(2) if m else cn)).lower()
                site = e.get("mSSMSSiteCode") or (m.group(1).upper() if m else "")
                self.mps.setdefault(fqdn, {})["site"] = site
                self.row(host, "mp (AD)", fqdn, "published management point, site %s%s%s" % (
                    site or "?", " (default MP)" if e.get("mSSMSDefaultMP").upper() == "TRUE" else "",
                    "" if e.get("mSSMSSiteCode") or e.get("dNSHostName") else " — attributes not readable, taken from the object name"),
                    "info", site=site)
                continue
            m = re.match(r"SMS-Site-([A-Z0-9]{3})$", cn, re.I)
            if "mssmssite" in cls or m:
                site = e.get("mSSMSSiteCode") or (m.group(1).upper() if m else "")
                self.row(host, "site (AD)", site, cn, "info", site=site)

    def _accounts(self, c, d, host) -> None:
        priv = set()
        for g in ("Domain Admins", "Enterprise Admins", "Administrators"):
            try:
                gdn = ad.group_dn(c, d, g)
                priv |= {m.get("sAMAccountName").lower() for m in ad.members(c, d, gdn, ["sAMAccountName"])} if gdn else set()
            except L.LDAPError:
                pass
        hits = []
        for e in c.search(d.base, "(&(objectCategory=person)(objectClass=user)(!(objectClass=computer))(|(sAMAccountName=*sccm*)(sAMAccountName=*mecm*)"
                                  "(sAMAccountName=*naa*)(sAMAccountName=*push*)(sAMAccountName=*configmgr*)(description=*sccm*)"
                                  "(description=*configmgr*)(description=*network access*)(description=*client push*)))",
                          ["sAMAccountName", "description", "userAccountControl"]):
            sam = e.get("sAMAccountName")
            if not ad.enabled(e) or not (ACCOUNT_RX.search(sam) or ACCOUNT_RX.search(e.get("description"))
                                         or "network access" in e.get("description").lower() or "client push" in e.get("description").lower()):
                continue
            admin = sam.lower() in priv
            self.row(host, "account", sam, e.get("description")[:80], "privileged" if admin else "info")
            if admin:
                hits.append(sam)
        if hits:
            self.find(host, 389, "sccm-account-privileged", "SCCM-looking service accounts are domain admins", "high",
                      "%s look like Configuration Manager accounts (client push, network access, SQL / site service) and are "
                      "members of Domain Admins / Administrators. The network access account can be recovered by any domain "
                      "computer (CRED-1 / CRED-2) and the client push account authenticates to every new client (ELEVATE-2), so "
                      "either is a short path to the domain." % ", ".join(hits),
                      "Give these accounts only the rights SCCM needs (NAA: none; client push: local admin on clients), and "
                      "prefer enhanced HTTP / no NAA and disabling NTLM fallback for client push.", {"accounts": hits})

    # -- site systems --------------------------------------------------------------------------------------------
    def address(self, name: str) -> str:
        try:
            ipaddress.ip_address(name)
            return name
        except ValueError:
            pass
        if self.dc:
            m = dns.resolve(self.dc, name, timeout=self.args.timeout)
            for rr in (m.answers if m else []):
                if rr.type == dns.A:
                    return str(rr.data)
        try:
            return socket.getaddrinfo(name, 80, socket.AF_INET)[0][4][0]
        except (OSError, IndexError):
            return ""

    def probe(self, host: str, label: str) -> None:
        roles = []
        t = self.args.timeout
        # management point
        r = get(host, 80, "/SMS_MP/.sms_aut?MPLIST", t)
        if r and r.status == 200 and "<MPList" in r.text:
            build = 0
            m = re.search(r"<Version>(\d+)</Version>", r.text)
            if m:
                build = int(m.group(1))
            site = ""
            k = get(host, 80, "/SMS_MP/.sms_aut?MPKEYINFORMATION", t)
            if k and k.status == 200:
                m2 = re.search(r"<SITECODE>(\w+)</SITECODE>", k.text, re.I)
                site = m2.group(1) if m2 else ""
            fqdns = re.findall(r'FQDN="([^"]+)"', r.text)
            ver, status = version_of(build)
            roles.append("management point")
            self.row(host, "mp", label, "site %s, %s; MPs listed: %s" % (site or "?", ver, ", ".join(fqdns) or "-"), status,
                     site=site, build=build)
            self.version_findings(host, build, ver, status)
        # distribution point
        r = get(host, 80, "/SMS_DP_SMSPKG$/", t)
        if r and r.status == 200 and ("SMS_DP_SMSPKG" in r.text or "<pre>" in r.text.lower()):
            pk = sorted(set(re.findall(r'SMS_DP_SMSPKG\$/([A-Z0-9]{8})/?"', r.text, re.I)))
            roles.append("distribution point")
            self.row(host, "dp", label, "anonymous package listing: %d package(s)" % len(pk), "weak", packages=pk[:200])
            self.find(host, 80, "sccm-dp-anonymous", "Distribution point lists its packages anonymously", "high",
                      "http://%s/SMS_DP_SMSPKG$/ answers without authentication and lists %d package(s)%s. Package content "
                      "(scripts, unattend files, application installers with embedded credentials) can be pulled by anyone "
                      "on the network (CRED-6)." % (host, len(pk), ": " + ", ".join(pk[:10]) if pk else ""),
                      "Turn off anonymous access on the distribution point (requires clients to use their computer account "
                      "or the NAA — prefer Enhanced HTTP) and keep secrets out of packages.", {"packages": pk[:200]})
        elif r and r.status in (401, 403):
            roles.append("distribution point")
            self.row(host, "dp", label, "package share needs authentication (%d)" % r.status, "ok")
        # NTLM over HTTP on the MP (relay surface)
        r = get(host, 80, "/ccm_system_windowsauth/request", t)
        if r and r.status == 401 and {"NTLM", "Negotiate"} & set(r.auth_schemes):
            self.row(host, "http", label, "/ccm_system_windowsauth accepts %s over plain HTTP" % "/".join(r.auth_schemes), "info")
        # SMS Provider AdminService
        r = get(host, 443, "/AdminService/wmi/", t, tls=True)
        if r and r.status == 401 and {"NTLM", "Negotiate"} & set(r.auth_schemes):
            roles.append("SMS provider")
            self.row(host, "adminservice", label, "AdminService on 443 accepts %s" % "/".join(r.auth_schemes), "weak")
            self.find(host, 443, "sccm-adminservice-ntlm", "SMS Provider AdminService accepts NTLM", "medium",
                      "https://%s/AdminService/ answers with %s. Coerced or captured authentication of an SCCM full "
                      "administrator (or of a site server) relayed here grants full SCCM administration — software "
                      "deployment to every client (TAKEOVER-5) — unless Extended Protection for Authentication is enforced." %
                      (host, "/".join(r.auth_schemes)),
                      "Enforce EPA on the AdminService / IIS, require Kerberos, and limit who can reach 443 on the SMS provider.",
                      {"schemes": r.auth_schemes})
        # SMB shares and signing
        shares = self.shares(host)
        names = {s.lower() for s in shares}
        site_share = [s for s in shares if re.fullmatch(r"SMS_[A-Z0-9]{3}", s, re.I)]
        if site_share:
            roles.append("site server (%s)" % site_share[0][4:])
            self.site_servers.setdefault(label.lower(), "SMS_<site> share")
        if "sccmcontentlib$" in names or any(re.fullmatch(r"smspkg[a-z]\$", s) for s in names):
            roles.append("distribution point (content library)")
        if "reminst" in names:
            roles.append("PXE / WDS")
        if "wsuscontent" in names or "updateservicespackages" in names:
            roles.append("software update point")
        if shares:
            self.row(host, "shares", label, ", ".join(s for s in shares if s.upper() != "IPC$"), "info")
        sccm_role = bool(roles)
        if sccm_role:
            try:
                p = smb.probe_dialects(host, 445, t)
            except (OSError, ConnectionError, struct.error, ValueError):
                p = {}
            if p.get("dialects") and p.get("signing_required") is False:
                self.find(host, 445, "sccm-smb-signing", "SMB signing not required on an SCCM site system", "high",
                          "%s (%s) does not require SMB signing. Site server computer accounts are local administrators on the "
                          "other site systems (site database, SMS provider, remote DPs): coerced site server authentication "
                          "relayed to this host's SMB gives administrator access (TAKEOVER-2 / -6 / -7 family)." %
                          (label, ", ".join(roles)), "Require SMB signing on every site system.", {"roles": roles})
        # PXE
        if "PXE / WDS" in roles or any(x.startswith("distribution point") for x in roles):
            if tftp_alive(host, t):
                self.row(host, "pxe", label, "TFTP answers (PXE boot)", "weak")
                self.find(host, 69, "sccm-pxe", "PXE boot offered by an SCCM distribution point", "medium",
                          "TFTP answers on %s. Unless the PXE media is protected with a strong password, the boot variables "
                          "file it hands out holds the network access account / task sequence secrets (CRED-1); with a "
                          "password it can still be cracked offline." % label,
                          "Set a long PXE password, or require approval / use known-computer-only PXE; avoid credentials in task "
                          "sequences and collection variables.", {})
        if roles:
            self.row(host, "roles", label, ", ".join(dict.fromkeys(roles)), "info")
        return bool(roles)

    def version_findings(self, host, build, ver, status) -> None:
        if status == "out-of-support":
            self.find(host, 80, "sccm-version-unsupported", "Configuration Manager %s is out of support" % ver, "high",
                      "The site runs %s: Current Branch versions get security fixes for 18 months, so newer Configuration "
                      "Manager vulnerabilities stay open here." % ver, "Update the site to a supported Current Branch version.",
                      {"build": build})
        if build and build <= CVE_43468_FIXED_AFTER:
            self.find(host, 80, "sccm-cve-2024-43468", "Management point possibly vulnerable to CVE-2024-43468 (unauthenticated SQL injection)",
                      "high" if build >= 9106 else "critical",
                      "%s is one of the versions hit by CVE-2024-43468 (unauthenticated SQL injection through the management "
                      "point into the site database, code execution as the site server). %s" % (
                          ver, "Fixed only by hotfix KB29166583, which the build number does not show: verify it is installed."
                          if build >= 9106 else "No fix exists for this version."),
                      "Install KB29166583 (2303 / 2309 / 2403) or update to 2409 or later.", {"build": build})

    def shares(self, host: str) -> list:
        try:
            c = smb.SMB2(host, 445, self.args.timeout)
        except (OSError, ConnectionError):
            return []
        try:
            c.negotiate((0x0202, 0x0210, 0x0300, 0x0302, 0x0311))
            nthash = bytes.fromhex(self.args.hashes.split(":")[-1]) if self.args.hashes else b""
            c.login(self.args.user or "", self.args.password or "", self.args.domain or "", nthash)
            return [s.name for s in c.list_shares()]
        except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError) as e:
            core.debug("%s: shares: %s" % (host, e))
            return []
        finally:
            c.close()


def principal(c, d, sid: str) -> tuple[str, str, str]:
    """SID -> (kind, sAMAccountName, dNSHostName)."""
    try:
        r = c.search(d.base, "(objectSid=%s)" % sid, ["objectClass", "sAMAccountName", "dNSHostName"], page_size=0)
    except L.LDAPError:
        r = []
    if not r:
        return "builtin", "", ""
    cls = [x.lower() for x in r[0].all("objectClass")]
    kind = "computer" if "computer" in cls else "group" if "group" in cls else "user"
    return kind, r[0].get("sAMAccountName"), r[0].get("dNSHostName")


def get(host, port, path, timeout, tls=None):
    try:
        return http.request(host, port, path, timeout=timeout, tls=tls)
    except (OSError, ValueError) as e:
        core.debug("%s:%d%s: %s" % (host, port, path, e))
        return None


def tftp_alive(host: str, timeout: float) -> bool:
    """One RRQ for a file that does not exist: any DATA or ERROR packet means a TFTP server."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(min(timeout, 3.0))
    try:
        s.sendto(b"\x00\x01" + b"sccmaudit-probe.txt\x00octet\x00", (host, 69))
        data, _ = s.recvfrom(1024)
        return data[:2] in (b"\x00\x03", b"\x00\x05")
    except OSError:
        return False
    finally:
        s.close()


def audit_all(hosts: list, args):
    a = Audit(args)
    if args.user and hosts:
        a.directory(hosts[0])
    todo = [(h, h) for h in hosts]
    if not args.no_discover:
        for fqdn in list(a.mps) + list(a.site_servers):
            ip = a.address(fqdn)
            if not ip:
                a.row(a.dc or hosts[0], "unresolved", fqdn, "name does not resolve — not probed", "info")
                continue
            todo = [(h, fqdn if h == ip else lbl) for h, lbl in todo]
            if ip not in [h for h, _ in todo]:
                todo.append((ip, fqdn))
    found = False
    for h, label in todo:
        if h == a.dc and label == h and args.user and len(todo) > 1:
            continue    # the DC given for LDAP is not a site system unless it answers as one below
        found |= bool(a.probe(h, label))
    if not found and not a.mps and not a.site_servers:
        a.row(hosts[0] if hosts else "", "summary", "SCCM", "no management point, distribution point or site server found", "info")
    return a.rows, a.findings


async def run(args) -> int:
    targets = core.build_targets(args, services=("http", "ldap", "smb"), ports=(80, 389, 445))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("sccmaudit", __version__, targets=len(hosts))
    res = await core.run_all([tuple(hosts)], lambda hs: audit_all(list(hs), args), 1, args.rate, False, "hosts")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("kind", "KIND"), ("name", "NAME"), ("detail", "DETAIL"), ("status", "STATUS")]


def parser():
    p = core.base_parser("sccmaudit", "SCCM / MECM attack surface: AD publication and who can write it, management points "
                         "(version, CVE-2024-43468), anonymous distribution points, AdminService NTLM, PXE, SMB signing on "
                         "site systems, privileged SCCM accounts.", __version__,
                         epilog="examples:\n  sccmaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP     # DC first: finds the site systems\n"
                                "  sccmaudit 10.0.0.50 10.0.0.51                              # known site systems, no account")
    ad.add_auth_args(p, required=False)
    g = p.add_argument_group("options")
    g.add_argument("--no-discover", action="store_true", help="probe only the hosts given, not the site systems found in AD")
    p.set_defaults(timeout=8.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)

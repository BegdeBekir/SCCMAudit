import argparse

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from sccmaudit import _http as http
from sccmaudit import _sd as SD
from sccmaudit import cli

BASE = "DC=corp,DC=local"
DOM = "S-1-5-21-1-2-3"
SMS = "CN=System Management,CN=System," + BASE
SITE_SRV = DOM + "-1500"
HELPDESK = DOM + "-1107"

MPLIST = ('<MPList><MP Name="SCCM01" FQDN="sccm01.corp.local"><Version>%d</Version><Capabilities SchemaVersion="1.0">'
          '</Capabilities></MP></MPList>')
DP_LISTING = ('<html><head><title>sccm01 - /SMS_DP_SMSPKG$/</title></head><body><pre><A HREF="/SMS_DP_SMSPKG$/PS100004/">PS100004'
              '</A><br><A HREF="/SMS_DP_SMSPKG$/PS100007/">PS100007</A></pre></body></html>')


def resp(status, body="", schemes=()):
    return http.Response(status, headers=[("www-authenticate", s) for s in schemes], body=body.encode())


def site(build=9122, dp=DP_LISTING, admin=True, mp=True, ntlm=True):
    routes = {}
    if mp:
        routes[(80, "/SMS_MP/.sms_aut?MPLIST")] = resp(200, MPLIST % build)
        routes[(80, "/SMS_MP/.sms_aut?MPKEYINFORMATION")] = resp(200, "<MPKEYINFORMATION><SITECODE>PS1</SITECODE></MPKEYINFORMATION>")
    if dp == 401:
        routes[(80, "/SMS_DP_SMSPKG$/")] = resp(401, "", ["NTLM"])
    elif dp:
        routes[(80, "/SMS_DP_SMSPKG$/")] = resp(200, dp)
    if ntlm:
        routes[(80, "/ccm_system_windowsauth/request")] = resp(401, "", ["Negotiate", "NTLM"])
    if admin:
        routes[(443, "/AdminService/wmi/")] = resp(401, "", ["Negotiate", "NTLM"])
    return routes


def patch(monkeypatch, hosts, shares=None, signing=True, tftp=False, ldap=None):
    """hosts: ip -> routes"""
    def get(host, port, path, timeout, tls=None):
        return hosts.get(host, {}).get((port, path), resp(404))
    monkeypatch.setattr(cli, "get", get)
    monkeypatch.setattr(cli.Audit, "shares", lambda self, h: (shares or {}).get(h, []))
    monkeypatch.setattr(cli.smb, "probe_dialects", lambda h, p, t: {"dialects": ["3.1.1"], "signing_required": signing})
    monkeypatch.setattr(cli, "tftp_alive", lambda h, t: tftp)
    if ldap is not None:
        monkeypatch.setattr(cli.L, "connect", lambda *a, **k: ldap)


def args(**kw):
    a = argparse.Namespace(user=None, password=None, domain="", hashes=None, ldaps=False, ldap_port=0, timeout=2, no_discover=False)
    a.__dict__.update(kw)
    return a


def by_check(findings):
    return {f.check: f for f in findings}


# -- version table -----------------------------------------------------------------------------------------------

def test_version_of():
    assert cli.version_of(9122) == ("2309 (build 9122)", "out-of-support")
    assert cli.version_of(9135)[1] == "ends-soon"
    assert cli.version_of(9010)[1] == "out-of-support"
    assert cli.version_of(9200)[1] == "unknown"


# -- site systems without an account -------------------------------------------------------------------------------

def test_full_site_system(monkeypatch):
    patch(monkeypatch, {"10.0.0.50": site()}, shares={"10.0.0.50": ["IPC$", "SMS_PS1", "SCCMContentLib$", "REMINST"]},
          signing=False, tftp=True)
    rows, findings = cli.audit_all(["10.0.0.50"], args())
    by = by_check(findings)
    assert set(by) == {"sccm-version-unsupported", "sccm-cve-2024-43468", "sccm-dp-anonymous", "sccm-adminservice-ntlm",
                       "sccm-smb-signing", "sccm-pxe"}
    assert by["sccm-dp-anonymous"].evidence["packages"] == ["PS100004", "PS100007"]
    assert by["sccm-cve-2024-43468"].severity == "high" and "KB29166583" in by["sccm-cve-2024-43468"].detail
    roles = [r for r in rows if r["kind"] == "roles"][0]["detail"]
    assert "site server (PS1)" in roles and "PXE / WDS" in roles and "management point" in roles
    mp = [r for r in rows if r["kind"] == "mp"][0]
    assert mp["site"] == "PS1" and mp["build"] == 9122


def test_old_build_is_critical(monkeypatch):
    patch(monkeypatch, {"10.0.0.50": site(build=9068, dp=None, admin=False)})
    _, findings = cli.audit_all(["10.0.0.50"], args())
    by = by_check(findings)
    assert by["sccm-cve-2024-43468"].severity == "critical" and "No fix" in by["sccm-cve-2024-43468"].detail


def test_supported_hardened_site(monkeypatch):
    patch(monkeypatch, {"10.0.0.50": site(build=9200, dp=401, admin=False)}, shares={"10.0.0.50": ["SMS_PS1"]})
    rows, findings = cli.audit_all(["10.0.0.50"], args())
    assert not findings
    assert [r["status"] for r in rows if r["kind"] == "dp"] == ["ok"]


def test_not_sccm(monkeypatch):
    patch(monkeypatch, {"10.0.0.9": {}}, shares={"10.0.0.9": ["IPC$", "public"]}, signing=False, tftp=True)
    rows, findings = cli.audit_all(["10.0.0.9"], args())
    assert not findings    # SMB signing / TFTP only matter on site systems
    assert [r["kind"] for r in rows] == ["shares", "summary"]


# -- Active Directory ----------------------------------------------------------------------------------------------

def directory(container_aces=(), mp_readable=True, accounts=()):
    entries = [FakeEntry(BASE, objectClass=["top", "domain", "domainDNS"], objectSid=sid_bytes(DOM)),
               FakeEntry("CN=SCCM01,CN=Computers," + BASE, objectClass=["top", "user", "computer"], sAMAccountName="SCCM01$",
                         dNSHostName="sccm01.corp.local", objectSid=sid_bytes(SITE_SRV)),
               FakeEntry("CN=helpdesk,CN=Users," + BASE, objectClass=["top", "person", "user"], sAMAccountName="helpdesk",
                         objectSid=sid_bytes(HELPDESK)),
               FakeEntry("CN=Domain Admins,CN=Users," + BASE, objectClass=["top", "group"], sAMAccountName="Domain Admins",
                         objectSid=sid_bytes(DOM + "-512")),
               FakeEntry(SMS, objectClass=["top", "container"],
                         nTSecurityDescriptor=SD.build(DOM + "-512", [SD.Ace(0, 0, SD.GENERIC_ALL, DOM + "-512"),
                                                                      SD.Ace(0, 2, SD.GENERIC_ALL, SITE_SRV)] + list(container_aces))),
               FakeEntry("CN=SMS-Site-PS1," + SMS, objectClass=["top", "mSSMSSite"] if mp_readable else [], mSSMSSiteCode="PS1")]
    mp = "CN=SMS-MP-PS1-SCCM01.CORP.LOCAL," + SMS
    if mp_readable:
        entries.append(FakeEntry(mp, objectClass=["top", "mSSMSManagementPoint"], mSSMSSiteCode="PS1", dNSHostName="sccm01.corp.local",
                                 mSSMSDefaultMP="TRUE"))
    else:
        entries.append(FakeEntry(mp, objectClass=["top"]))
    for sam, desc, da in accounts:
        kw = {"memberOf": "CN=Domain Admins,CN=Users," + BASE} if da else {}
        entries.append(FakeEntry("CN=%s,CN=Users,%s" % (sam, BASE), objectClass=["top", "person", "user"], objectCategory="person",
                                 sAMAccountName=sam, description=desc, userAccountControl=512, **kw))
    return FakeDirectory(entries)


def test_ad_discovery_and_probe(monkeypatch):
    patch(monkeypatch, {"10.0.0.50": site(dp=None, admin=False, ntlm=False)}, ldap=directory())
    monkeypatch.setattr(cli.Audit, "address", lambda self, n: "10.0.0.50" if n == "sccm01.corp.local" else "")
    rows, findings = cli.audit_all(["10.0.0.10"], args(user="alice", password="x", domain="CORP"))
    kinds = {(r["kind"], r["name"]) for r in rows}
    assert ("site server", "sccm01.corp.local") in kinds and ("mp (AD)", "sccm01.corp.local") in kinds and ("site (AD)", "PS1") in kinds
    mp = [r for r in rows if r["kind"] == "mp"][0]
    assert mp["host"] == "10.0.0.50" and mp["name"] == "sccm01.corp.local"
    assert "sccm-container-write" not in by_check(findings)


def test_mp_name_fallback(monkeypatch):
    patch(monkeypatch, {}, ldap=directory(mp_readable=False))
    monkeypatch.setattr(cli.Audit, "address", lambda self, n: "")
    rows, _ = cli.audit_all(["10.0.0.10"], args(user="alice", password="x", domain="CORP"))
    mp = [r for r in rows if r["kind"] == "mp (AD)"][0]
    assert mp["name"] == "sccm01.corp.local" and mp["site"] == "PS1" and "not readable" in mp["detail"]
    assert [r for r in rows if r["kind"] == "unresolved"]


def test_container_write_and_privileged_accounts(monkeypatch):
    d = directory([SD.Ace(0, 0, SD.GENERIC_WRITE, HELPDESK)],
                  accounts=[("svc_sccm_push", "SCCM client push account", True), ("svc_naa", "Network access account", False),
                            ("backup", "nightly backup", True)])
    patch(monkeypatch, {}, ldap=d)
    monkeypatch.setattr(cli.Audit, "address", lambda self, n: "")
    rows, findings = cli.audit_all(["10.0.0.10"], args(user="alice", password="x", domain="CORP", no_discover=True))
    by = by_check(findings)
    assert by["sccm-container-write"].evidence["principals"] == ["helpdesk"]
    assert by["sccm-account-privileged"].evidence["accounts"] == ["svc_sccm_push"]
    assert {r["name"]: r["status"] for r in rows if r["kind"] == "account"} == {"svc_sccm_push": "privileged", "svc_naa": "info"}


def test_no_container(monkeypatch):
    d = FakeDirectory([FakeEntry(BASE, objectClass=["top", "domain", "domainDNS"], objectSid=sid_bytes(DOM))])
    patch(monkeypatch, {}, ldap=d)
    rows, findings = cli.audit_all(["10.0.0.10"], args(user="alice", password="x", domain="CORP"))
    assert not findings and any("not found" in r["detail"] for r in rows)


def test_tftp_alive_no_server():
    assert cli.tftp_alive("127.0.0.1", 0.3) is False

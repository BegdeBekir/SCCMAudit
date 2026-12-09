"""Small blocking HTTP/1.1 client for probes: raw sockets, optional TLS without verification, every response header
kept (WWW-Authenticate appears several times), chunked bodies decoded, body size capped, redirects not followed."""
from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, field
from typing import Optional

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
TLS_PORTS = {443, 5986, 8443, 4443, 9443, 10443, 8834, 2376, 6443, 9091}


@dataclass
class Response:
    status: int
    reason: str = ""
    headers: list = field(default_factory=list)   # [(name lower-case, value)]
    body: bytes = b""
    tls_version: str = ""
    cert_der: bytes = b""

    def header(self, name: str, default: str = "") -> str:
        name = name.lower()
        for k, v in self.headers:
            if k == name:
                return v
        return default

    def all(self, name: str) -> list:
        name = name.lower()
        return [v for k, v in self.headers if k == name]

    @property
    def auth_schemes(self) -> list:
        out = []
        for v in self.all("www-authenticate"):
            for part in v.split(","):
                tok = part.strip().split(" ", 1)[0]
                if tok and "=" not in tok and tok not in out:
                    out.append(tok)
        return out

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def insecure_context(maximum=None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if maximum is not None:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.maximum_version = maximum
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


def _dechunk(b: bytes) -> bytes:
    out, p = b"", 0
    while p < len(b):
        e = b.find(b"\r\n", p)
        if e < 0:
            break
        try:
            n = int(b[p:e].split(b";")[0], 16)
        except ValueError:
            return b
        if n == 0:
            break
        out += b[e + 2:e + 2 + n]
        p = e + 2 + n + 2
    return out


def request(host: str, port: int, path: str = "/", method: str = "GET", headers: Optional[dict] = None, body: bytes = b"",
            tls: Optional[bool] = None, timeout: float = 5.0, limit: int = 262144, vhost: str = "") -> Response:
    """Raises OSError / ssl.SSLError on connection problems, ValueError on a non-HTTP answer."""
    tls = (port in TLS_PORTS) if tls is None else tls
    raw = socket.create_connection((host, port), timeout=timeout)
    s = raw
    try:
        tls_version, cert_der = "", b""
        if tls:
            s = insecure_context().wrap_socket(raw, server_hostname=vhost or host)
            # read these now: once the server closes the session, the SSL object no longer reports them
            tls_version, cert_der = s.version() or "", s.getpeercert(binary_form=True) or b""
        s.settimeout(timeout)
        h = {"Host": vhost or (host if port in (80, 443) else "%s:%d" % (host, port)), "User-Agent": UA, "Accept": "*/*",
             "Connection": "close"}
        h.update(headers or {})
        if body or method in ("POST", "PUT"):
            h["Content-Length"] = str(len(body))
        req = "%s %s HTTP/1.1\r\n" % (method, path) + "".join("%s: %s\r\n" % kv for kv in h.items()) + "\r\n"
        s.sendall(req.encode("latin-1") + body)
        data = b""
        while len(data) < limit:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        r = parse(data)
        r.tls_version, r.cert_der = tls_version, cert_der
        return r
    finally:
        s.close()


def parse(data: bytes) -> Response:
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    if not lines or not lines[0].startswith("HTTP/"):
        raise ValueError("not an HTTP response")
    parts = lines[0].split(" ", 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        raise ValueError("bad status line")
    hdrs = []
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs.append((k.strip().lower(), v.strip()))
    r = Response(status, parts[2] if len(parts) > 2 else "", hdrs, body)
    if r.header("transfer-encoding").lower() == "chunked":
        r.body = _dechunk(body)
    return r

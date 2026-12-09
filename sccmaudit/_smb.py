"""A small, read-only SMB client (no third-party libraries): SMB2 negotiate / dialect probing, NTLM session setup
(anonymous, guest or with credentials), tree connect with maximal-access reporting, share enumeration over
SRVSVC (DCE/RPC), and the SMB1 pieces needed for legacy systems (native OS string, MS17-010 detection).

Nothing here writes to a share or changes server state."""
from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import uuid
from dataclasses import dataclass, field
from typing import Optional

from . import _aes as aes
from . import _ntlm as ntlm

# --------------------------------------------------------------------------- constants

DIALECTS = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1"}
NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE, CLOSE, READ, WRITE, IOCTL = 0, 1, 2, 3, 4, 5, 6, 8, 9, 11
QUERY_DIRECTORY = 14

STATUS_SUCCESS = 0
STATUS_MORE_PROCESSING = 0xC0000016
STATUS_ACCESS_DENIED = 0xC0000022
STATUS_LOGON_FAILURE = 0xC000006D
STATUS_BAD_NETWORK_NAME = 0xC00000CC
STATUS_NOT_SUPPORTED = 0xC00000BB
STATUS_INSUFF_SERVER_RESOURCES = 0xC0000205
STATUS_INVALID_HANDLE = 0xC0000008
STATUS_BUFFER_OVERFLOW = 0x80000005
STATUS_PENDING = 0x00000103
STATUS_NO_MORE_FILES = 0x80000006
STATUS_END_OF_FILE = 0xC0000011

SESSION_IS_GUEST, SESSION_IS_NULL, SESSION_ENCRYPT = 0x1, 0x2, 0x4

FILE_READ_DATA, FILE_WRITE_DATA, FILE_APPEND_DATA = 0x1, 0x2, 0x4
GENERIC_ALL, GENERIC_WRITE, GENERIC_READ = 0x10000000, 0x40000000, 0x80000000
WRITE_DAC, WRITE_OWNER, DELETE = 0x40000, 0x80000, 0x10000

STATUS_NAMES = {
    STATUS_ACCESS_DENIED: "access denied", STATUS_LOGON_FAILURE: "logon failure", STATUS_BAD_NETWORK_NAME: "no such share",
    STATUS_NOT_SUPPORTED: "not supported", 0xC0000072: "account disabled", 0xC0000071: "password expired",
    0xC000006E: "account restriction", 0xC0000234: "account locked out", 0xC0000224: "password must change",
    0xC000015B: "logon type not granted", 0xC0000203: "user session deleted",
}


class SMBError(Exception):
    def __init__(self, status: int, where: str = "") -> None:
        self.status = status
        super().__init__("%s: 0x%08X %s" % (where, status, STATUS_NAMES.get(status, "")))


# --------------------------------------------------------------------------- transport


def _nb(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload


def _recv_nb(sock: socket.socket) -> bytes:
    hdr = _recv(sock, 4)
    ln = struct.unpack(">I", hdr)[0] & 0x00FFFFFF
    return _recv(sock, ln)


def _recv(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            raise ConnectionError("connection closed by server")
        buf += c
    return buf


# --------------------------------------------------------------------------- SMB2


@dataclass
class NegotiateInfo:
    dialect: str
    signing_enabled: bool
    signing_required: bool
    server_guid: str
    capabilities: int
    max_read: int
    system_time: int
    boot_time: int
    security_blob: bytes = b""
    contexts: dict = field(default_factory=dict)   # 3.1.1 negotiate contexts in the reply: {type: data}

    @property
    def compression(self) -> list:
        """Compression algorithms the server agreed to: 1 LZNT1, 2 LZ77, 3 LZ77+Huffman, 4 Pattern_V1, 5 LZ4."""
        d = self.contexts.get(3, b"")
        if len(d) < 8:
            return []
        n = struct.unpack_from("<H", d)[0]
        return [struct.unpack_from("<H", d, 8 + 2 * i)[0] for i in range(n) if 10 + 2 * i <= len(d)]


@dataclass
class TreeInfo:
    share: str
    tree_id: int
    share_type: int
    share_flags: int
    maximal_access: int

    @property
    def readable(self) -> bool:
        return bool(self.maximal_access & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL))

    @property
    def writable(self) -> bool:
        return bool(self.maximal_access & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL))


@dataclass
class Share:
    name: str
    type: int
    remark: str = ""

    @property
    def kind(self) -> str:
        base = self.type & 0x0FFFFFFF
        return {0: "disk", 1: "printer", 2: "device", 3: "ipc"}.get(base, "other") + (" (admin)" if self.type & 0x80000000 else "")


class SMB2:
    """One SMB2 connection. Use as a context manager; every call raises ``SMBError`` on a non-success status."""

    def __init__(self, host: str, port: int = 445, timeout: float = 5.0) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.message_id = 0
        self.session_id = 0
        self.dialect = 0
        self.signing_key = b""
        self.sign = False
        self.challenge: Optional[ntlm.Challenge] = None
        self.session_flags = 0
        self.preauth = b"\x00" * 64  # SMB 3.1.1 pre-authentication integrity hash (SHA-512 chain)

    def __enter__(self) -> "SMB2":
        return self

    def __exit__(self, *a) -> None:
        self.close()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def _header(self, cmd: int, tree_id: int = 0, credits_: int = 64) -> bytes:
        h = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 1 if self.dialect >= 0x0210 else 0, 0, cmd, credits_,
                        0, 0, self.message_id, 0xFEFF, tree_id, self.session_id, b"\x00" * 16)
        self.message_id += 1
        return h

    def _send(self, cmd: int, body: bytes, tree_id: int = 0) -> tuple[int, bytes, bytes]:
        pkt = bytearray(self._header(cmd, tree_id) + body)
        if self.sign and self.signing_key:
            pkt[16:20] = struct.pack("<I", struct.unpack("<I", bytes(pkt[16:20]))[0] | 0x8)
            if self.dialect >= 0x0300:
                pkt[48:64] = aes.cmac(self.signing_key, bytes(pkt))
            else:
                pkt[48:64] = hmac.new(self.signing_key, bytes(pkt), hashlib.sha256).digest()[:16]
        if cmd in (NEGOTIATE, SESSION_SETUP):
            self.preauth = hashlib.sha512(self.preauth + bytes(pkt)).digest()
        self.sock.sendall(_nb(bytes(pkt)))
        while True:
            resp = _recv_nb(self.sock)
            if resp[:4] != b"\xfeSMB":
                raise ConnectionError("not an SMB2 response")
            status = struct.unpack("<I", resp[8:12])[0]
            if status == STATUS_PENDING:
                continue
            if cmd == NEGOTIATE or (cmd == SESSION_SETUP and status == STATUS_MORE_PROCESSING):
                self.preauth = hashlib.sha512(self.preauth + resp).digest()
            return status, resp[:64], resp[64:]

    def _derive_signing_key(self, session_key: bytes) -> bytes:
        """SMB 2.x signs with the session key; 3.0 / 3.0.2 / 3.1.1 derive an AES-CMAC key (SP800-108 counter KDF)."""
        if self.dialect < 0x0300:
            return session_key
        if self.dialect == 0x0311:
            label, context = b"SMBSigningKey\x00", self.preauth
        else:
            label, context = b"SMB2AESCMAC\x00", b"SmbSign\x00"
        data = struct.pack(">I", 1) + label + b"\x00" + context + struct.pack(">I", 128)
        return hmac.new(session_key, data, hashlib.sha256).digest()[:16]

    # -- negotiate --------------------------------------------------------------

    def negotiate(self, dialects=(0x0202, 0x0210), signing_required: bool = False, compression: bool = False) -> NegotiateInfo:
        """With compression (3.1.1 only), also offers a compression context (LZNT1, LZ77, LZ77+Huffman, Pattern_V1);
        the algorithms the server picks show in the result's ``compression``."""
        dialects = list(dialects)
        contexts = b""
        count = 0
        if 0x0311 in dialects:
            # Pre-auth integrity (SHA-512) + encryption (AES-128-GCM/CCM) contexts are mandatory for 3.1.1.
            pai = struct.pack("<HHI", 1, 38, 0) + struct.pack("<HHH", 1, 32, 1) + os.urandom(32)
            encc = struct.pack("<HHI", 2, 6, 0) + struct.pack("<HHH", 2, 2, 1)
            contexts = pai + b"\x00" * ((8 - len(pai) % 8) % 8) + encc
            count = 2
            if compression:
                comp = struct.pack("<HHI", 3, 16, 0) + struct.pack("<HHIHHHH", 4, 0, 0, 1, 2, 3, 4)
                contexts += b"\x00" * ((8 - len(contexts) % 8) % 8) + comp
                count = 3
        dial = b"".join(struct.pack("<H", d) for d in dialects)
        fixed_len = 36 + len(dial)
        pad = (8 - (64 + fixed_len) % 8) % 8
        ctx_off = 64 + fixed_len + pad if contexts else 0
        body = struct.pack("<HHHHI16s", 36, len(dialects), 2 if signing_required else 1, 0, 0x7F, uuid.uuid4().bytes)
        body += struct.pack("<IHH", ctx_off, count, 0) if contexts else b"\x00" * 8
        body += dial + (b"\x00" * pad + contexts if contexts else b"")
        status, hdr, rb = self._send(NEGOTIATE, body)
        if status != STATUS_SUCCESS:
            raise SMBError(status, "negotiate")
        (_, sec_mode, dialect, _, guid, caps, _, max_read, _, sys_time, boot_time, sb_off, sb_len) = struct.unpack(
            "<HHHH16sIIIIQQHH", rb[:60])
        self.dialect = dialect
        blob = (hdr + rb)[sb_off:sb_off + sb_len] if sb_len else b""
        return NegotiateInfo(DIALECTS.get(dialect, "0x%04x" % dialect), bool(sec_mode & 1), bool(sec_mode & 2),
                             str(uuid.UUID(bytes_le=guid)), caps, max_read, sys_time, boot_time, blob,
                             parse_contexts(hdr + rb) if dialect == 0x0311 else {})

    # -- session -----------------------------------------------------------------

    def login(self, user: str = "", password: str = "", domain: str = "", nthash: bytes = b"") -> int:
        """NTLM session setup; returns session flags (guest / null). Anonymous when ``user`` is empty."""
        tok = ntlm.spnego_init(ntlm.negotiate())
        status, hdr, rb = self._send(SESSION_SETUP, self._ss_body(tok))
        if status != STATUS_MORE_PROCESSING:
            raise SMBError(status, "session setup (negotiate)")
        self.session_id = struct.unpack("<Q", hdr[40:48])[0]
        off, ln = struct.unpack("<HH", rb[4:8])
        self.challenge = ntlm.parse_challenge((hdr + rb)[off:off + ln])
        auth, key = ntlm.authenticate(self.challenge, user, password, domain, nthash)
        status, hdr, rb = self._send(SESSION_SETUP, self._ss_body(ntlm.spnego_resp(auth)))
        if status != STATUS_SUCCESS:
            raise SMBError(status, "session setup")
        self.session_flags = struct.unpack("<H", rb[2:4])[0]
        if user and not (self.session_flags & (SESSION_IS_GUEST | SESSION_IS_NULL)):
            self.signing_key = self._derive_signing_key(key)
        return self.session_flags

    def challenge_only(self) -> ntlm.Challenge:
        """First leg of NTLM only: reveals host / domain names and the OS build without logging in."""
        tok = ntlm.spnego_init(ntlm.negotiate())
        status, hdr, rb = self._send(SESSION_SETUP, self._ss_body(tok))
        if status != STATUS_MORE_PROCESSING:
            raise SMBError(status, "session setup (negotiate)")
        off, ln = struct.unpack("<HH", rb[4:8])
        self.challenge = ntlm.parse_challenge((hdr + rb)[off:off + ln])
        return self.challenge

    @staticmethod
    def _ss_body(token: bytes) -> bytes:
        return struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 88, len(token), 0) + token

    def enable_signing(self) -> None:
        self.sign = bool(self.signing_key)

    # -- trees, files, pipes -------------------------------------------------------

    def tree_connect(self, share: str) -> TreeInfo:
        path = ("\\\\%s\\%s" % (self.host, share)).encode("utf-16-le")
        status, hdr, rb = self._send(TREE_CONNECT, struct.pack("<HHHH", 9, 0, 72, len(path)) + path)
        if status != STATUS_SUCCESS:
            raise SMBError(status, "tree connect " + share)
        _, stype, _, flags, _, access = struct.unpack("<HBBIII", rb[:16])
        return TreeInfo(share, struct.unpack("<I", hdr[36:40])[0], stype, flags, access)

    def tree_disconnect(self, tree_id: int) -> None:
        try:
            self._send(TREE_DISCONNECT, struct.pack("<HH", 4, 0), tree_id)
        except (OSError, ConnectionError):
            pass

    def open_pipe(self, tree_id: int, name: str) -> bytes:
        nm = name.encode("utf-16-le")
        body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x0012019F, 0, 7, 1, 0, 120, len(nm), 0, 0) + nm
        status, _, rb = self._send(CREATE, body, tree_id)
        if status != STATUS_SUCCESS:
            raise SMBError(status, "open pipe " + name)
        return rb[64:80]

    def maximal_access(self, tree_id: int, path: str = "") -> int:
        """Effective access mask (share ACL and NTFS ACL combined) on a directory, via a CREATE with the
        SMB2_CREATE_QUERY_MAXIMAL_ACCESS ('MxAc') context. Opens with FILE_READ_ATTRIBUTES only."""
        nm = path.encode("utf-16-le")
        ctx = struct.pack("<IHHHHI", 0, 16, 4, 0, 0, 0) + b"MxAc" + b"\x00" * 4
        pad = (8 - len(nm) % 8) % 8
        ctx_off = 120 + len(nm) + pad
        body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x00100080, 0, 7, 1, 1, 120, len(nm), ctx_off, len(ctx))
        body += nm + b"\x00" * pad + ctx
        status, hdr, rb = self._send(CREATE, body, tree_id)
        if status != STATUS_SUCCESS:
            raise SMBError(status, "open " + (path or "share root"))
        fid = rb[64:80]
        try:
            coff, clen = struct.unpack("<II", rb[80:88])
            data = (hdr + rb)[coff:coff + clen]
            while data:
                nxt, noff, nlen, _, doff, dlen = struct.unpack("<IHHHHI", data[:16])
                if data[noff:noff + nlen] == b"MxAc" and dlen >= 8:
                    qstatus, mask = struct.unpack("<II", data[doff:doff + 8])
                    if qstatus == STATUS_SUCCESS:
                        return mask
                if not nxt:
                    break
                data = data[nxt:]
            raise SMBError(STATUS_NOT_SUPPORTED, "maximal access not returned")
        finally:
            self.close_file(tree_id, fid)

    def open(self, tree_id: int, path: str, directory: bool) -> tuple[bytes, int]:
        """Opens a file or directory for reading only; returns (file id, size)."""
        nm = path.replace("/", "\\").strip("\\").encode("utf-16-le")
        access = 0x00100081 if directory else 0x00120089  # LIST_DIRECTORY|READ_ATTRIBUTES|SYNC / READ_DATA|READ_EA|READ_ATTRIBUTES|READ_CONTROL|SYNC
        options = 0x01 if directory else 0x40  # DIRECTORY_FILE / NON_DIRECTORY_FILE
        body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, access, 0, 7, 1, options, 120, len(nm), 0, 0) + (nm or b"\x00")
        status, _, rb = self._send(CREATE, body, tree_id)
        if status != STATUS_SUCCESS:
            raise SMBError(status, "open " + path)
        return rb[64:80], struct.unpack("<Q", rb[48:56])[0]

    def list_dir(self, tree_id: int, path: str = "") -> list[dict]:
        """Directory entries: name, size, is_dir, mtime (Windows FILETIME)."""
        fid, _ = self.open(tree_id, path, True)
        out: list[dict] = []
        try:
            flags = 0x01  # RESTART_SCANS
            pattern = "*".encode("utf-16-le")
            while True:
                body = struct.pack("<HBBI16sHHI", 33, 0x01, flags, 0, fid, 96, len(pattern), 65536) + pattern
                status, hdr, rb = self._send(QUERY_DIRECTORY, body, tree_id)
                if status == STATUS_NO_MORE_FILES:
                    break
                if status != STATUS_SUCCESS:
                    raise SMBError(status, "list " + (path or "\\"))
                off, ln = struct.unpack("<HI", rb[2:8])
                data = (hdr + rb)[off:off + ln]
                p = 0
                while p < len(data):
                    nxt = struct.unpack("<I", data[p:p + 4])[0]
                    mtime = struct.unpack("<Q", data[p + 24:p + 32])[0]
                    size = struct.unpack("<Q", data[p + 40:p + 48])[0]
                    attrs, nlen = struct.unpack("<II", data[p + 56:p + 64])
                    name = data[p + 64:p + 64 + nlen].decode("utf-16-le", "replace")
                    if name not in (".", ".."):
                        out.append({"name": name, "size": size, "is_dir": bool(attrs & 0x10), "mtime": mtime, "attrs": attrs})
                    if not nxt:
                        break
                    p += nxt
                flags = 0
        finally:
            self.close_file(tree_id, fid)
        return out

    def read_file(self, tree_id: int, path: str, limit: int = 1 << 20) -> bytes:
        """Reads up to ``limit`` bytes from the start of a file (64 KiB per request)."""
        fid, size = self.open(tree_id, path, False)
        data = b""
        try:
            while len(data) < min(size, limit):
                want = min(65536, min(size, limit) - len(data))
                body = struct.pack("<HBBIQ16sIIIHHB", 49, 0x50, 0, want, len(data), fid, 0, 0, 0, 0, 0, 0)
                status, hdr, rb = self._send(READ, body, tree_id)
                if status == STATUS_END_OF_FILE:
                    break
                if status != STATUS_SUCCESS:
                    raise SMBError(status, "read " + path)
                off = rb[2]
                ln = struct.unpack("<I", rb[4:8])[0]
                chunk = (hdr + rb)[off:off + ln]
                if not chunk:
                    break
                data += chunk
        finally:
            self.close_file(tree_id, fid)
        return data

    def close_file(self, tree_id: int, fid: bytes) -> None:
        try:
            self._send(CLOSE, struct.pack("<HHI", 24, 0, 0) + fid, tree_id)
        except (OSError, ConnectionError):
            pass

    def transceive(self, tree_id: int, fid: bytes, data: bytes, max_out: int = 65536) -> bytes:
        body = struct.pack("<HHI16sIIIIIIII", 57, 0, 0x0011C017, fid, 120, len(data), 0, 0, 0, max_out, 1, 0) + data
        status, hdr, rb = self._send(IOCTL, body, tree_id)
        if status not in (STATUS_SUCCESS, STATUS_BUFFER_OVERFLOW):
            raise SMBError(status, "pipe transceive")
        out_off, out_len = struct.unpack("<II", rb[32:40])
        return (hdr + rb)[out_off:out_off + out_len]

    # -- high level ------------------------------------------------------------------

    def list_shares(self) -> list[Share]:
        tree = self.tree_connect("IPC$")
        try:
            fid = self.open_pipe(tree.tree_id, "srvsvc")
            try:
                ack = self.transceive(tree.tree_id, fid, dcerpc_bind(SRVSVC_UUID, 3))
                if len(ack) < 3 or ack[2] != 12:
                    raise SMBError(0xC0000001, "srvsvc bind rejected")
                resp = self.transceive(tree.tree_id, fid, dcerpc_request(15, netr_share_enum_stub(self.host)))
                return parse_share_enum(dcerpc_stub(resp))
            finally:
                self.close_file(tree.tree_id, fid)
        finally:
            self.tree_disconnect(tree.tree_id)


def parse_contexts(msg: bytes) -> dict:
    """Negotiate contexts of an SMB2 NEGOTIATE reply (64-byte header included): {context type: data}."""
    out = {}
    try:
        count = struct.unpack_from("<H", msg, 64 + 6)[0]
        off = struct.unpack_from("<I", msg, 64 + 60)[0]
        for _ in range(count):
            off += (8 - off % 8) % 8
            ctype, ln = struct.unpack_from("<HH", msg, off)
            out[ctype] = msg[off + 8:off + 8 + ln]
            off += 8 + ln
    except struct.error:
        pass
    return out


def probe_dialects(host: str, port: int = 445, timeout: float = 5.0) -> dict:
    """Which SMB2/3 dialects the server accepts (one connection per dialect) and its signing policy."""
    out = {"dialects": [], "signing_required": None, "signing_enabled": None}
    for d in (0x0202, 0x0210, 0x0300, 0x0302, 0x0311):
        try:
            with SMB2(host, port, timeout) as c:
                n = c.negotiate([d])
                if n.dialect == DIALECTS[d]:
                    out["dialects"].append(n.dialect)
                    out["signing_required"] = n.signing_required
                    out["signing_enabled"] = n.signing_enabled
        except (SMBError, OSError, ConnectionError, struct.error):
            continue
    return out


# --------------------------------------------------------------------------- DCE/RPC + SRVSVC

SRVSVC_UUID = "4b324fc8-1670-01d3-1278-5a47bf6ee188"
NDR_UUID = "8a885d04-1ceb-11c9-9fe8-08002b104860"


def dcerpc_bind(iface: str, major: int, minor: int = 0) -> bytes:
    ctx = struct.pack("<HBB", 0, 1, 0) + uuid.UUID(iface).bytes_le + struct.pack("<HH", major, minor) + uuid.UUID(NDR_UUID).bytes_le + struct.pack("<I", 2)
    body = struct.pack("<HHIB3x", 4280, 4280, 0, 1) + ctx
    return struct.pack("<BBBBIHHI", 5, 0, 11, 3, 0x10, 16 + len(body), 0, 1) + body


def bind_result(ack: bytes) -> tuple[bool, str]:
    """(accepted, reason) from a DCE/RPC bind_ack / bind_nak."""
    if len(ack) < 3:
        return False, "empty response"
    if ack[2] == 13:
        return False, "bind_nak"
    if ack[2] != 12 or len(ack) < 26:
        return False, "unexpected PDU type %d" % ack[2]
    sec_len = struct.unpack_from("<H", ack, 24)[0]
    p = 26 + sec_len
    p += (4 - p % 4) % 4
    if len(ack) < p + 8:
        return False, "short bind_ack"
    n = ack[p]
    if n < 1:
        return False, "no result"
    result, reason = struct.unpack_from("<HH", ack, p + 4)
    if result == 0:
        return True, "accepted"
    return False, {1: "user rejection", 2: "provider rejection"}.get(result, str(result)) + (
        " (abstract syntax not supported)" if reason == 1 else " (transfer syntax not supported)" if reason == 2 else "")


def dcerpc_request(opnum: int, stub: bytes, call_id: int = 2) -> bytes:
    hdr_len = 24
    return struct.pack("<BBBBIHHIIHH", 5, 0, 0, 3, 0x10, hdr_len + len(stub), 0, call_id, len(stub), 0, opnum) + stub


def dcerpc_stub(resp: bytes) -> bytes:
    if len(resp) < 24:
        raise SMBError(0xC0000001, "short DCE/RPC response")
    ptype = resp[2]
    if ptype == 3:  # fault
        raise SMBError(struct.unpack("<I", resp[24:28])[0], "DCE/RPC fault")
    return resp[24:]


def _ndr_wstr(s: str) -> bytes:
    data = (s + "\x00").encode("utf-16-le")
    n = len(s) + 1
    out = struct.pack("<III", n, 0, n) + data
    return out + b"\x00" * ((4 - len(out) % 4) % 4)


def netr_share_enum_stub(host: str) -> bytes:
    stub = struct.pack("<I", 0x20000) + _ndr_wstr("\\\\" + host)
    stub += struct.pack("<I", 1)  # level
    stub += struct.pack("<I", 1)  # union switch
    stub += struct.pack("<I", 0x20004) + struct.pack("<II", 0, 0)  # SHARE_INFO_1_CONTAINER {0, NULL}
    stub += struct.pack("<I", 0xFFFFFFFF)  # PreferedMaximumLength
    stub += struct.pack("<II", 0x20008, 0)  # ResumeHandle -> 0
    return stub


class _Reader:
    def __init__(self, b: bytes) -> None:
        self.b, self.p = b, 0

    def u32(self) -> int:
        v = struct.unpack("<I", self.b[self.p:self.p + 4])[0]
        self.p += 4
        return v

    def wstr(self) -> str:
        _max, _off, actual = self.u32(), self.u32(), self.u32()
        raw = self.b[self.p:self.p + actual * 2]
        self.p += actual * 2
        self.p += (4 - self.p % 4) % 4
        return raw.decode("utf-16-le", "replace").rstrip("\x00")


def parse_share_enum(stub: bytes) -> list[Share]:
    r = _Reader(stub)
    r.u32()  # level
    r.u32()  # switch
    if not r.u32():
        return []
    count = r.u32()
    if not r.u32():
        return []
    r.u32()  # max count
    entries = []
    for _ in range(count):
        name_ptr, stype, remark_ptr = r.u32(), r.u32(), r.u32()
        entries.append([name_ptr, stype, remark_ptr])
    shares = []
    for name_ptr, stype, remark_ptr in entries:
        name = r.wstr() if name_ptr else ""
        remark = r.wstr() if remark_ptr else ""
        shares.append(Share(name, stype, remark))
    return shares


# --------------------------------------------------------------------------- SMB1 (legacy)


def _smb1_header(cmd: int, flags2: int = 0xC801, tid: int = 0, uid: int = 0, mid: int = 1) -> bytes:
    # flags 0x18 (case-insensitive, canonical paths); flags2: unicode | NT status | long names (+ ext. security if set)
    return struct.pack("<4sBIBH12sHHHH", b"\xffSMB", cmd, 0, 0x18, flags2, b"\x00" * 12, tid, os.getpid() & 0xFFFF, uid, mid)


def _doublepulsar_ping(sock: socket.socket, tid: int, uid: int) -> Optional[bool]:
    """The DoublePulsar implant answers a Trans2 SESSION_SETUP (subcommand 0x0e) with the multiplex ID raised by 16
    (65 -> 81) and STATUS_NOT_IMPLEMENTED; a clean server answers with the multiplex ID unchanged. Same ping as Nmap's
    smb-double-pulsar-backdoor: it only asks the implant whether it is there. None when no answer came back."""
    words = struct.pack("<HHHHBBHIHHHHHBBH", 12, 0, 1, 0, 0, 0, 0, 0x0134EE00, 0, 12, 66, 0, 78, 1, 0, 0x000E)
    sock.sendall(_nb(_smb1_header(0x32, tid=tid, uid=uid, mid=65) + bytes([15]) + words + struct.pack("<H", 13) + b"\x00" * 13))
    try:
        resp = _recv_nb(sock)
    except (ConnectionError, OSError):
        return None
    if resp[:4] != b"\xffSMB" or len(resp) < 32:
        return None
    return struct.unpack("<H", resp[30:32])[0] == 81


@dataclass
class SMB1Info:
    supported: bool = False
    dialect: str = ""
    native_os: str = ""
    native_lanman: str = ""
    domain: str = ""
    signing_required: Optional[bool] = None
    anonymous_ipc: Optional[bool] = None
    ms17_010: Optional[str] = None  # "vulnerable" | "patched" | None (not determined)
    detail: str = ""
    extra: dict = field(default_factory=dict)


def smb1_probe(host: str, port: int = 445, timeout: float = 5.0, check_ms17: bool = True, check_backdoor: bool = False) -> SMB1Info:
    """SMB1 negotiate (NT LM 0.12), anonymous session setup (native OS string), IPC$ tree connect and the
    read-only MS17-010 test: a PeekNamedPipe transaction on FID 0 answered with STATUS_INSUFF_SERVER_RESOURCES
    means the server is missing the MS17-010 patch (same logic as Nmap's smb-vuln-ms17-010). With check_backdoor,
    also the DoublePulsar ping (see _doublepulsar_ping); the result lands in info.extra["doublepulsar"]."""
    info = SMB1Info()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as e:
        info.detail = "connect: %s" % e
        return info
    sock.settimeout(timeout)
    try:
        dialects = b"".join(b"\x02" + d + b"\x00" for d in (b"PC NETWORK PROGRAM 1.0", b"LANMAN1.0", b"Windows for Workgroups 3.1a",
                                                           b"LM1.2X002", b"LANMAN2.1", b"NT LM 0.12"))
        sock.sendall(_nb(_smb1_header(0x72, flags2=0xC001) + struct.pack("<BH", 0, len(dialects)) + dialects))
        try:
            resp = _recv_nb(sock)
        except (ConnectionError, OSError):
            info.detail = "SMB1 negotiate refused (connection reset) — SMB1 disabled"
            return info
        if resp[:4] != b"\xffSMB":
            info.detail = "server answered with SMB2 only" if resp[:4] == b"\xfeSMB" else "not SMB"
            return info
        status = struct.unpack("<I", resp[5:9])[0]
        if status != 0 or len(resp) < 37:
            info.detail = "SMB1 negotiate status 0x%08X" % status
            return info
        wc = resp[32]
        idx = struct.unpack("<H", resp[33:35])[0]
        if idx == 0xFFFF or wc < 17:
            info.detail = "no common SMB1 dialect"
            return info
        info.supported = True
        info.dialect = "NT LM 0.12"
        sec_mode = resp[35]
        info.signing_required = bool(sec_mode & 0x08)
        caps = struct.unpack("<I", resp[52:56])[0] if len(resp) >= 56 else 0
        # Anonymous session setup (non-extended security: empty passwords).
        params = struct.pack("<BBHHHHIHHII", 0xFF, 0, 0, 0xFFFF, 2, 1, 0, 1, 0, 0, 0xD4 & caps if caps else 0x000000D4)
        data = b"\x00" + b"\x00\x00" + "Unix\x00".encode("utf-16-le") + "Samba\x00".encode("utf-16-le")
        # word count 13 for NT LM 0.12 non-extended session setup
        params = struct.pack("<BBHHHHIHHII", 0xFF, 0, 0, 0xFFFF, 2, 1, 0, 1, 0, 0, 0x000000D4)
        sock.sendall(_nb(_smb1_header(0x73) + bytes([13]) + params + struct.pack("<H", len(data)) + data))
        resp = _recv_nb(sock)
        status = struct.unpack("<I", resp[5:9])[0]
        uid = struct.unpack("<H", resp[28:30])[0]
        if status == 0:
            wc = resp[32]
            bc_off = 33 + wc * 2
            bc = struct.unpack("<H", resp[bc_off:bc_off + 2])[0]
            blob = resp[bc_off + 2:bc_off + 2 + bc]
            if blob[:1] == b"\x00" and len(blob) % 2 == 1:
                blob = blob[1:]  # unicode alignment pad
            parts = blob.decode("utf-16-le", "replace").split("\x00")
            info.native_os, info.native_lanman = (parts + ["", ""])[:2]
            info.domain = parts[2] if len(parts) > 2 else ""
        else:
            info.detail = "anonymous SMB1 session refused (0x%08X)" % status
            return info
        path = ("\\\\%s\\IPC$" % host).encode("utf-16-le") + b"\x00\x00"
        tdata = b"\x00" + path + b"?????\x00"
        sock.sendall(_nb(_smb1_header(0x75, uid=uid) + bytes([4]) + struct.pack("<BBHHH", 0xFF, 0, 0, 0, 1) + struct.pack("<H", len(tdata)) + tdata))
        resp = _recv_nb(sock)
        status = struct.unpack("<I", resp[5:9])[0]
        tid = struct.unpack("<H", resp[24:26])[0]
        info.anonymous_ipc = status == 0
        if status != 0 or not (check_ms17 or check_backdoor):
            if status != 0:
                info.detail = "anonymous IPC$ access refused (0x%08X) — MS17-010 not tested" % status
            return info
        if check_backdoor:
            info.extra["doublepulsar"] = _doublepulsar_ping(sock, tid, uid)
        if not check_ms17:
            return info
        # SMB_COM_TRANSACTION, PeekNamedPipe (0x23) on FID 0
        params = struct.pack("<HHHHBBHIHHHHHBB", 0, 0, 0xFFFF, 0xFFFF, 0, 0, 0, 0, 0, 0x4A, 0, 0x4A, 2, 0, 0)
        setup = struct.pack("<HH", 0x23, 0)
        tdata = b"\x5c\x00\x50\x00\x49\x00\x50\x00\x45\x00\x5c\x00\x00\x00"  # \PIPE\
        sock.sendall(_nb(_smb1_header(0x25, tid=tid, uid=uid) + bytes([16]) + params + setup + struct.pack("<H", len(tdata) + 1) + b"\x00" + tdata))
        resp = _recv_nb(sock)
        status = struct.unpack("<I", resp[5:9])[0]
        info.extra["peek_status"] = "0x%08X" % status
        if status == STATUS_INSUFF_SERVER_RESOURCES:
            info.ms17_010 = "vulnerable"
        elif status in (STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, 0xC000000D):  # 0xC000000D: Samba / non-Windows
            info.ms17_010 = "not vulnerable"
        return info
    except (ConnectionError, OSError, struct.error, IndexError) as e:
        info.detail = info.detail or "SMB1: %s" % e
        return info
    finally:
        sock.close()

"""Shared helpers for the DCN LAN Collaboration Suite (chat + file sharing + meetings)."""

from datetime import datetime
import hashlib
import hmac
import json
import socket
import ssl
import struct
from urllib.parse import urlparse

CHAT_PORT = 5000          # persistent chat connections
FILE_PORT = 5001          # one short connection per file operation
MEET_PORT = 5002          # binary audio/video meeting relay
BUFFER_SIZE = 1024 * 1024 # 1 MB streaming buffer for >= 1 Gbps file transfers
FILE_SOCK_BUF = 4 * 1024 * 1024   # 4 MB TCP send/recv window for gigabit LANs
MAX_LINE = 64 * 1024      # longest allowed control message (protects the server)
MAX_FRAME = 4 * 1024 * 1024       # 4 MB max binary frame (supports 1080p60 keyframes)

_HDR = struct.Struct(">BI")       # frame type (1B), payload length (4B)

M_JOIN, M_JOINED, M_ROSTER, M_STATE, M_ACTIVITY = 1, 2, 3, 4, 5
M_VIDEO, M_AUDIO = 16, 17
M_PING, M_PONG, M_ERROR = 32, 33, 127

WHEN_FORMAT = "%Y-%m-%d %H:%M"

# AEAD-only TLS 1.2 ciphers (AES-GCM is AES-NI hardware accelerated for multi-Gbps TLS;
# TLS 1.3 cipher suites are negotiated automatically by OpenSSL).
_TLS12_AEAD_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!SHA1:!RC4:!3DES"


def tune_bulk_socket(sock: socket.socket, buf_bytes: int = FILE_SOCK_BUF) -> None:
    """Configure TCP socket buffers for high-throughput (>= 1 Gbps) LAN transfers."""
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, buf_bytes)
        except OSError:
            pass
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def encode(data: dict) -> bytes:
    """Serialize one protocol message: JSON terminated by a newline."""
    return (json.dumps(data, ensure_ascii=False) + "\n").encode("utf-8")


def read_json(reader):
    """Read one JSON line. Returns None when the peer closed the connection.
    Raises ValueError if a line exceeds MAX_LINE without terminating newline."""
    line = reader.readline(MAX_LINE)
    if not line:
        return None
    if len(line) >= MAX_LINE and not line.endswith(b"\n"):
        raise ValueError("control message exceeds MAX_LINE")
    try:
        data = json.loads(line.decode("utf-8"))
    except ValueError:
        return {"type": "error", "status": "error", "message": "Malformed message."}
    return data if isinstance(data, dict) else {"type": "error", "status": "error",
                                                "message": "Malformed message."}


def sha256_file(path, progress=None) -> str:
    """SHA-256 of a file using a preallocated 1 MB buffer."""
    digest = hashlib.sha256()
    total = path.stat().st_size or 1
    done = 0
    buf = bytearray(BUFFER_SIZE)
    view = memoryview(buf)
    with path.open("rb") as f:
        while n := f.readinto(buf):
            digest.update(view[:n])
            done += n
            if progress:
                progress(done / total)
    return digest.hexdigest()


def human_size(num: int) -> str:
    size = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


# ------------------------- Meeting (audio/video) framing -------------------------
def pack_frame(ftype: int, payload: bytes = b"") -> bytes:
    return _HDR.pack(ftype, len(payload)) + payload


def read_frame(reader):
    """Read one binary frame -> (type, payload), or None if the peer closed."""
    head = reader.read(_HDR.size)
    if len(head) < _HDR.size:
        return None
    ftype, length = _HDR.unpack(head)
    if length > MAX_FRAME:
        raise ValueError("frame too large")
    payload = reader.read(length) if length else b""
    if len(payload) < length:
        return None
    return ftype, payload


# ------------------------------ TLS encryption (all channels) ------------------------------
def tls_fingerprint(der_cert: bytes) -> str:
    """SHA-256 fingerprint of a certificate, e.g. 'AB:CD:...' (shown on the server console)."""
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der_cert).digest())


def server_context(cert_file, key_file) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2          # TLS 1.3 preferred, TLS 1.2 minimum
    ctx.set_ciphers(_TLS12_AEAD_CIPHERS)
    ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)   # mitigate CRIME/BREACH & avoid CPU overhead
    ctx.load_cert_chain(str(cert_file), str(key_file))
    return ctx


def _client_context() -> ssl.SSLContext:
    # Self-signed server cert + SSH-style SHA-256 TOFU pinning (see secure_connect).
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(_TLS12_AEAD_CIPHERS)
    ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
    return ctx


_CLIENT_CTX = _client_context()


def secure_connect(host, port, pin=None, timeout=8):
    """Open a TLS connection. If `pin` is given the server certificate MUST match it,
    otherwise the connection is refused (protects against man-in-the-middle attacks)."""
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        sock = _CLIENT_CTX.wrap_socket(raw)
        fp = tls_fingerprint(sock.getpeercert(binary_form=True))
        if pin and not hmac.compare_digest(fp, pin):
            sock.close()
            raise ssl.SSLError("Server certificate changed - possible man-in-the-middle attack.")
    except Exception:
        raw.close()
        raise
    return sock


def fetch_fingerprint(host, port, timeout=8) -> str:
    """Connect once (no pin) and return the server certificate fingerprint."""
    sock = secure_connect(host, port, None, timeout)
    try:
        return tls_fingerprint(sock.getpeercert(binary_form=True))
    finally:
        sock.close()


# ------------------------------ schedule / report helpers ------------------------------
def parse_when(text):
    """'2026-10-24 10:00' -> datetime (local time). Raises ValueError if malformed."""
    return datetime.strptime(str(text), WHEN_FORMAT)


def valid_link(url) -> bool:
    """Empty is fine; otherwise only real web links (http/https) - never file:, javascript:, etc."""
    if not url:
        return True
    parts = urlparse(str(url).strip())
    return parts.scheme in ("http", "https") and bool(parts.netloc) and len(str(url)) <= 300


def csv_safe(value):
    """Stop spreadsheet formula injection: a name like '=cmd()' must stay plain text in Excel."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text

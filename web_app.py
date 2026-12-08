"""
DCN Collaboration Suite — Zero-Storage, Post-Quantum E2EE Web Platform (v3.4).

Key Capabilities:
  * Post-Quantum Hybrid E2EE: NIST FIPS 203 ML-KEM-768 (1184B pk / 1088B ct) live
    key encapsulation + PBKDF2-SHA256 (310k) -> AES-256-GCM. Server never sees
    keys, shared secrets, or plaintext.
  * Layer-7 Application Firewall (AppFirewall WAF):
      - Per-IP sliding-window HTTP rate limiting & automatic temporary IP banning
      - Per-IP concurrent WebSocket cap & strict 16 KB HTTP body limit
      - Exploit scanner User-Agent, SQLi/XSS/JNDI, dotfile (/.env, /.git), and
        path-traversal blocking
      - Cross-Site WebSocket Hijacking (CSWSH) Origin validation
      - Disabled OpenAPI/Swagger schema exposure by default
      - HSTS, COOP, CORP, strict CSP, and zero-cache headers
  * Global access via zero-knowledge URL #fragment invite links ("direct" max 2,
    "group" up to 16 peers), WebRTC DTLS-SRTP + ephemeral TURN + LiveKit SFU +
    automatic O(1)-uplink E2EE WSS SFU fallback.
  * Zero Server Storage: RAM-only rooms, purged immediately when empty.

Run locally:
    uvicorn web_app:app --host 0.0.0.0 --port 8000
"""

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import threading
import time
from collections import deque
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import unquote, urlparse

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel

from server import AuthRateLimiter, SessionRegistry, clean_name, code_ok, now

WEB_STATIC = Path(__file__).resolve().parent / "web_static"
TRUST_PROXY = os.environ.get("DCN_TRUST_PROXY", "1") == "1"
ENABLE_DOCS = os.environ.get("DCN_ENABLE_DOCS", "0") == "1"
MAX_ROOMS = int(os.environ.get("DCN_MAX_ROOMS", "100"))
MAX_GROUP_PEERS = int(os.environ.get("DCN_MAX_PEERS_PER_ROOM", "16"))
MAX_WS_PAYLOAD_BYTES = int(os.environ.get("DCN_MAX_WS_PAYLOAD_BYTES", str(2 * 1024 * 1024)))
MAX_HTTP_BODY_BYTES = int(os.environ.get("DCN_MAX_HTTP_BODY_BYTES", "16384"))
WAF_HTTP_LIMIT = int(os.environ.get("DCN_WAF_HTTP_LIMIT", "180"))
WAF_HTTP_WINDOW_S = float(os.environ.get("DCN_WAF_HTTP_WINDOW_S", "60.0"))
WAF_MAX_WS_PER_IP = int(os.environ.get("DCN_MAX_WS_PER_IP", "32"))
WAF_BAN_SECONDS = float(os.environ.get("DCN_WAF_BAN_SECONDS", "300.0"))
ALLOWED_HOSTS = {h.strip().lower() for h in os.environ.get("DCN_ALLOWED_HOSTS", "").split(",") if h.strip()}
ALLOWED_ORIGINS = {o.strip().lower() for o in os.environ.get("DCN_ALLOWED_ORIGINS", "").split(",") if o.strip()}

ALLOWED_HTTP_METHODS = {"GET", "POST", "HEAD", "OPTIONS"}

RATE_LIMIT = (60, 5.0)         # chat + WebRTC/PQC signaling envelopes per 5s
FILE_CHUNK_LIMIT = (600, 5.0)  # encrypted file chunks per 5s
MEDIA_FRAME_LIMIT = (200, 5.0) # encrypted E2EE SFU video frames per 5s (up to 40 fps burst)

# Optional TURN / LiveKit config
TURN_URL = os.environ.get("DCN_TURN_URL", "")
TURN_SECRET = os.environ.get("DCN_TURN_SECRET", "")
TURN_USER = os.environ.get("DCN_TURN_USER", "")
TURN_CRED = os.environ.get("DCN_TURN_CRED", "")
TURN_TTL_S = int(os.environ.get("DCN_TURN_TTL_S", "3600"))
LIVEKIT_URL = os.environ.get("DCN_LIVEKIT_URL", "")
LIVEKIT_API_KEY = os.environ.get("DCN_LIVEKIT_API_KEY", "")
LIVEKIT_API_SECRET = os.environ.get("DCN_LIVEKIT_API_SECRET", "")

_BAD_PATH_RE = re.compile(
    r"(\.\.|%2e%2e|%00|\x00|/\.(?:env|git|hg|svn|htaccess|htpasswd|aws|ssh)|"
    r"/(?:wp-admin|wp-login|wp-content|xmlrpc\.php|phpmyadmin|pma|adminer|"
    r"actuator|server-status|cgi-bin|etc/passwd|proc/self)|\.(?:bak|sql|swp|old|ini)$)",
    re.IGNORECASE,
)
_BAD_QUERY_RE = re.compile(
    r"(<script|javascript:|onerror\s*=|onload\s*=|union\s+select|select\s+.*\s+from|"
    r"or\s+1\s*=\s*1|\$\{jndi:|etc/passwd|cmd\.exe|powershell|\.\./)",
    re.IGNORECASE,
)
_BAD_UA_RE = re.compile(
    r"(sqlmap|nikto|masscan|nuclei|zgrab|dirbuster|gobuster|wpscan|acunetix|nessus|hydra|nmap)",
    re.IGNORECASE,
)


class AppFirewall:
    """In-memory Layer-7 WAF, rate limiter, IP auto-ban, and WS flood shield."""

    def __init__(self):
        self._lock = threading.Lock()
        self._req_hits: Dict[str, deque] = {}
        self._strikes: Dict[str, int] = {}
        self._banned_until: Dict[str, float] = {}
        self._ws_per_ip: Dict[str, int] = {}
        self.blocked_total: int = 0

    def is_banned(self, ip: str) -> bool:
        with self._lock:
            until = self._banned_until.get(ip, 0.0)
            if until <= 0.0:
                return False
            if time.monotonic() >= until:
                self._banned_until.pop(ip, None)
                self._strikes.pop(ip, None)
                return False
            return True

    def record_strike(self, ip: str, weight: int = 1) -> bool:
        with self._lock:
            self.blocked_total += 1
            count = self._strikes.get(ip, 0) + weight
            self._strikes[ip] = count
            if count >= 5:
                self._banned_until[ip] = time.monotonic() + WAF_BAN_SECONDS
                return True
            return False

    def allow_http(self, ip: str) -> bool:
        now_t = time.monotonic()
        with self._lock:
            q = self._req_hits.setdefault(ip, deque())
            while q and now_t - q[0] > WAF_HTTP_WINDOW_S:
                q.popleft()
            if len(q) >= WAF_HTTP_LIMIT:
                self.blocked_total += 1
                return False
            q.append(now_t)
            return True

    def acquire_ws(self, ip: str) -> bool:
        with self._lock:
            cur = self._ws_per_ip.get(ip, 0)
            if cur >= WAF_MAX_WS_PER_IP:
                self.blocked_total += 1
                return False
            self._ws_per_ip[ip] = cur + 1
            return True

    def release_ws(self, ip: str) -> None:
        with self._lock:
            cur = self._ws_per_ip.get(ip, 0)
            if cur <= 1:
                self._ws_per_ip.pop(ip, None)
            else:
                self._ws_per_ip[ip] = cur - 1

    def inspect_request(self, method: str, path: str, query: str, user_agent: str, host: str) -> Optional[tuple[int, str, int]]:
        """Returns (status_code, detail, strike_weight) if blocked, else None."""
        if method.upper() not in ALLOWED_HTTP_METHODS:
            return 405, "HTTP method not allowed.", 1
        if ALLOWED_HOSTS:
            host_only = host.split(":")[0].strip().lower()
            if host_only not in ALLOWED_HOSTS:
                return 403, "Host not allowed.", 2
        if user_agent and _BAD_UA_RE.search(user_agent):
            return 403, "Automated scanner blocked by firewall.", 5
        decoded_path = unquote(path or "")
        if _BAD_PATH_RE.search(path or "") or _BAD_PATH_RE.search(decoded_path):
            return 403, "Forbidden path blocked by firewall.", 3
        decoded_query = unquote(query or "")
        if query and (_BAD_QUERY_RE.search(query) or _BAD_QUERY_RE.search(decoded_query)):
            return 403, "Malicious query blocked by firewall.", 3
        return None


app = FastAPI(
    title="DCN Zero-Storage Post-Quantum E2EE Collaboration Suite",
    version="4.1.0",
    docs_url="/docs" if ENABLE_DOCS else None,
    redoc_url="/redoc" if ENABLE_DOCS else None,
    openapi_url="/openapi.json" if ENABLE_DOCS else None,
)
class BodyLimitMiddleware:
    """Pure ASGI body size guard for both Content-Length and chunked requests."""

    def __init__(self, app, max_bytes: int = MAX_HTTP_BODY_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        received = 0

        async def limited_receive():
            nonlocal received
            msg = await receive()
            if msg.get("type") == "http.request":
                received += len(msg.get("body", b""))
                if received > self.max_bytes:
                    raise HTTPException(status_code=413, detail="Request payload too large.")
            return msg

        try:
            await self.app(scope, limited_receive, send)
        except HTTPException as exc:
            if exc.status_code == 413:
                resp = JSONResponse({"detail": exc.detail}, status_code=413)
                await resp(scope, receive, send)
            else:
                raise


app.add_middleware(BodyLimitMiddleware, max_bytes=MAX_HTTP_BODY_BYTES)
app.add_middleware(GZipMiddleware, minimum_size=512)
_STATIC_CACHE: Dict[str, str] = {}
firewall = AppFirewall()


def _client_ip(request: Request) -> str:
    if TRUST_PROXY:
        fwd = request.headers.get("x-forwarded-for", "").strip()
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _ws_ip(websocket: WebSocket) -> str:
    if TRUST_PROXY:
        fwd = websocket.headers.get("x-forwarded-for", "").strip()
        if fwd:
            return fwd.split(",")[0].strip()
    return websocket.client.host if websocket.client else "unknown"


def _ws_origin_allowed(websocket: WebSocket) -> bool:
    """Prevent Cross-Site WebSocket Hijacking (CSWSH) by validating Origin against Host."""
    origin = websocket.headers.get("origin", "").strip()
    if not origin:
        return True  # non-browser / same-origin native client
    if ALLOWED_ORIGINS and origin.lower() in ALLOWED_ORIGINS:
        return True
    host = websocket.headers.get("host", "").strip().lower()
    if not host:
        return False
    parsed = urlparse(origin)
    origin_host = (parsed.netloc or "").lower()
    return origin_host == host or origin_host.split(":")[0] == host.split(":")[0]


@app.middleware("http")
async def firewall_and_security_headers(request: Request, call_next):
    ip = _client_ip(request)
    if firewall.is_banned(ip):
        resp = JSONResponse({"detail": "IP temporarily blocked by firewall."}, status_code=403)
    else:
        verdict = firewall.inspect_request(
            method=request.method,
            path=request.url.path,
            query=request.url.query,
            user_agent=request.headers.get("user-agent", ""),
            host=request.headers.get("host", ""),
        )
        if verdict is not None:
            status_code, detail, weight = verdict
            firewall.record_strike(ip, weight=weight)
            resp = JSONResponse({"detail": detail}, status_code=status_code)
        elif not firewall.allow_http(ip):
            resp = JSONResponse(
                {"detail": "Rate limit exceeded. Please slow down."},
                status_code=429,
                headers={"Retry-After": str(int(WAF_HTTP_WINDOW_S))},
            )
        else:
            cl = request.headers.get("content-length", "").strip()
            if cl.isdigit() and int(cl) > MAX_HTTP_BODY_BYTES:
                firewall.record_strike(ip, weight=2)
                resp = JSONResponse({"detail": "Request payload too large."}, status_code=413)
            else:
                resp = await call_next(request)

    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    resp.headers["Permissions-Policy"] = "camera=(self), microphone=(self), display-capture=(self), geolocation=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "connect-src 'self' ws: wss:; "
        "media-src 'self' blob:; "
        "img-src 'self' data: blob:; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'"
    )
    return resp


def clean_room(raw: str) -> str:
    room = re.sub(r"[^a-zA-Z0-9_-]", "", str(raw or "").strip())[:32]
    return room or "lobby"


def generate_turn_credentials(username: str, secret: str, ttl_s: int = TURN_TTL_S) -> tuple[str, str]:
    """Generate RFC 8489 / coturn ephemeral time-limited TURN credentials (HMAC-SHA1)."""
    expiry = int(time.time()) + ttl_s
    turn_user = f"{expiry}:{clean_name(username)}"
    mac = hmac.new(secret.encode("utf-8"), turn_user.encode("utf-8"), hashlib.sha1).digest()
    return turn_user, base64.b64encode(mac).decode("ascii")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_livekit_jwt(room: str, identity: str, api_key: str, api_secret: str, ttl_s: int = 3600) -> str:
    """Mint a standard HS256 LiveKit SFU access token (RFC 7519) with zero extra dependencies."""
    now_ts = int(time.time())
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    claims = {
        "iss": api_key,
        "sub": identity,
        "nbf": now_ts - 5,
        "exp": now_ts + ttl_s,
        "video": {"roomJoin": True, "room": room, "canPublish": True, "canSubscribe": True},
    }
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(api_secret.encode("utf-8"), f"{header}.{payload}".encode("ascii"), hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url(sig)}"


def _ice_servers(username: str) -> list:
    servers = [{"urls": ["stun:stun.l.google.com:19302", "stun:stun1.l.google.com:19302"]}]
    if TURN_URL:
        entry = {"urls": [u.strip() for u in TURN_URL.split(",") if u.strip()]}
        if TURN_SECRET:
            tu, tc = generate_turn_credentials(username, TURN_SECRET)
            entry["username"] = tu
            entry["credential"] = tc
        else:
            if TURN_USER:
                entry["username"] = TURN_USER
            if TURN_CRED:
                entry["credential"] = TURN_CRED
        servers.append(entry)
    return servers


class EphemeralRoom:
    """In-memory-only room registry. Zero message history and zero disk writes."""

    def __init__(self, room_id: str, mode: str = "group"):
        self.room_id = room_id
        self.mode = "direct" if mode == "direct" else "group"
        self.max_peers = 2 if self.mode == "direct" else MAX_GROUP_PEERS
        self.peers: Dict[str, WebSocket] = {}  # username -> WebSocket

    def names(self) -> List[str]:
        return sorted(self.peers.keys())


class EphemeralHub:
    """RAM-only signaling + zero-knowledge PQC/E2EE SFU relay hub. Purges rooms when empty."""

    def __init__(self):
        self.sessions = SessionRegistry()
        self.auth_limiter = AuthRateLimiter(max_fails=5, window_s=60.0)
        self._lock = threading.Lock()
        self.rooms: Dict[str, EphemeralRoom] = {}
        self._room_modes: Dict[str, str] = {}
        self._token_meta: Dict[str, tuple[str, str]] = {}
        self._rate_ctrl: Dict[str, deque] = {}
        self._rate_file: Dict[str, deque] = {}
        self._rate_media: Dict[str, deque] = {}

    def reserve_peer(self, room_id: str, raw_username: str, requested_mode: str = "group") -> tuple[str, str, str, int]:
        base = clean_name(raw_username)
        req_mode = "direct" if requested_mode == "direct" else "group"
        with self._lock:
            if room_id not in self.rooms and room_id not in self._room_modes and len(self.rooms) >= MAX_ROOMS:
                raise HTTPException(status_code=503, detail="Server room capacity reached.")
            mode = self._room_modes.get(room_id, req_mode)
            max_peers = 2 if mode == "direct" else MAX_GROUP_PEERS

            room = self.rooms.get(room_id)
            active_names = {u.lower() for u in room.peers.keys()} if room else set()
            pending_names = {u.lower() for r, u in self._token_meta.values() if r == room_id}
            taken = active_names | pending_names
            if len(taken) >= max_peers:
                label = "1-on-1 Direct room is full (max 2 peers)." if mode == "direct" else f"Group room is full (max {max_peers} peers)."
                raise HTTPException(status_code=403, detail=label)

            self._room_modes[room_id] = mode
            name, n = base, 2
            while name.lower() in taken:
                suffix = str(n)
                name = f"{base[:20 - len(suffix)]}{suffix}"
                n += 1
            token = self.sessions.issue(name)
            self._token_meta[token] = (room_id, name)
            return name, token, mode, max_peers

    def resolve_token(self, token: str) -> Optional[tuple[str, str]]:
        with self._lock:
            return self._token_meta.get(token)

    def join_ws(self, token: str, ws: WebSocket) -> Optional[tuple[str, str, EphemeralRoom]]:
        with self._lock:
            meta = self._token_meta.get(token)
            if not meta:
                return None
            room_id, username = meta
            mode = self._room_modes.get(room_id, "group")
            room = self.rooms.setdefault(room_id, EphemeralRoom(room_id, mode=mode))
            room.peers[username] = ws
            return room_id, username, room

    def leave_ws(self, token: str, ws: WebSocket) -> Optional[tuple[str, str, Optional[EphemeralRoom]]]:
        with self._lock:
            meta = self._token_meta.pop(token, None)
            self.sessions.revoke(token)
            if not meta:
                return None
            room_id, username = meta
            self._rate_ctrl.pop(token, None)
            self._rate_file.pop(token, None)
            self._rate_media.pop(token, None)
            room = self.rooms.get(room_id)
            if room and room.peers.get(username) is ws:
                room.peers.pop(username, None)
            has_pending = any(r == room_id for r, _ in self._token_meta.values())
            if room and not room.peers:
                self.rooms.pop(room_id, None)
                if not has_pending:
                    self._room_modes.pop(room_id, None)
                return room_id, username, None
            return room_id, username, room

    def _allow(self, table: Dict[str, deque], token: str, limit_tuple: tuple[int, float]) -> bool:
        limit, window = limit_tuple
        t = time.monotonic()
        q = table.setdefault(token, deque())
        while q and t - q[0] > window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(t)
        return True

    def allow_ctrl(self, token: str) -> bool:
        return self._allow(self._rate_ctrl, token, RATE_LIMIT)

    def allow_file_chunk(self, token: str) -> bool:
        return self._allow(self._rate_file, token, FILE_CHUNK_LIMIT)

    def allow_media_frame(self, token: str) -> bool:
        return self._allow(self._rate_media, token, MEDIA_FRAME_LIMIT)

    async def broadcast_room(self, room: EphemeralRoom, payload: dict, exclude: Optional[str] = None, drop_slow: bool = False) -> None:
        targets = [(u, ws) for u, ws in list(room.peers.items()) if u != exclude]
        if not targets:
            return

        async def _send_one(uname: str, ws: WebSocket):
            try:
                if drop_slow:
                    await asyncio.wait_for(ws.send_json(payload), timeout=0.05)
                else:
                    await ws.send_json(payload)
                return None
            except asyncio.TimeoutError:
                return None
            except Exception:
                return uname

        results = await asyncio.gather(*(_send_one(u, ws) for u, ws in targets))
        for dead_user in results:
            if dead_user:
                room.peers.pop(dead_user, None)


hub = EphemeralHub()


class SessionReq(BaseModel):
    room: str
    username: str
    mode: str = "group"
    code: str = ""


def _read_static_text(filename: str, missing_detail: str) -> str:
    if filename not in _STATIC_CACHE:
        path = WEB_STATIC / filename
        if not path.is_file():
            raise HTTPException(status_code=404, detail=missing_detail)
        _STATIC_CACHE[filename] = path.read_text(encoding="utf-8")
    return _STATIC_CACHE[filename]


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(_read_static_text("index.html", "Web UI not found."))


@app.get("/styles.css")
def styles_css():
    return Response(
        content=_read_static_text("styles.css", "Stylesheet not found."),
        media_type="text/css; charset=utf-8",
    )


@app.exception_handler(404)
async def custom_404(request: Request, _exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": "Endpoint not found."}, status_code=404)
    return HTMLResponse(
        """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>404 — DCN Private Suite</title>
        <style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#faf7f2;color:#1f1b18;font-family:Georgia,serif;padding:24px}
        .box{max-width:420px;background:#fffdf9;border:1px solid rgba(31,27,24,.12);border-radius:16px;padding:32px;text-align:center}
        a{display:inline-block;margin-top:16px;padding:10px 18px;border-radius:10px;background:#c85a32;color:#fff;text-decoration:none;font-family:system-ui,sans-serif;font-weight:600}</style>
        </head><body><div class="box"><h1>404 — Room Not Found</h1><p style="font-family:system-ui,sans-serif;color:#6b5f56">This page does not exist. Remember, rooms are ephemeral and vanish once empty.</p><a href="/">Return to DCN Private Suite</a></div></body></html>""",
        status_code=404,
    )


@app.exception_handler(Exception)
async def safe_500_handler(request: Request, _exc):
    """Never leak internal stack traces or filesystem paths to clients in production."""
    return JSONResponse({"detail": "Internal server error."}, status_code=500)


@app.get("/privacy", response_class=HTMLResponse)
def privacy_page():
    return HTMLResponse(
        """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Privacy & Post-Quantum Security — DCN Private Suite</title>
        <style>body{margin:0;background:#faf7f2;color:#1f1b18;font-family:system-ui,sans-serif;line-height:1.65;padding:36px 20px}
        main{max-width:680px;margin:0 auto;background:#fffdf9;border:1px solid rgba(31,27,24,.12);border-radius:16px;padding:32px}
        h1{font-family:Georgia,serif;margin-top:0} a{color:#c85a32;font-weight:600}</style></head>
        <body><main><h1>Zero-Storage & Post-Quantum Privacy Policy</h1>
        <p><strong>DCN Private Suite</strong> is engineered so neither the server nor future quantum computers can read your data:</p>
        <ul><li><strong>Post-Quantum Key Exchange (NIST FIPS 203 ML-KEM-768):</strong> Browsers perform live ML-KEM-768 quantum-resistant key encapsulation combined with PBKDF2-SHA256 (310,000 iterations) and AES-256-GCM.</li>
        <li><strong>No Cookies or Trackers:</strong> Zero analytics scripts, zero GIPHY/Tenor third-party calls, zero tracking cookies, and zero user accounts.</li>
        <li><strong>Zero Disk Persistence:</strong> Messages, video frames, stickers/GIFs, and files are never written to server storage. Empty rooms are purged from RAM immediately.</li>
        <li><strong>Application Firewall Protection:</strong> Built-in WAF blocks scanners, injection probes, oversized payloads, CSWSH, and abusive IPs automatically.</li></ul>
        <p><a href="/">← Back to DCN Private Suite</a></p></main></body></html>"""
    )



@app.get("/manifest.webmanifest")
def pwa_manifest():
    return JSONResponse(
        {
            "id": "/",
            "name": "DCN Private Suite — Post-Quantum Meetings & Chat",
            "short_name": "DCN Suite",
            "description": "Zero-storage Post-Quantum ML-KEM-768 encrypted daily meetings, chat, live polls, notes, and high-speed file sharing.",
            "start_url": "/",
            "scope": "/",
            "display": "standalone",
            "orientation": "any",
            "background_color": "#faf7f2",
            "theme_color": "#c85a32",
            "categories": ["productivity", "communication", "security"],
            "icons": [
                {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
                {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "maskable"},
                {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
                {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
            ],
        },
        media_type="application/manifest+json",
    )


@app.get("/icon-192.png")
def pwa_icon_192():
    icon = WEB_STATIC / "icon-192.png"
    if not icon.is_file():
        raise HTTPException(status_code=404, detail="Icon not found.")
    return Response(content=icon.read_bytes(), media_type="image/png")


@app.get("/icon-512.png")
def pwa_icon_512():
    icon = WEB_STATIC / "icon-512.png"
    if not icon.is_file():
        raise HTTPException(status_code=404, detail="Icon not found.")
    return Response(content=icon.read_bytes(), media_type="image/png")


@app.get("/sw.js")
def pwa_service_worker():
    """Zero-storage PWA Service Worker: enables native install on Android/iOS/Desktop without ever caching API/WS/user data."""
    sw_js = (
        "const SW_VER = 'dcn-pwa-v3.7';\n"
        "self.addEventListener('install', e => { self.skipWaiting(); });\n"
        "self.addEventListener('activate', e => { e.waitUntil(self.clients.claim()); });\n"
        "self.addEventListener('fetch', e => {\n"
        "  const url = new URL(e.request.url);\n"
        "  if (e.request.method !== 'GET' || url.pathname.startsWith('/api/') || url.pathname.startsWith('/ws/')) return;\n"
        "  e.respondWith(fetch(e.request).catch(() => new Response('DCN Private Suite is offline. Reconnect to join an encrypted room.', { status: 503, headers: { 'Content-Type': 'text/plain' } })));\n"
        "});\n"
    )
    return Response(content=sw_js, media_type="application/javascript", headers={"Service-Worker-Allowed": "/"})

@app.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt():
    return PlainTextResponse("User-agent: *\nAllow: /\nAllow: /privacy\nDisallow: /api/\nDisallow: /ws/\n")


@app.get("/sitemap.xml")
def sitemap_xml(request: Request):
    base = str(request.base_url).rstrip("/")
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"<url><loc>{base}/</loc></url>"
        f"<url><loc>{base}/privacy</loc></url>"
        "</urlset>"
    )
    return PlainTextResponse(xml, media_type="application/xml")


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "dcn-pqc-e2ee-zero-storage",
        "version": app.version,
        "zero_server_storage": True,
        "pqc_enabled": True,
        "pqc_algorithm": "NIST FIPS 203 ML-KEM-768 + AES-256-GCM",
        "firewall_active": True,
        "max_group_peers": MAX_GROUP_PEERS,
        "turn_configured": bool(TURN_URL),
        "livekit_sfu_configured": bool(LIVEKIT_URL and LIVEKIT_API_KEY and LIVEKIT_API_SECRET),
        "e2ee_sfu_relay": True,
        "active_rooms": len(hub.rooms),
    }


@app.get("/api/privacy")
def privacy_contract():
    return {
        "zero_server_storage": True,
        "chat_history_stored": False,
        "files_stored_on_server": False,
        "activity_logged_to_disk": False,
        "max_group_peers": MAX_GROUP_PEERS,
        "modes": ["direct", "group"],
        "pqc_algorithm": "NIST FIPS 203 ML-KEM-768 (1184B pk / 1088B ct) + PBKDF2-SHA256 310k -> AES-256-GCM",
        "e2ee_cipher": "Hybrid ML-KEM-768 + AES-256-GCM (Harvest-Now-Decrypt-Later resistant)",
        "firewall": "Layer-7 AppFirewall WAF (scanner/SQLi/XSS/traversal block, IP auto-ban, CSWSH Origin guard, 16KB body cap, HSTS/COOP/CORP)",
        "media_transport": "WebRTC DTLS-SRTP (STUN/ephemeral-TURN) + Automatic E2EE SFU WSS Relay",
        "file_transport": "WebRTC RTCDataChannel P2P + E2EE WebSocket fan-out (RAM-only)",
    }


@app.post("/api/session")
def create_session(req: SessionReq, request: Request):
    ip = _client_ip(request)
    if hub.auth_limiter.is_blocked(ip):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Please wait a minute.")
    if not code_ok(req.code):
        hub.auth_limiter.record_failure(ip)
        raise HTTPException(status_code=403, detail="Wrong access code.")
    hub.auth_limiter.reset(ip)

    room_id = clean_room(req.room)
    username, token, mode, max_peers = hub.reserve_peer(room_id, req.username, req.mode)
    sfu = None
    if LIVEKIT_URL and LIVEKIT_API_KEY and LIVEKIT_API_SECRET:
        sfu = {
            "provider": "livekit",
            "url": LIVEKIT_URL,
            "token": generate_livekit_jwt(room_id, username, LIVEKIT_API_KEY, LIVEKIT_API_SECRET),
        }
    return {
        "room": room_id,
        "mode": mode,
        "max_peers": max_peers,
        "username": username,
        "token": token,
        "ice_servers": _ice_servers(username),
        "sfu": sfu,
        "pqc_algorithm": "ML-KEM-768",
        "zero_server_storage": True,
    }


@app.websocket("/ws/room")
async def ws_room(websocket: WebSocket, token: str = Query("")):
    """Ephemeral room hub: forwards ONLY WebRTC/PQC signaling and opaque E2EE ciphertext."""
    ip = _ws_ip(websocket)
    if firewall.is_banned(ip) or not _ws_origin_allowed(websocket):
        await websocket.close(code=1008)
        return
    if not hub.resolve_token(token):
        await websocket.close(code=1008)
        return
    if not firewall.acquire_ws(ip):
        await websocket.close(code=1008)
        return

    await websocket.accept()
    joined = hub.join_ws(token, websocket)
    if not joined:
        firewall.release_ws(ip)
        await websocket.close(code=1008)
        return
    room_id, user, room = joined

    await websocket.send_json({
        "type": "welcome",
        "room": room_id,
        "mode": room.mode,
        "max_peers": room.max_peers,
        "username": user,
        "peers": room.names(),
        "pqc": "ML-KEM-768",
        "time": now(),
    })
    await hub.broadcast_room(room, {"type": "peer_joined", "username": user, "peers": room.names(), "time": now()}, exclude=user)

    try:
        while True:
            raw_text = await websocket.receive_text()
            if len(raw_text.encode("utf-8")) > MAX_WS_PAYLOAD_BYTES:
                await websocket.send_json({"type": "error", "message": "Envelope exceeds maximum size."})
                continue
            try:
                data = json.loads(raw_text)
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue

            kind = data.get("type")
            if kind == "ping":
                await websocket.send_json({"type": "pong", "t": data.get("t")})

            elif kind == "pqc_handshake":
                # Zero-knowledge relay for ML-KEM-768 public keys (pk) and ciphertexts (ct).
                # Reject any accidental secret/private key field immediately.
                if any(k in data for k in ("sk", "dk", "secret", "private", "shared_secret")):
                    await websocket.send_json({"type": "error", "message": "Secret key material rejected by server."})
                    continue
                if not hub.allow_ctrl(token):
                    continue
                action = data.get("action")
                if action not in ("pk", "encaps", "group_key"):
                    continue
                envelope = {
                    "type": "pqc_handshake",
                    "from": user,
                    "to": data.get("to"),
                    "action": action,
                    "alg": "ML-KEM-768",
                }
                for field in ("pk", "ct", "wrapped_iv", "wrapped_ct"):
                    if isinstance(data.get(field), str) and len(data[field]) <= 4096:
                        envelope[field] = data[field]
                target = data.get("to")
                if target and target in room.peers:
                    await room.peers[target].send_json(envelope)
                elif not target and action == "pk":
                    await hub.broadcast_room(room, envelope, exclude=user)

            elif kind == "e2ee_chat":
                if "message" in data or not isinstance(data.get("iv"), str) or not isinstance(data.get("ct"), str):
                    await websocket.send_json({"type": "error", "message": "Plaintext rejected: E2EE {iv, ct} required."})
                    continue
                if not hub.allow_ctrl(token):
                    await websocket.send_json({"type": "error", "message": "Sending too fast. Please slow down."})
                    continue
                envelope = {
                    "type": "e2ee_chat",
                    "from": user,
                    "to": data.get("to"),
                    "iv": data["iv"],
                    "ct": data["ct"],
                    "pqc": int(data.get("pqc")) if data.get("pqc") in (0, 1, 2) else 0,
                    "time": now(),
                }
                target = data.get("to")
                if target:
                    target_ws = room.peers.get(target)
                    if not target_ws:
                        await websocket.send_json({"type": "error", "message": f"'{target}' is not in this room."})
                        continue
                    await target_ws.send_json(envelope)
                    if target != user:
                        await websocket.send_json(envelope)
                else:
                    await hub.broadcast_room(room, envelope)

            elif kind == "e2ee_file":
                if "data" in data or not isinstance(data.get("iv"), str) or not isinstance(data.get("ct"), str):
                    await websocket.send_json({"type": "error", "message": "Encrypted {iv, ct} envelope required."})
                    continue
                if not hub.allow_file_chunk(token):
                    await websocket.send_json({"type": "error", "message": "File relay rate limit reached."})
                    continue
                envelope = {
                    "type": "e2ee_file",
                    "from": user,
                    "to": data.get("to"),
                    "iv": data["iv"],
                    "ct": data["ct"],
                    "pqc": int(data.get("pqc")) if data.get("pqc") in (0, 1, 2) else 0,
                    "time": now(),
                }
                target = data.get("to")
                if target:
                    if target in room.peers:
                        await room.peers[target].send_json(envelope)
                else:
                    await hub.broadcast_room(room, envelope, exclude=user)

            elif kind == "e2ee_media":
                if "frame" in data or not isinstance(data.get("iv"), str) or not isinstance(data.get("ct"), str):
                    await websocket.send_json({"type": "error", "message": "Plaintext rejected: E2EE {iv, ct} media required."})
                    continue
                if not hub.allow_media_frame(token):
                    continue
                envelope = {
                    "type": "e2ee_media",
                    "from": user,
                    "iv": data["iv"],
                    "ct": data["ct"],
                    "pqc": int(data.get("pqc")) if data.get("pqc") in (0, 1, 2) else 0,
                }
                target = data.get("to")
                if target and target in room.peers:
                    await room.peers[target].send_json(envelope)
                else:
                    await hub.broadcast_room(room, envelope, exclude=user, drop_slow=True)

            elif kind == "e2ee_react":
                if "emoji" in data or not isinstance(data.get("iv"), str) or not isinstance(data.get("ct"), str):
                    await websocket.send_json({"type": "error", "message": "Plaintext rejected: E2EE {iv, ct} reaction required."})
                    continue
                if not hub.allow_ctrl(token):
                    continue
                await hub.broadcast_room(room, {
                    "type": "e2ee_react",
                    "from": user,
                    "iv": data["iv"],
                    "ct": data["ct"],
                    "pqc": int(data.get("pqc")) if data.get("pqc") in (0, 1, 2) else 0,
                }, drop_slow=True)

            elif kind == "rtc_signal":
                target = data.get("to")
                signal = data.get("signal")
                if not target or not isinstance(signal, dict) or target not in room.peers:
                    continue
                if not hub.allow_ctrl(token):
                    continue
                await room.peers[target].send_json({
                    "type": "rtc_signal",
                    "from": user,
                    "signal": signal,
                })
    except WebSocketDisconnect:
        pass
    finally:
        firewall.release_ws(ip)
        left = hub.leave_ws(token, websocket)
        if left:
            _rid, uname, remaining_room = left
            if remaining_room is not None:
                await hub.broadcast_room(remaining_room, {
                    "type": "peer_left",
                    "username": uname,
                    "peers": remaining_room.names(),
                    "time": now(),
                })

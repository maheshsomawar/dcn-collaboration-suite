"""
DCN Project: LAN Collaboration Suite - SERVER
Chat (5000) + File Sharing (5001) + Video Meeting relay (5002) in one program.
Every connection is encrypted with TLS (self-signed certificate created on first run).

Run:   python server.py
Optional access code:   DCN_ACCESS_CODE=class2026 python server.py
"""

import csv
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import socket
import ssl
import struct
import threading
import time
from collections import deque
from datetime import date, datetime, timedelta
from pathlib import Path

from certs import ensure_certificate
from common import (BUFFER_SIZE, CHAT_PORT, FILE_PORT, MEET_PORT, M_ACTIVITY, M_AUDIO, M_ERROR,
                    M_JOIN, M_JOINED, M_PING, M_PONG, M_ROSTER, M_STATE, M_VIDEO,
                    csv_safe, encode, human_size, pack_frame, parse_when, read_frame, read_json,
                    server_context, sha256_file, tune_bulk_socket, valid_link)

# ----------------------------- Configuration -----------------------------
HOST = os.environ.get("DCN_HOST", "0.0.0.0")
ACCESS_CODE = os.environ.get("DCN_ACCESS_CODE", "")       # empty = open network
SHARE_DIR = (Path(__file__).resolve().parent / "shared_folder").resolve()
CERT_DIR = Path(__file__).resolve().parent / "certs"      # TLS certificate + private key (created automatically)
MAX_UPLOAD_BYTES = int(os.environ.get("DCN_MAX_UPLOAD_BYTES", str(2 * 1024 * 1024 * 1024)))   # 2 GB per file
MAX_SHARE_DIR_BYTES = int(os.environ.get("DCN_MAX_SHARE_BYTES", str(10 * 1024 * 1024 * 1024))) # 10 GB total quota
CHAT_IDLE_TIMEOUT = 45        # drop a chat client silent for this long (clients ping every 5 s)
FILE_TIMEOUT = 30             # stalled file transfers are cancelled
HISTORY_SIZE = 50             # last N messages shown to people who join late
RATE_LIMIT = (10, 5)          # max 10 chat messages per 5 seconds per user
MEET_MAX = 12                 # people per meeting
MEET_IDLE_TIMEOUT = 40        # clients ping every 10 s
MAX_CONNECTIONS = int(os.environ.get("DCN_MAX_CONNECTIONS", "64"))
MAX_PER_IP = int(os.environ.get("DCN_MAX_PER_IP", "16"))
REQUIRE_SESSION_TOKEN = os.environ.get("DCN_REQUIRE_SESSION_TOKEN", "0") == "1"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-7s %(message)s",
    datefmt="%H:%M:%S",
    handlers=[logging.StreamHandler(),
              logging.FileHandler(Path(__file__).with_name("server.log"), encoding="utf-8")],
)
log = logging.getLogger("dcn")


def now() -> str:
    return datetime.now().strftime("%H:%M:%S")


def code_ok(supplied, expected=None) -> bool:
    target = ACCESS_CODE if expected is None else expected
    if not target:
        return True
    return hmac.compare_digest(str(supplied or "").encode(), target.encode())


def hard_close(sock):
    """Really close a connection even while another thread is blocked reading it."""
    for action in (lambda: sock.shutdown(socket.SHUT_RDWR), sock.close):
        try:
            action()
        except (OSError, ValueError):
            pass


def clean_name(raw) -> str:
    name = re.sub(r"[\x00-\x1f\x7f]", "", str(raw or "")).strip()
    return name[:20] or "User"


# ========================= SECURITY: RATE LIMIT, SESSIONS, CONN GUARD =========================
class AuthRateLimiter:
    """IP-keyed sliding-window rate limiter to stop brute-force guessing across reconnects."""

    def __init__(self, max_fails: int = 5, window_s: float = 60.0):
        self.max_fails = max_fails
        self.window_s = window_s
        self._lock = threading.Lock()
        self._fails: dict[str, deque[float]] = {}

    def _prune(self, key: str, t: float) -> deque[float]:
        q = self._fails.setdefault(key, deque())
        while q and t - q[0] > self.window_s:
            q.popleft()
        return q

    def is_blocked(self, key: str) -> bool:
        with self._lock:
            q = self._prune(key, time.monotonic())
            return len(q) >= self.max_fails

    def record_failure(self, key: str) -> int:
        with self._lock:
            t = time.monotonic()
            q = self._prune(key, t)
            q.append(t)
            return len(q)

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


class SessionRegistry:
    """Maps server-issued opaque session tokens to verified usernames across ports."""

    def __init__(self):
        self._lock = threading.Lock()
        self._tokens: dict[str, str] = {}

    def issue(self, username: str) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._tokens[token] = username
        return token

    def resolve(self, token) -> str | None:
        if not isinstance(token, str) or not token:
            return None
        with self._lock:
            return self._tokens.get(token)

    def revoke(self, token) -> None:
        if not token:
            return
        with self._lock:
            self._tokens.pop(token, None)


class ConnectionGuard:
    """Bounds total concurrent connections and per-IP connections to prevent thread-exhaustion DoS."""

    def __init__(self, max_total: int = MAX_CONNECTIONS, max_per_ip: int = MAX_PER_IP):
        self.max_total = max_total
        self.max_per_ip = max_per_ip
        self._lock = threading.Lock()
        self._total = 0
        self._by_ip: dict[str, int] = {}

    def acquire(self, ip: str) -> bool:
        with self._lock:
            if self._total >= self.max_total or self._by_ip.get(ip, 0) >= self.max_per_ip:
                return False
            self._total += 1
            self._by_ip[ip] = self._by_ip.get(ip, 0) + 1
            return True

    def release(self, ip: str) -> None:
        with self._lock:
            self._total = max(0, self._total - 1)
            cur = self._by_ip.get(ip, 0)
            if cur <= 1:
                self._by_ip.pop(ip, None)
            else:
                self._by_ip[ip] = cur - 1


auth_limiter = AuthRateLimiter(max_fails=5, window_s=60.0)
admin_limiter = AuthRateLimiter(max_fails=5, window_s=60.0)
sessions = SessionRegistry()
conn_guard = ConnectionGuard()


# ========================= ACTIVITY TRACKING & MEETING SCHEDULE =========================
ACTIVITY_FIELDS = ("meeting_s", "speaking_s", "camera_s", "screen_s", "moving_s", "away_s",
                   "messages", "uploads", "downloads", "joins")
REPORT_DIR = Path(__file__).resolve().parent / "reports"
SCHEDULE_FILE = Path(__file__).resolve().parent / "schedule.json"
ADMIN_CODE = os.environ.get("DCN_ADMIN_CODE", "")        # organizer code for the team report


class ActivityTracker:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.state_file = self.folder / "activity.json"
        self.lock = threading.Lock()
        try:
            self.data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.data = {}

    @staticmethod
    def _key(name):
        return f"{date.today().isoformat()}|{name}"

    def add(self, name, field, amount=1):
        self.add_many(name, {field: amount})

    def add_many(self, name, fields):
        if not name:
            return
        with self.lock:
            rec = self.data.setdefault(self._key(name), {})
            for field, value in fields.items():
                rec[field] = rec.get(field, 0) + value
            rec["last_seen"] = datetime.now().strftime("%H:%M:%S")

    @staticmethod
    def _format(day, name, rec):
        row = {"date": day, "name": name, "last_seen": rec.get("last_seen", "-")}
        row.update({f: round(rec.get(f, 0), 1) for f in ACTIVITY_FIELDS})
        return row

    def row(self, name):
        with self.lock:
            rec = dict(self.data.get(self._key(name), {}))
        return self._format(date.today().isoformat(), name, rec)

    def rows(self):
        today = date.today().isoformat()
        with self.lock:
            items = [(k, dict(v)) for k, v in self.data.items() if k.startswith(today + "|")]
        return [self._format(today, k.split("|", 1)[1], v) for k, v in sorted(items)]

    def save(self):
        """Atomically write both the JSON state file and a spreadsheet-ready CSV report."""
        with self.lock:
            blob = json.dumps(self.data)
            items = sorted((k, dict(v)) for k, v in self.data.items())
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(blob, encoding="utf-8")
        tmp.replace(self.state_file)

        csv_path = self.folder / "activity_report.csv"
        csv_tmp = self.folder / "activity_report.csv.tmp"
        header = ["Date", "Name", "In meetings (min)", "Speaking (min)", "Camera on (min)", "Screen shared (min)",
                  "Motion detected (min)", "Away from camera (min)", "Chat messages", "Files uploaded",
                  "Files downloaded", "Meeting joins", "Last seen"]
        with csv_tmp.open("w", newline="", encoding="utf-8-sig") as f:
            out = csv.writer(f)
            out.writerow(header)
            for key, rec in items:
                day, name = key.split("|", 1)
                r = self._format(day, name, rec)
                out.writerow([day, csv_safe(name)] + [round(r[k] / 60, 1) for k in
                             ("meeting_s", "speaking_s", "camera_s", "screen_s", "moving_s", "away_s")]
                             + [int(r["messages"]), int(r["uploads"]), int(r["downloads"]), int(r["joins"]),
                                r["last_seen"]])
        csv_tmp.replace(csv_path)

    def autosave_loop(self):
        while True:
            time.sleep(60)
            try:
                self.save()
            except OSError as exc:
                log.warning("Could not save activity report: %s", exc)


class ScheduleStore:
    """Shared meeting schedule. Every client gets the list and rings its own alarm."""
    MAX_ITEMS = 200

    def __init__(self, path):
        self.path, self.lock = Path(path), threading.Lock()
        try:
            self.items = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.items = []

    def _prune(self):
        cutoff, keep = datetime.now() - timedelta(days=1), []
        for m in self.items:
            try:
                if parse_when(m["when"]) >= cutoff:
                    keep.append(m)
            except (KeyError, ValueError, TypeError):
                pass
        self.items = keep

    def _save(self):
        try:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.items), encoding="utf-8")
            tmp.replace(self.path)
        except OSError as exc:
            log.warning("Could not save schedule: %s", exc)

    def all(self):
        with self.lock:
            self._prune()
            return sorted((dict(m) for m in self.items), key=lambda m: m["when"])

    def add(self, owner, title, when, link, remind):
        with self.lock:
            self._prune()
            if len(self.items) >= self.MAX_ITEMS:
                return None
            rec = {"id": secrets.token_hex(4), "title": title, "when": when, "link": link,
                   "remind": remind, "owner": owner, "shared": True}
            self.items.append(rec)
            self._save()
            return dict(rec)

    def delete(self, mid, owner):
        with self.lock:
            rec = next((m for m in self.items if m.get("id") == mid), None)
            if rec is None:
                return "missing"
            if rec.get("owner") != owner:
                return "denied"
            self.items.remove(rec)
            self._save()
            return "ok"


tracker = ActivityTracker(REPORT_DIR)
schedule = ScheduleStore(SCHEDULE_FILE)


# ================================== CHAT ==================================
class Client:
    def __init__(self, sock, addr):
        self.sock, self.addr, self.name = sock, addr, None
        self.token = None
        self.send_lock = threading.Lock()      # several threads may write to one socket
        self.stamps = deque()

    def send(self, data: dict):
        with self.send_lock:
            self.sock.sendall(encode(data))

    def allow_message(self) -> bool:
        limit, window = RATE_LIMIT
        t = time.monotonic()
        while self.stamps and t - self.stamps[0] > window:
            self.stamps.popleft()
        if len(self.stamps) >= limit:
            return False
        self.stamps.append(t)
        return True


class ChatServer:
    def __init__(self, session_reg=None, activity=None, sched=None):
        self.clients = []
        self.lock = threading.Lock()
        self.history = deque(maxlen=HISTORY_SIZE)
        self.sessions = session_reg if session_reg is not None else sessions
        self.tracker = activity if activity is not None else tracker
        self.schedule = sched if sched is not None else schedule

    def names(self):
        with self.lock:
            return sorted(c.name for c in self.clients)

    def broadcast(self, data, exclude=None):
        with self.lock:
            targets = [c for c in self.clients if c is not exclude]
        for c in targets:
            try:
                c.send(data)
            except OSError:
                self.drop(c)

    def drop(self, client):
        """Remove a client exactly once, revoke its session token, and notify peers."""
        with self.lock:
            was_joined = client in self.clients
            if was_joined:
                self.clients.remove(client)
        self.sessions.revoke(client.token)
        hard_close(client.sock)
        if was_joined:
            log.info("%s left (%s)", client.name, client.addr[0])
            self.broadcast({"type": "system", "message": f"{client.name} left the chat.",
                            "time": now()})
            self.broadcast({"type": "users", "users": self.names()})

    def handle(self, sock, addr):
        client = Client(sock, addr)
        sock.settimeout(CHAT_IDLE_TIMEOUT)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        reader = sock.makefile("rb")
        try:
            if not self.join(client, reader):
                return
            while True:
                data = read_json(reader)
                if data is None:
                    break
                kind = data.get("type")
                if kind == "chat":
                    self.on_chat(client, data)
                elif kind == "private":
                    self.on_private(client, data)
                elif kind == "ping":
                    client.send({"type": "pong", "t": data.get("t")})
                elif kind == "schedule_add":
                    self.on_schedule_add(client, data)
                elif kind == "schedule_delete":
                    self.on_schedule_delete(client, data)
                elif kind == "activity_me":
                    client.send({"type": "activity", "me": self.tracker.row(client.name)})
                elif kind == "activity_all":
                    self.on_activity_all(client, data)
                elif kind == "quit":
                    break
        except socket.timeout:
            log.info("%s timed out", client.name or addr[0])
        except (OSError, ConnectionError, ValueError):
            pass
        finally:
            self.drop(client)

    def join(self, client, reader) -> bool:
        data = read_json(reader)
        if not data or data.get("type") != "join":
            return False
        ip = client.addr[0]
        if auth_limiter.is_blocked(ip):
            client.send({"type": "auth_failed", "message": "Too many failed attempts. Please wait a minute."})
            return False
        if not code_ok(data.get("code")):
            auth_limiter.record_failure(ip)
            log.warning("Wrong access code from %s", ip)
            client.send({"type": "auth_failed", "message": "Wrong access code."})
            return False
        auth_limiter.reset(ip)

        name = clean_name(data.get("username"))
        with self.lock:                       # unique name + registration is atomic
            taken = {c.name.lower() for c in self.clients}
            base, n = name, 2
            while name.lower() in taken:
                suffix = str(n)
                name = f"{base[:20 - len(suffix)]}{suffix}"
                n += 1
            client.name = name
            client.token = self.sessions.issue(name)
            self.clients.append(client)

        log.info("%s joined from %s", name, ip)
        client.send({"type": "welcome", "username": name, "token": client.token, "time": now(),
                     "users": self.names()})
        if self.history:
            client.send({"type": "history", "items": list(self.history)})
        client.send({"type": "schedule", "items": self.schedule.all()})
        self.broadcast({"type": "system", "message": f"{name} joined the chat.",
                        "time": now()}, exclude=client)
        self.broadcast({"type": "users", "users": self.names()})
        return True

    def on_chat(self, client, data):
        text = str(data.get("message", "")).strip()[:1000]
        if not text:
            return
        if not client.allow_message():
            client.send({"type": "error", "message": "You are sending too fast. Please slow down."})
            return
        entry = {"type": "chat", "username": client.name, "message": text, "time": now()}
        self.history.append(entry)
        self.tracker.add(client.name, "messages", 1)
        log.info("%s: %s", client.name, text)
        self.broadcast(entry)

    def on_schedule_add(self, client, data):
        m = data.get("meeting") if isinstance(data.get("meeting"), dict) else {}
        title = re.sub(r"[\x00-\x1f\x7f]", "", str(m.get("title", ""))).strip()[:80]
        when, link = str(m.get("when", "")).strip(), str(m.get("link", "")).strip()
        try:
            remind = max(0, min(120, int(m.get("remind", 10))))
        except (TypeError, ValueError):
            remind = 10
        try:
            parse_when(when)
        except ValueError:
            return client.send({"type": "error", "message": "Invalid meeting date/time."})
        if not title:
            return client.send({"type": "error", "message": "A meeting needs a title."})
        if not valid_link(link):
            return client.send({"type": "error", "message": "Meeting link must start with http:// or https://"})
        if not client.allow_message():
            return client.send({"type": "error", "message": "Too fast - please wait a moment."})
        rec = self.schedule.add(client.name, title, when, link, remind)
        if rec is None:
            return client.send({"type": "error", "message": "The shared schedule is full."})
        log.info("%s scheduled '%s' at %s", client.name, title, when)
        self.broadcast({"type": "schedule", "items": self.schedule.all()})
        self.broadcast({"type": "system", "message": f"{client.name} scheduled '{title}' for {when}.", "time": now()})

    def on_schedule_delete(self, client, data):
        result = self.schedule.delete(str(data.get("id", "")), client.name)
        if result == "ok":
            self.broadcast({"type": "schedule", "items": self.schedule.all()})
        else:
            client.send({"type": "error", "message": "Meeting not found." if result == "missing"
                         else "Only the person who scheduled a meeting can delete it."})

    def on_activity_all(self, client, data):
        ip = client.addr[0]
        if not ADMIN_CODE:
            msg = "Organizer reports are off. Start the server with DCN_ADMIN_CODE=<code> to enable them."
        elif admin_limiter.is_blocked(ip):
            msg = "Too many wrong attempts from your address. Please wait a minute."
        elif hmac.compare_digest(str(data.get("code", "")).encode(), ADMIN_CODE.encode()):
            admin_limiter.reset(ip)
            return client.send({"type": "activity_all", "rows": self.tracker.rows()})
        else:
            admin_limiter.record_failure(ip)
            msg = "Wrong organizer code."
        client.send({"type": "activity_denied", "message": msg})

    def on_private(self, client, data):
        target_name = str(data.get("to", "")).strip().lower()
        text = str(data.get("message", "")).strip()[:1000]
        if not text:
            return
        with self.lock:
            target = next((c for c in self.clients if c.name.lower() == target_name), None)
        if target is None:
            client.send({"type": "error", "message": f"'{data.get('to', '')}' is not online."})
            return
        msg = {"type": "private", "from": client.name, "to": target.name,
               "message": text, "time": now()}
        try:
            target.send(msg)
        except OSError:
            self.drop(target)
            client.send({"type": "error", "message": f"{target.name} just went offline."})
            return
        if target is not client:
            client.send(msg)


# ================================== MEETING ==================================
class Participant:
    """One person in the meeting. A dedicated writer thread sends to them, so one slow
    connection can never stall the others."""

    def __init__(self, pid, sock, addr, name):
        self.id, self.sock, self.addr, self.name = pid, sock, addr, name
        self.state = {"cam": False, "mic": True, "screen": False, "away": False}
        self.moving = False
        self.cond = threading.Condition()
        self.control, self.audio, self.video = deque(), deque(maxlen=15), {}
        self.alive = True

    def put_control(self, frame):
        with self.cond:
            self.control.append(frame)
            self.cond.notify()

    def put_audio(self, frame):
        with self.cond:
            self.audio.append(frame)
            self.cond.notify()

    def put_video(self, sender_id, frame):
        with self.cond:
            self.video[sender_id] = frame
            self.cond.notify()

    def writer(self, on_dead):
        try:
            while True:
                with self.cond:
                    while self.alive and not (self.control or self.audio or self.video):
                        self.cond.wait(5)
                    if not self.alive:
                        return
                    batch = list(self.control) + list(self.audio)
                    self.control.clear()
                    self.audio.clear()
                    if self.video:
                        batch.append(self.video.pop(next(iter(self.video))))
                for frame in batch:
                    self.sock.sendall(frame)
        except OSError:
            pass
        finally:
            on_dead(self)

    def close(self):
        with self.cond:
            self.alive = False
            self.cond.notify()
        hard_close(self.sock)


class MeetingServer:
    def __init__(self, session_reg=None, activity=None):
        self.lock = threading.Lock()
        self.people = {}
        self.next_id = 1
        self.sessions = session_reg if session_reg is not None else sessions
        self.tracker = activity if activity is not None else tracker

    def others(self, me):
        with self.lock:
            return [p for p in self.people.values() if p is not me]

    def broadcast_roster(self):
        with self.lock:
            people = list(self.people.values())
        roster = [{"id": p.id, "name": p.name, **p.state} for p in people]
        frame = pack_frame(M_ROSTER, json.dumps(roster).encode())
        for p in people:
            p.put_control(frame)

    def tick_activity(self):
        """Once a second: add one second to each participant's attendance/camera/motion counters."""
        while True:
            time.sleep(1)
            with self.lock:
                people = list(self.people.values())
            for p in people:
                fields = {"meeting_s": 1}
                if p.state["cam"]:
                    fields["camera_s"] = 1
                    if p.moving:
                        fields["moving_s"] = 1
                    if p.state["away"]:
                        fields["away_s"] = 1
                if p.state["screen"]:
                    fields["screen_s"] = 1
                self.tracker.add_many(p.name, fields)

    def remove(self, p):
        with self.lock:
            existed = self.people.pop(p.id, None) is not None
        p.close()
        if existed:
            log.info("%s left the meeting", p.name)
            self.broadcast_roster()

    def handle(self, sock, addr):
        sock.settimeout(MEET_IDLE_TIMEOUT)
        tune_bulk_socket(sock, 2 * 1024 * 1024)
        reader = sock.makefile("rb")
        me = None
        ip = addr[0]
        try:
            frame = read_frame(reader)
            if not frame or frame[0] != M_JOIN:
                return
            info = json.loads(frame[1].decode("utf-8"))
            if auth_limiter.is_blocked(ip):
                sock.sendall(pack_frame(M_ERROR, json.dumps(
                    {"message": "Too many failed attempts. Please wait a minute."}).encode()))
                return
            if not code_ok(info.get("code")):
                auth_limiter.record_failure(ip)
                sock.sendall(pack_frame(M_ERROR, json.dumps({"message": "Wrong access code."}).encode()))
                return
            auth_limiter.reset(ip)

            token = info.get("token")
            verified_user = self.sessions.resolve(token) if token else None
            if token and not verified_user:
                sock.sendall(pack_frame(M_ERROR, json.dumps({"message": "Invalid or expired session token."}).encode()))
                return
            if REQUIRE_SESSION_TOKEN and not verified_user:
                sock.sendall(pack_frame(M_ERROR, json.dumps({"message": "Session token required."}).encode()))
                return

            with self.lock:
                if len(self.people) >= MEET_MAX:
                    sock.sendall(pack_frame(M_ERROR, json.dumps(
                        {"message": f"Meeting is full ({MEET_MAX} people)."}).encode()))
                    return
                taken = {p.name.lower() for p in self.people.values()}
                name = verified_user or clean_name(info.get("username"))
                base, n = name, 2
                while name.lower() in taken:
                    name = f"{base[:17]}#{n}"
                    n += 1
                me = Participant(self.next_id, sock, addr, name)
                self.next_id += 1
                self.people[me.id] = me
            sock.sendall(pack_frame(M_JOINED, json.dumps({"id": me.id, "name": name}).encode()))
            threading.Thread(target=me.writer, args=(self.remove,), daemon=True).start()
            self.tracker.add(name, "joins", 1)
            log.info("%s joined the meeting from %s", name, ip)
            self.broadcast_roster()

            while True:
                frame = read_frame(reader)
                if frame is None:
                    break
                ftype, payload = frame
                if ftype == M_VIDEO and len(payload) > 1:
                    out = pack_frame(M_VIDEO, struct.pack(">H", me.id) + payload)
                    for p in self.others(me):
                        p.put_video(me.id, out)
                elif ftype == M_AUDIO and payload:
                    out = pack_frame(M_AUDIO, struct.pack(">H", me.id) + payload)
                    for p in self.others(me):
                        p.put_audio(out)
                    self.tracker.add(me.name, "speaking_s", 0.04)
                elif ftype == M_STATE:
                    try:
                        st = json.loads(payload.decode("utf-8"))
                    except ValueError:
                        continue
                    if isinstance(st, dict):
                        for k in ("cam", "mic", "screen"):
                            me.state[k] = bool(st.get(k, me.state[k]))
                        self.broadcast_roster()
                elif ftype == M_ACTIVITY:
                    try:
                        st = json.loads(payload.decode("utf-8"))
                    except ValueError:
                        continue
                    if isinstance(st, dict):
                        me.moving = bool(st.get("moving", False))
                        away = bool(st.get("away", False))
                        if away != me.state["away"]:
                            me.state["away"] = away
                            self.broadcast_roster()
                elif ftype == M_PING:
                    me.put_control(pack_frame(M_PONG, payload))
        except (OSError, ValueError, struct.error):
            pass
        finally:
            if me:
                self.remove(me)
            else:
                try:
                    sock.close()
                except OSError:
                    pass


# =============================== FILE SHARING ===============================
class FileServer:
    """One request per connection: ls / get / put. Every path is confined to SHARE_DIR."""

    def __init__(self, share_dir=None, session_reg=None, activity=None, max_dir_bytes=MAX_SHARE_DIR_BYTES):
        self.share_dir = Path(share_dir or SHARE_DIR).resolve()
        self.share_dir.mkdir(parents=True, exist_ok=True)
        self.sessions = session_reg if session_reg is not None else sessions
        self.tracker = activity if activity is not None else tracker
        self.max_dir_bytes = max_dir_bytes
        self._upload_lock = threading.Lock()

    def safe_path(self, path_str):
        rel = str(path_str or "/").replace("\\", "/").lstrip("/")
        resolved = (self.share_dir / rel).resolve()
        try:
            resolved.relative_to(self.share_dir)
        except ValueError:
            return None
        return resolved

    def _dir_usage(self) -> int:
        total = 0
        for root, _dirs, files in os.walk(self.share_dir):
            for fname in files:
                try:
                    total += (Path(root) / fname).stat().st_size
                except OSError:
                    pass
        return total

    def reserve_destination(self, folder: Path, name: str) -> Path:
        """Atomically pick a non-colliding destination filename to prevent TOCTOU overwrites."""
        with self._upload_lock:
            dest = folder / name
            stem, suffix, n = dest.stem, dest.suffix, 1
            while True:
                try:
                    fd = os.open(str(dest), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    os.close(fd)
                    return dest
                except FileExistsError:
                    dest = folder / f"{stem} ({n}){suffix}"
                    n += 1

    @staticmethod
    def reply(conn, **fields):
        conn.sendall(encode(fields))

    def handle(self, conn, addr):
        conn.settimeout(FILE_TIMEOUT)
        tune_bulk_socket(conn)
        reader = conn.makefile("rb", buffering=BUFFER_SIZE)
        ip = addr[0]
        try:
            req = read_json(reader)
            if not req:
                return
            if auth_limiter.is_blocked(ip):
                return self.reply(conn, status="error", message="Too many failed attempts. Please wait a minute.")
            if not code_ok(req.get("code")):
                auth_limiter.record_failure(ip)
                return self.reply(conn, status="error", message="Wrong access code.")
            auth_limiter.reset(ip)

            token = req.get("token")
            verified_user = self.sessions.resolve(token) if token else None
            if token and not verified_user:
                return self.reply(conn, status="error", message="Invalid or expired session token.")
            if REQUIRE_SESSION_TOKEN and not verified_user:
                return self.reply(conn, status="error", message="Session token required.")
            user = verified_user or (clean_name(req["user"]) if req.get("user") else None)

            cmd = req.get("command")
            if cmd == "ls":
                self.do_ls(conn, req)
            elif cmd == "get":
                self.do_get(conn, req, addr, user)
            elif cmd == "put":
                self.do_put(conn, reader, req, addr, user)
            else:
                self.reply(conn, status="error", message=f"Unknown command '{cmd}'.")
        except (OSError, ConnectionError, ValueError) as exc:
            log.info("File connection from %s ended: %s", ip, exc)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def do_ls(self, conn, req):
        folder = self.safe_path(req.get("path"))
        if not folder or not folder.is_dir():
            return self.reply(conn, status="error", message="Folder not found or access denied.")
        items = []
        try:
            entries = sorted(folder.iterdir(), key=lambda e: (not e.is_dir(), e.name.lower()))
        except PermissionError:
            return self.reply(conn, status="error", message="Permission denied.")
        for e in entries:
            if e.name.endswith(".part") or e.name.startswith("."):
                continue
            try:
                st = e.stat()
            except OSError:
                continue
            is_dir = e.is_dir()
            items.append({"name": e.name, "type": "directory" if is_dir else "file",
                          "size": 0 if is_dir else st.st_size,
                          "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")})
        rel = folder.relative_to(self.share_dir).as_posix()
        self.reply(conn, status="ok", path="/" if rel == "." else f"/{rel}", items=items)

    def do_get(self, conn, req, addr, user=None):
        target = self.safe_path(req.get("path"))
        if not target or not target.is_file():
            return self.reply(conn, status="error", message="File not found.")
        try:
            size = target.stat().st_size
            stream_hash = bool(req.get("stream_hash", False))
            buf = bytearray(BUFFER_SIZE)
            view = memoryview(buf)
            if stream_hash:
                self.reply(conn, status="ok", filename=target.name, size=size, stream_hash=True)
                digest_obj = hashlib.sha256()
                sent = 0
                with target.open("rb") as f:
                    while sent < size:
                        n = f.readinto(view[:min(BUFFER_SIZE, size - sent)])
                        if not n:
                            break
                        chunk_v = view[:n]
                        digest_obj.update(chunk_v)
                        conn.sendall(chunk_v)
                        sent += n
                self.reply(conn, status="done", sha256=digest_obj.hexdigest())
            else:
                digest = sha256_file(target)
                self.reply(conn, status="ok", filename=target.name, size=size, sha256=digest)
                sent = 0
                with target.open("rb") as f:
                    while sent < size:
                        n = f.readinto(view[:min(BUFFER_SIZE, size - sent)])
                        if not n:
                            break
                        conn.sendall(view[:n])
                        sent += n
            log.info("%s downloaded '%s' (%s)", addr[0], target.name, human_size(size))
            self.tracker.add(user, "downloads", 1)
        except PermissionError:
            self.reply(conn, status="error", message="Permission denied.")

    def do_put(self, conn, reader, req, addr, user=None):
        folder = self.safe_path(req.get("path"))
        name = os.path.basename(str(req.get("filename", "")).replace("\\", "/")).strip()
        size = req.get("size")
        stream_hash = bool(req.get("stream_hash", False))
        digest = str(req.get("sha256", "")).lower()
        if not folder or not folder.is_dir():
            return self.reply(conn, status="error", message="Destination folder not found.")
        if not name or name.startswith(".") or name.endswith(".part"):
            return self.reply(conn, status="error", message="Invalid file name.")
        if not isinstance(size, int) or size < 0:
            return self.reply(conn, status="error", message="Invalid upload parameters.")
        if not stream_hash and not re.fullmatch(r"[0-9a-f]{64}", digest):
            return self.reply(conn, status="error", message="Invalid upload parameters.")
        if size > MAX_UPLOAD_BYTES:
            return self.reply(conn, status="error",
                              message=f"File too large (limit {human_size(MAX_UPLOAD_BYTES)}).")
        if self._dir_usage() + size > self.max_dir_bytes:
            return self.reply(conn, status="error",
                              message=f"Shared storage quota exceeded ({human_size(self.max_dir_bytes)}).")

        tmp = folder / f".{secrets.token_hex(6)}.part"
        self.reply(conn, status="ready")
        received, check = 0, hashlib.sha256()
        buf = bytearray(BUFFER_SIZE)
        view = memoryview(buf)
        dest = None
        try:
            with tmp.open("wb", buffering=BUFFER_SIZE) as f:
                while received < size:
                    n = reader.readinto(view[:min(BUFFER_SIZE, size - received)])
                    if not n:
                        raise ConnectionError("connection lost during upload")
                    chunk_v = view[:n]
                    f.write(chunk_v)
                    check.update(chunk_v)
                    received += n
            if stream_hash:
                tail = read_json(reader)
                digest = str((tail or {}).get("sha256", "")).lower()
                if not re.fullmatch(r"[0-9a-f]{64}", digest):
                    raise ValueError("missing or malformed trailing SHA-256 checksum")
            if not hmac.compare_digest(check.hexdigest(), digest):
                raise ValueError("checksum mismatch - file was corrupted in transit")
            dest = self.reserve_destination(folder, name)
            tmp.replace(dest)
            log.info("%s uploaded '%s' (%s)", addr[0], dest.name, human_size(size))
            self.tracker.add(user, "uploads", 1)
            self.reply(conn, status="ok", filename=dest.name, message=f"Saved as '{dest.name}'.")
        except (OSError, ValueError) as exc:
            tmp.unlink(missing_ok=True)
            if dest is not None and dest.exists() and dest.stat().st_size == 0:
                dest.unlink(missing_ok=True)
            log.warning("Upload from %s failed: %s", addr[0], exc)
            try:
                self.reply(conn, status="error", message=f"Upload failed: {exc}")
            except OSError:
                pass


# ================================== MAIN ==================================
def listener(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, port))
    srv.listen(50)
    return srv


def secure_and_handle(conn, addr, handler, ctx, guard=None):
    """Do the TLS handshake in the connection's own thread, then hand over to the handler."""
    active_guard = guard if guard is not None else conn_guard
    ip = addr[0]
    try:
        try:
            conn.settimeout(10)
            conn = ctx.wrap_socket(conn, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            log.info("Rejected non-TLS/invalid connection from %s (%s)", ip, type(exc).__name__)
            hard_close(conn)
            return
        handler(conn, addr)
    finally:
        active_guard.release(ip)


def accept_loop(srv, handler, ctx, guard=None):
    active_guard = guard if guard is not None else conn_guard
    while True:
        try:
            conn, addr = srv.accept()
        except OSError:
            return
        if not active_guard.acquire(addr[0]):
            log.warning("Connection cap reached; rejected %s", addr[0])
            hard_close(conn)
            continue
        threading.Thread(target=secure_and_handle, args=(conn, addr, handler, ctx, active_guard), daemon=True).start()


def local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def main():
    SHARE_DIR.mkdir(exist_ok=True)
    try:
        cert, key, fingerprint = ensure_certificate(CERT_DIR)
        ctx = server_context(cert, key)
    except (RuntimeError, OSError, ssl.SSLError) as exc:
        print(f"Cannot set up encryption: {exc}")
        return
    try:
        chat_srv, file_srv, meet_srv = listener(CHAT_PORT), listener(FILE_PORT), listener(MEET_PORT)
    except OSError as exc:
        print(f"Cannot start server: {exc}\nIs another copy already running?")
        return

    print("=" * 60)
    print(" DCN LAN COLLABORATION SUITE - SERVER")
    print("=" * 60)
    print(f" Give this address to users : {local_ip()}")
    print(f" Ports: chat {CHAT_PORT} | files {FILE_PORT} | video meeting {MEET_PORT}")
    print(f" Shared folder              : {SHARE_DIR}")
    print(f" Encryption                 : TLS ON (all chat, video and file traffic)")
    print(f" Server fingerprint (users verify this on first connect):\n   {fingerprint}")
    print(f" Activity reports           : {REPORT_DIR / 'activity_report.csv'}")
    print(f" Organizer code             : {'ON' if ADMIN_CODE else 'OFF (set DCN_ADMIN_CODE to allow team reports in the app)'}")
    print(f" Access code                : {'ON' if ACCESS_CODE else 'OFF (set DCN_ACCESS_CODE to enable)'}")
    print(" Press Ctrl+C to stop.")
    print("=" * 60)

    chat = ChatServer()
    files = FileServer()
    meeting = MeetingServer()
    threading.Thread(target=accept_loop, args=(chat_srv, chat.handle, ctx), daemon=True).start()
    threading.Thread(target=accept_loop, args=(file_srv, files.handle, ctx), daemon=True).start()
    threading.Thread(target=accept_loop, args=(meet_srv, meeting.handle, ctx), daemon=True).start()
    threading.Thread(target=meeting.tick_activity, daemon=True).start()
    threading.Thread(target=tracker.autosave_loop, daemon=True).start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nServer shutting down...")
    finally:
        try:
            tracker.save()
        except OSError:
            pass
        chat_srv.close()
        file_srv.close()
        meet_srv.close()


if __name__ == "__main__":
    main()

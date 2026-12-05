"""
DCN Collaboration Suite - Video meeting (client side).

Built for slow networks:
  * 5 quality levels (128x96 @2fps ... 480x360 @15fps) that adapt automatically to the link
  * JPEG video, 8 kHz mu-law audio (64 kbit/s) with silence suppression (no talking = no data)
  * server drops stale video frames instead of queueing them, so delay never builds up
  * "Data saver" profile caps video at 160x120; camera can be off (audio-only) at ~0 video cost
Optional libraries (the rest of the app works without them):
  pip install pillow numpy opencv-python sounddevice
"""

import io
import json
import math
import queue
import socket
import struct
import sys
import threading
import time
try:
    import tkinter as tk
    from tkinter import messagebox, ttk
    HAS_TK = True
except ImportError:
    tk = messagebox = ttk = None
    HAS_TK = False

from common import (MEET_PORT, secure_connect, M_ACTIVITY, M_AUDIO, M_ERROR, M_JOIN, M_JOINED, M_PING, M_PONG,
                    M_ROSTER, M_STATE, M_VIDEO, pack_frame, read_frame)

try:
    from PIL import Image, ImageTk
    HAS_PIL = True
except Exception:                                    # noqa: BLE001
    HAS_PIL = False
try:
    from PIL import ImageGrab
except Exception:                                    # noqa: BLE001
    ImageGrab = None
try:
    import numpy as np
    HAS_NP = True
except Exception:                                    # noqa: BLE001
    HAS_NP = False
try:
    import cv2
    HAS_CV2 = HAS_NP
except Exception:                                    # noqa: BLE001
    HAS_CV2 = False
try:
    import sounddevice as sd
    HAS_AUDIO = HAS_NP
except Exception:                                    # noqa: BLE001
    HAS_AUDIO = False

# (width, height, JPEG quality, frames per second)
CAM_LEVELS = [(128, 96, 30, 2), (160, 120, 35, 4), (240, 180, 45, 6), (320, 240, 55, 10), (480, 360, 60, 15), (1280, 720, 72, 30), (1920, 1080, 78, 60)]
SCREEN_LEVELS = [(480, 270, 40, 1), (640, 360, 50, 2), (800, 450, 55, 2), (960, 540, 60, 3), (1280, 720, 65, 10), (1920, 1080, 75, 30), (1920, 1080, 78, 60)]
# profile -> (start level, highest level allowed, adapt automatically?)
PROFILES = {"Auto (adaptive)": (4, 6, True), "Data saver": (0, 1, True),
            "Balanced (480p15)": (4, 4, False), "HD (720p30)": (5, 5, False), "1080p60 (Ultra)": (6, 6, False)}

# Motion / presence detection (runs ONLY on your own computer; just two booleans are sent, never images)
MOTION_THRESHOLD = 4.0
AWAY_AFTER = 30.0
FACE_EVERY = 3.0

AUDIO_RATE = 8000
CHUNK = 320                                          # 40 ms of audio -> 320 bytes after mu-law
VOICE_THRESHOLD = 200                                # RMS below this counts as silence
RESAMPLE = getattr(getattr(Image, "Resampling", Image), "BILINEAR", None) if HAS_PIL else None


def missing_libs():
    gaps = []
    if not HAS_PIL:
        gaps.append("pillow (needed to see video)")
    if not HAS_CV2:
        gaps.append("opencv-python + numpy (camera)")
    if not HAS_AUDIO:
        gaps.append("sounddevice + numpy (microphone/speaker)")
    return gaps


# ---------------------------------- audio codec ----------------------------------
def mulaw_encode(pcm):                               # int16 array -> uint8 array
    x = pcm.astype(np.float32) / 32768.0
    y = np.sign(x) * np.log1p(255.0 * np.abs(x)) / np.log1p(255.0)
    return ((y + 1.0) * 127.5 + 0.5).astype(np.uint8)


def mulaw_decode(data):                              # uint8 array -> int16 array
    y = data.astype(np.float32) / 127.5 - 1.0
    x = np.sign(y) * ((256.0 ** np.abs(y)) - 1.0) / 255.0
    return (x * 32767.0).astype(np.int16)


def resample(block, target_len):
    if len(block) == target_len:
        return block
    return np.interp(np.linspace(0, len(block) - 1, target_len), np.arange(len(block)), block)


# ================================== ENGINE ==================================
class MeetingEngine:
    """Network + media for one meeting connection. No Tk code here."""

    def __init__(self, events: queue.Queue):
        self.ev = events
        self.sock = None
        self.send_lock = threading.Lock()
        self.state_lock = threading.Lock()           # guards latest & last_voice across threads
        self.running = False
        self.gen = 0
        self.my_id = None
        self.cam_on, self.mic_on, self.screen_on = False, True, False
        self.level, self.max_level, self.auto = 2, 4, True
        self.latest = {}                             # (sender, is_screen) -> (seq, PIL image, time)
        self.seq = 0
        self.last_voice = {}                         # sender -> monotonic time of last audio
        self.abuf, self.aprimed, self.alock = {}, set(), threading.Lock()
        self.audio_q = queue.Queue(maxsize=25)
        self.streams = []
        self.up_bytes = self.down_bytes = 0
        self.rtt = None
        self.last_down = 0.0
        self.moving = self.away = False
        self.still_saver = False
        self._prev, self._cascade = None, None
        self._last_motion = self._last_face = self._face_t = self._activity_t = 0.0
        self._sent_activity = (False, False)
        self.sent_size = (0, 0, 0)

    def snapshot_media(self):
        with self.state_lock:
            return dict(self.latest), dict(self.last_voice)

    # ------------------------------------------------------------ session
    def set_profile(self, name):
        self.level, self.max_level, self.auto = PROFILES[name]
        self.still_saver = (name == "Data saver")

    def start(self, host, name, code, pin=None, token=None):
        self.stop()
        self.running = True
        self.gen += 1
        threading.Thread(target=self._run, args=(self.gen, host, name, code, pin, token), daemon=True).start()

    def stop(self):
        self.running = False
        self.gen += 1
        self._kill()
        self._stop_media()

    def _active(self, gen):
        return self.running and gen == self.gen

    def _kill(self):
        sock, self.sock = self.sock, None
        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except (OSError, ValueError):
                pass
            try:
                sock.close()
            except OSError:
                pass

    def _run(self, gen, host, name, code, pin, token=None):
        sock, reason = None, "You left the meeting."
        try:
            sock = secure_connect(host, MEET_PORT, pin, 6)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            buf_sz = 16 * 1024 if self.still_saver else 2 * 1024 * 1024
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, buf_sz)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buf_sz)
            sock.settimeout(30)
            reader = sock.makefile("rb")
            join_payload = {"username": name, "code": code}
            if token:
                join_payload["token"] = token
            sock.sendall(pack_frame(M_JOIN, json.dumps(join_payload).encode()))
            frame = read_frame(reader)
            if frame is None:
                raise ConnectionError("server closed the connection")
            if frame[0] == M_ERROR:
                self.ev.put(("meet_fatal", gen, json.loads(frame[1])["message"]))
                return
            info = json.loads(frame[1])
            self.my_id, self.sock = info["id"], sock
            self.up_bytes = self.down_bytes = 0
            self.ev.put(("meet_joined", gen, info))
            self._start_media(gen)
            while self._active(gen):
                frame = read_frame(reader)
                if frame is None:
                    raise ConnectionError("server closed the connection")
                self._on_frame(gen, *frame)
        except (OSError, ValueError) as exc:
            if self._active(gen):
                reason = f"Meeting connection lost ({exc})."
        finally:
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
            if gen == self.gen:
                was_running, self.running = self.running, False
                self._stop_media()
                self.ev.put(("meet_left", gen, reason, was_running))

    def _send(self, ftype, payload=b""):
        """Send one frame; returns seconds spent (long = the link is congested)."""
        data = pack_frame(ftype, payload)
        t0 = time.monotonic()
        try:
            with self.send_lock:
                self.sock.sendall(data)
        except (OSError, AttributeError):
            self._kill()
            return 0.0
        self.up_bytes += len(data)
        return time.monotonic() - t0

    def send_state(self):
        self._send(M_STATE, json.dumps({"cam": self.cam_on, "mic": self.mic_on,
                                        "screen": self.screen_on}).encode())

    def set_mic(self, on):
        self.mic_on = on
        self.send_state()

    def set_cam(self, on):
        self.cam_on = on
        self.send_state()

    def set_screen(self, on):
        self.screen_on = on
        self.send_state()

    # ------------------------------------------------------------ receiving
    def _on_frame(self, gen, ftype, payload):
        self.down_bytes += len(payload) + 5
        if ftype == M_VIDEO and len(payload) > 4 and HAS_PIL:
            sid, flags = struct.unpack(">HB", payload[:3])
            try:
                img = Image.open(io.BytesIO(payload[3:]))
                img.load()
            except Exception:                        # noqa: BLE001
                return
            with self.state_lock:
                self.seq += 1
                self.latest[(sid, bool(flags))] = (self.seq, img, time.monotonic())
        elif ftype == M_AUDIO and len(payload) > 2:
            sid = struct.unpack(">H", payload[:2])[0]
            with self.state_lock:
                self.last_voice[sid] = time.monotonic()
            if HAS_AUDIO and self.streams:
                pcm = mulaw_decode(np.frombuffer(payload[2:], dtype=np.uint8)).tobytes()
                with self.alock:
                    buf = self.abuf.setdefault(sid, bytearray())
                    buf += pcm
                    limit = AUDIO_RATE * 2 * 4 // 10
                    if len(buf) > limit:
                        del buf[:len(buf) - limit]
        elif ftype == M_ROSTER:
            self.ev.put(("meet_roster", gen, json.loads(payload.decode("utf-8"))))
        elif ftype == M_PONG and len(payload) == 8:
            self.rtt = (time.monotonic() - struct.unpack(">d", payload)[0]) * 1000
        elif ftype == M_ERROR:
            self.ev.put(("meet_notice", gen, json.loads(payload.decode("utf-8")).get("message", "")))

    # -------------------------------------------------------------- media
    def _start_media(self, gen):
        threading.Thread(target=self._video_loop, args=(gen,), daemon=True).start()
        threading.Thread(target=self._ping_loop, args=(gen,), daemon=True).start()
        if HAS_AUDIO:
            threading.Thread(target=self._audio_send_loop, args=(gen,), daemon=True).start()
            self._open_audio(gen)
        self.send_state()

    def _stop_media(self):
        streams, self.streams = self.streams, []
        for s in streams:
            try:
                s.stop()
                s.close()
            except Exception:                        # noqa: BLE001
                pass
        with self.alock:
            self.abuf.clear()
            self.aprimed.clear()
        with self.state_lock:
            self.latest.clear()
            self.last_voice.clear()

    def _ping_loop(self, gen):
        while self._active(gen):
            self._send(M_PING, struct.pack(">d", time.monotonic()))
            for _ in range(20):
                if not self._active(gen):
                    return
                time.sleep(0.5)

    # ---- motion / presence (local only) ----
    def _publish_activity(self, moving, away):
        self.moving, self.away = moving, away
        sent_moving, sent_away = self._sent_activity
        now = time.monotonic()
        if away != sent_away or (moving != sent_moving and now - self._activity_t >= 2.0):
            self._sent_activity, self._activity_t = (moving, away), now
            self._send(M_ACTIVITY, json.dumps({"moving": moving, "away": away}).encode())

    def _reset_activity(self):
        self._prev = None
        if self._sent_activity != (False, False) or self.moving or self.away:
            self._publish_activity(False, False)

    def _track_activity(self, img):
        now = time.monotonic()
        gray = img.convert("L")
        small = np.asarray(gray.resize((64, 48), RESAMPLE), dtype=np.int16)
        if self._prev is None:
            self._last_motion = self._last_face = now
        elif float(np.abs(small - self._prev).mean()) > MOTION_THRESHOLD:
            self._last_motion = now
        self._prev = small
        if HAS_CV2 and now - self._face_t >= FACE_EVERY:
            self._face_t = now
            if self._cascade is None:
                try:
                    c = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
                    self._cascade = c if not c.empty() else False
                except Exception:                    # noqa: BLE001
                    self._cascade = False
            if self._cascade:
                faces = self._cascade.detectMultiScale(np.asarray(gray.resize((160, 120), RESAMPLE)), 1.2, 4,
                                                       minSize=(20, 20))
                if len(faces):
                    self._last_face = now
        moving = now - self._last_motion < 3.0
        away = now - max(self._last_motion, self._last_face) > AWAY_AFTER
        self._publish_activity(moving, away)

    # ---- video ----
    def _open_camera(self):
        cap = cv2.VideoCapture(0, cv2.CAP_DSHOW) if sys.platform == "win32" else cv2.VideoCapture(0)
        if not cap.isOpened():
            return None
        cap.set(cv2.CAP_PROP_FOURCC, cv2.VideoWriter_fourcc(*"MJPG"))
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, 1920)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 1080)
        cap.set(cv2.CAP_PROP_FPS, 60)
        return cap

    def grab(self, want_screen, cap):
        if want_screen:
            return ImageGrab.grab()
        ok, frame = cap.read()
        return Image.fromarray(frame[:, :, ::-1]) if ok else None

    def _video_loop(self, gen):
        cap, slow, fast = None, 0, 0
        try:
            while self._active(gen):
                want_screen = self.screen_on and ImageGrab is not None
                want_cam = self.cam_on and HAS_CV2 and not want_screen
                if not (want_screen or want_cam) or not HAS_PIL:
                    if cap is not None:
                        cap.release()
                        cap = None
                    self._reset_activity()
                    time.sleep(0.15)
                    continue
                if want_screen:
                    self._reset_activity()
                w, h, quality, fps = (SCREEN_LEVELS if want_screen else CAM_LEVELS)[self.level]
                t0 = time.monotonic()
                try:
                    if want_cam and cap is None:
                        cap = self._open_camera()
                        if cap is None:
                            self.cam_on = False
                            self.send_state()
                            self.ev.put(("meet_notice", gen, "Could not open the camera."))
                            continue
                    img = self.grab(want_screen, cap)
                except Exception as exc:             # noqa: BLE001
                    self.screen_on = self.screen_on and not want_screen
                    self.cam_on = self.cam_on and not want_cam
                    self.send_state()
                    self.ev.put(("meet_notice", gen, f"Capture failed: {exc}"))
                    continue
                if img is None:
                    time.sleep(0.1)
                    continue
                img = img.convert("RGB")
                img.thumbnail((w, h), RESAMPLE)
                if want_cam:
                    self._track_activity(img)
                    if self.still_saver and not self.moving:
                        fps = 1
                buf = io.BytesIO()
                img.save(buf, "JPEG", quality=quality)
                with self.state_lock:
                    self.seq += 1
                    self.latest[(self.my_id, want_screen)] = (self.seq, img, time.monotonic())
                self.sent_size = (img.width, img.height, fps)
                spent = self._send(M_VIDEO, bytes([1 if want_screen else 0]) + buf.getvalue())

                interval = 1.0 / fps
                if self.auto:
                    if spent > 0.6 * interval and spent > 0.05:
                        slow, fast = slow + 1, 0
                    elif spent < 0.1 * interval:
                        fast, slow = fast + 1, 0
                    else:
                        slow = fast = 0
                    if slow >= 2 and self.level > 0:
                        self.level, slow, self.last_down = self.level - 1, 0, time.monotonic()
                    elif (fast >= 25 and self.level < self.max_level
                          and time.monotonic() - self.last_down > 10):
                        self.level, fast = self.level + 1, 0
                self.level = min(self.level, self.max_level)
                time.sleep(max(0.0, interval - (time.monotonic() - t0)))
        finally:
            if cap is not None:
                cap.release()

    # ---- audio ----
    def _open_audio(self, gen):
        for rate in (8000, 16000, 48000, 44100):
            try:
                s = sd.InputStream(samplerate=rate, channels=1, dtype="int16", blocksize=int(rate * 0.04),
                                   callback=lambda d, f, t, st, r=rate: self._mic_cb(gen, d, r))
                s.start()
                self.streams.append(s)
                break
            except Exception:                        # noqa: BLE001
                continue
        for rate in (8000, 16000, 48000, 44100):
            try:
                self.out_rate = rate
                s = sd.OutputStream(samplerate=rate, channels=1, dtype="int16", blocksize=int(rate * 0.02),
                                    callback=self._speaker_cb)
                s.start()
                self.streams.append(s)
                break
            except Exception:                        # noqa: BLE001
                continue
        if not self.streams:
            self.ev.put(("meet_notice", gen, "No working microphone/speaker found - using video only."))

    def _mic_cb(self, gen, indata, rate):
        if not self.mic_on or not self._active(gen):
            return
        pcm = indata[:, 0].astype(np.float32)
        if float(np.sqrt(np.mean(pcm * pcm))) > VOICE_THRESHOLD:
            self._hold = 5
        elif getattr(self, "_hold", 0) > 0:
            self._hold -= 1
        else:
            return
        with self.state_lock:
            self.last_voice[self.my_id] = time.monotonic()
        data = mulaw_encode(resample(pcm, CHUNK).astype(np.int16)).tobytes()
        try:
            self.audio_q.put_nowait(data)
        except queue.Full:
            pass

    def _audio_send_loop(self, gen):
        while self._active(gen):
            try:
                data = self.audio_q.get(timeout=0.5)
            except queue.Empty:
                continue
            self._send(M_AUDIO, data)

    def _speaker_cb(self, outdata, frames, _time, _status):
        n = max(1, int(round(frames * AUDIO_RATE / self.out_rate)))
        need, mix = n * 2, np.zeros(n, dtype=np.int32)
        with self.alock:
            for sid, buf in self.abuf.items():
                if sid not in self.aprimed:
                    if len(buf) < CHUNK * 2 * 2:
                        continue
                    self.aprimed.add(sid)
                if len(buf) >= need:
                    mix += np.frombuffer(bytes(buf[:need]), dtype=np.int16)
                    del buf[:need]
                else:
                    self.aprimed.discard(sid)
        mix = np.clip(mix, -32768, 32767).astype(np.int16)
        out = resample(mix, frames).astype(np.int16) if self.out_rate != AUDIO_RATE else mix
        outdata[:, 0] = out[:frames]


# ================================== VIEW ==================================
def _avatar_colour(name):
    palette = ["#4f46e5", "#0891b2", "#be185d", "#b45309", "#15803d", "#7c3aed", "#dc2626", "#0f766e"]
    return palette[sum(map(ord, name)) % len(palette)]


class Tile:
    def __init__(self, parent, bg):
        self.box = tk.Frame(parent, bg=bg, highlightthickness=3, highlightbackground="#1e293b")
        self.box.pack_propagate(False)
        self.pic = tk.Label(self.box, bd=0, bg="#0b1220", fg="white")
        self.pic.pack(fill="both", expand=True)
        self.name = tk.Label(self.box, bg="#0f172a", fg="#e2e8f0", font=("Segoe UI", 9), anchor="w", padx=8)
        self.name.pack(fill="x", side="bottom")
        self.photo, self.shown = None, None


class MeetingView(tk.Frame if HAS_TK else object):
    def __init__(self, parent, get_params, colours, consent=None):
        self.c = colours
        self.consent = consent
        super().__init__(parent, bg=self.c["bg"])
        self.get_params = get_params
        self.events = queue.Queue()
        self.engine = MeetingEngine(self.events)
        self.params, self.want, self.joined, self.attempt = None, False, False, 0
        self.roster, self.tiles, self.my_id = [], {}, None
        self.stage_photo, self.stage_shown = None, None
        self.last_stats, self.relayout_job = (time.monotonic(), 0, 0), None
        self._build()
        self.after(16, self._tick)

    def _build(self):
        c = self.c
        bar = tk.Frame(self, bg=c["bg"])
        bar.pack(fill="x", pady=(0, 8))
        self.join_btn = ttk.Button(bar, text="Join meeting", style="Accent.TButton", command=self.toggle_join)
        self.join_btn.pack(side="left")
        self.mic_btn = ttk.Button(bar, text="Mic on", style="Ghost.TButton", command=self.toggle_mic, state="disabled")
        self.mic_btn.pack(side="left", padx=(10, 4))
        self.cam_btn = ttk.Button(bar, text="Camera off", style="Danger.TButton", command=self.toggle_cam, state="disabled")
        self.cam_btn.pack(side="left", padx=4)
        self.share_btn = ttk.Button(bar, text="Share screen", style="Ghost.TButton", command=self.toggle_share, state="disabled")
        self.share_btn.pack(side="left", padx=4)
        self.profile = tk.StringVar(value="Auto (adaptive)")
        self.engine.set_profile(self.profile.get())
        box = ttk.Combobox(bar, textvariable=self.profile, values=list(PROFILES), state="readonly", width=16)
        box.pack(side="right")
        box.bind("<<ComboboxSelected>>", lambda _e: self.engine.set_profile(self.profile.get()))
        tk.Label(bar, text="Network profile", bg=c["bg"], fg=c["muted"], font=("Segoe UI", 9)).pack(side="right", padx=8)

        self.area = tk.Frame(self, bg="#0b1220")
        self.area.pack(fill="both", expand=True)
        self.area.bind("<Configure>", lambda _e: self._schedule_layout())
        self.stage = tk.Label(self.area, bg="#000000", fg="#94a3b8", font=("Segoe UI", 11))
        self.grid_frame = tk.Frame(self.area, bg="#0b1220")
        self.hint = tk.Label(self.area, bg="#0b1220", fg="#94a3b8", font=("Segoe UI", 12), justify="center")
        self.hint.place(relx=0.5, rely=0.5, anchor="center")
        gaps = missing_libs()
        self._set_hint("Meeting room\n\nConnect to the server, then press Join meeting.\n"
                       "Works on slow networks: adaptive video, compressed audio, audio-only mode."
                       + (("\n\nOptional libraries missing:  pip install " + "  /  ".join(gaps)) if gaps else ""))
        self.stats = tk.Label(self, bg=c["bg"], fg=c["muted"], font=("Segoe UI", 9), anchor="w")
        self.stats.pack(fill="x", pady=(8, 0))
        self.track_lbl = tk.Label(self, bg=c["bg"], fg="#64748b", font=("Segoe UI", 8), anchor="w",
                                  text="Activity tracking is ON in meetings: attendance, speaking time and motion/away status "
                                       "are logged. No video or audio is recorded.")
        self.track_lbl.pack(fill="x")

    def _set_hint(self, text):
        self.hint.configure(text=text)
        if text:
            self.hint.place(relx=0.5, rely=0.5, anchor="center")
            self.hint.lift()
        else:
            self.hint.place_forget()

    def toggle_join(self):
        if self.want:
            self.leave()
            return
        if self.consent and not self.consent():
            return
        params = self.get_params()
        if not params:
            messagebox.showinfo("Join meeting", "Connect to the server first (left panel).")
            return
        self.params, self.want, self.attempt = params, True, 0
        self.join_btn.configure(text="Joining...", state="disabled")
        self.engine.start(*params)

    def leave(self):
        self.want = False
        self.engine.stop()
        self._reset("You left the meeting.")

    def toggle_mic(self):
        if not HAS_AUDIO:
            messagebox.showinfo("Microphone", "Install audio support:  pip install sounddevice numpy")
            return
        self.engine.set_mic(not self.engine.mic_on)
        self._refresh_buttons()

    def toggle_cam(self):
        if not HAS_CV2:
            messagebox.showinfo("Camera", "Install camera support:  pip install opencv-python numpy")
            return
        self.engine.set_cam(not self.engine.cam_on)
        self._refresh_buttons()

    def toggle_share(self):
        if ImageGrab is None or not HAS_PIL:
            messagebox.showinfo("Share screen", "Screen sharing needs Pillow:  pip install pillow")
            return
        self.engine.set_screen(not self.engine.screen_on)
        self._refresh_buttons()

    def _refresh_buttons(self):
        e = self.engine
        self.mic_btn.configure(text="Mic on" if e.mic_on else "Mic muted",
                               style="Ghost.TButton" if e.mic_on else "Danger.TButton")
        self.cam_btn.configure(text="Camera on" if e.cam_on else "Camera off",
                               style="Ghost.TButton" if e.cam_on else "Danger.TButton")
        self.share_btn.configure(text="Stop sharing" if e.screen_on else "Share screen",
                                 style="Accent.TButton" if e.screen_on else "Ghost.TButton")

    def _reset(self, message):
        self.joined = False
        self.roster = []
        for t in self.tiles.values():
            t.box.destroy()
        self.tiles.clear()
        self.stage.place_forget()
        self.grid_frame.place_forget()
        self.join_btn.configure(text="Join meeting", style="Accent.TButton", state="normal")
        for b in (self.mic_btn, self.cam_btn, self.share_btn):
            b.configure(state="disabled")
        self.engine.cam_on = self.engine.screen_on = False
        self.engine.mic_on = True
        self._refresh_buttons()
        self._set_hint(message + "\n\nPress Join meeting to enter again.")
        self.stats.configure(text="")

    def _tick(self):
        try:
            while True:
                self._handle(self.events.get_nowait())
        except queue.Empty:
            pass
        if self.joined:
            self._render()
            self._update_stats()
        self.after(16, self._tick)

    def _handle(self, ev):
        kind, gen = ev[0], ev[1]
        if gen != self.engine.gen and kind != "meet_left":
            return
        if kind == "meet_joined":
            self.joined, self.attempt = True, 0
            self.my_id = ev[2]["id"]
            self.join_btn.configure(text="Leave", style="Danger.TButton", state="normal")
            for b in (self.mic_btn, self.cam_btn, self.share_btn):
                b.configure(state="normal")
            self._set_hint("")
            self._refresh_buttons()
        elif kind == "meet_roster":
            self.roster = ev[2]
            self._rebuild_tiles()
        elif kind == "meet_notice":
            self.stats.configure(text=ev[2], fg=self.c["warn"])
            self._refresh_buttons()
        elif kind == "meet_fatal":
            self.want = False
            self._reset("Could not join.")
            messagebox.showerror("Meeting", ev[2])
        elif kind == "meet_left":
            if not self.want:
                return
            self._reset("Reconnecting to the meeting...")
            self.attempt += 1
            self.join_btn.configure(text="Leave", style="Danger.TButton", state="normal")
            self.after(min(2 * self.attempt, 15) * 1000, self._rejoin)

    def _rejoin(self):
        if self.want and not self.engine.running:
            self.engine.start(*self.params)

    def _rebuild_tiles(self):
        ids = {p["id"] for p in self.roster}
        for sid in list(self.tiles):
            if sid not in ids:
                self.tiles.pop(sid).box.destroy()
        for p in self.roster:
            if p["id"] not in self.tiles:
                self.tiles[p["id"]] = Tile(self.grid_frame, "#0b1220")
        self._layout()

    def _schedule_layout(self):
        if self.relayout_job:
            self.after_cancel(self.relayout_job)
        self.relayout_job = self.after(150, self._layout)

    def presenter(self):
        return next((p for p in self.roster if p.get("screen")), None)

    def _layout(self):
        self.relayout_job = None
        if not self.joined or not self.roster:
            return
        aw, ah = max(self.area.winfo_width(), 320), max(self.area.winfo_height(), 240)
        pres = self.presenter()
        for t in self.tiles.values():
            t.box.grid_forget()
            t.shown = None
        self.stage_shown = None
        for c in range(12):
            self.grid_frame.grid_columnconfigure(c, weight=0)
            self.grid_frame.grid_rowconfigure(c, weight=0)
        n = len(self.roster)
        if pres:
            strip_w = 200
            self.stage.place(x=0, y=0, width=aw - strip_w - 8, height=ah)
            self.grid_frame.place(x=aw - strip_w, y=0, width=strip_w, height=ah)
            tw = strip_w - 12
            th = max(56, min(110, (ah - 10 * n) // max(n, 1)))
            for i, p in enumerate(self.roster):
                t = self.tiles[p["id"]]
                t.box.configure(width=tw, height=th)
                t.box.grid(row=i, column=0, padx=4, pady=4)
                t.size = (tw - 6, max(20, th - 30))
        else:
            self.stage.place_forget()
            self.grid_frame.place(x=0, y=0, width=aw, height=ah)
            cols = math.ceil(math.sqrt(n))
            rows = math.ceil(n / cols)
            tw = max(140, min(aw // cols - 12, int((ah // rows - 12) * 4 / 3)))
            th = int(tw * 0.75)
            for i, p in enumerate(self.roster):
                t = self.tiles[p["id"]]
                t.box.configure(width=tw, height=th)
                t.box.grid(row=i // cols, column=i % cols, padx=6, pady=6)
                t.size = (tw - 6, th - 30)
            for col in range(cols):
                self.grid_frame.grid_columnconfigure(col, weight=1)
            for row in range(rows):
                self.grid_frame.grid_rowconfigure(row, weight=1)
        self.stage_size = (aw - 220 if pres else aw, ah - 4)

    def _fit(self, img, size):
        w, h = img.size
        s = min(size[0] / w, size[1] / h)
        return img.resize((max(1, int(w * s)), max(1, int(h * s))), RESAMPLE)

    def _render(self):
        now = time.monotonic()
        latest, last_voice = self.engine.snapshot_media()
        for p in self.roster:
            t = self.tiles.get(p["id"])
            if not t or not hasattr(t, "size"):
                continue
            me = p["id"] == self.my_id
            label = ("You" if me else p["name"]) + ("   (muted)" if not p.get("mic", True) else "") \
                + ("   presenting" if p.get("screen") else "") + ("   · away" if p.get("away") else "")
            t.name.configure(text=label)
            speaking = now - last_voice.get(p["id"], 0) < 0.7 and p.get("mic", True)
            t.box.configure(highlightbackground="#22c55e" if speaking else "#1e293b")
            frame = latest.get((p["id"], False))
            live = HAS_PIL and p.get("cam") and frame and now - frame[2] < 2.5
            key = ("img", frame[0]) if live else ("avatar", p["name"])
            if t.shown == key:
                continue
            t.shown = key
            if live:
                t.photo = ImageTk.PhotoImage(self._fit(frame[1], t.size))
                t.pic.configure(image=t.photo, text="", bg="#0b1220")
            else:
                t.photo = None
                initials = "".join(w[0] for w in p["name"].split()[:2]).upper() or p["name"][:1].upper()
                t.pic.configure(image="", text=initials, font=("Segoe UI", 30, "bold"), bg=_avatar_colour(p["name"]))
        pres = self.presenter()
        if pres:
            frame = latest.get((pres["id"], True))
            key = ("img", frame[0]) if frame else ("wait",)
            if key != self.stage_shown:
                self.stage_shown = key
                if frame and HAS_PIL:
                    self.stage_photo = ImageTk.PhotoImage(self._fit(frame[1], self.stage_size))
                    self.stage.configure(image=self.stage_photo, text="")
                else:
                    self.stage.configure(image="", text=f"{pres['name']} is starting to share...")

    def _update_stats(self):
        t0, up0, down0 = self.last_stats
        now = time.monotonic()
        if now - t0 < 1.0:
            return
        e = self.engine
        up, down = (e.up_bytes - up0) / (now - t0) / 1024, (e.down_bytes - down0) / (now - t0) / 1024
        self.last_stats = (now, e.up_bytes, e.down_bytes)
        w, h, fps = e.sent_size
        video = f"Video {w}x{h} @{fps}fps" if (e.cam_on or e.screen_on) and w else "Video off (audio only)"
        ping = f"{e.rtt:.0f} ms" if e.rtt is not None else "-"
        self.stats.configure(fg=self.c["muted"], text=f"Upload {up:.1f} KB/s   Download {down:.1f} KB/s   |   "
                                                      f"{video}   |   Delay {ping}   |   {len(self.roster)} in meeting")

    def shutdown(self):
        self.want = False
        self.engine.stop()

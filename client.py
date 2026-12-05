"""
DCN Project: LAN Collaboration Suite - CLIENT
Chat | Video meeting (+ screen sharing) | File sharing, in one dark-themed desktop app.

Run:   python client.py
Optional for video/audio:   pip install pillow numpy opencv-python sounddevice
"""

import csv
import hashlib
import json
import os
import posixpath
import queue
import secrets
import socket
import threading
import time
import tkinter as tk
import webbrowser
from datetime import datetime, timedelta
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from urllib.parse import urlparse

from common import (BUFFER_SIZE, CHAT_PORT, FILE_PORT, WHEN_FORMAT, csv_safe, encode,
                    fetch_fingerprint, human_size, parse_when, read_json, secure_connect,
                    sha256_file, tune_bulk_socket, valid_link)
from meeting import MeetingView

SETTINGS_FILE = Path(__file__).with_name("client_settings.json")
SCHEDULE_FILE = Path(__file__).with_name("my_schedule.json")       # your personal (private) meetings
HEARTBEAT_MS = 5000          # small ping every 5 s: keeps the link alive and measures delay

# ------------------------------- Colour theme -------------------------------
BG, SIDEBAR, PANEL, PANEL2 = "#0f172a", "#0b1220", "#162033", "#1f2b42"
TEXT, MUTED, ACCENT, ACCENT_DK = "#e2e8f0", "#94a3b8", "#6366f1", "#4338ca"
OK, WARN, BAD, PRIVATE = "#22c55e", "#f59e0b", "#ef4444", "#c084fc"
USER_COLORS = ["#38bdf8", "#fbbf24", "#f472b6", "#a3e635", "#a78bfa", "#2dd4bf", "#fb923c", "#f87171"]
COLOURS = {"bg": BG, "muted": MUTED, "warn": WARN}
TITLE = "DCN Collaboration Suite"


def load_settings():
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def fmt_dur(seconds):
    seconds = int(seconds)
    h, m, s = seconds // 3600, seconds % 3600 // 60, seconds % 60
    return f"{h}h {m:02d}m" if h else f"{m}m {s:02d}s" if m else f"{s}s"


TRACKING_NOTICE = (
    "Activity tracking in meetings\n\n"
    "LOGGED: when you join/leave, speaking time, camera and screen-share time, motion/away status "
    "(worked out on YOUR computer from the camera picture - the picture itself is not stored or used for this), "
    "and counts of chat messages and file transfers.\n\n"
    "NOT LOGGED: video, audio, screen content, keystrokes, mouse use or location.\n\n"
    "You can see your own numbers on the Activity page; the organizer can export a report.\n\n"
    "Do you agree to join with activity tracking?")


def fmt_eta(seconds):
    seconds = int(max(0, seconds))
    return f"{seconds // 60}m {seconds % 60:02d}s" if seconds >= 60 else f"{seconds}s"


class App:
    def __init__(self, root):
        self.root = root
        root.title(TITLE)
        root.geometry("1120x720")
        root.minsize(940, 600)
        root.configure(bg=BG)

        self.q = queue.Queue()                 # network threads -> UI thread
        self.sock = None
        self.send_lock = threading.Lock()
        self.session = 0                       # lets us ignore events from old connections
        self.want = self.online = self.connecting = self.had_session = False
        self.attempt = 0
        self.history_loaded = False
        self.host, self.code, self.my_name, self.token = "", "", "", None
        self.cur_path, self.items, self.busy = "/", {}, False
        self.unread, self.unread_chat, self.page = 0, 0, "chat"
        self.rtt = None
        self._initial_settings = load_settings()
        self.consented = bool(self._initial_settings.get("tracking_consent", False))
        self.personal = self._load_personal()
        self.shared, self.fired, self.report_rows = [], set(), []
        self.pins = self._initial_settings.get("pins", {})     # trusted server fingerprints (host -> SHA-256)
        self.pin = None

        self._style()
        self._build()
        self.show_page("chat")
        root.bind("<FocusIn>", self._on_focus)
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        root.after(80, self._poll)
        root.after(HEARTBEAT_MS, self._heartbeat)
        root.after(1000, self._alarm_tick)
        root.after(10000, self._activity_poll)

    # ------------------------------------------------------------- styling
    def _style(self):
        st = ttk.Style()
        st.theme_use("clam")
        self.root.option_add("*TCombobox*Listbox.background", PANEL2)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
        st.configure(".", background=BG, foreground=TEXT, font=("Segoe UI", 10))
        st.configure("TFrame", background=BG)
        st.configure("TLabel", background=BG, foreground=TEXT)
        st.configure("TButton", padding=(14, 7), borderwidth=0, background=PANEL2, foreground=TEXT)
        st.map("TButton", background=[("active", "#2b3a57"), ("disabled", PANEL)], foreground=[("disabled", "#64748b")])
        for name, colour, hover in (("Accent", ACCENT, "#818cf8"), ("Danger", "#dc2626", "#ef4444")):
            st.configure(f"{name}.TButton", background=colour, foreground="white")
            st.map(f"{name}.TButton", background=[("active", hover), ("disabled", PANEL)],
                   foreground=[("disabled", "#64748b")])
        st.configure("Ghost.TButton", background=PANEL2, foreground=TEXT)
        st.map("Ghost.TButton", background=[("active", "#2b3a57"), ("disabled", PANEL)],
               foreground=[("disabled", "#64748b")])
        st.configure("TEntry", fieldbackground=PANEL2, foreground=TEXT, insertcolor=TEXT, borderwidth=0, padding=6)
        st.map("TEntry", fieldbackground=[("disabled", PANEL)], foreground=[("disabled", "#64748b")])
        st.configure("TCombobox", fieldbackground=PANEL2, background=PANEL2, foreground=TEXT,
                     arrowcolor=TEXT, borderwidth=0, padding=4)
        st.map("TCombobox", fieldbackground=[("readonly", PANEL2)], foreground=[("readonly", TEXT)])
        st.configure("Treeview", rowheight=30, background=PANEL, fieldbackground=PANEL, foreground=TEXT, borderwidth=0)
        st.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"), background=PANEL2, foreground=MUTED, borderwidth=0)
        st.map("Treeview", background=[("selected", ACCENT_DK)], foreground=[("selected", "white")])
        st.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=PANEL2, thickness=12, borderwidth=0)
        st.configure("Vertical.TScrollbar", background=PANEL2, troughcolor=PANEL, borderwidth=0, arrowcolor=MUTED)

    # --------------------------------------------------------------- layout
    def _build(self):
        s = self._initial_settings
        side = tk.Frame(self.root, bg=SIDEBAR, width=250)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Label(side, text="DCN Suite", bg=SIDEBAR, fg="white", font=("Segoe UI", 20, "bold")).pack(anchor="w", padx=20, pady=(22, 0))
        tk.Label(side, text="Chat · Meetings · Files", bg=SIDEBAR, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", padx=20, pady=(0, 18))

        card = tk.Frame(side, bg=SIDEBAR)
        card.pack(fill="x", padx=18)
        self.name_var = tk.StringVar(value=s.get("name", "Student"))
        self.host_var = tk.StringVar(value=s.get("host", "127.0.0.1"))
        self.code_var = tk.StringVar()
        self.entries = []
        for label, var, show in (("Your name", self.name_var, ""), ("Server IP address", self.host_var, ""),
                                 ("Access code (if any)", self.code_var, "•")):
            tk.Label(card, text=label, bg=SIDEBAR, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(8, 2))
            e = ttk.Entry(card, textvariable=var, show=show)
            e.pack(fill="x")
            e.bind("<Return>", lambda _e: self.toggle_connection() if not self.want else None)
            self.entries.append(e)
        self.conn_btn = ttk.Button(card, text="Connect", style="Accent.TButton", command=self.toggle_connection)
        self.conn_btn.pack(fill="x", pady=(16, 6))
        self.status_lbl = tk.Label(card, text="● Offline", bg=SIDEBAR, fg="#64748b", font=("Segoe UI", 10, "bold"), anchor="w")
        self.status_lbl.pack(fill="x")
        self.net_lbl = tk.Label(card, text="Network: -", bg=SIDEBAR, fg=MUTED, font=("Segoe UI", 9), anchor="w", wraplength=210, justify="left")
        self.net_lbl.pack(fill="x", pady=(2, 0))
        self.sec_lbl = tk.Label(card, text="Encryption: not connected", bg=SIDEBAR, fg="#64748b", font=("Segoe UI", 9),
                                anchor="w", wraplength=210, justify="left")
        self.sec_lbl.pack(fill="x", pady=(2, 0))

        tk.Frame(side, bg=PANEL2, height=1).pack(fill="x", padx=18, pady=18)
        self.nav = {}
        for key, label in (("chat", "Chat"), ("meeting", "Meeting"), ("schedule", "Schedule"),
                           ("activity", "Activity"), ("files", "Files")):
            b = tk.Button(side, text=label, anchor="w", bd=0, relief="flat", padx=22, pady=11, cursor="hand2",
                          font=("Segoe UI", 11, "bold"), bg=SIDEBAR, fg=MUTED, activebackground=PANEL,
                          activeforeground="white", command=lambda k=key: self.show_page(k))
            b.pack(fill="x")
            self.nav[key] = b
        tk.Label(side, text="Tip: pick 'Data saver' in the\nMeeting tab on slow networks.", bg=SIDEBAR, fg="#64748b",
                 font=("Segoe UI", 8), justify="left").pack(side="bottom", anchor="w", padx=20, pady=16)

        self.content = tk.Frame(self.root, bg=BG)
        self.content.pack(side="left", fill="both", expand=True, padx=18, pady=16)
        self.pages = {}
        for key in ("chat", "meeting", "schedule", "activity", "files"):
            self.pages[key] = tk.Frame(self.content, bg=BG)
        self._build_chat(self.pages["chat"])
        self.meeting = MeetingView(self.pages["meeting"], self._meeting_params, COLOURS, self._tracking_consent)
        self.meeting.pack(fill="both", expand=True)
        self._build_schedule(self.pages["schedule"])
        self._build_activity(self.pages["activity"])
        self._build_files(self.pages["files"])

    def _heading(self, parent, title, sub):
        row = tk.Frame(parent, bg=BG)
        row.pack(fill="x", pady=(0, 10))
        tk.Label(row, text=title, bg=BG, fg="white", font=("Segoe UI", 17, "bold")).pack(side="left")
        lbl = tk.Label(row, text=sub, bg=BG, fg=MUTED, font=("Segoe UI", 10))
        lbl.pack(side="left", padx=12, pady=(6, 0))
        return lbl

    def show_page(self, key):
        self.page = key
        for k, frame in self.pages.items():
            frame.pack_forget()
        self.pages[key].pack(fill="both", expand=True)
        for k, b in self.nav.items():
            b.configure(bg=PANEL if k == key else SIDEBAR, fg="white" if k == key else MUTED)
        if key == "chat":
            self.unread_chat = 0
            self.nav["chat"].configure(text="Chat")
        elif key == "activity":
            self._request_activity()
        elif key == "schedule":
            self._refresh_schedule()

    def _build_chat(self, page):
        self.online_lbl = self._heading(page, "Team chat", "Not connected")
        body = tk.Frame(page, bg=BG)
        body.pack(fill="both", expand=True)
        side = tk.Frame(body, bg=PANEL, width=170)
        side.pack(side="right", fill="y", padx=(12, 0))
        side.pack_propagate(False)
        tk.Label(side, text="ONLINE", bg=PANEL, fg=MUTED, font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=12, pady=(12, 4))
        self.users_list = tk.Listbox(side, relief="flat", bg=PANEL, fg=TEXT, highlightthickness=0, bd=0,
                                     selectbackground=ACCENT_DK, selectforeground="white",
                                     font=("Segoe UI", 10), activestyle="none")
        self.users_list.pack(fill="both", expand=True, padx=8)
        self.users_list.bind("<Double-Button-1>", self._start_private)
        tk.Label(side, text="Double-click a name\nfor a private message", bg=PANEL, fg="#64748b",
                 font=("Segoe UI", 8), justify="left").pack(anchor="w", padx=12, pady=10)

        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="both", expand=True)
        box = tk.Frame(left, bg=PANEL)
        box.pack(fill="both", expand=True)
        self.chat = tk.Text(box, wrap="word", state="disabled", relief="flat", bg=PANEL, fg=TEXT, bd=0,
                            font=("Segoe UI", 10), padx=14, pady=10, highlightthickness=0, cursor="arrow")
        sb = ttk.Scrollbar(box, command=self.chat.yview)
        self.chat.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.chat.pack(side="left", fill="both", expand=True)
        c = self.chat
        c.tag_configure("other_head", foreground=MUTED, font=("Segoe UI", 8), lmargin1=6, spacing1=10)
        c.tag_configure("own_head", foreground=MUTED, font=("Segoe UI", 8), justify="right", rmargin=6, spacing1=10)
        for i, colour in enumerate(USER_COLORS):
            c.tag_configure(f"u{i}", foreground=colour, font=("Segoe UI", 9, "bold"))
        c.tag_configure("other_body", background=PANEL2, lmargin1=10, lmargin2=10, rmargin=160, spacing1=2)
        c.tag_configure("own_body", background=ACCENT_DK, foreground="white", justify="right",
                        lmargin1=160, lmargin2=160, rmargin=10, spacing1=2)
        c.tag_configure("private_body", background="#3b2a5c", foreground="#e9d5ff", font=("Segoe UI", 10, "italic"),
                        lmargin1=10, lmargin2=10, rmargin=120, spacing1=2)
        c.tag_configure("system", foreground="#64748b", justify="center", font=("Segoe UI", 9, "italic"), spacing1=8)
        c.tag_configure("error", foreground=BAD, justify="center", font=("Segoe UI", 9, "bold"), spacing1=8)
        c.tag_configure("dim", foreground="#64748b")

        row = tk.Frame(left, bg=BG)
        row.pack(fill="x", pady=(12, 0))
        self.msg_var = tk.StringVar()
        self.msg_entry = ttk.Entry(row, textvariable=self.msg_var, font=("Segoe UI", 11))
        self.msg_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 10))
        self.msg_entry.bind("<Return>", lambda _e: self.send_chat())
        self.send_btn = ttk.Button(row, text="Send", style="Accent.TButton", command=self.send_chat, state="disabled")
        self.send_btn.pack(side="left")
        self._chat_line("system", "Welcome! Enter the server IP on the left and press Connect.  Type /help for commands.")

    def _build_files(self, page):
        self._heading(page, "Shared files", "Downloads are checked for corruption automatically")
        top = tk.Frame(page, bg=BG)
        top.pack(fill="x", pady=(0, 8))
        self.path_lbl = tk.Label(top, text="/", bg=BG, fg=ACCENT, font=("Segoe UI", 11, "bold"))
        self.path_lbl.pack(side="left")
        self.upload_btn = ttk.Button(top, text="Upload", style="Accent.TButton", command=self.upload, state="disabled")
        self.upload_btn.pack(side="right")
        self.download_btn = ttk.Button(top, text="Download", command=self.download, state="disabled")
        self.download_btn.pack(side="right", padx=6)
        self.refresh_btn = ttk.Button(top, text="Refresh", command=lambda: self.refresh_files(), state="disabled")
        self.refresh_btn.pack(side="right", padx=(0, 6))
        self.up_btn = ttk.Button(top, text="Up", command=self.go_up, state="disabled")
        self.up_btn.pack(side="right", padx=(0, 6))

        box = tk.Frame(page, bg=PANEL)
        box.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(box, columns=("type", "size", "modified"), selectmode="browse")
        self.tree.heading("#0", text="Name", anchor="w")
        self.tree.heading("type", text="Type", anchor="w")
        self.tree.heading("size", text="Size", anchor="e")
        self.tree.heading("modified", text="Modified", anchor="w")
        self.tree.column("#0", width=380)
        self.tree.column("type", width=90, stretch=False)
        self.tree.column("size", width=100, anchor="e", stretch=False)
        self.tree.column("modified", width=150, stretch=False)
        sb = ttk.Scrollbar(box, command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<Double-Button-1>", self._on_tree_double)

        foot = tk.Frame(page, bg=BG)
        foot.pack(fill="x", pady=(12, 0))
        self.progress = ttk.Progressbar(foot, maximum=1.0)
        self.progress.pack(fill="x")
        self.transfer_lbl = tk.Label(foot, text="Connect to a server to browse shared files.", bg=BG, fg=MUTED,
                                     font=("Segoe UI", 9), anchor="w")
        self.transfer_lbl.pack(fill="x", pady=(6, 0))

    # ------------------------------------------------------------ chat view
    def _chat_line(self, kind, text, who=None, stamp=None):
        stamp = (stamp or datetime.now().strftime("%H:%M"))[:5]
        c = self.chat
        c.configure(state="normal")
        if kind in ("chat", "history"):
            own = who == self.my_name
            colour = f"u{sum(map(ord, who)) % len(USER_COLORS)}"
            if own:
                c.insert("end", f"You  {stamp}\n", "own_head")
            else:
                c.insert("end", f"{who}", ("other_head", colour))
                c.insert("end", f"  {stamp}\n", "other_head")
            c.insert("end", f" {text} ", ("own_body" if own else "other_body", "dim") if kind == "history" else
                     ("own_body" if own else "other_body",))
            c.insert("end", "\n")
        elif kind == "private":
            c.insert("end", f"private · {who}  {stamp}\n", "other_head")
            c.insert("end", f" {text} ", "private_body")
            c.insert("end", "\n")
        else:
            c.insert("end", f"{text}\n", kind)
        c.see("end")
        c.configure(state="disabled")

    def _set_status(self, text, colour):
        self.status_lbl.configure(text=f"● {text}", fg=colour)

    def _on_focus(self, _event=None):
        if self.unread:
            self.unread = 0
            self.root.title(TITLE)

    def _notify(self):
        if self.page != "chat":
            self.unread_chat += 1
            self.nav["chat"].configure(text=f"Chat   ({self.unread_chat})")
        if self.root.focus_displayof() is None:
            self.unread += 1
            self.root.title(f"({self.unread}) New messages - {TITLE}")
            self.root.bell()

    def _start_private(self, _event):
        sel = self.users_list.curselection()
        if sel and self.users_list.get(sel[0]) != self.my_name:
            self.msg_var.set(f"/w {self.users_list.get(sel[0])} ")
            self.msg_entry.focus_set()
            self.msg_entry.icursor("end")

    # ------------------------------------------------------- connection mgmt
    def toggle_connection(self):
        self.disconnect() if self.want else self.connect()

    def _meeting_params(self):
        return (self.host, self.my_name, self.code, self.pin, self.token) if self.online else None

    def connect(self):
        name, host = self.name_var.get().strip()[:20], self.host_var.get().strip()
        if not name or not host:
            messagebox.showwarning("Missing information", "Please enter your name and the server IP address.")
            return
        self.my_name, self.host, self.code = name, host, self.code_var.get()
        self._save_settings()
        self.want, self.had_session, self.attempt, self.history_loaded = True, False, 0, False
        self._lock_inputs(True)
        self.session += 1
        self._set_status("Securing connection...", WARN)
        threading.Thread(target=self._probe_worker, args=(self.session, host), daemon=True).start()

    def _save_settings(self):
        try:
            SETTINGS_FILE.write_text(json.dumps({"name": self.my_name or self.name_var.get().strip()[:20],
                                                 "host": self.host or self.host_var.get().strip(),
                                                 "pins": self.pins, "tracking_consent": self.consented}),
                                     encoding="utf-8")
        except OSError:
            pass

    def _probe_worker(self, sid, host):
        """Step 1: TLS handshake only, to read the server's certificate fingerprint."""
        try:
            self.q.put(("probe", sid, fetch_fingerprint(host, CHAT_PORT)))
        except (OSError, ValueError) as exc:
            self.q.put(("probe_fail", sid, str(exc)))

    def _verify_server(self, fingerprint):
        """Trust-on-first-use: ask once, remember, and warn loudly if the certificate ever changes."""
        known = self.pins.get(self.host)
        if known == fingerprint:
            return True
        if known:
            ok = messagebox.askyesno(
                "SECURITY WARNING", f"The identity of {self.host} has CHANGED.\n\nThis can mean the server was "
                f"reinstalled - or that someone is intercepting your connection.\n\nNew fingerprint:\n{fingerprint}\n\n"
                "Only continue if the server administrator confirms this change.\n\nTrust the new identity?",
                icon="warning", default="no")
        else:
            ok = messagebox.askyesno(
                "Verify server identity", f"First connection to {self.host}.\n\nCompare this fingerprint with the one "
                f"shown on the server console:\n\n{fingerprint}\n\nDo they match?")
        if ok:
            self.pins[self.host] = fingerprint
            self._save_settings()
        return ok

    def _start_session(self):
        self.session += 1
        self.connecting = True
        self._set_status("Connecting...", WARN)
        threading.Thread(target=self._net_worker, args=(self.session, self.host, self.my_name, self.code, self.pin),
                         daemon=True).start()

    def _net_worker(self, sid, host, name, code, pin):
        sock, reason = None, "Connection closed."
        try:
            sock = secure_connect(host, CHAT_PORT, pin, 8)          # TLS + certificate pinning
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            reader = sock.makefile("rb")
            sock.sendall(encode({"type": "join", "username": name, "code": code}))
            first = read_json(reader)
            if first is None:
                raise ConnectionError("Server closed the connection.")
            if first.get("type") in ("auth_failed", "error"):
                self.q.put(("fatal", sid, first.get("message", "Connection refused.")))
                return
            sock.settimeout(60)
            self.q.put(("online", sid, sock, first))
            while True:
                data = read_json(reader)
                if data is None:
                    break
                self.q.put(("msg", sid, data))
        except (OSError, ValueError) as exc:
            reason = str(exc)
        finally:
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
            self.q.put(("lost", sid, reason))

    def disconnect(self, reason="Disconnected."):
        was_online = self.online
        if was_online:
            self._send({"type": "quit"})
        self.want = self.online = self.connecting = False
        self.token = None
        self.session += 1
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except (OSError, ValueError):
                pass
            self.sock = None
        self.pin = None
        self.sec_lbl.configure(text="Encryption: not connected", fg="#64748b")
        self.meeting.shutdown()
        self.meeting._reset("Connect to the server first.")
        self._lock_inputs(False)
        self._set_online_ui(False)
        self._set_status("Offline", "#64748b")
        self.net_lbl.configure(text="Network: -", fg=MUTED)
        self.users_list.delete(0, "end")
        self.online_lbl.configure(text="Not connected")
        if was_online:
            self._chat_line("system", reason)

    def _lock_inputs(self, locked):
        for e in self.entries:
            e.configure(state="disabled" if locked else "normal")
        self.conn_btn.configure(text="Disconnect" if locked else "Connect",
                                style="Danger.TButton" if locked else "Accent.TButton")

    def _set_online_ui(self, online):
        self.send_btn.configure(state="normal" if online else "disabled")
        state = "disabled" if (self.busy or not online) else "normal"
        for b in (self.refresh_btn, self.up_btn, self.upload_btn, self.download_btn):
            b.configure(state=state)
        if not online:
            self.tree.delete(*self.tree.get_children())
            self.path_lbl.configure(text="/")
            self.transfer_lbl.configure(text="Connect to a server to browse shared files.", fg=MUTED)

    def _send(self, data):
        if not self.online or not self.sock:
            return False
        try:
            with self.send_lock:
                self.sock.sendall(encode(data))
            return True
        except (OSError, ValueError):
            try:
                self.sock.shutdown(socket.SHUT_RDWR)       # wakes the worker -> auto-reconnect
            except (OSError, ValueError):
                pass
            return False

    def _heartbeat(self):
        if self.online:
            self._send({"type": "ping", "t": time.monotonic()})
        self.root.after(HEARTBEAT_MS, self._heartbeat)

    def _show_rtt(self, t):
        if not isinstance(t, (int, float)):
            return
        self.rtt = (time.monotonic() - t) * 1000
        if self.rtt < 100:
            text, colour = f"Network: Good  ({self.rtt:.0f} ms)", OK
        elif self.rtt < 300:
            text, colour = f"Network: Fair  ({self.rtt:.0f} ms)", WARN
        else:
            text, colour = f"Network: Slow  ({self.rtt:.0f} ms)\nUse 'Data saver' for meetings.", BAD
        self.net_lbl.configure(text=text, fg=colour)

    def _retry(self):
        if self.want and not self.online and not self.connecting:
            self._start_session()

    # --------------------------------------------------------- event pump
    def _poll(self):
        try:
            while True:
                self._handle(self.q.get_nowait())
        except queue.Empty:
            pass
        self.root.after(80, self._poll)

    def _handle(self, ev):
        kind = ev[0]
        if kind == "ls":
            return self._show_listing(ev[1], ev[2])
        if kind == "progress":
            self.progress["value"] = ev[1]
            self.transfer_lbl.configure(text=ev[2], fg=MUTED)
            return
        if kind == "transfer_done":
            self._set_busy(False)
            self.progress["value"] = 1.0
            self.transfer_lbl.configure(text=ev[1], fg=OK)
            if ev[2]:
                self.refresh_files()
            return
        if kind == "file_error":
            self._set_busy(False)
            self.progress["value"] = 0
            self.transfer_lbl.configure(text=ev[1], fg=BAD)
            return
        sid = ev[1]
        if sid != self.session or not self.want:
            return
        if kind == "probe":
            if self._verify_server(ev[2]):
                self.pin = ev[2]
                self.sec_lbl.configure(text=f"Encrypted (TLS) · server ID {ev[2][:11]}…", fg=OK)
                self._start_session()
            else:
                self.disconnect()
            return
        if kind == "probe_fail":
            self.disconnect()
            messagebox.showerror("Connection failed",
                                 f"Could not make a secure connection to {self.host}.\n\nCheck that the server is running "
                                 f"(and is the encrypted version), the IP address is correct and both computers are on the "
                                 f"same network.\n\nDetails: {ev[2]}")
            return
        if kind == "online":
            self.sock, first = ev[2], ev[3]
            self.online, self.connecting, self.had_session, self.attempt = True, False, True, 0
            self.my_name = first.get("username", self.my_name)
            self.token = first.get("token")
            self._set_status(f"Online as {self.my_name} · encrypted", OK)
            self._set_online_ui(True)
            self._update_users(first.get("users", []))
            self._chat_line("system", f"Connected to {self.host} as {self.my_name}.")
            self.msg_entry.focus_set()
            self.cur_path = "/"
            self.refresh_files()
            self._send({"type": "ping", "t": time.monotonic()})
        elif kind == "msg":
            self._on_message(ev[2])
        elif kind == "fatal":
            self.disconnect()
            messagebox.showerror("Connection refused", ev[2])
        elif kind == "lost":
            was_online, self.online, self.connecting = self.online, False, False
            self.sock = None
            self.token = None
            self._set_online_ui(False)
            if "certificate changed" in str(ev[2]):
                self.disconnect()
                messagebox.showerror("SECURITY WARNING", "The server's certificate changed during your session.\n"
                                     "The connection was stopped to protect you. Reconnect and verify the new fingerprint.")
                return
            if not self.had_session:
                self.disconnect()
                messagebox.showerror("Connection failed",
                                     f"Could not connect to {self.host}.\n\nCheck that the server is running, the IP "
                                     f"address is correct and both computers are on the same network.\n\nDetails: {ev[2]}")
                return
            self.attempt += 1
            delay = min(2 * self.attempt, 15)
            if was_online:
                self._chat_line("error", "Connection lost. Trying to reconnect...")
            self._set_status(f"Reconnecting in {delay}s...", WARN)
            self.root.after(delay * 1000, self._retry)

    def _on_message(self, d):
        kind = d.get("type")
        if kind == "chat":
            self._chat_line("chat", d.get("message", ""), d.get("username", "?"), d.get("time"))
            if d.get("username") != self.my_name:
                self._notify()
        elif kind == "private":
            mine = d.get("from") == self.my_name
            other = d.get("to") if mine else d.get("from")
            self._chat_line("private", d.get("message", ""), f"you → {other}" if mine else f"{other} → you", d.get("time"))
            if not mine:
                self._notify()
        elif kind == "system":
            self._chat_line("system", d.get("message", ""), stamp=d.get("time"))
        elif kind == "users":
            self._update_users(d.get("users", []))
        elif kind == "pong":
            self._show_rtt(d.get("t"))
        elif kind == "schedule":
            self.shared = d.get("items", [])
            self._refresh_schedule()
        elif kind == "activity":
            self._show_my_activity(d.get("me", {}))
        elif kind == "activity_all":
            self._show_report(d.get("rows", []))
        elif kind == "activity_denied":
            self.activity_status.configure(text=d.get("message", "Not allowed."), fg=BAD)
        elif kind == "history":
            if not self.history_loaded:
                self.history_loaded = True
                self._chat_line("system", "— recent messages —")
                for item in d.get("items", []):
                    self._chat_line("history", item.get("message", ""), item.get("username", "?"), item.get("time"))
                self._chat_line("system", "— live —")
        elif kind == "error":
            self._chat_line("error", d.get("message", "Unknown error"))

    def _update_users(self, users):
        self.users_list.delete(0, "end")
        for u in users:
            self.users_list.insert("end", u)
        self.online_lbl.configure(text=f"{len(users)} online")

    def send_chat(self):
        text = self.msg_var.get().strip()
        if not text:
            return
        if text.lower() == "/help":
            self._chat_line("system", "/w <name> <message>  private message   ·   /help  this list")
        elif text.lower().startswith("/w "):
            parts = text.split(" ", 2)
            if len(parts) < 3 or not parts[2].strip():
                self._chat_line("error", "Usage: /w <name> <message>")
                return
            if not self._send({"type": "private", "to": parts[1], "message": parts[2]}):
                self._chat_line("error", "Not connected - message not sent.")
                return
        elif not self._send({"type": "chat", "message": text}):
            self._chat_line("error", "Not connected - message not sent.")
            return
        self.msg_var.set("")

    # ----------------------------------------------------- consent & activity
    def _tracking_consent(self):
        if self.consented:
            return True
        if messagebox.askyesno("Activity tracking in meetings", TRACKING_NOTICE):
            self.consented = True
            self._save_settings()
        return self.consented

    def _build_activity(self, page):
        self.activity_status = self._heading(page, "My activity", "Today · only you can see this page")
        grid = tk.Frame(page, bg=BG)
        grid.pack(fill="x")
        self.stat_vals = {}
        cards = (("meeting_s", "In meetings"), ("speaking_s", "Speaking"), ("camera_s", "Camera on"),
                 ("screen_s", "Screen shared"), ("moving_s", "Motion detected"), ("away_s", "Away from camera"),
                 ("messages", "Chat messages"), ("files", "Files up / down"))
        for i, (key, label) in enumerate(cards):
            card = tk.Frame(grid, bg=PANEL, padx=14, pady=12)
            card.grid(row=i // 4, column=i % 4, padx=5, pady=5, sticky="nsew")
            grid.grid_columnconfigure(i % 4, weight=1)
            value = tk.Label(card, text="-", bg=PANEL, fg="white", font=("Segoe UI", 18, "bold"))
            value.pack(anchor="w")
            tk.Label(card, text=label, bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w")
            self.stat_vals[key] = value
        tk.Label(page, bg=BG, fg="#64748b", font=("Segoe UI", 8), justify="left", wraplength=760, anchor="w",
                 text="Logged: attendance, speaking time, camera/screen time, motion and away status (computed on your "
                      "own computer), chat and file counts.  Not logged: video, audio, screen content, keystrokes, "
                      "mouse use or location.").pack(fill="x", pady=(6, 10))

        row = tk.Frame(page, bg=BG)
        row.pack(fill="x", pady=(4, 6))
        tk.Label(row, text="Organizer report", bg=BG, fg="white", font=("Segoe UI", 12, "bold")).pack(side="left")
        ttk.Button(row, text="Export CSV", command=self._export_report).pack(side="right")
        ttk.Button(row, text="Load team report", style="Accent.TButton", command=self._load_report).pack(side="right", padx=6)
        box = tk.Frame(page, bg=PANEL)
        box.pack(fill="both", expand=True)
        cols = ("meeting", "speaking", "camera", "moving", "away", "msgs", "files", "seen")
        self.report_tree = ttk.Treeview(box, columns=cols, selectmode="browse")
        self.report_tree.heading("#0", text="Name", anchor="w")
        self.report_tree.column("#0", width=150)
        for col, label in zip(cols, ("Meetings", "Speaking", "Camera", "Motion", "Away", "Msgs", "Files ↑/↓", "Last seen")):
            self.report_tree.heading(col, text=label, anchor="w")
            self.report_tree.column(col, width=84, stretch=True)
        self.report_tree.pack(fill="both", expand=True)

    def _request_activity(self):
        if self.online:
            self._send({"type": "activity_me"})

    def _activity_poll(self):
        if self.page == "activity":
            self._request_activity()
        self.root.after(10000, self._activity_poll)

    def _show_my_activity(self, me):
        for key in ("meeting_s", "speaking_s", "camera_s", "screen_s", "moving_s", "away_s"):
            self.stat_vals[key].configure(text=fmt_dur(me.get(key, 0)))
        self.stat_vals["messages"].configure(text=str(int(me.get("messages", 0))))
        self.stat_vals["files"].configure(text=f"{int(me.get('uploads', 0))} / {int(me.get('downloads', 0))}")

    def _load_report(self):
        if not self.online:
            messagebox.showinfo("Organizer report", "Connect to the server first.")
            return
        code = simpledialog.askstring("Organizer report", "Enter the organizer code:", show="*", parent=self.root)
        if code:
            self._send({"type": "activity_all", "code": code})

    def _show_report(self, rows):
        self.report_rows = rows
        self.report_tree.delete(*self.report_tree.get_children())
        for r in rows:
            self.report_tree.insert("", "end", text=r["name"], values=(
                fmt_dur(r["meeting_s"]), fmt_dur(r["speaking_s"]), fmt_dur(r["camera_s"]), fmt_dur(r["moving_s"]),
                fmt_dur(r["away_s"]), int(r["messages"]), f"{int(r['uploads'])} / {int(r['downloads'])}", r["last_seen"]))
        self.activity_status.configure(text=f"Team report loaded: {len(rows)} people today", fg=OK)

    def _export_report(self):
        if not self.report_rows:
            messagebox.showinfo("Export", "Load the team report first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="team_activity.csv")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                out = csv.writer(f)
                out.writerow(["Date", "Name", "In meetings (min)", "Speaking (min)", "Camera on (min)", "Screen shared (min)",
                              "Motion detected (min)", "Away (min)", "Chat messages", "Files uploaded", "Files downloaded"])
                for r in self.report_rows:
                    out.writerow([r["date"], csv_safe(r["name"])] + [round(r[k] / 60, 1) for k in (
                        "meeting_s", "speaking_s", "camera_s", "screen_s", "moving_s", "away_s")]
                        + [int(r["messages"]), int(r["uploads"]), int(r["downloads"])])
            self.activity_status.configure(text=f"Saved {path}", fg=OK)
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))

    # --------------------------------------------------- schedule & alarms
    @staticmethod
    def _load_personal():
        try:
            data = json.loads(SCHEDULE_FILE.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _save_personal(self):
        try:
            SCHEDULE_FILE.write_text(json.dumps(self.personal), encoding="utf-8")
        except OSError:
            pass

    def _all_meetings(self):
        return self.personal + self.shared

    def _build_schedule(self, page):
        self._heading(page, "Meeting schedule", "Alarms ring on this computer · web links open in your browser")
        box = tk.Frame(page, bg=PANEL)
        box.pack(fill="both", expand=True)
        self.sched_tree = ttk.Treeview(box, columns=("title", "where", "alarm", "who"), selectmode="browse")
        for col, label, width in (("#0", "When", 150), ("title", "Meeting", 220), ("where", "Where", 170),
                                  ("alarm", "Alarm", 110), ("who", "Visible to", 110)):
            self.sched_tree.heading(col, text=label, anchor="w")
            self.sched_tree.column(col, width=width, stretch=(col == "title"))
        sb = ttk.Scrollbar(box, command=self.sched_tree.yview)
        self.sched_tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.sched_tree.pack(side="left", fill="both", expand=True)

        form = tk.Frame(page, bg=PANEL, padx=14, pady=12)
        form.pack(fill="x", pady=(12, 0))
        self.m_title, self.m_link = tk.StringVar(), tk.StringVar()
        self.m_date = tk.StringVar(value=datetime.now().strftime("%Y-%m-%d"))
        self.m_time = tk.StringVar(value=(datetime.now() + timedelta(hours=1)).strftime("%H:00"))
        self.m_remind = tk.StringVar(value="10 min before")
        self.m_share = tk.BooleanVar(value=False)
        def field(r, c, label, var, width, span=1):
            tk.Label(form, text=label, bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).grid(row=r, column=c, sticky="w", padx=4)
            e = ttk.Entry(form, textvariable=var, width=width)
            e.grid(row=r + 1, column=c, columnspan=span, sticky="ew", padx=4, pady=(0, 8))
        field(0, 0, "Title", self.m_title, 28, 2)
        field(0, 2, "Date (YYYY-MM-DD)", self.m_date, 14)
        field(0, 3, "Time (24h HH:MM)", self.m_time, 10)
        field(2, 0, "Web link (Zoom, Meet, Teams, any website) - optional", self.m_link, 40, 2)
        tk.Label(form, text="Reminder", bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).grid(row=2, column=2, sticky="w", padx=4)
        ttk.Combobox(form, textvariable=self.m_remind, state="readonly", width=14,
                     values=("At start only", "5 min before", "10 min before", "15 min before", "30 min before")
                     ).grid(row=3, column=2, sticky="w", padx=4)
        tk.Checkbutton(form, text="Share with everyone", variable=self.m_share, bg=PANEL, fg=TEXT, selectcolor=PANEL2,
                       activebackground=PANEL, activeforeground=TEXT, highlightthickness=0,
                       font=("Segoe UI", 9)).grid(row=3, column=3, sticky="w", padx=4)
        btns = tk.Frame(form, bg=PANEL)
        btns.grid(row=4, column=0, columnspan=4, sticky="e", pady=(10, 0))
        ttk.Button(btns, text="Open link", command=self._open_selected_link).pack(side="left", padx=4)
        ttk.Button(btns, text="Delete selected", command=self._delete_meeting).pack(side="left", padx=4)
        ttk.Button(btns, text="Add meeting", style="Accent.TButton", command=self._add_meeting).pack(side="left", padx=4)
        form.grid_columnconfigure(0, weight=1)

    @staticmethod
    def _where(m):
        return urlparse(m["link"]).netloc if m.get("link") else "In this app"

    def _refresh_schedule(self):
        self.sched_tree.delete(*self.sched_tree.get_children())
        cutoff = datetime.now() - timedelta(hours=1)
        for m in sorted(self._all_meetings(), key=lambda m: m.get("when", "")):
            try:
                when = parse_when(m["when"])
            except (KeyError, ValueError):
                continue
            if when < cutoff:
                continue
            remind = int(m.get("remind", 0))
            self.sched_tree.insert("", "end", iid=m["id"], text=when.strftime("%a %d %b  %H:%M"), values=(
                m["title"], self._where(m), f"{remind} min before" if remind else "At start",
                f"Everyone ({m.get('owner', '?')})" if m.get("shared") else "Only me"))

    def _add_meeting(self):
        title, link = self.m_title.get().strip()[:80], self.m_link.get().strip()
        try:
            when = datetime.strptime(f"{self.m_date.get().strip()} {self.m_time.get().strip()}", WHEN_FORMAT)
        except ValueError:
            messagebox.showwarning("Check date and time", "Use the date as YYYY-MM-DD and the time as HH:MM (24-hour).")
            return
        if not title:
            messagebox.showwarning("Meeting title", "Please give the meeting a title.")
            return
        if when < datetime.now() - timedelta(minutes=1):
            messagebox.showwarning("Check date and time", "That time is already in the past.")
            return
        if not valid_link(link):
            messagebox.showwarning("Web link", "The link must start with http:// or https://")
            return
        remind = {"At start only": 0, "5 min before": 5, "10 min before": 10, "15 min before": 15,
                  "30 min before": 30}.get(self.m_remind.get(), 10)
        meeting = {"title": title, "when": when.strftime(WHEN_FORMAT), "link": link, "remind": remind}
        if self.m_share.get():
            if not self._send({"type": "schedule_add", "meeting": meeting}):
                messagebox.showinfo("Share meeting", "Connect to the server to share a meeting with everyone.")
                return
        else:
            self.personal.append({**meeting, "id": secrets.token_hex(4), "owner": self.my_name, "shared": False})
            self._save_personal()
            self._refresh_schedule()
        self.m_title.set("")
        self.m_link.set("")

    def _selected_meeting(self):
        sel = self.sched_tree.selection()
        return next((m for m in self._all_meetings() if sel and m["id"] == sel[0]), None)

    def _delete_meeting(self):
        m = self._selected_meeting()
        if not m:
            return
        if m.get("shared"):
            self._send({"type": "schedule_delete", "id": m["id"]})       # server enforces: owner only
        else:
            self.personal = [x for x in self.personal if x["id"] != m["id"]]
            self._save_personal()
            self._refresh_schedule()

    def _open_link(self, link):
        if link and valid_link(link):                                   # only http/https, never file: etc.
            webbrowser.open(link)
            return True
        return False

    def _open_selected_link(self):
        m = self._selected_meeting()
        if not m or not self._open_link(m.get("link", "")):
            messagebox.showinfo("Open link", "Select a meeting that has a web link.")

    def _alarm_tick(self):
        now = datetime.now()
        for m in self._all_meetings():
            try:
                when, remind, mid = parse_when(m["when"]), int(m.get("remind", 0)), m["id"]
            except (KeyError, ValueError, TypeError):
                continue
            if when <= now < when + timedelta(minutes=5) and (mid, "s") not in self.fired:
                self.fired.update({(mid, "s"), (mid, "r")})
                self._show_alarm(m, "Meeting starting now", start=True)
            elif remind and when - timedelta(minutes=remind) <= now < when and (mid, "r") not in self.fired:
                self.fired.add((mid, "r"))
                self._show_alarm(m, f"Starts in {max(1, round((when - now).total_seconds() / 60))} min")
        self.root.after(1000, self._alarm_tick)

    def _show_alarm(self, m, headline, start=False):
        win = tk.Toplevel(self.root)
        win.title("Meeting alarm")
        win.configure(bg=PANEL)
        win.attributes("-topmost", True)
        win.geometry("440x230")
        tk.Label(win, text=headline, bg=PANEL, fg=ACCENT, font=("Segoe UI", 11, "bold")).pack(pady=(18, 2))
        tk.Label(win, text=m["title"], bg=PANEL, fg="white", font=("Segoe UI", 16, "bold"), wraplength=400).pack()
        tk.Label(win, text=f"{m['when']}   ·   {self._where(m)}", bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).pack(pady=(2, 14))
        row = tk.Frame(win, bg=PANEL)
        row.pack()
        def join():
            win.destroy()
            if not self._open_link(m.get("link", "")):
                self.show_page("meeting")
                if self.online and not self.meeting.want:
                    self.meeting.toggle_join()
        def snooze():
            win.destroy()
            self.root.after(300000, lambda: self._show_alarm(m, "Reminder (snoozed)", start))
        ttk.Button(row, text="Open meeting link" if m.get("link") else "Join in app", style="Accent.TButton",
                   command=join).pack(side="left", padx=5)
        ttk.Button(row, text="Snooze 5 min", command=snooze).pack(side="left", padx=5)
        ttk.Button(row, text="Dismiss", command=win.destroy).pack(side="left", padx=5)
        self._ring(win)

    def _ring(self, win, n=0):
        """Alarm sound: beeps for ~8 seconds or until the window is closed."""
        try:
            if n >= 10 or not win.winfo_exists():
                return
        except Exception:                                               # noqa: BLE001
            return
        try:
            import winsound
            winsound.Beep(880 if n % 2 else 660, 220)
        except Exception:                                               # noqa: BLE001 - not Windows
            self.root.bell()
        self.root.after(800, lambda: self._ring(win, n + 1))

    # --------------------------------------------------------- file sharing
    def _set_busy(self, busy):
        self.busy = busy
        state = "disabled" if (busy or not self.online) else "normal"
        for b in (self.refresh_btn, self.up_btn, self.upload_btn, self.download_btn):
            b.configure(state=state)

    def _open_file_conn(self, host):
        sock = secure_connect(host, FILE_PORT, self.pin, 10)
        tune_bulk_socket(sock)
        sock.settimeout(60)
        return sock, sock.makefile("rb", buffering=BUFFER_SIZE)

    def refresh_files(self, path=None):
        if self.online:
            threading.Thread(target=self._ls_worker, args=(self.host, self.code, path or self.cur_path, self.token), daemon=True).start()

    def _ls_worker(self, host, code, path, token):
        last = None
        for attempt in range(3):
            try:
                sock, reader = self._open_file_conn(host)
                with sock:
                    sock.sendall(encode({"command": "ls", "path": path, "code": code, "user": self.my_name, "token": token}))
                    resp = read_json(reader)
                if resp is None:
                    raise ConnectionError("no response from server")
                self.q.put(("ls", path, resp))
                return
            except OSError as exc:
                last = exc
                time.sleep(1 + attempt)
        self.q.put(("file_error", f"Could not list files: {last}"))

    def _show_listing(self, requested, resp):
        if resp.get("status") != "ok":
            self.transfer_lbl.configure(text=resp.get("message", "Could not open folder."), fg=BAD)
            return
        self.cur_path = resp.get("path", "/")
        self.path_lbl.configure(text=self.cur_path)
        self.tree.delete(*self.tree.get_children())
        self.items = {}
        for i, item in enumerate(resp.get("items", [])):
            iid, is_dir = str(i), item["type"] == "directory"
            self.items[iid] = item
            self.tree.insert("", "end", iid=iid, text="  " + item["name"] + ("/" if is_dir else ""),
                             values=("Folder" if is_dir else "File", "-" if is_dir else human_size(item["size"]),
                                     item.get("modified", "")))
        if not self.busy:
            n = len(self.items)
            self.transfer_lbl.configure(text=f"{n} item{'s' if n != 1 else ''} in {self.cur_path}", fg=MUTED)
            self.progress["value"] = 0

    def go_up(self):
        if self.cur_path != "/":
            self.refresh_files(posixpath.dirname(self.cur_path.rstrip("/")) or "/")

    def _on_tree_double(self, _event):
        sel = self.tree.selection()
        if sel and not self.busy:
            item = self.items[sel[0]]
            if item["type"] == "directory":
                self.refresh_files(posixpath.join(self.cur_path, item["name"]))
            else:
                self.download()

    def download(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Download", "Select a file first.")
            return
        item = self.items[sel[0]]
        if item["type"] == "directory":
            self.refresh_files(posixpath.join(self.cur_path, item["name"]))
            return
        dest = filedialog.asksaveasfilename(initialfile=item["name"], title="Save file as")
        if dest:
            self._set_busy(True)
            threading.Thread(target=self._download_worker, daemon=True,
                             args=(self.host, self.code, posixpath.join(self.cur_path, item["name"]), dest, self.token)).start()

    @staticmethod
    def _progress_text(verb, name, done, total, started):
        rate = done / max(time.monotonic() - started, 0.001)
        eta = fmt_eta((total - done) / rate) if rate > 0 else "-"
        return f"{verb} {name}   {human_size(done)} / {human_size(total)}   ·   {human_size(int(rate))}/s   ·   {eta} left"

    def _download_worker(self, host, code, remote, dest, token):
        tmp = dest + ".part"
        try:
            sock, reader = self._open_file_conn(host)
            with sock:
                sock.sendall(encode({"command": "get", "path": remote, "code": code, "user": self.my_name, "token": token, "stream_hash": True}))
                head = read_json(reader)
                if not head or head.get("status") != "ok":
                    raise ValueError((head or {}).get("message", "Server did not respond."))
                size, expected, name = int(head["size"]), head.get("sha256", ""), head["filename"]
                stream_hash = bool(head.get("stream_hash", False))
                digest, received, last, started = hashlib.sha256(), 0, 0.0, time.monotonic()
                self.q.put(("progress", 0.0, f"Downloading {name}..."))
                with open(tmp, "wb") as f:
                    while received < size:
                        chunk = reader.read(min(BUFFER_SIZE, size - received))
                        if not chunk:
                            raise ConnectionError("connection lost during download")
                        f.write(chunk)
                        digest.update(chunk)
                        received += len(chunk)
                        if time.monotonic() - last > 0.2:
                            last = time.monotonic()
                            self.q.put(("progress", received / max(size, 1),
                                        self._progress_text("Downloading", name, received, size, started)))
            if stream_hash:
                tail = read_json(reader)
                expected = str((tail or {}).get("sha256", "")).lower()
            if digest.hexdigest() != expected:
                raise ValueError("checksum mismatch - the file was corrupted, please try again")
            os.replace(tmp, dest)
            self.q.put(("transfer_done", f"Downloaded {name} ({human_size(size)}) - integrity verified.", False))
        except (OSError, ValueError, KeyError) as exc:
            if os.path.exists(tmp):
                os.remove(tmp)
            self.q.put(("file_error", f"Download failed: {exc}"))

    def upload(self):
        path = filedialog.askopenfilename(title="Choose a file to upload")
        if path:
            self._set_busy(True)
            threading.Thread(target=self._upload_worker, daemon=True,
                             args=(self.host, self.code, self.cur_path, Path(path), self.token)).start()

    def _upload_worker(self, host, code, folder, path, token):
        try:
            size = path.stat().st_size
            self.q.put(("progress", 0.0, f"Uploading {path.name}..."))
            sock, reader = self._open_file_conn(host)
            with sock:
                sock.sendall(encode({"command": "put", "path": folder, "code": code, "user": self.my_name,
                                     "token": token, "filename": path.name, "size": size, "stream_hash": True}))
                ready = read_json(reader)
                if not ready or ready.get("status") != "ready":
                    raise ValueError((ready or {}).get("message", "Server did not accept the upload."))
                sent, last, started = 0, 0.0, time.monotonic()
                digest = hashlib.sha256()
                buf = bytearray(BUFFER_SIZE)
                view = memoryview(buf)
                with path.open("rb") as f:
                    while n := f.readinto(buf):
                        chunk_v = view[:n]
                        digest.update(chunk_v)
                        sock.sendall(chunk_v)
                        sent += n
                        if time.monotonic() - last > 0.2:
                            last = time.monotonic()
                            self.q.put(("progress", sent / max(size, 1),
                                        self._progress_text("Uploading", path.name, sent, size, started)))
                sock.sendall(encode({"sha256": digest.hexdigest()}))
                final = read_json(reader)
            if not final or final.get("status") != "ok":
                raise ValueError((final or {}).get("message", "Server did not confirm the upload."))
            self.q.put(("transfer_done", f"Uploaded: {final.get('message', path.name)} Integrity verified.", True))
        except (OSError, ValueError) as exc:
            self.q.put(("file_error", f"Upload failed: {exc}"))

    def _on_close(self):
        self.meeting.shutdown()
        self.disconnect()
        self.root.destroy()


if __name__ == "__main__":
    window = tk.Tk()
    App(window)
    window.mainloop()

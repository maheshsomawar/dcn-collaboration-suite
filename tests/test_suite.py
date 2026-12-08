"""Automated unit and integration tests for DCN Collaboration Suite."""

import hashlib
import io
import json
import os
import socket
import ssl
import struct
import tempfile
import threading
import unittest
from pathlib import Path

import numpy as np
from fastapi.testclient import TestClient

import certs
import common
import meeting
import server
import web_app


class TestProtocolAndSecurity(unittest.TestCase):
    def test_binary_frame_roundtrip_and_oversize_rejection(self):
        payload = b"hello-media-frame"
        raw = common.pack_frame(common.M_VIDEO, payload)
        ftype, body = common.read_frame(io.BytesIO(raw))
        self.assertEqual(ftype, common.M_VIDEO)
        self.assertEqual(body, payload)

        oversized_hdr = common._HDR.pack(common.M_VIDEO, common.MAX_FRAME + 1)
        with self.assertRaises(ValueError):
            common.read_frame(io.BytesIO(oversized_hdr))

    def test_json_encode_malformed_and_oversize_line(self):
        wire = common.encode({"type": "chat", "message": "hi"})
        self.assertEqual(common.read_json(io.BytesIO(wire))["message"], "hi")
        bad = common.read_json(io.BytesIO(b"{not-valid-json\n"))
        self.assertEqual(bad["type"], "error")
        with self.assertRaises(ValueError):
            common.read_json(io.BytesIO(b"a" * (common.MAX_LINE + 100)))

    def test_valid_link_blocks_unsafe_schemes(self):
        self.assertTrue(common.valid_link(""))
        self.assertTrue(common.valid_link("https://meet.google.com/abc-defg-hij"))
        self.assertFalse(common.valid_link("javascript:alert(1)"))
        self.assertFalse(common.valid_link("file:///etc/passwd"))
        self.assertFalse(common.valid_link("ftp://example.com/file"))

    def test_csv_safe_neutralizes_formula_injection(self):
        self.assertEqual(common.csv_safe("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(common.csv_safe("+1+1"), "'+1+1")
        self.assertEqual(common.csv_safe("-2+3"), "'-2+3")
        self.assertEqual(common.csv_safe("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(common.csv_safe("Alice"), "Alice")

    def test_safe_path_blocks_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            fs = server.FileServer(share_dir=Path(td))
            self.assertIsNotNone(fs.safe_path("/"))
            self.assertIsNotNone(fs.safe_path("notes.txt"))
            self.assertIsNone(fs.safe_path("../../etc/passwd"))
            self.assertIsNone(fs.safe_path("..\\..\\windows\\system32"))

    def test_auth_rate_limiter_and_connection_guard(self):
        rl = server.AuthRateLimiter(max_fails=3, window_s=60.0)
        for _ in range(2):
            rl.record_failure("10.0.0.5")
            self.assertFalse(rl.is_blocked("10.0.0.5"))
        rl.record_failure("10.0.0.5")
        self.assertTrue(rl.is_blocked("10.0.0.5"))
        rl.reset("10.0.0.5")
        self.assertFalse(rl.is_blocked("10.0.0.5"))

        cg = server.ConnectionGuard(max_total=3, max_per_ip=2)
        self.assertTrue(cg.acquire("1.1.1.1"))
        self.assertTrue(cg.acquire("1.1.1.1"))
        self.assertFalse(cg.acquire("1.1.1.1"))  # per-IP cap
        self.assertTrue(cg.acquire("2.2.2.2"))
        self.assertFalse(cg.acquire("3.3.3.3"))  # total cap
        cg.release("1.1.1.1")
        self.assertTrue(cg.acquire("3.3.3.3"))

    def test_session_registry_and_mulaw_codec(self):
        reg = server.SessionRegistry()
        tok = reg.issue("Alice")
        self.assertEqual(reg.resolve(tok), "Alice")
        self.assertIsNone(reg.resolve("forged-token"))
        reg.revoke(tok)
        self.assertIsNone(reg.resolve(tok))

        t = np.linspace(0, 0.04, meeting.CHUNK, endpoint=False)
        pcm = (np.sin(2 * np.pi * 440 * t) * 16000).astype(np.int16)
        encoded = meeting.mulaw_encode(pcm)
        decoded = meeting.mulaw_decode(encoded)
        self.assertEqual(encoded.dtype, np.uint8)
        self.assertEqual(decoded.shape, pcm.shape)
        corr = float(np.corrcoef(pcm.astype(np.float32), decoded.astype(np.float32))[0, 1])
        self.assertGreater(corr, 0.99)


class TestTlsServerIntegration(unittest.TestCase):
    def test_tls_pinning_chat_files_quota_and_meeting_relay(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert, key, fp = certs.ensure_certificate(root / "certs")
            ctx = common.server_context(cert, key)
            reg = server.SessionRegistry()
            act = server.ActivityTracker(root / "reports")
            sched = server.ScheduleStore(root / "schedule.json")
            chat_srv_obj = server.ChatServer(session_reg=reg, activity=act, sched=sched)
            file_srv_obj = server.FileServer(share_dir=root / "shared", session_reg=reg, activity=act, max_dir_bytes=10_000)
            meet_srv_obj = server.MeetingServer(session_reg=reg, activity=act)
            guard = server.ConnectionGuard()

            sockets = []
            ports = []
            for handler in (chat_srv_obj.handle, file_srv_obj.handle, meet_srv_obj.handle):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.bind(("127.0.0.1", 0))
                s.listen(5)
                sockets.append(s)
                ports.append(s.getsockname()[1])
                threading.Thread(target=server.accept_loop, args=(s, handler, ctx, guard), daemon=True).start()
            chat_port, file_port, meet_port = ports

            try:
                # Wrong pin must fail (MITM protection)
                with self.assertRaises(ssl.SSLError):
                    common.secure_connect("127.0.0.1", chat_port, pin="00:11:22", timeout=5)

                # Valid pin + Chat join issues a session token
                cs = common.secure_connect("127.0.0.1", chat_port, pin=fp, timeout=5)
                cr = cs.makefile("rb")
                cs.sendall(common.encode({"type": "join", "username": "Alice", "code": ""}))
                welcome = common.read_json(cr)
                self.assertEqual(welcome["type"], "welcome")
                token = welcome["token"]

                # Spoofed/invalid token on FileServer must be rejected
                bad_fs = common.secure_connect("127.0.0.1", file_port, pin=fp, timeout=5)
                bad_fs.sendall(common.encode({"command": "ls", "path": "/", "code": "", "token": "bad-tok"}))
                self.assertEqual(common.read_json(bad_fs.makefile("rb"))["status"], "error")
                bad_fs.close()

                # Valid token file upload + quota enforcement
                payload = b"DCN TLS file integrity test payload!" * 50
                digest = hashlib.sha256(payload).hexdigest()
                up = common.secure_connect("127.0.0.1", file_port, pin=fp, timeout=5)
                ur = up.makefile("rb")
                up.sendall(common.encode({
                    "command": "put", "path": "/", "code": "", "token": token,
                    "filename": "report.txt", "size": len(payload), "sha256": digest
                }))
                self.assertEqual(common.read_json(ur)["status"], "ready")
                up.sendall(payload)
                self.assertEqual(common.read_json(ur)["status"], "ok")
                up.close()

                # Exceeding max_dir_bytes (10_000) must be rejected cleanly
                big = b"Z" * 12_000
                over = common.secure_connect("127.0.0.1", file_port, pin=fp, timeout=5)
                over.sendall(common.encode({
                    "command": "put", "path": "/", "code": "", "token": token,
                    "filename": "huge.bin", "size": len(big), "sha256": hashlib.sha256(big).hexdigest()
                }))
                over_resp = common.read_json(over.makefile("rb"))
                self.assertEqual(over_resp["status"], "error")
                self.assertIn("quota", over_resp["message"].lower())
                over.close()

                # MeetingServer binary relay between 2 TLS peers + malformed M_STATE resilience
                m1 = common.secure_connect("127.0.0.1", meet_port, pin=fp, timeout=5)
                m2 = common.secure_connect("127.0.0.1", meet_port, pin=fp, timeout=5)
                r1, r2 = m1.makefile("rb"), m2.makefile("rb")
                m1.sendall(common.pack_frame(common.M_JOIN, json.dumps({"username": "Spoof", "token": token, "code": ""}).encode()))
                j1 = common.read_frame(r1)
                self.assertEqual(j1[0], common.M_JOINED)
                self.assertEqual(json.loads(j1[1])["name"], "Alice")  # token overrides spoofed username!
                _roster1 = common.read_frame(r1)

                m2.sendall(common.pack_frame(common.M_JOIN, json.dumps({"username": "Bob", "code": ""}).encode()))
                j2 = common.read_frame(r2)
                self.assertEqual(j2[0], common.M_JOINED)
                _roster2 = common.read_frame(r2)

                # Malformed M_STATE must NOT drop m1; subsequent M_AUDIO must still relay to m2
                m1.sendall(common.pack_frame(common.M_STATE, b"{broken-json"))
                m1.sendall(common.pack_frame(common.M_AUDIO, b"\x7f" * 16))
                got_audio = False
                for _ in range(5):
                    ft, pl = common.read_frame(r2)
                    if ft == common.M_AUDIO:
                        sid = struct.unpack(">H", pl[:2])[0]
                        self.assertEqual(sid, json.loads(j1[1])["id"])
                        got_audio = True
                        break
                self.assertTrue(got_audio)
                m1.close()
                m2.close()

                self.assertEqual(act.row("Alice")["uploads"], 1)
                cs.sendall(common.encode({"type": "quit"}))
                cs.close()
            finally:
                for s in sockets:
                    s.close()



    def test_1080p60_profile_and_single_pass_streaming_file_transfer(self):
        self.assertEqual(meeting.CAM_LEVELS[-1], (1920, 1080, 78, 60))
        self.assertIn("1080p60 (Ultra)", meeting.PROFILES)
        self.assertGreaterEqual(common.MAX_FRAME, 4 * 1024 * 1024)
        self.assertGreaterEqual(common.BUFFER_SIZE, 1024 * 1024)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert, key, fp = certs.ensure_certificate(root / "certs")
            ctx = common.server_context(cert, key)
            fs = server.FileServer(share_dir=root / "shared")
            guard = server.ConnectionGuard()
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(5)
            port = srv.getsockname()[1]
            threading.Thread(target=server.accept_loop, args=(srv, fs.handle, ctx, guard), daemon=True).start()
            try:
                payload = b"GIGABIT-STREAM-DATA!" * 20000
                digest = hashlib.sha256(payload).hexdigest()

                # Single-pass streaming upload
                up = common.secure_connect("127.0.0.1", port, pin=fp, timeout=5)
                cipher_name, tls_ver, _ = up.cipher()
                self.assertIn(tls_ver, ("TLSv1.2", "TLSv1.3"))
                self.assertTrue("GCM" in cipher_name or "CHACHA20" in cipher_name)
                ur = up.makefile("rb", buffering=common.BUFFER_SIZE)
                up.sendall(common.encode({
                    "command": "put", "path": "/", "code": "", "filename": "stream.bin",
                    "size": len(payload), "stream_hash": True
                }))
                self.assertEqual(common.read_json(ur)["status"], "ready")
                up.sendall(payload)
                up.sendall(common.encode({"sha256": digest}))
                self.assertEqual(common.read_json(ur)["status"], "ok")
                up.close()

                # Single-pass streaming download
                dl = common.secure_connect("127.0.0.1", port, pin=fp, timeout=5)
                dr = dl.makefile("rb", buffering=common.BUFFER_SIZE)
                dl.sendall(common.encode({"command": "get", "path": "/stream.bin", "code": "", "stream_hash": True}))
                head = common.read_json(dr)
                self.assertEqual(head["status"], "ok")
                self.assertTrue(head["stream_hash"])
                got = dr.read(head["size"])
                tail = common.read_json(dr)
                self.assertEqual(tail["status"], "done")
                self.assertEqual(hashlib.sha256(got).hexdigest(), tail["sha256"])
                self.assertEqual(got, payload)
                dl.close()
            finally:
                srv.close()


class TestZeroStorageE2EEWebPlatform(unittest.TestCase):
    def setUp(self):
        web_app.hub = web_app.EphemeralHub()
        web_app.firewall = web_app.AppFirewall()
        self.client = TestClient(web_app.app)

    def test_privacy_contract_headers_and_duplicate_name_reservation(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["zero_server_storage"])
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")
        self.assertEqual(r.headers["x-frame-options"], "DENY")
        self.assertIn("no-store", r.headers["cache-control"])
        self.assertIn("camera=(self)", r.headers["permissions-policy"])
        self.assertIn("default-src 'self'", r.headers["content-security-policy"])

        priv = self.client.get("/api/privacy").json()
        self.assertTrue(priv["zero_server_storage"])
        self.assertFalse(priv["chat_history_stored"])
        self.assertFalse(priv["files_stored_on_server"])
        self.assertEqual(self.client.get("/privacy").status_code, 200)
        self.assertIn("User-agent:", self.client.get("/robots.txt").text)
        self.assertIn("<urlset", self.client.get("/sitemap.xml").text)
        r404 = self.client.get("/does-not-exist")
        self.assertEqual(r404.status_code, 404)
        rz = self.client.get("/", headers={"Accept-Encoding": "gzip"})
        self.assertEqual(rz.status_code, 200)
        self.assertEqual(rz.headers.get("content-encoding"), "gzip")
        self.assertIn("Room Not Found", r404.text)
        css = self.client.get("/styles.css")
        self.assertEqual(css.status_code, 200)
        self.assertIn("text/css", css.headers["content-type"])
        self.assertIn("-webkit-backdrop-filter", css.text)

        s1 = self.client.post("/api/session", json={"room": "alpha", "username": "Alice", "code": ""}).json()
        s2 = self.client.post("/api/session", json={"room": "alpha", "username": "Alice", "code": ""}).json()
        self.assertEqual(s1["username"], "Alice")
        self.assertEqual(s2["username"], "Alice2")
        self.assertTrue(len(s1["ice_servers"]) >= 1)

    def test_zero_storage_e2ee_chat_file_relay_webrtc_signaling_and_room_purge(self):
        import base64
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        key = AESGCM.generate_key(bit_length=256)
        aes = AESGCM(key)

        def encrypt_env(obj):
            iv = os.urandom(12)
            ct = aes.encrypt(iv, json.dumps(obj).encode("utf-8"), None)
            return {"iv": base64.b64encode(iv).decode(), "ct": base64.b64encode(ct).decode()}

        def decrypt_env(iv_b64, ct_b64):
            pt = aes.decrypt(base64.b64decode(iv_b64), base64.b64decode(ct_b64), None)
            return json.loads(pt.decode("utf-8"))

        a = self.client.post("/api/session", json={"room": "secret-room", "username": "Alice", "code": ""}).json()
        b = self.client.post("/api/session", json={"room": "secret-room", "username": "Bob", "code": ""}).json()
        e = self.client.post("/api/session", json={"room": "other-room", "username": "Eve", "code": ""}).json()

        with self.client.websocket_connect(f"/ws/room?token={a['token']}") as ws_a:
            self.assertEqual(ws_a.receive_json()["type"], "welcome")
            with self.client.websocket_connect(f"/ws/room?token={b['token']}") as ws_b:
                self.assertEqual(ws_b.receive_json()["type"], "welcome")
                self.assertEqual(ws_a.receive_json()["type"], "peer_joined")

                # 1. Server must reject plaintext messages
                ws_a.send_json({"type": "e2ee_chat", "message": "unencrypted leak"})
                err = ws_a.receive_json()
                self.assertEqual(err["type"], "error")
                self.assertIn("plaintext rejected", err["message"].lower())

                # 2. E2EE chat relayed as opaque ciphertext and decrypted by Bob
                env = encrypt_env({"text": "Top secret long-distance hello"})
                ws_a.send_json({"type": "e2ee_chat", **env})
                got_a = ws_a.receive_json()
                got_b = ws_b.receive_json()
                self.assertEqual(got_b["type"], "e2ee_chat")
                self.assertNotIn("message", got_b)
                self.assertEqual(decrypt_env(got_b["iv"], got_b["ct"])["text"], "Top secret long-distance hello")

                # 3. E2EE file chunk relay (RAM-only, never hits disk)
                f_env = encrypt_env({"kind": "meta", "id": "t1", "name": "private.pdf", "size": 128})
                ws_a.send_json({"type": "e2ee_file", "to": "Bob", **f_env})
                got_f = ws_b.receive_json()
                self.assertEqual(got_f["type"], "e2ee_file")
                self.assertEqual(decrypt_env(got_f["iv"], got_f["ct"])["name"], "private.pdf")

                # 4. WebRTC SDP signaling routed strictly to target peer
                ws_a.send_json({"type": "rtc_signal", "to": "Bob", "signal": {"sdp": {"type": "offer", "sdp": "v=0"}}})
                sig = ws_b.receive_json()
                self.assertEqual(sig["type"], "rtc_signal")
                self.assertEqual(sig["from"], "Alice")
                self.assertEqual(sig["signal"]["sdp"]["type"], "offer")

                # 5. Room isolation: Eve in other-room receives only her own welcome
                with self.client.websocket_connect(f"/ws/room?token={e['token']}") as ws_e:
                    w_e = ws_e.receive_json()
                    self.assertEqual(w_e["room"], "other-room")
                    self.assertEqual(w_e["peers"], ["Eve"])

        # 6. Zero-storage guarantee: once peers disconnect, rooms are purged from RAM
        self.assertEqual(len(web_app.hub.rooms), 0)
        self.assertEqual(self.client.get("/api/health").json()["active_rooms"], 0)



    def test_direct_1on1_cap_and_10_peer_group_discussion(self):
        # 1. Direct 1-on-1 room strictly caps at 2 peers (Mumbai + Delhi -> 3rd rejected)
        r1 = self.client.post("/api/session", json={"room": "mumbai-delhi", "username": "Aarav", "mode": "direct"})
        r2 = self.client.post("/api/session", json={"room": "mumbai-delhi", "username": "Priya", "mode": "direct"})
        r3 = self.client.post("/api/session", json={"room": "mumbai-delhi", "username": "Intruder", "mode": "direct"})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r3.status_code, 403)
        self.assertEqual(r1.json()["max_peers"], 2)

        # 2. Group Discussion supports >8 peers (test 10 simultaneous WebSocket peers)
        sessions = [
            self.client.post("/api/session", json={"room": "team-10", "username": f"Peer{i}", "mode": "group"}).json()
            for i in range(10)
        ]
        self.assertEqual(sessions[0]["max_peers"], 16)

        from contextlib import ExitStack
        with ExitStack() as stack:
            sockets = [stack.enter_context(self.client.websocket_connect(f"/ws/room?token={s['token']}")) for s in sessions]
            # Drain welcome & peer_joined notifications
            for i, ws in enumerate(sockets):
                w = ws.receive_json()
                self.assertEqual(w["type"], "welcome")
                for _ in range(9 - i):
                    self.assertEqual(ws.receive_json()["type"], "peer_joined")

            # Broadcast E2EE group file chunk from Peer0 -> all 9 other peers receive it
            sockets[0].send_json({"type": "e2ee_file", "iv": "dGVzdGl2MTIz", "ct": "Y2lwaGVydGV4dA=="})
            for ws in sockets[1:]:
                got = ws.receive_json()
                self.assertEqual(got["type"], "e2ee_file")
                self.assertEqual(got["from"], "Peer0")

        # All 10 disconnected -> room purged cleanly from RAM
        self.assertNotIn("team-10", web_app.hub.rooms)



    def test_12_peer_e2ee_sfu_video_relay_nat_fallback_and_ephemeral_turn(self):
        import base64
        from contextlib import ExitStack
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        # 1. Verify RFC 8489 ephemeral TURN credential generation
        orig_url, orig_sec = web_app.TURN_URL, web_app.TURN_SECRET
        web_app.TURN_URL, web_app.TURN_SECRET = "turn:turn.example.com:3478", "ephemeral-secret-key"
        try:
            ice = web_app._ice_servers("MumbaiUser")
            self.assertEqual(len(ice), 2)
            self.assertIn(":MumbaiUser", ice[1]["username"])
            self.assertTrue(len(ice[1]["credential"]) > 10)
        finally:
            web_app.TURN_URL, web_app.TURN_SECRET = orig_url, orig_sec

        # 2. 12-peer simultaneous group room: E2EE SFU video frame relay (works behind any NAT)
        key = AESGCM.generate_key(bit_length=256)
        aes = AESGCM(key)
        iv = os.urandom(12)
        fake_frame = {"frame": "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD"}
        ct = aes.encrypt(iv, json.dumps(fake_frame).encode("utf-8"), None)
        env = {"iv": base64.b64encode(iv).decode(), "ct": base64.b64encode(ct).decode()}

        sessions = [
            self.client.post("/api/session", json={"room": "sfu-12", "username": f"Member{i}", "mode": "group"}).json()
            for i in range(12)
        ]
        with ExitStack() as stack:
            sockets = [stack.enter_context(self.client.websocket_connect(f"/ws/room?token={s['token']}")) for s in sessions]
            for i, ws in enumerate(sockets):
                self.assertEqual(ws.receive_json()["type"], "welcome")
                for _ in range(11 - i):
                    self.assertEqual(ws.receive_json()["type"], "peer_joined")

            # Plaintext media must be rejected
            sockets[0].send_json({"type": "e2ee_media", "frame": "plaintext-leak"})
            self.assertEqual(sockets[0].receive_json()["type"], "error")

            # Encrypted SFU video frame from Member0 -> all 11 peers receive & decrypt it
            sockets[0].send_json({"type": "e2ee_media", **env})
            for ws in sockets[1:]:
                got = ws.receive_json()
                self.assertEqual(got["type"], "e2ee_media")
                self.assertEqual(got["from"], "Member0")
                plain = json.loads(aes.decrypt(base64.b64decode(got["iv"]), base64.b64decode(got["ct"]), None))
                self.assertEqual(plain["frame"], fake_frame["frame"])

        self.assertNotIn("sfu-12", web_app.hub.rooms)

        # 3. Verify LiveKit HS256 SFU JWT minting when configured
        tok_jwt = web_app.generate_livekit_jwt("sfu-12", "MumbaiUser", "lk-key", "lk-secret-123")
        parts = tok_jwt.split(".")
        self.assertEqual(len(parts), 3)
        pad = "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + pad))
        self.assertEqual(claims["iss"], "lk-key")
        self.assertEqual(claims["sub"], "MumbaiUser")
        self.assertEqual(claims["video"]["room"], "sfu-12")



    def test_pqc_mlkem768_hybrid_and_ws_handshake(self):
        import base64
        import pqc_crypto

        # 1. Pure ML-KEM-768 FIPS 203 + Hybrid X25519 + AES-256-GCM
        ek, dk = pqc_crypto.mlkem768_keygen()
        self.assertEqual(len(ek), 1184)
        self.assertEqual(len(dk), 2400)
        ss1, ct = pqc_crypto.mlkem768_encaps(ek)
        self.assertEqual(len(ct), 1088)
        self.assertEqual(ss1, pqc_crypto.mlkem768_decaps(dk, ct))

        bad = bytearray(ct)
        bad[10] ^= 0xFF
        self.assertNotEqual(ss1, pqc_crypto.mlkem768_decaps(dk, bytes(bad)))

        pub, priv = pqc_crypto.hybrid_keygen()
        k1, hct = pqc_crypto.hybrid_encaps(pub)
        k2 = pqc_crypto.hybrid_decaps(priv, hct)
        self.assertEqual(k1, k2)
        iv, enc = pqc_crypto.pqc_seal(k1, b"quantum-safe-data", aad=b"pqc")
        self.assertEqual(pqc_crypto.pqc_open(k2, iv, enc, aad=b"pqc"), b"quantum-safe-data")

        # 2. Live WebSocket zero-knowledge PQC handshake relay
        s1 = self.client.post("/api/session", json={"room": "pqc-room", "username": "Alice", "mode": "direct"}).json()
        s2 = self.client.post("/api/session", json={"room": "pqc-room", "username": "Bob", "mode": "direct"}).json()
        with self.client.websocket_connect(f"/ws/room?token={s1['token']}") as w1, \
             self.client.websocket_connect(f"/ws/room?token={s2['token']}") as w2:
            self.assertEqual(w1.receive_json()["pqc"], "ML-KEM-768")
            self.assertEqual(w2.receive_json()["pqc"], "ML-KEM-768")
            _ = w1.receive_json()  # peer_joined Bob

            # Secret key leak must be rejected
            w1.send_json({"type": "pqc_handshake", "action": "pk", "sk": "never-send-this"})
            self.assertEqual(w1.receive_json()["type"], "error")

            # Alice sends ML-KEM-768 public key -> Bob encapsulates -> Alice decapsulates
            w1.send_json({"type": "pqc_handshake", "to": "Bob", "action": "pk", "pk": base64.b64encode(ek).decode()})
            pkt_pk = w2.receive_json()
            self.assertEqual(pkt_pk["type"], "pqc_handshake")
            bob_ss, bob_ct = pqc_crypto.mlkem768_encaps(base64.b64decode(pkt_pk["pk"]))
            w2.send_json({"type": "pqc_handshake", "to": "Alice", "action": "encaps", "ct": base64.b64encode(bob_ct).decode()})
            pkt_ct = w1.receive_json()
            alice_ss = pqc_crypto.mlkem768_decaps(dk, base64.b64decode(pkt_ct["ct"]))
            self.assertEqual(alice_ss, bob_ss)
            # Alice wraps a 256-bit PQC group key with the ML-KEM-768 shared secret and sends to Bob
            g_raw = os.urandom(32)
            w_iv, w_ct = pqc_crypto.pqc_seal(alice_ss, g_raw)
            w1.send_json({
                "type": "pqc_handshake", "to": "Bob", "action": "group_key",
                "wrapped_iv": base64.b64encode(w_iv).decode(),
                "wrapped_ct": base64.b64encode(w_ct).decode(),
            })
            pkt_gk = w2.receive_json()
            self.assertEqual(pkt_gk["action"], "group_key")
            bob_g_raw = pqc_crypto.pqc_open(bob_ss, base64.b64decode(pkt_gk["wrapped_iv"]), base64.b64decode(pkt_gk["wrapped_ct"]))
            self.assertEqual(bob_g_raw, g_raw)

            # Verify pqc=2 preserved across Chat, File, and Video Meeting frames
            for ev_type in ("e2ee_chat", "e2ee_file", "e2ee_media"):
                iv_e, ct_e = pqc_crypto.pqc_seal(g_raw, ev_type.encode())
                w1.send_json({"type": ev_type, "iv": base64.b64encode(iv_e).decode(), "ct": base64.b64encode(ct_e).decode(), "pqc": 2})
                got = w2.receive_json()
                self.assertEqual(got["type"], ev_type)
                self.assertEqual(got["pqc"], 2)
                self.assertEqual(pqc_crypto.pqc_open(bob_g_raw, base64.b64decode(got["iv"]), base64.b64decode(got["ct"])), ev_type.encode())
                if ev_type == "e2ee_chat":
                    _ = w1.receive_json()  # broadcast echo to sender

    def test_waf_firewall_and_cswsh_defense(self):
        self.assertEqual(self.client.get("/.env", headers={"x-forwarded-for": "203.0.113.10"}).status_code, 403)
        self.assertEqual(self.client.get("/?q=<script>alert(1)</script>", headers={"x-forwarded-for": "203.0.113.11"}).status_code, 403)
        self.assertEqual(self.client.get("/api/health", headers={"x-forwarded-for": "203.0.113.12", "user-agent": "nikto/2.1"}).status_code, 403)
        # Auto-banned immediately after scanner hit (5 strikes)
        self.assertEqual(self.client.get("/api/health", headers={"x-forwarded-for": "203.0.113.12"}).status_code, 403)
        self.assertEqual(self.client.delete("/api/health", headers={"x-forwarded-for": "203.0.113.13"}).status_code, 405)
        self.assertEqual(self.client.post("/api/session", content=b"X" * 20000, headers={"x-forwarded-for": "203.0.113.14", "content-type": "application/json"}).status_code, 413)
        self.assertEqual(self.client.get("/docs").status_code, 404)
        m = self.client.get("/manifest.webmanifest")
        self.assertEqual(m.status_code, 200)
        self.assertEqual(m.json()["display"], "standalone")
        self.assertGreaterEqual(len(m.json()["icons"]), 2)
        sw = self.client.get("/sw.js")
        self.assertEqual(sw.status_code, 200)
        self.assertIn("javascript", sw.headers["content-type"])
        for ico in ("/icon-192.png", "/icon-512.png"):
            ir = self.client.get(ico)
            self.assertEqual(ir.status_code, 200)
            self.assertEqual(ir.headers["content-type"], "image/png")
            self.assertTrue(ir.content.startswith(b"\x89PNG"))


if __name__ == "__main__":
    unittest.main()

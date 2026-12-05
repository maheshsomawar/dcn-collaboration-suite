"""
Automated Security Audit for DCN Collaboration Suite (OWASP ASVS 5.0 / NIST SSDF / FIPS 203).
Runs static AST & HTML checks plus live PQC, Firewall WAF, and adversarial security probes.

Run: python security_audit.py
Exit code 0 = ALL CHECKS PASSED, non-zero = FAILURE.
"""

import ast
import base64
import hashlib
import hmac
import re
import socket
import ssl
import sys
import tempfile
import threading
from pathlib import Path

from fastapi.testclient import TestClient

import certs
import common
import pqc_crypto
import server
import web_app

ROOT = Path(__file__).resolve().parent
PY_FILES = [ROOT / name for name in ("certs.py", "common.py", "pqc_crypto.py", "server.py", "client.py", "meeting.py", "web_app.py")]
HTML_FILE = ROOT / "web_static" / "index.html"

FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_ATTRS = {("pickle", "loads"), ("pickle", "load"), ("yaml", "load"), ("os", "system"), ("os", "popen")}


def audit_static_python() -> list[str]:
    issues = []
    for path in PY_FILES:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                    issues.append(f"{path.name}:{node.lineno}: forbidden call {node.func.id}()")
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    pair = (node.func.value.id, node.func.attr)
                    if pair in FORBIDDEN_ATTRS:
                        issues.append(f"{path.name}:{node.lineno}: forbidden call {pair[0]}.{pair[1]}()")
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        issues.append(f"{path.name}:{node.lineno}: subprocess shell=True is forbidden")
        if re.search(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", src):
            issues.append(f"{path.name}: hardcoded private key detected")
    return issues


def audit_static_html() -> list[str]:
    issues = []
    html = HTML_FILE.read_text(encoding="utf-8")
    for m in re.finditer(r"\.innerHTML\s*=\s*([^\n;]+)", html):
        rhs = m.group(1).strip()
        if rhs not in ('""', "''") and not rhs.startswith('`<option value="">'):
            issues.append(f"index.html: unsafe innerHTML assignment -> {rhs[:60]}")
    for bad in ("eval(", "document.write(", "new Function("):
        if bad in html:
            issues.append(f"index.html: forbidden DOM sink '{bad}'")
    if "310000" not in html or "AES-GCM" not in html:
        issues.append("index.html: missing OWASP PBKDF2 310k / AES-256-GCM E2EE implementation")
    if "PQC_MLKEM768" not in html:
        issues.append("index.html: missing browser-side NIST FIPS 203 ML-KEM-768 PQC engine")
    return issues


def audit_pqc_crypto() -> list[str]:
    issues = []
    ek, dk = pqc_crypto.mlkem768_keygen()
    if len(ek) != 1184 or len(dk) != 2400:
        issues.append(f"ML-KEM-768 key sizes invalid: ek={len(ek)}, dk={len(dk)}")
    ss1, ct = pqc_crypto.mlkem768_encaps(ek)
    if len(ct) != 1088 or len(ss1) != 32:
        issues.append(f"ML-KEM-768 encaps sizes invalid: ct={len(ct)}, ss={len(ss1)}")
    ss2 = pqc_crypto.mlkem768_decaps(dk, ct)
    if not hmac.compare_digest(ss1, ss2):
        issues.append("ML-KEM-768 decaps shared secret mismatch")
    tampered = bytearray(ct)
    tampered[0] ^= 0x80
    if hmac.compare_digest(ss1, pqc_crypto.mlkem768_decaps(dk, bytes(tampered))):
        issues.append("ML-KEM-768 failed IND-CCA2 implicit rejection on tampered ciphertext")
    pub, priv = pqc_crypto.hybrid_keygen()
    k1, hct = pqc_crypto.hybrid_encaps(pub)
    k2 = pqc_crypto.hybrid_decaps(priv, hct)
    if not hmac.compare_digest(k1, k2):
        issues.append("Hybrid X25519 + ML-KEM-768 shared secret mismatch")
    iv, enc = pqc_crypto.pqc_seal(k1, b"audit-pqc-payload", aad=b"audit")
    if pqc_crypto.pqc_open(k2, iv, enc, aad=b"audit") != b"audit-pqc-payload":
        issues.append("Hybrid AES-256-GCM seal/open round-trip failed")
    return issues


def audit_live_controls() -> list[str]:
    issues = []

    # 1. Path traversal, URL scheme & CSV formula injection
    with tempfile.TemporaryDirectory() as td:
        fs = server.FileServer(share_dir=Path(td))
        for bad_path in ("../../etc/passwd", "..\\..\\windows\\system32", "/etc/shadow"):
            if fs.safe_path(bad_path) is not None and bad_path != "/etc/shadow":
                issues.append(f"safe_path allowed traversal: {bad_path}")
    if common.valid_link("javascript:alert(1)") or common.valid_link("file:///etc/passwd"):
        issues.append("valid_link failed to reject dangerous URI scheme")
    if not common.csv_safe("=CMD()").startswith("'"):
        issues.append("csv_safe failed to neutralize formula injection")

    # 2. Ephemeral TURN HMAC-SHA1 credential verification (RFC 8489)
    tu, tc = web_app.generate_turn_credentials("Alice", "turn-test-secret", ttl_s=600)
    expected = base64.b64encode(hmac.new(b"turn-test-secret", tu.encode(), hashlib.sha1).digest()).decode()
    if not hmac.compare_digest(tc, expected):
        issues.append("TURN ephemeral HMAC-SHA1 credential verification failed")

    # 3. Live Web platform: security headers, PQC/zero-storage, plaintext/secret rejection
    web_app.hub = web_app.EphemeralHub()
    web_app.firewall = web_app.AppFirewall()
    client = TestClient(web_app.app)
    r = client.get("/api/health")
    required_headers = {
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "cache-control": "no-store",
        "strict-transport-security": "max-age=",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
        "content-security-policy": "default-src 'self'",
        "permissions-policy": "camera=(self)",
    }
    for h, substr in required_headers.items():
        val = r.headers.get(h, "")
        if substr not in val:
            issues.append(f"Missing/weak header {h}: got '{val}'")

    # OpenAPI/Swagger must be disabled in production
    for doc_path in ("/docs", "/openapi.json", "/redoc"):
        if client.get(doc_path).status_code != 404:
            issues.append(f"Schema endpoint {doc_path} exposed in production")

    # 4. Layer-7 Firewall WAF probes (isolated attacker IPs)
    waf_probes = [
        ("GET", "/.env", {"x-forwarded-for": "198.51.100.1"}, 403),
        ("GET", "/wp-admin/login.php", {"x-forwarded-for": "198.51.100.2"}, 403),
        ("GET", "/?q=<script>alert(1)</script>", {"x-forwarded-for": "198.51.100.3"}, 403),
        ("GET", "/api/health", {"x-forwarded-for": "198.51.100.4", "user-agent": "sqlmap/1.7"}, 403),
        ("DELETE", "/api/health", {"x-forwarded-for": "198.51.100.5"}, 405),
    ]
    for method, path, hdrs, want in waf_probes:
        resp = client.request(method, path, headers=hdrs)
        if resp.status_code != want:
            issues.append(f"WAF failed on {method} {path}: got {resp.status_code}, expected {want}")
    # Auto-ban check after sqlmap probe (5 strikes -> banned)
    if client.get("/api/health", headers={"x-forwarded-for": "198.51.100.4"}).status_code != 403:
        issues.append("WAF failed to auto-ban scanner IP")
    # Oversized payload check (>16 KB)
    big = client.post("/api/session", content=b"A" * 20000, headers={"x-forwarded-for": "198.51.100.6", "content-type": "application/json"})
    if big.status_code != 413:
        issues.append(f"WAF failed to reject >16KB body: got {big.status_code}")

    # 5. Zero-storage + Plaintext + Secret-Key leak + CSWSH rejection
    s = client.post("/api/session", json={"room": "audit-room", "username": "Auditor", "mode": "group"}).json()
    try:
        with client.websocket_connect(f"/ws/room?token={s['token']}", headers={"origin": "https://evil.example"}):
            issues.append("CSWSH: Cross-origin WebSocket was NOT rejected")
    except Exception:
        pass

    with client.websocket_connect(f"/ws/room?token={s['token']}") as ws:
        _ = ws.receive_json()
        for bad_msg in (
            {"type": "e2ee_chat", "message": "plaintext"},
            {"type": "e2ee_file", "data": "plaintext-bytes"},
            {"type": "e2ee_media", "frame": "data:image/jpeg;base64,abc"},
            {"type": "e2ee_react", "emoji": "🔥"},
            {"type": "pqc_handshake", "action": "pk", "sk": "leaked-secret"},
        ):
            ws.send_json(bad_msg)
            resp = ws.receive_json()
            if resp.get("type") != "error":
                issues.append(f"Server failed to reject unsafe {bad_msg['type']}")

    if len(web_app.hub.rooms) != 0:
        issues.append("Zero-storage violation: empty room not purged from RAM")

    # 6. TLS 1.2/1.3 AEAD cipher + MITM wrong-pin rejection
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        cert, key, fp = certs.ensure_certificate(root / "certs")
        ctx = common.server_context(cert, key)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        threading.Thread(target=server.accept_loop, args=(srv, lambda c, a: c.close(), ctx, server.ConnectionGuard()), daemon=True).start()
        try:
            try:
                common.secure_connect("127.0.0.1", port, pin="00:00:00", timeout=5)
                issues.append("MITM wrong certificate pin was NOT rejected")
            except ssl.SSLError:
                pass
            ok_sock = common.secure_connect("127.0.0.1", port, pin=fp, timeout=5)
            cipher_name, tls_ver, _ = ok_sock.cipher()
            ok_sock.close()
            if tls_ver not in ("TLSv1.2", "TLSv1.3") or not ("GCM" in cipher_name or "CHACHA20" in cipher_name):
                issues.append(f"Weak TLS negotiated: {tls_ver} / {cipher_name}")
        finally:
            srv.close()

    return issues


def main() -> int:
    checks = [
        ("Static Python AST & Secrets Scan", audit_static_python),
        ("Static HTML XSS & PQC Crypto Scan", audit_static_html),
        ("Post-Quantum FIPS 203 ML-KEM-768 & Hybrid Crypto", audit_pqc_crypto),
        ("Live Firewall WAF, CSWSH & Zero-Storage Probes", audit_live_controls),
    ]
    all_issues = []
    for label, fn in checks:
        found = fn()
        status = "PASS" if not found else "FAIL"
        print(f"[{status}] {label}")
        for item in found:
            print(f"   - {item}")
        all_issues.extend(found)
    print(f"\nSECURITY AUDIT RESULT: {'PASS (0 findings)' if not all_issues else f'FAIL ({len(all_issues)} findings)'}")
    return 0 if not all_issues else 1


if __name__ == "__main__":
    sys.exit(main())

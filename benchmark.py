"""
Reproducible performance & bandwidth benchmark for DCN Collaboration Suite.
Run: python benchmark.py
"""

import hashlib
import io
import socket
import tempfile
import threading
import time
from pathlib import Path

import numpy as np
from PIL import Image

import certs
import common
import meeting
import server


def bench_video_profiles():
    rng = np.random.default_rng(42)
    # Synthetic 1920x1080 textured source frame
    y = np.linspace(0, 255, 1080, dtype=np.uint8)[:, None]
    x = np.linspace(0, 255, 1920, dtype=np.uint8)[None, :]
    base = np.stack([
        np.broadcast_to(x, (1080, 1920)),
        np.broadcast_to(y, (1080, 1920)),
        ((x.astype(np.uint16) + y.astype(np.uint16)) // 2).astype(np.uint8),
    ], axis=-1)
    noise = rng.integers(0, 20, size=(1080, 1920, 3), dtype=np.uint8)
    src = Image.fromarray(np.clip(base.astype(np.int16) + noise, 0, 255).astype(np.uint8), "RGB")

    results = {}
    for label, idx, fps_override in (
        ("1080p60 Ultra (1920x1080 @60fps)", 6, None),
        ("HD 720p30 (1280x720 @30fps)", 5, None),
        ("Balanced (480x360 @15fps)", 4, None),
        ("Data saver active (160x120 @4fps)", 1, None),
        ("Data saver idle (128x96 @1fps)", 0, 1),
    ):
        w, h, q, fps = meeting.CAM_LEVELS[idx]
        fps = fps_override or fps
        img = src.copy()
        if img.size != (w, h):
            img.thumbnail((w, h), meeting.RESAMPLE)
        t0 = time.perf_counter()
        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=q)
        enc_ms = (time.perf_counter() - t0) * 1000.0
        frame_bytes = len(buf.getvalue()) + 8
        mbps = (frame_bytes * fps * 8) / 1_000_000.0
        results[label] = (frame_bytes, fps, mbps, enc_ms)
    return results


def bench_audio_codec():
    t = np.linspace(0, 0.04, meeting.CHUNK, endpoint=False)
    pcm = (np.sin(2 * np.pi * 440 * t) * 16000).astype(np.int16)
    iters = 2000
    t0 = time.perf_counter()
    for _ in range(iters):
        enc = meeting.mulaw_encode(pcm)
        _ = meeting.mulaw_decode(enc)
    dt = time.perf_counter() - t0
    us_per_chunk = (dt / iters) * 1e6
    active_kbps = ((len(enc) + 7) * 25) / 1024.0
    return us_per_chunk, active_kbps


def bench_binary_framing():
    payload = b"x" * 1024
    iters = 20000
    t0 = time.perf_counter()
    packed = b"".join(common.pack_frame(common.M_VIDEO, payload) for _ in range(iters))
    reader = io.BytesIO(packed)
    count = 0
    while common.read_frame(reader) is not None:
        count += 1
    dt = time.perf_counter() - t0
    return count / dt


def bench_tls_file_transfer(size_mb=32):
    """Single-pass streaming TLS 1.2/1.3 upload + SHA-256 verification."""
    chunk_block = b"DCN-GIGABIT-STREAM-BLOCK-0123456" * (32 * 1024)  # 1 MB block
    total_bytes = size_mb * len(chunk_block)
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
            sock = common.secure_connect("127.0.0.1", port, pin=fp, timeout=15)
            common.tune_bulk_socket(sock)
            cipher_name, tls_ver, _bits = sock.cipher()
            reader = sock.makefile("rb", buffering=common.BUFFER_SIZE)
            t0 = time.perf_counter()
            sock.sendall(common.encode({
                "command": "put", "path": "/", "code": "", "filename": "bench32m.bin",
                "size": total_bytes, "stream_hash": True,
            }))
            assert common.read_json(reader)["status"] == "ready"
            digest = hashlib.sha256()
            for _ in range(size_mb):
                digest.update(chunk_block)
                sock.sendall(chunk_block)
            sock.sendall(common.encode({"sha256": digest.hexdigest()}))
            resp = common.read_json(reader)
            assert resp["status"] == "ok", resp
            dt = time.perf_counter() - t0
            sock.close()
            mb_s = (total_bytes / (1024 * 1024)) / dt
            gbps = (total_bytes * 8) / (dt * 1_000_000_000)
            return mb_s, gbps, f"{tls_ver} / {cipher_name}"
        finally:
            srv.close()


def main():
    print("=== DCN Collaboration Suite Benchmark (1080p60 + Gigabit TLS) ===")
    vid = bench_video_profiles()
    u_mbps = vid["1080p60 Ultra (1920x1080 @60fps)"][2]
    ds_mbps = vid["Data saver active (160x120 @4fps)"][2]
    print("\n1. Adaptive Video Profiles (synthetic 1920x1080 textured source):")
    for label, (fb, fps, mbps, enc_ms) in vid.items():
        print(f"   - {label:36s}: {fb:7d} B/frame | {enc_ms:5.2f} ms encode | {mbps:6.2f} Mbps")
    print(f"   => Dynamic range (1080p60 -> Data saver): {(1 - ds_mbps / u_mbps) * 100:.2f}% bandwidth reduction")

    us_chunk, audio_kbps = bench_audio_codec()
    print(f"\n2. 8 kHz G.711 mu-law Audio Codec:")
    print(f"   - Encode+Decode latency: {us_chunk:.1f} us per 40 ms chunk")
    print(f"   - Active speech rate   : {audio_kbps:.1f} KB/s (0.0 KB/s during silence suppression)")

    fps_rate = bench_binary_framing()
    print(f"\n3. Custom Binary Framing (>BI, 1 KB payload):")
    print(f"   - Pack + Read throughput: {fps_rate:,.0f} frames/s")

    mb_s, gbps, tls_info = bench_tls_file_transfer(size_mb=32)
    print(f"\n4. Single-Pass Streaming TLS File Upload + SHA-256 (32 MB, {tls_info}):")
    print(f"   - Throughput: {mb_s:.1f} MB/s ({gbps:.2f} Gbps)")


if __name__ == "__main__":
    main()

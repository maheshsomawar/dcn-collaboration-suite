"""
Post-Quantum Cryptography Module (NIST FIPS 203 ML-KEM-768 + Hybrid X25519 + AES-256-GCM).

Provides:
  1. Pure-Python, zero-external-C-dependency NIST FIPS 203 ML-KEM-768 (Kyber-768):
     - Security Level 3 (~192-bit quantum resistance against Shor/Grover attacks).
     - Exact FIPS 203 key/ciphertext sizes: pk=1184 B, sk=2400 B, ct=1088 B, ss=32 B.
     - Implicit rejection (FO transform) for IND-CCA2 security.
  2. Hybrid Post-Quantum Key Exchange (X25519 + ML-KEM-768 -> SHA3-256 KDF):
     - Protects against Harvest-Now-Decrypt-Later (HNDL) quantum adversaries while
       preserving classical X25519 security.
  3. Authenticated Symmetric Encryption (AES-256-GCM with 96-bit CSPRNG nonces).
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import List, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# NIST FIPS 203 ML-KEM-768 Parameters
Q = 3329
N = 256
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

PK_BYTES = 384 * K + 32          # 1184 bytes
SK_BYTES = 768 * K + 96          # 2400 bytes
CT_BYTES = 32 * (DU * K + DV)    # 1088 bytes
SS_BYTES = 32                    # 32 bytes (256 bits)


def _bitrev7(x: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


# Precomputed FIPS 203 NTT zetas: zeta^(BitRev7(i)) mod 3329, where zeta = 17
_ZETAS: List[int] = [pow(17, _bitrev7(i), Q) for i in range(128)]
_ZETAS_BASEMUL: List[int] = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]
_INV_128 = pow(128, Q - 2, Q)  # 3303


def _sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _sha3_512(data: bytes) -> bytes:
    return hashlib.sha3_512(data).digest()


def _shake256(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)


def _ntt(f: List[int]) -> List[int]:
    a = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def _inv_ntt(f: List[int]) -> List[int]:
    a = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (zeta * (a[j + length] - t)) % Q
        length *= 2
    return [(x * _INV_128) % Q for x in a]


def _multiply_ntts(f: List[int], g: List[int]) -> List[int]:
    h = [0] * 256
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        gamma = _ZETAS_BASEMUL[i]
        h[2 * i] = (a0 * b0 + a1 * b1 * gamma) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _poly_add(a: List[int], b: List[int]) -> List[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: List[int], b: List[int]) -> List[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _sample_ntt(rho: bytes, j: int, i: int) -> List[int]:
    """FIPS 203 Algorithm 7: SampleNTT(rho || j || i)."""
    stream = hashlib.shake_128(rho + bytes([j, i])).digest(840)
    a: List[int] = []
    idx = 0
    while len(a) < 256:
        if idx + 3 > len(stream):
            # Extremely unlikely, extend XOF stream deterministically
            stream = hashlib.shake_128(rho + bytes([j, i])).digest(len(stream) + 512)
        b0, b1, b2 = stream[idx], stream[idx + 1], stream[idx + 2]
        idx += 3
        d1 = b0 + 256 * (b1 & 0x0F)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < 256:
            a.append(d2)
    return a


def _sample_poly_cbd(buf: bytes, eta: int) -> List[int]:
    """FIPS 203 Algorithm 8: SamplePolyCBD_eta."""
    bits = int.from_bytes(buf, "little")
    f = [0] * 256
    mask = (1 << eta) - 1
    for i in range(256):
        x = (bits >> (2 * i * eta)) & mask
        y = (bits >> ((2 * i + 1) * eta)) & mask
        f[i] = (x.bit_count() - y.bit_count()) % Q
    return f


def _compress(x: int, d: int) -> int:
    return (((x << d) + Q // 2) // Q) & ((1 << d) - 1)


def _decompress(y: int, d: int) -> int:
    return (y * Q + (1 << (d - 1))) >> d


def _byte_encode(f: List[int], d: int) -> bytes:
    """FIPS 203 Algorithm 5: ByteEncode_d."""
    acc = 0
    for i in range(256):
        acc |= (f[i] & ((1 << d) - 1)) << (i * d)
    return acc.to_bytes(32 * d, "little")


def _byte_decode(b: bytes, d: int) -> List[int]:
    """FIPS 203 Algorithm 6: ByteDecode_d."""
    acc = int.from_bytes(b, "little")
    mask = (1 << d) - 1
    m = Q if d == 12 else (1 << d)
    return [((acc >> (i * d)) & mask) % m for i in range(256)]


def _kpke_keygen(d: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 13: K-PKE.KeyGen."""
    g = _sha3_512(d + bytes([K]))
    rho, sigma = g[:32], g[32:]
    a_hat = [[_sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]
    s = [_sample_poly_cbd(_shake256(sigma + bytes([n]), 64 * ETA1), ETA1) for n in range(K)]
    e = [_sample_poly_cbd(_shake256(sigma + bytes([K + n]), 64 * ETA1), ETA1) for n in range(K)]
    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]
    t_hat = []
    for i in range(K):
        acc = [0] * 256
        for j in range(K):
            acc = _poly_add(acc, _multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(_poly_add(acc, e_hat[i]))
    ek_pke = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
    dk_pke = b"".join(_byte_encode(p, 12) for p in s_hat)
    return ek_pke, dk_pke


def _kpke_encrypt(ek_pke: bytes, m: bytes, r_seed: bytes) -> bytes:
    """FIPS 203 Algorithm 14: K-PKE.Encrypt."""
    t_hat = [_byte_decode(ek_pke[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    rho = ek_pke[384 * K : 384 * K + 32]
    a_hat = [[_sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]
    r = [_sample_poly_cbd(_shake256(r_seed + bytes([n]), 64 * ETA1), ETA1) for n in range(K)]
    e1 = [_sample_poly_cbd(_shake256(r_seed + bytes([K + n]), 64 * ETA2), ETA2) for n in range(K)]
    e2 = _sample_poly_cbd(_shake256(r_seed + bytes([2 * K]), 64 * ETA2), ETA2)
    r_hat = [_ntt(p) for p in r]

    u = []
    for i in range(K):
        acc = [0] * 256
        for j in range(K):
            acc = _poly_add(acc, _multiply_ntts(a_hat[j][i], r_hat[j]))
        u.append(_poly_add(_inv_ntt(acc), e1[i]))

    mu = [_decompress(x, 1) for x in _byte_decode(m, 1)]
    v_acc = [0] * 256
    for i in range(K):
        v_acc = _poly_add(v_acc, _multiply_ntts(t_hat[i], r_hat[i]))
    v = _poly_add(_poly_add(_inv_ntt(v_acc), e2), mu)

    c1 = b"".join(_byte_encode([_compress(x, DU) for x in poly], DU) for poly in u)
    c2 = _byte_encode([_compress(x, DV) for x in v], DV)
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, ct: bytes) -> bytes:
    """FIPS 203 Algorithm 15: K-PKE.Decrypt."""
    c1_len = 32 * DU * K
    c1, c2 = ct[:c1_len], ct[c1_len:]
    u = [[_decompress(x, DU) for x in _byte_decode(c1[32 * DU * i : 32 * DU * (i + 1)], DU)] for i in range(K)]
    v = [_decompress(x, DV) for x in _byte_decode(c2, DV)]
    s_hat = [_byte_decode(dk_pke[384 * i : 384 * (i + 1)], 12) for i in range(K)]

    acc = [0] * 256
    for i in range(K):
        acc = _poly_add(acc, _multiply_ntts(s_hat[i], _ntt(u[i])))
    w = _poly_sub(v, _inv_ntt(acc))
    return _byte_encode([_compress(x, 1) for x in w], 1)


def mlkem768_keygen(d: bytes | None = None, z: bytes | None = None) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 19: ML-KEM-768 KeyGen -> (ek: 1184B, dk: 2400B)."""
    d = os.urandom(32) if d is None else d
    z = os.urandom(32) if z is None else z
    if len(d) != 32 or len(z) != 32:
        raise ValueError("ML-KEM-768 seeds d and z must be 32 bytes each.")
    ek_pke, dk_pke = _kpke_keygen(d)
    dk = dk_pke + ek_pke + _sha3_256(ek_pke) + z
    return ek_pke, dk


def mlkem768_encaps(ek: bytes, m: bytes | None = None) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 20: ML-KEM-768 Encaps(ek) -> (shared_secret: 32B, ct: 1088B)."""
    if len(ek) != PK_BYTES:
        raise ValueError(f"Invalid ML-KEM-768 public key length: {len(ek)} (expected {PK_BYTES}).")
    m = os.urandom(32) if m is None else m
    if len(m) != 32:
        raise ValueError("ML-KEM-768 encapsulation randomness m must be 32 bytes.")
    kr = _sha3_512(m + _sha3_256(ek))
    k_ss, r = kr[:32], kr[32:]
    ct = _kpke_encrypt(ek, m, r)
    return k_ss, ct


def mlkem768_decaps(dk: bytes, ct: bytes) -> bytes:
    """FIPS 203 Algorithm 21: ML-KEM-768 Decaps(dk, ct) -> shared_secret: 32B (IND-CCA2)."""
    if len(dk) != SK_BYTES or len(ct) != CT_BYTES:
        raise ValueError("Invalid ML-KEM-768 secret key or ciphertext length.")
    dk_pke = dk[: 384 * K]
    ek_pke = dk[384 * K : 768 * K + 32]
    h_ek = dk[768 * K + 32 : 768 * K + 64]
    z = dk[768 * K + 64 : 768 * K + 96]

    m_prime = _kpke_decrypt(dk_pke, ct)
    kr_prime = _sha3_512(m_prime + h_ek)
    k_prime, r_prime = kr_prime[:32], kr_prime[32:]
    k_bar = _shake256(z + ct, 32)
    ct_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)
    # Constant-time comparison with implicit rejection
    return k_prime if hmac.compare_digest(ct, ct_prime) else k_bar


# ---------------- Hybrid X25519 + ML-KEM-768 + AES-256-GCM ----------------

def _combine_hybrid_secrets(x25519_ss: bytes, mlkem_ss: bytes, context: bytes = b"DCN-HYBRID-MLKEM768-X25519-v1") -> bytes:
    """Quantum-resistant SHA3-256 combiner binding classical X25519 + PQ ML-KEM-768."""
    return hashlib.sha3_256(context + x25519_ss + mlkem_ss).digest()


def hybrid_keygen() -> Tuple[bytes, Tuple[bytes, bytes]]:
    """Generate Hybrid (X25519 + ML-KEM-768) keypair.
    Returns (public_bundle: 1216B, (x25519_priv_raw: 32B, mlkem_dk: 2400B)).
    """
    x_priv = X25519PrivateKey.generate()
    x_pub_raw = x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    x_priv_raw = x_priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    ek, dk = mlkem768_keygen()
    return x_pub_raw + ek, (x_priv_raw, dk)


def hybrid_encaps(peer_public_bundle: bytes) -> Tuple[bytes, bytes]:
    """Encapsulate a 256-bit Hybrid PQ shared secret to peer's 1216B public bundle.
    Returns (aes256_key: 32B, hybrid_ct: 1120B).
    """
    if len(peer_public_bundle) != 32 + PK_BYTES:
        raise ValueError("Invalid hybrid public key bundle length.")
    peer_x_pub = X25519PublicKey.from_public_bytes(peer_public_bundle[:32])
    peer_mlkem_ek = peer_public_bundle[32:]

    eph_x_priv = X25519PrivateKey.generate()
    eph_x_pub_raw = eph_x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    x_ss = eph_x_priv.exchange(peer_x_pub)

    mlkem_ss, mlkem_ct = mlkem768_encaps(peer_mlkem_ek)
    return _combine_hybrid_secrets(x_ss, mlkem_ss), eph_x_pub_raw + mlkem_ct


def hybrid_decaps(private_tuple: Tuple[bytes, bytes], hybrid_ct: bytes) -> bytes:
    """Decapsulate 1120B hybrid ciphertext -> 256-bit Hybrid PQ shared secret."""
    if len(hybrid_ct) != 32 + CT_BYTES:
        raise ValueError("Invalid hybrid ciphertext length.")
    x_priv_raw, dk = private_tuple
    eph_x_pub = X25519PublicKey.from_public_bytes(hybrid_ct[:32])
    mlkem_ct = hybrid_ct[32:]

    x_priv = X25519PrivateKey.from_private_bytes(x_priv_raw)
    x_ss = x_priv.exchange(eph_x_pub)
    mlkem_ss = mlkem768_decaps(dk, mlkem_ct)
    return _combine_hybrid_secrets(x_ss, mlkem_ss)


def pqc_seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    """Encrypt bytes using AES-256-GCM with a fresh 96-bit CSPRNG nonce."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    iv = os.urandom(12)
    ct = AESGCM(key).encrypt(iv, plaintext, aad or None)
    return iv, ct


def pqc_open(key: bytes, iv: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """Decrypt and authenticate AES-256-GCM ciphertext."""
    if len(key) != 32 or len(iv) != 12:
        raise ValueError("Invalid AES-256-GCM key or IV length.")
    return AESGCM(key).decrypt(iv, ciphertext, aad or None)

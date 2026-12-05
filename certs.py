"""Creates (once) and loads the server's self-signed TLS certificate."""

import datetime
import os
import ssl
import subprocess
from pathlib import Path

from common import tls_fingerprint


def _generate_with_cryptography(cert: Path, key: Path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DCN Suite Server")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder()
                   .subject_name(name).issuer_name(name).public_key(private.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=3650))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                   .sign(private, hashes.SHA256()))
    key.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def _generate_with_openssl(cert: Path, key: Path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "3650", "-subj", "/CN=DCN Suite Server"],
                   check=True, capture_output=True)


def ensure_certificate(folder: Path):
    """Return (cert_path, key_path, fingerprint); generates a certificate on first run."""
    folder.mkdir(exist_ok=True)
    cert, key = folder / "server.crt", folder / "server.key"
    if not (cert.exists() and key.exists()):
        try:
            _generate_with_cryptography(cert, key)
        except ImportError:
            try:
                _generate_with_openssl(cert, key)
            except (OSError, subprocess.CalledProcessError):
                raise RuntimeError("cannot create a certificate. Install the 'cryptography' package "
                                   "(pip install cryptography) and start the server again.") from None
        try:
            os.chmod(key, 0o600)                     # private key readable by the owner only
        except OSError:
            pass
    fingerprint = tls_fingerprint(ssl.PEM_cert_to_DER_cert(cert.read_text()))
    return cert, key, fingerprint

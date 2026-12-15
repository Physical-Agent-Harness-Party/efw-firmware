"""Negative cases against the offline DeviceID issuer, using disposable CA keys."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

csr = Path("device.csr.der").read_bytes()
out = Path("rejected.der")


def reject(data, *, digest=None, key="root.key", ca="root.der", days=1):
    Path("candidate.der").write_bytes(data)
    before = out.read_bytes() if out.exists() else None
    result = subprocess.run(["python3", "/src/dice/enroll.py", "--ca", ca,
                             "--key", key, "--csr", "candidate.der",
                             "--approved-sha256", digest or sha256(data).hexdigest(),
                             "--days", str(days), "--out", out], capture_output=True, timeout=10)
    assert result.returncode == 2 and not result.stdout, result
    assert (out.read_bytes() if out.exists() else None) == before


reject(csr, digest="0" * 64)
reject(csr, key="other.key")
for days in (0, -1, 366):
    reject(csr, days=days)
for data in (b"", bytes(2049), csr + b"x", csr[:-1], csr[:-1] + bytes([csr[-1] ^ 1])):
    reject(data)
key = ec.generate_private_key(ec.SECP256R1())
subject = x509.Name([x509.NameAttribute(x509.NameOID.SERIAL_NUMBER, "0" * 40)])
req = x509.CertificateSigningRequestBuilder().subject_name(subject)
reject(req.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
req = req.add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)
reject(req.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))

ca = x509.load_der_x509_certificate(Path("root.der").read_bytes())
signer = serialization.load_pem_private_key(Path("root.key").read_bytes(), None)
now = datetime.now(timezone.utc)
for day in (-2, 1):
    start = now + timedelta(days=day)
    builder = (x509.CertificateBuilder().subject_name(ca.subject).issuer_name(ca.subject)
               .public_key(ca.public_key()).serial_number(123)
               .not_valid_before(start).not_valid_after(start + timedelta(days=1)))
    for ext in ca.extensions:
        builder = builder.add_extension(ext.value, ext.critical)
    Path("invalid-time.der").write_bytes(builder.sign(signer, hashes.SHA256())
                                         .public_bytes(serialization.Encoding.DER))
    reject(csr, ca="invalid-time.der")
out.write_bytes(b"preserve existing certificate")
reject(csr)
print("PASS DeviceID issuer rejects bad pins, CSR, CA key, validity and existing output")

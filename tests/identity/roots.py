"""Exercise CA input validation in the isolated build container."""
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature
from cryptography import x509
from interop import issue, run

sys.path.insert(0, "/src/dice/identity")
from anchor import validate

issue("root", None, "ca")
valid = Path("root.der").read_bytes()
validate(valid)
invalid = [b"", bytes(2049), valid + b"x", valid + valid, Path("root.pem").read_bytes(),
           Path("root.key").read_bytes(), valid[:-1] + bytes([valid[-1] ^ 1])]
for curve, constraints, usage in (
    ("P-256", "CA:FALSE", "digitalSignature"),
    ("P-256", "CA:TRUE,pathlen:1", "keyCertSign"),
    ("P-256", "CA:TRUE", "digitalSignature"),
    ("P-384", "CA:TRUE", "keyCertSign"),
):
    invalid.append(run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:" + curve,
                       "-nodes", "-keyout", "bad.key", "-outform", "DER", "-days", "1", "-sha256",
                       "-subj", "/CN=bad", "-addext", "basicConstraints=critical," + constraints,
                       "-addext", "keyUsage=critical," + usage))
for der in invalid:
    try:
        validate(der)
    except (ValueError, InvalidSignature, x509.ExtensionNotFound):
        continue
    raise AssertionError("accepted invalid root")
print("PASS enrollment root DER, signature, curve, CA policy and path length")

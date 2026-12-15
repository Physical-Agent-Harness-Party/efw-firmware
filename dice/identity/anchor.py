"""Generate the immutable enrollment root in the private TA build tree."""
from pathlib import Path
import sys

MARKER = b"EFW-DICE-ROOT-v1"
MAX_CERT = 2048


def validate(der):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import SignatureAlgorithmOID

    if not 0 < len(der) <= MAX_CERT:
        raise ValueError("Expected one DER enrollment root up to 2048 bytes")
    cert = x509.load_der_x509_certificate(der)
    if cert.public_bytes(serialization.Encoding.DER) != der or cert.subject != cert.issuer:
        raise ValueError("Expected a single self-issued DER certificate")
    pub = cert.public_key()
    if (not isinstance(pub, ec.EllipticCurvePublicKey) or
            not isinstance(pub.curve, ec.SECP256R1) or
            cert.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA256):
        raise ValueError("Expected a P-256 enrollment root signed with ECDSA SHA-256")
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    if not constraints.ca or not usage.key_cert_sign or (
            constraints.path_length is not None and constraints.path_length < 2):
        raise ValueError("Enrollment CA must allow DeviceID and measured issuer CAs")
    pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))


def frame(der):
    return MARKER + len(der).to_bytes(2, "big") + der


def generate(der, path):
    if der is not None:
        validate(der)
    data = frame(der or b"")
    path.write_text("static const uint8_t anchor[] = {" + ",".join(map(str, data)) + "};\n"
                    f"#define ROOT_OFFSET {len(MARKER)+2}\n")


if __name__ == "__main__":
    generate(sys.stdin.buffer.read(MAX_CERT + 1) if sys.argv[1:] == ["--configured"] else None,
             Path("identity/anchor.h"))

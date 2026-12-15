# SPDX-License-Identifier: BSD-2-Clause
"""Issue a DeviceID CA certificate for an independently approved DICE request."""
import argparse
from datetime import datetime, timedelta, timezone
from getpass import getpass
from hashlib import sha256
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import SignatureAlgorithmOID

from identity.anchor import MAX_CERT, validate

# Open-DICE DiceDeriveCdiCertificateId, pinned by identity/prepare.sh.
ID_SALT = bytes.fromhex(
    "dbdbaebc8020da9ff0dd5a24c83aa5a54286dfc263031e329b4da148430659fe"
    "62cdb5b7e1e00fc680306711eb444af77209359496fcff1db9520ba51c7b29ea")
DER = serialization.Encoding.DER


def device_id(pub):
    point = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    raw = HKDF(hashes.SHA512(), 20, ID_SALT, b"ID").derive(point[1:])
    return bytes([raw[0] & 0x7f]) + raw[1:]


def checked_request(data, approved):
    if not 0 < len(data) <= 2048 or sha256(data).hexdigest() != approved:
        raise ValueError("Expected the approved DER CSR, up to 2048 bytes")
    csr = x509.load_der_x509_csr(data)
    pub = csr.public_key()
    if (csr.public_bytes(DER) != data or not isinstance(pub, ec.EllipticCurvePublicKey)
            or not isinstance(pub.curve, ec.SECP256R1)
            or csr.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA256
            or not csr.is_signature_valid or csr.extensions):
        raise ValueError("Invalid DeviceID request profile or signature")
    identifier = device_id(pub)
    expected = x509.Name([x509.NameAttribute(x509.NameOID.SERIAL_NUMBER, identifier.hex())])
    if csr.subject != expected:
        raise ValueError("DeviceID subject does not match the public key")
    return pub, expected, identifier


def issue(args):
    with args.csr.open("rb") as stream:
        pub, subject, identifier = checked_request(stream.read(2049), args.approved_sha256)
    with args.ca.open("rb") as stream:
        der = stream.read(MAX_CERT + 1)
    validate(der)
    root = x509.load_der_x509_certificate(der)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    if hasattr(root, "not_valid_before_utc"):
        start, end = root.not_valid_before_utc, root.not_valid_after_utc
    else:
        start = root.not_valid_before.replace(tzinfo=timezone.utc)
        end = root.not_valid_after.replace(tzinfo=timezone.utc)
    if not start <= now < end or not 1 <= args.days <= 365:
        raise ValueError("Expected a currently valid CA and a lifetime of 1 to 365 days")
    password = getpass("Enrollment CA key password: ").encode() if args.encrypted else None
    key = serialization.load_pem_private_key(args.key.read_bytes(), password)
    if (not isinstance(key, ec.EllipticCurvePrivateKey) or
            key.public_key().public_numbers() != root.public_key().public_numbers()):
        raise ValueError("Enrollment CA key mismatch")
    usage = x509.KeyUsage(digital_signature=False, content_commitment=False,
                          key_encipherment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=True, crl_sign=False,
                          encipher_only=False, decipher_only=False)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(root.subject)
            .public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(min(end, now + timedelta(days=args.days)))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(usage, critical=True)
            .add_extension(x509.SubjectKeyIdentifier(identifier), critical=False)
            .sign(key, hashes.SHA256()))
    root.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
    output = cert.public_bytes(DER)
    if len(output) > MAX_CERT:
        raise ValueError("DeviceID certificate exceeds the TA limit")
    with args.out.open("xb") as stream:
        stream.write(output)
    print("DeviceID", identifier.hex(), "certificate SHA256", sha256(output).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csr", type=Path, required=True, help="DER request from the identity TA")
    parser.add_argument("--approved-sha256", required=True, help="independently approved CSR digest")
    parser.add_argument("--ca", type=Path, required=True, help="trusted DER enrollment root")
    parser.add_argument("--key", type=Path, required=True, help="matching PEM enrollment CA key")
    parser.add_argument("--encrypted", action="store_true", help="prompt for the PEM password")
    parser.add_argument("--days", type=int, default=1, help="1 to 365, capped at CA expiration")
    parser.add_argument("--out", type=Path, required=True, help="new DER DeviceID certificate")
    try:
        issue(parser.parse_args())
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm, InvalidSignature,
            x509.ExtensionNotFound, x509.DuplicateExtension) as exc:
        parser.error(str(exc) or type(exc).__name__)


if __name__ == "__main__":
    main()

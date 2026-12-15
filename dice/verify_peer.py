# SPDX-License-Identifier: BSD-2-Clause
"""Additional DICE checks after a successful, chain-verified client TLS handshake."""
from datetime import datetime, timezone
from hashlib import sha256, sha512

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, SignatureAlgorithmOID

DICE = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.24")
BINDING = x509.ObjectIdentifier("2.25.59581949358681074320932904467845915357.1")


def _claims(policy):
    if (len(policy) != 312 or not policy.startswith(b"EFW-DICE-SPKI-v1")
            or not policy.endswith(b"EFW-DICE-END--v1")):
        raise ValueError("Expected one authenticated dice-authority.bin")
    record, owner = policy[16:232], policy[232:-16]
    if (record[:8] != bytes.fromhex("0100000001000000") or any(record[12:16])
            or not any(owner)):
        raise ValueError("Expected a normal version 1 boot and bound authority")

    def octets(tag, value):
        return bytes([0xa0 + tag, len(value) + 2, 4, len(value)]) + value

    code = sha512(b"efw/dice/boot/v1\0" + record[56:]).digest()
    configuration = record[:56]
    values = (octets(0, code) + octets(2, sha512(configuration).digest())
              + octets(3, configuration) + octets(4, owner) + bytes.fromhex("a6030a0101"))
    return b"\x30\x82" + len(values).to_bytes(2, "big") + values


def _certificate(data, now):
    if not 0 < len(data) <= 2048:
        raise ValueError("Invalid certificate length")
    cert = x509.load_der_x509_certificate(data)
    pub = cert.public_key()
    if (cert.public_bytes(serialization.Encoding.DER) != data
            or cert.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA256
            or not isinstance(pub, ec.EllipticCurvePublicKey)
            or not isinstance(pub.curve, ec.SECP256R1)):
        raise ValueError("Expected one P-256 ECDSA SHA-256 DER certificate")
    if hasattr(cert, "not_valid_before_utc"):
        start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    else:
        start = cert.not_valid_before.replace(tzinfo=timezone.utc)
        end = cert.not_valid_after.replace(tzinfo=timezone.utc)
    if not start <= now <= end:
        raise ValueError("Certificate outside validity interval")
    return cert


def _signature(cert, parent):
    if cert.issuer != parent.subject:
        raise ValueError("Unexpected issuer")
    parent.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))


def verify_tls_peer(peer_der, issuer_der, evidence_der, *, device_der, policy):
    """Return normally on success. Reject on any exception.

    peer_der must come from the verified TLS session. device_der and policy
    must come from trusted enrollment and approved firmware records.
    """
    expected = _claims(policy)
    now = datetime.now(timezone.utc)
    try:
        leaf, issuer, evidence, device = (
            _certificate(data, now) for data in (peer_der, issuer_der, evidence_der, device_der))
        _signature(leaf, issuer)
        _signature(issuer, device)
        _signature(evidence, device)
        for cert, path in ((device, 1), (issuer, 0)):
            constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if not constraints.ca or constraints.path_length != path or not usage.key_cert_sign:
                raise ValueError("Invalid DeviceID or measured issuer profile")
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if (list(eku) != [ExtendedKeyUsageOID.CLIENT_AUTH]
                or leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or not leaf.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature):
            raise ValueError("Expected TLS client leaf")
        if (issuer.subject != evidence.subject or issuer.serial_number == evidence.serial_number
                or issuer.public_key().public_numbers() != evidence.public_key().public_numbers()):
            raise ValueError("Evidence and measured issuer disagree")
        for ext in evidence.extensions:
            if ext.critical and ext.oid not in (DICE, ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE):
                raise ValueError("Unsupported critical evidence extension")
        claims = evidence.extensions.get_extension_for_oid(DICE)
        binding = issuer.extensions.get_extension_for_oid(BINDING)
        if not claims.critical or claims.value.value != expected:
            raise ValueError("Unapproved DICE boot claims")
        if binding.critical or binding.value.value != b"\x04\x20" + sha256(evidence_der).digest():
            raise ValueError("Evidence digest mismatch")
    except (InvalidSignature, UnsupportedAlgorithm, x509.DuplicateExtension,
            x509.ExtensionNotFound) as exc:
        raise ValueError("Invalid DICE certificate path") from exc

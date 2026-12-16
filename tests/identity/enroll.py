"""Offline lab enrollment and independent checks of the resulting DICE chain."""
from hashlib import sha256, sha512
import os
from pathlib import Path
import struct
import subprocess

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from interop import config, exercise, issue, mutual_tls, run, uri
from verify_peer import verify_tls_peer
from key_only import without_enrollment

DICE = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.24")
BINDING = x509.ObjectIdentifier("2.25.59581949358681074320932904467845915357.1")


def spki(cert):
    return cert.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


def claims(record, authority):
    def field(tag, data):
        return bytes([0xa0 + tag, len(data) + 2, 4, len(data)]) + data

    code = sha512(b"efw/dice/boot/v1\0" + record[56:]).digest()
    body = (field(0, code) + field(2, sha512(record[:56]).digest()) +
            field(3, record[:56]) + field(4, authority) + bytes.fromhex("a6030a0101"))
    return b"\x30\x82" + len(body).to_bytes(2, "big") + body


def verify(evidence, issuer, device, record, authority):
    cert = x509.load_der_x509_certificate(evidence)
    assert cert.issuer == device.subject and cert.subject == issuer.subject
    assert cert.serial_number != issuer.serial_number
    assert spki(cert) == spki(issuer)
    for signed in (cert, issuer):
        device.public_key().verify(signed.signature, signed.tbs_certificate_bytes,
                                   ec.ECDSA(hashes.SHA256()))
    ext = cert.extensions.get_extension_for_oid(DICE)
    assert ext.critical and ext.value.value == claims(record, authority)
    binding = issuer.extensions.get_extension_for_oid(BINDING)
    assert not binding.critical and binding.value.value == b"\x04\x20" + sha256(evidence).digest()


def enroll(ca="root"):
    csr = get("device", "csr")
    request = x509.load_der_x509_csr(csr)
    assert request.is_signature_valid and not request.extensions
    assert len(request.subject) == 1 and isinstance(request.public_key().curve, ec.SECP256R1)
    serial = request.subject.get_attributes_for_oid(x509.NameOID.SERIAL_NUMBER)[0].value
    assert len(serial) == 40 and len(bytes.fromhex(serial)) == 20
    Path("device.csr.der").write_bytes(csr)
    out = Path("issued.der")
    subprocess.run(["python3", "/src/dice/enroll.py", "--ca", ca + ".der",
                    "--key", ca + ".key", "--csr", "device.csr.der",
                    "--approved-sha256", sha256(csr).hexdigest(), "--out", out], check=True)
    out.replace("device.der")
    device = x509.load_der_x509_certificate(Path("device.der").read_bytes())
    assert spki(device) == spki(request)
    return device


def get(role, part):
    return subprocess.check_output(["./core-certs", role, part])


def reject(name, bad):
    path = Path(name)
    original = path.read_bytes()
    path.write_bytes(bad)
    try:
        r = subprocess.run(["./core-certs", "tls", "leaf"], capture_output=True)
        assert r.returncode == 1 and not r.stdout
    finally:
        path.write_bytes(original)


issue("other", None, "ca")
issue("server", "root", "serverAuth")
issue("owner", None, "ca")
authority = sha512(spki(x509.load_der_x509_certificate(Path("owner.der").read_bytes()))).digest()
record = struct.pack("<IIIIQ", 1, 1, 0, 0, 654483456) + os.urandom(192)
Path("uds").write_bytes(os.urandom(32))
Path("record").write_bytes(record)
Path("authority").write_bytes(authority)
assert not Path("device.der").exists()
trusted = Path("root.der").read_bytes()
assert get("device", "root") == trusted
seed = Path("uds").read_bytes()


def reject_tls(**env):
    failed = subprocess.run(["openssl", "req", "-new", "-key", uri("tls"), "-subj", "/CN=test"],
                            env={**os.environ, **env, "OPENSSL_CONF": config("core")},
                            capture_output=True, timeout=10)
    assert failed.returncode and not failed.stdout


for missing in (None, bytes(32), seed[:-1]):
    if missing is None:
        Path("uds").unlink()
    else:
        Path("uds").write_bytes(missing)
    assert get("device", "root") == trusted
    reject_tls()
    failed = subprocess.run(["./core-certs", "device", "csr"], capture_output=True)
    assert failed.returncode == 1 and not failed.stdout
Path("uds").write_bytes(seed)
before = x509.load_pem_x509_csr(without_enrollment())
Path("device.der").write_bytes(b"invalid")
assert spki(x509.load_pem_x509_csr(without_enrollment())) == spki(before)
Path("device.der").unlink()
device = enroll()
assert spki(x509.load_der_x509_csr(get("device", "csr"))) == spki(device)
print("PASS DeviceID CSR before enrollment, signature, stable key and missing UDS rejection", flush=True)
assert subprocess.check_output(["./core-certs", "device", "root"],
                               env={**os.environ, "EFW_TEST_UDS": "forbidden"}) == trusted
for fault in ("open", "invoke", "short", "long"):
    reject_tls(EFW_TEST_UDS=fault)
    for args in (("device", "csr"), ("tls", "leaf"), ("challenge", "evidence")):
        failed = subprocess.run(["./core-certs", *args], capture_output=True,
                                env={**os.environ, "EFW_TEST_UDS": fault})
        assert failed.returncode == 1 and not failed.stdout, fault
print("PASS public root skips derivation and failed system PTA replies release no output", flush=True)
for fault in ("open", "invoke", "pending", "disabled", "reserved", "unbound", "oversize"):
    setting = "EFW_TEST_OPEN_FAIL" if fault == "open" else "EFW_TEST_STATUS"
    reject_tls(**{setting: fault, "EFW_TEST_UDS": "forbidden"})
    for args in (("tls", "leaf"), ("device", "csr"), ("device", "root")):
        failed = subprocess.run(["./core-certs", *args], capture_output=True,
                                env={**os.environ, setting: fault, "EFW_TEST_UDS": "forbidden"})
        assert failed.returncode == 1 and not failed.stdout, fault
print("PASS identity TA rejects measurement session, command, state and length failures", flush=True)
evidence = subprocess.check_output(["./evidence", "cert"])
assert evidence == subprocess.check_output(["./evidence", "cert"])
subprocess.run(["./evidence", "stale"], check=True)
chain = get("tls", "intermediates")
assert chain == get("challenge", "intermediates")
assert chain.count(b"BEGIN CERTIFICATE") == 2
assert chain.endswith(device.public_bytes(serialization.Encoding.PEM))
issuer = x509.load_pem_x509_certificate(chain)
verify(evidence, issuer, device, record, authority)
Path("intermediates.pem").write_bytes(chain)
for role in ("challenge", "tls"):
    assert get(role, "evidence") == evidence
    leaf = get(role, "leaf")
    assert leaf == get(role, "leaf")
    Path("leaf.pem").write_bytes(leaf)
    cert = x509.load_pem_x509_certificate(leaf)
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    expected = "1.3.6.1.5.5.7.3.2" if role == "tls" else "2.25.59581949358681074320932904467845915357.2"
    assert list(usage) == [x509.ObjectIdentifier(expected)]
    assert cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature
    run("verify", "-CAfile", "root.pem", "-untrusted", "intermediates.pem", "leaf.pem")
    run("x509", "-in", "leaf.pem", "-noout", "-pubkey", "-out", role + ".pub")
    Path(role + ".der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
assert spki(before) == spki(x509.load_der_x509_certificate(Path("tls.der").read_bytes()))
print("PASS same TLS key before, during invalid and after valid enrollment")
assert Path("tls.pub").read_bytes() != Path("challenge.pub").read_bytes()
print("PASS enrolled DeviceID, evidence signature and claims, TLS issuer binding and role keys", flush=True)


def modified(original, index):
    if index < 0:
        index += len(original)
    return original[:index] + bytes([original[index] ^ 1]) + original[index + 1:]


def reject_claims(cert, measured, owner):
    try:
        verify(cert, issuer, device, measured, owner)
    except (AssertionError, InvalidSignature):
        return
    raise AssertionError("unexpected evidence accepted")


reject_claims(modified(evidence, len(evidence) - 1), record, authority)
for name, original, offsets in (("record", record, [8, 16, 24, 56, 88, 120, 152, 184]),
                                 ("authority", authority, [0])):
    for offset in offsets:
        changed = modified(original, offset)
        Path(name).write_bytes(changed)
        new = subprocess.check_output(["./evidence", "cert"])
        assert spki(x509.load_der_x509_certificate(new)) != spki(issuer)
        assert get("tls", "leaf") != Path("leaf.pem").read_bytes()
        reject_claims(evidence, changed if name == "record" else record,
                      changed if name == "authority" else authority)
        reject_claims(new, record, authority)
        Path(name).write_bytes(original)
for offset in (0, 4, 12):
    reject("record", modified(record, offset))
reject("authority", bytes(64))
reject("uds", bytes(32))
reject("uds", os.urandom(32))
device_bytes = Path("device.der").read_bytes()
reject("device.der", modified(device_bytes, len(device_bytes) - 1))
for invalid in (b"", device_bytes[:-1], device_bytes + b"x", bytes(2049)):
    reject("device.der", invalid)
public = Path("device.der")
public.rename("saved.der")
for kind in ("missing", "symlink", "fifo", "directory"):
    if kind == "symlink":
        public.symlink_to("saved.der")
    if kind == "fifo":
        os.mkfifo(public)
    if kind == "directory":
        public.mkdir()
    denied = subprocess.run(["./core-certs", "tls", "leaf"], capture_output=True, timeout=5)
    assert denied.returncode == 1 and not denied.stdout
    csr = subprocess.check_output(["./core-certs", "device", "csr"], timeout=5)
    assert spki(x509.load_der_x509_csr(csr)) == spki(device)
    if kind == "directory":
        public.rmdir()
    elif kind != "missing":
        public.unlink()
Path("saved.der").rename(public)
print("PASS DeviceID certificate reader rejects malformed files and CSR stays independent", flush=True)
# Replacing both public files must never replace the compiled trust anchor.
Path("root.der").write_bytes(Path("other.der").read_bytes())
assert get("device", "root") == trusted
print("PASS locked TA returns the compiled public root independently of UDS and Linux files")
assert get("tls", "leaf") == Path("leaf.pem").read_bytes()
enroll("other")
denied = subprocess.run(["./core-certs", "tls", "leaf"], capture_output=True)
assert denied.returncode == 1 and not denied.stdout
Path("root.der").write_bytes(trusted)
Path("device.der").write_bytes(device_bytes)
print("PASS embedded enrollment root resists replacement of both public files", flush=True)
saved_uds = Path("uds").read_bytes()
saved_device = Path("device.der").read_bytes()
Path("uds").write_bytes(os.urandom(32))
second = enroll()
assert spki(second) != spki(device)
assert get("tls", "leaf") != Path("leaf.pem").read_bytes()
Path("uds").write_bytes(saved_uds)
reject("device.der", second.public_bytes(serialization.Encoding.DER))
Path("device.der").write_bytes(saved_device)
assert get("tls", "leaf") == Path("leaf.pem").read_bytes()
print("PASS changes to measurements, SVN, authority, UDS, enrollment and stale fingerprint", flush=True)
exercise("core")


def packet(der):
    return len(der).to_bytes(2, "big") + der


def checker(pin, policy):
    def check(peer, measured, proof):
        verify_tls_peer(peer, measured, proof, device_der=pin, policy=policy)
    return check


policy = b"EFW-DICE-SPKI-v1" + record + authority + b"EFW-DICE-END--v1"
measured = issuer.public_bytes(serialization.Encoding.DER)
frame = packet(measured) + packet(evidence)
check = checker(saved_device, policy)
mutual_tls(check_peer=check, frame=frame)
for wrong in (packet(measured) + b"\x00\x00", modified(frame, -1),
              packet(evidence) + packet(measured)):
    mutual_tls(check_peer=check, frame=wrong, deny=True)
mutual_tls(check_peer=checker(second.public_bytes(serialization.Encoding.DER), policy),
           frame=frame, deny=True)
for index in (16 + 8, 16 + 56, 232):
    mutual_tls(check_peer=checker(saved_device, modified(policy, index)), frame=frame, deny=True)
for leaf in (Path("challenge.der").read_bytes(), modified(Path("tls.der").read_bytes(), -1)):
    try:
        check(leaf, measured, evidence)
    except ValueError:
        continue
    raise AssertionError("accepted wrong role or altered peer")
print("PASS live TLS peer evidence, missing, tampered, swapped, wrong DeviceID and boot policy")


# These synthetic inputs exercise both DER INTEGER leading-zero cases.
Path("uds").write_bytes(bytes(range(32)))
Path("authority").write_bytes(bytes(range(64)))
for svn, expected in ((9, "00cb5abe3aa00eb7320d65ba1fb466f2159ec302"),
                      (1147, "000b422a9ad68d3dd58f5369edda93a1b5ee947d")):
    record = struct.pack("<IIIIQ", 1, 1, svn, 0, 654483456) + bytes(range(192))
    Path("record").write_bytes(record)
    device = enroll()
    der = get("tls", "evidence")
    cert = x509.load_der_x509_certificate(der)
    assert cert.serial_number == int(expected, 16)
    assert cert.subject.get_attributes_for_oid(x509.NameOID.SERIAL_NUMBER)[0].value.lower() == expected
    issuer = x509.load_pem_x509_certificate(get("tls", "intermediates"))
    verify(der, issuer, device, record, bytes(range(64)))
    run("x509", "-inform", "DER", "-noout", "-serial", data=der)
print("PASS canonical evidence serials, preserved subject IDs and issuer signatures")

"""Opt-in RK3588 HIL test. Uses only public enrollment data and ephemeral test files."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
import dice_probe as probe
from dice.verify_peer import verify_tls_peer

LAB = ROOT / "output/dice-firmware-hqn_jmkl"
DEVICE = "936b0d75c8ef71d4ed8ef538d0298d7742a3387a83603f00182715d84c5b5d81"
PINS = probe.RuntimePins(
    "5621e20a3c6f3c925d3356bcae2b9d8136e9bde5046f26600fd6a8a5bc40e1e2",
    "dc25fe428358fcca785c5fab7d1f71eb2c36daeecc27801e933a59d3ab9c3a75",
    "00665427ebdfe9f51b36e7d3e3e369b1a98074d036c6931ed058cc0eba6b957e",
    (
        ("boot", 49176576, "6d5df23fb96440598ea203e859d9da6df87bf809c6e97eca4e04c57eb96efdc9"),
        ("recovery", 55597056, "da5badd3780c5748d3bc48f7ba944c8233e4e06ab88e357b6fd486ca64b8cb84"),
        ("rootfs", 663732224, "c1b82f4df3a5a2c6afccdc6fb594ba7351edab5f8c2d244a4717613ee26907a4"),
    ),
    "f1f8e7a36bf7c91dd35a738e278a1dd644142674f337fc14ee19828af1cda6b9",
)
DER = serialization.Encoding.DER


def b64(data):
    return base64.b64encode(data).decode()


def output(command):
    result = probe.board("cd /efw/bin\n" + command + " | base64")
    return base64.b64decode("".join(result.split()), validate=True)


def reverse(options):
    subprocess.run(["ssh", "-T", "workstation", f"adb -s {probe.SERIAL} reverse {options}"],
                   check=True, timeout=10)


@contextmanager
def tunnel(port):
    remote = 40000 + secrets.randbelow(20000)
    endpoint = f"tcp:{remote}"
    with subprocess.Popen(["ssh", "-N", "-o", "ExitOnForwardFailure=yes", "-R",
                           f"127.0.0.1:{remote}:127.0.0.1:{port}", "workstation"]) as ssh:
        try:
            time.sleep(1)
            probe.check(ssh.poll() is None, "SSH loopback forward failed")
            reverse(f"--no-rebind {endpoint} {endpoint}")
            try:
                yield remote
            finally:
                reverse("--remove " + endpoint)
        finally:
            ssh.terminate()


def serve(listener, ctx, device, policy, nonce, expected_leaf):
    with listener.accept()[0] as conn:
        conn.settimeout(15)
        with ctx.wrap_socket(conn, server_side=True) as tls:
            peer = tls.getpeercert(binary_form=True)
            probe.check(peer == expected_leaf and tls.version() == "TLSv1.3", "Wrong TLS peer")

            def read(n):
                data = bytearray()
                while len(data) < n:
                    part = tls.recv(n - len(data))
                    probe.check(part, "Truncated TLS input")
                    data.extend(part)
                return bytes(data)

            def frame():
                length = int.from_bytes(read(2), "big")
                probe.check(0 < length <= 2048, "Invalid proof length")
                return read(length)

            verify_tls_peer(peer, frame(), frame(), device_der=device, policy=policy)
            probe.check(read(len(nonce)) == nonce, "Wrong TLS request")
            tls.sendall(sha256(nonce).hexdigest().encode() + b"\n")
            tls.unwrap().close()


def mutual_tls(tmp, device, policy, leaf):
    key, cert = tmp / "server.key", tmp / "server.pem"
    subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-x509", "-days", "1", "-keyout", key, "-out", cert,
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                   check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(tmp / "ca.pem"))
    ctx.load_cert_chain(cert, key)
    nonce = secrets.token_bytes(32)
    directory = "/tmp/efw-tls-" + secrets.token_hex(12)
    with socket.socket() as sock, ThreadPoolExecutor(max_workers=1) as pool:
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        sock.settimeout(20)
        with tunnel(sock.getsockname()[1]) as port:
            server = pool.submit(serve, sock, ctx, device, policy, nonce, leaf)
            response = probe.board(f"""umask 077
mkdir {directory}
cd {directory}
trap 'rm -f ca.pem client.pem chain.pem issuer.der proof.der request; rmdir {directory}' EXIT
export PATH=/efw/bin:$PATH
echo {b64(cert.read_bytes())} | base64 -d >ca.pem
efw-dice-certs tls leaf >client.pem
efw-dice-certs tls intermediates >chain.pem
openssl x509 -in chain.pem -outform DER -out issuer.der
efw-dice-certs tls evidence >proof.der
for file in issuer.der proof.der; do
    n=$(wc -c < "$file")
    test "$n" -gt 0 && test "$n" -le 2048 || exit 1
    printf "$(printf '\\\\%03o\\\\%03o' $((n/256)) $((n%256)))"
    cat "$file"
done > request
echo {b64(nonce)} | base64 -d >>request
timeout 18 openssl s_client -tls1_3 -quiet -connect 127.0.0.1:{port} -verify_hostname localhost \\
    -attime {int(time.time())} -verify_return_error -CAfile ca.pem -cert client.pem \\
    -cert_chain chain.pem -key 'pkcs11:token=EFW-DICE;object=tls;type=private' < request""")
            server.result()
            probe.check(response == sha256(nonce).hexdigest(), "Missing verified TLS response")
    print("PASS hardware TLS 1.3 client authentication, live peer DICE evidence and nonce response")


def run(tmp):
    boot = probe.runtime_boot(PINS)
    ca = (LAB / "ca.der").read_bytes()
    device = (LAB / "device.der").read_bytes()
    policy = (LAB / "owner/inputs/dice-authority.bin").read_bytes()
    probe.check(sha256(ca).hexdigest() == PINS.ca and sha256(device).hexdigest() == DEVICE and
                sha256(policy[16:-16]).hexdigest() == PINS.record, "Untrusted local pins")
    probe.check(probe.board("/efw/bin/efw-dice-status") == policy[16:-16].hex() and
                output("./efw-dice-certs device root") == ca, "Wrong board policy")
    (tmp / "ca.pem").write_bytes(x509.load_der_x509_certificate(ca).public_bytes(serialization.Encoding.PEM))
    chain = output("./efw-dice-certs tls intermediates")
    probe.check(chain == output("./efw-dice-certs challenge intermediates") and
                chain.endswith(x509.load_der_x509_certificate(device).public_bytes(serialization.Encoding.PEM)),
                "Wrong DeviceID or issuer")
    (tmp / "chain.pem").write_bytes(chain)
    leaves = {}
    for role in ("tls", "challenge"):
        pem = output(f"./efw-dice-certs {role} leaf")
        leaves[role] = x509.load_pem_x509_certificate(pem)
        subprocess.run(["openssl", "verify", "-CAfile", "ca.pem", "-untrusted", "chain.pem"],
                       cwd=tmp, input=pem, check=True)
    challenge = leaves["challenge"]
    usage = challenge.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    probe.check(list(usage) == [x509.ObjectIdentifier("2.25.59581949358681074320932904467845915357.2")],
                "Wrong challenge role")
    nonce = secrets.token_bytes(32)
    signature = output(f"echo {b64(nonce)} | base64 -d | ./openssl dgst -sha256 "
                       "-sign 'pkcs11:token=EFW-DICE;object=challenge;type=private'")
    challenge.public_key().verify(signature, nonce, ec.ECDSA(hashes.SHA256()))
    for role, message in (("challenge", nonce + b"!"), ("tls", nonce)):
        try:
            leaves[role].public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            continue
        raise ValueError("Unexpected signature acceptance")
    print("PASS board challenge signature, altered nonce and wrong role rejection", flush=True)
    mutual_tls(tmp, device, policy, leaves["tls"].public_bytes(DER))
    probe.check(probe.board("cat /proc/sys/kernel/random/boot_id") == boot, "Boot changed")
    print(json.dumps(dict(boot=boot, device=DEVICE, **{
        role: sha256(cert.public_bytes(DER)).hexdigest() for role, cert in leaves.items()})))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory))

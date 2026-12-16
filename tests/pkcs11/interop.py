"""Exercise OpenSSL URI loading, ECDSA and TLS 1.3 on isolated loopback."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import ssl
import subprocess

os.umask(0o077)
os.environ["OPENSSL_CONF"] = "/dev/null"


def run(*args, config="/dev/null", fail=False, data=None, error=None):
    result = subprocess.run(["openssl", *args], env=dict(os.environ, OPENSSL_CONF=config),
                            input=data, capture_output=True, timeout=12)
    if (result.returncode != 0) != fail:
        raise RuntimeError(f"{args}: {result.returncode}: {result.stderr.decode()}")
    if error and error not in result.stderr:
        raise RuntimeError(result.stderr.decode())
    return result.stdout


def issue(name, parent, usage):
    key = name + ".key"
    run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key)
    run("req", "-new", "-key", key, "-subj", "/CN=" + name, "-out", name + ".csr")
    if usage == "ca":
        extensions = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign"
    else:
        extensions = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                      "extendedKeyUsage=" + usage)
    Path("ext").write_text(extensions + "\n")
    ca = ["-CA", parent + ".pem", "-CAkey", parent + ".key"] if parent else ["-signkey", key]
    run("x509", "-req", "-in", name + ".csr", "-extfile", "ext", "-days", "1",
        "-out", name + ".pem", *ca)
    run("x509", "-in", name + ".pem", "-outform", "DER", "-out", name + ".der")
    run("x509", "-in", name + ".pem", "-noout", "-pubkey", "-out", name + ".pub")


def config(module):
    path = Path(module + ".cnf")
    path.write_text(f"""openssl_conf = init
config_diagnostics = 1
[init]
providers = providers
[providers]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = /opt/ssl/lib/ossl-modules/pkcs11.so
pkcs11-module-path = {Path.cwd()}/{module}.so
pkcs11-module-cache-keys = false
pkcs11-module-login-behavior = never
activate = 1
""")
    return str(path)


def uri(role):
    return f"pkcs11:token=EFW-DICE;object={role};type=private"


def receive(tls, size):
    data = bytearray()
    while len(data) < size:
        part = tls.recv(size - len(data))
        if not part:
            raise ValueError("Truncated TLS input")
        data.extend(part)
    return bytes(data)


def serve(sock, ca, check_peer):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=ca)
    ctx.load_cert_chain("server.pem", "server.key")
    with sock.accept()[0] as conn:
        conn.settimeout(6)
        with ctx.wrap_socket(conn, server_side=True) as tls:
            assert tls.version() == "TLSv1.3"
            peer = tls.getpeercert(binary_form=True)
            assert peer == Path("tls.der").read_bytes()
            if check_peer:
                try:
                    parts = []
                    for _ in range(2):
                        size = int.from_bytes(receive(tls, 2), "big")
                        if not 0 < size <= 2048:
                            raise ValueError("Invalid attestation frame")
                        parts.append(receive(tls, size))
                    check_peer(peer, *parts)
                except ValueError:
                    tls.sendall(b"denied\n")
                    tls.unwrap().close()
                    return
            assert receive(tls, 8) == b"request\n"
            tls.sendall(b"authenticated\n")
            tls.unwrap().close()


def mutual_tls(ca="root.pem", chain=True, *, check_peer=None, frame=b"", deny=False):
    with socket.socket() as sock, ThreadPoolExecutor(max_workers=1) as pool:
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(8)
        sock.listen(1)
        server = pool.submit(serve, sock, ca, check_peer)
        extra = ["-cert_chain", "intermediates.pem"] if chain else []
        negative = not chain or ca != "root.pem"
        payload = frame if deny else frame + b"request\n"
        reply = run("s_client", "-connect", "127.0.0.1:" + str(sock.getsockname()[1]),
                    "-tls1_3", "-quiet", "-verify_return_error", "-verify_hostname", "server",
                    "-CAfile", "root.pem", "-cert", "leaf.pem", "-key", uri("tls"), *extra,
                    config=conf, data=payload, fail=negative)
        try:
            server.result()
        except ssl.SSLCertVerificationError:
            if not negative:
                raise
        else:
            assert not negative and reply == (b"denied\n" if deny else b"authenticated\n")


def exercise(module):
    global conf
    conf = config(module)
    assert b"pkcs11" in run("list", "-providers", config=conf)
    message = os.urandom(32)
    sign = ("dgst", "-sha256", "-sign", uri("challenge"))
    if module == "fixture":
        run(*sign, data=message, config=config("absent"), fail=True)
    run("dgst", "-sha256", "-sign", uri("issuer"), data=message, config=conf, fail=True)
    Path("proof").write_bytes(run(*sign, data=message, config=conf))
    for name, data in (("challenge", message), ("tls", message), ("challenge", message + b"!")):
        run("dgst", "-sha256", "-verify", name + ".pub", "-signature", "proof",
            data=data, fail=name != "challenge" or data != message)
    print("PASS OpenSSL challenge signature, wrong role and altered challenge", flush=True)
    mutual_tls()
    mutual_tls(chain=False)
    mutual_tls(ca="other.pem")
    run("s_client", "-connect", "127.0.0.1:1", "-cert", "leaf.pem", "-key", uri("challenge"),
        config=conf, fail=True, error=b"key values mismatch")
    print("PASS TLS 1.3 mutual authentication, peer leaf, application data and chain failures")


if __name__ == "__main__":
    print(run("version").decode().strip(), flush=True)
    issue("root", None, "ca")
    issue("other", None, "ca")
    issue("issuer", "root", "ca")
    issue("server", "root", "serverAuth")
    issue("tls", "issuer", "clientAuth")
    issue("challenge", "issuer", "codeSigning")
    for role in ("challenge", "tls"):
        for part, label in (("leaf", role), ("intermediates", "issuer")):
            exported = subprocess.check_output(["./certs", role, part])
            assert ssl.PEM_cert_to_DER_cert(exported.decode()) == Path(label + ".der").read_bytes()
            Path(part + ".pem").write_bytes(exported)
    issuer = Path("issuer.der").read_bytes()
    for bad in (issuer[:-1], b"\x30\x80\x00\x00", b"\x30\x82\x00", issuer + b"x"):
        Path("issuer.der").write_bytes(bad)
        result = subprocess.run(["./certs", "tls", "leaf"], capture_output=True)
        assert result.returncode == 1 and not result.stdout
    Path("issuer.der").write_bytes(issuer)
    for client in ("./absent-certs", "./certs"):
        result = subprocess.run([client, "device", "csr"], capture_output=True)
        assert result.returncode == 1 and not result.stdout
    result = subprocess.run(["./absent-certs", "tls", "leaf"], capture_output=True)
    assert result.returncode == 1 and not result.stdout
    print("PASS certificate export, malformed chain rejection and missing TA", flush=True)
    subprocess.run(["./check"], check=True, timeout=10)
    exercise("fixture")
    Path("issuer.der").unlink()
    request = run("req", "-new", "-key", uri("tls"), "-subj", "/CN=rk3588", config=conf)
    run("req", "-noout", "-verify", data=request)
    assert run("req", "-pubkey", "-noout", data=request) == Path("tls.pub").read_bytes()
    run("req", "-new", "-key", uri("challenge"), "-subj", "/CN=invalid", config=conf, fail=True)
    mutual_tls()
    print("PASS OpenSSL CSR and application-supplied TLS chain without token certificates")

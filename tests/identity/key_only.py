"""Exercise the real TLS commands through OpenSSL without a DeviceID."""
from pathlib import Path
import subprocess

from cryptography import x509

import interop
from interop import config, run, uri


def request():
    conf = config("core")
    data = run("req", "-new", "-key", uri("tls"), "-subj", "/CN=rk3588", config=conf)
    csr = x509.load_pem_x509_csr(data)
    assert csr.is_signature_valid
    return data


def without_enrollment():
    for args in (("tls", "leaf"), ("tls", "intermediates"), ("tls", "evidence"),
                 ("challenge", "leaf")):
        denied = subprocess.run(["./core-certs", *args], capture_output=True)
        assert denied.returncode == 1 and not denied.stdout
    conf = config("core")
    run("dgst", "-sha256", "-sign", uri("challenge"), config=conf, data=b"test", fail=True)
    certificates = run("storeutl", "-certs", "pkcs11:token=EFW-DICE;type=cert", config=conf)
    assert b"BEGIN CERTIFICATE" not in certificates
    return request()


if __name__ == "__main__":
    # The test CA and software peer are independent of the TA's enrollment root.
    assert not Path("device.der").exists()
    csr = without_enrollment()
    assert run("req", "-in", "/dev/stdin", "-pubkey", "-noout", data=csr) == Path("expected.pub").read_bytes()
    run("req", "-new", "-x509", "-newkey", "ED25519", "-nodes", "-subj", "/CN=Firewall",
        "-keyout", "app.key", "-out", "root.pem", "-addext", "basicConstraints=critical,CA:TRUE")
    run("req", "-new", "-newkey", "ED25519", "-nodes", "-subj", "/CN=server",
        "-keyout", "server.key", "-out", "server.csr")
    Path("gateway.csr").write_bytes(csr)
    for name, usage, out in (("server", "serverAuth", "server.pem"), ("gateway", "clientAuth", "leaf.pem")):
        Path("app.ext").write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=" + usage + "\n")
        run("x509", "-req", "-in", name + ".csr", "-CA", "root.pem", "-CAkey", "app.key",
            "-extfile", "app.ext", "-out", out)
    run("x509", "-in", "leaf.pem", "-outform", "DER", "-out", "tls.der")
    Path("intermediates.pem").write_bytes(Path("root.pem").read_bytes())
    interop.conf = config("core")
    interop.mutual_tls()
    print("PASS no embedded enrollment root or DeviceID: same TLS key, CSR, application CA and mTLS")

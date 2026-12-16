# ATK-DLRK3588 firmware

Build Linux 6.1 firmware for the 正点原子 ATK-DLRK3588, sign it with your
own key, and test it on a USB-connected board. The Linux host handles
development and builds. A Windows workstation can provide remote access
to the board over ADB and UART.

This repository tracks patches and additional files against the
[2026-04-17 vendor SDK](manifest/archive.json). Obtain the matching archive
from ATK. The SDK, toolchains, signing keys and firmware images stay local.

**[中文上手指南](docs/efw.md)** · [Linux setup and board testing](docs/local-development.md) · [Offline signing](signing/README.md) · [Use DICE with OpenSSL](#use-dice-with-openssl) · [Build firmware](#build-your-first-image)

## Use DICE with OpenSSL

These commands generate `key.pem` and `cert.pem` for an application on an
[enrolled RK3588 running the DICE lab firmware](dice/README.md#choose-a-workflow).
The standard profile 06 image does not include this runtime.

Both approaches use the same DICE TLS key. **`key.pem` contains a PKCS#11
reference.** The private key stays in OP-TEE. Choose one certificate chain.

- **Approach 1** uses the DICE chain for TLS client authentication with a
  peer that trusts the DICE enrollment root.
- **Approach 2** uses the application's CA and identity format. Start here
  for an existing application that loads two PEM files through OpenSSL.
  The peer sees the application chain and receives no DICE evidence from it.

### Create key.pem on the enrolled board

Run in a new private directory. The firmware's OpenSSL configuration
ends in the PKCS#11 provider section. Enable its PEM encoder in a local copy.

```sh
set -eu
umask 077
export PATH="/efw/bin:$PATH"
export LD_LIBRARY_PATH=/efw/lib
export OPENSSL_CONF=/efw/etc/openssl.cnf
cp "$OPENSSL_CONF" encode.cnf
printf '\npkcs11-module-encode-provider-uri-to-pem = true\npkcs11-module-load-behavior = early\n' >> encode.cnf
OPENSSL_CONF="$PWD/encode.cnf" openssl pkey \
    -in 'pkcs11:token=EFW-DICE;object=tls;type=private' -out key.pem
grep -q '^-----BEGIN PKCS#11 PROVIDER URI-----' key.pem
```

### Approach 1 — Export the DICE chain

On the board, put the client certificate first, followed by its intermediates.

```sh
efw-dice-certs tls leaf > cert.pem
efw-dice-certs tls intermediates >> cert.pem
```

### Approach 2 — Request an application certificate

On the board, sign a certificate signing request (CSR) with `key.pem`.
The example uses the gateway ID `rk3588`.

```sh
openssl req -new -sha256 -key key.pem -subj /CN=rk3588 -out gateway.csr
```

Send only `gateway.csr` to the application CA. On the signing host, use
the existing application's CA certificate and key. This lab example uses
a directly trusted RSA CA and the gateway's DNS name for `rk3588`. The
gateway acts as a client upstream and a server downstream.

```sh
set -eu
gateway_hash=$(printf %s rk3588 | sha256sum | cut -c1-48)
cat > gateway.ext <<EOF_EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth,serverAuth
subjectAltName=DNS:${gateway_hash}.gateway.efw.invalid
EOF_EXT
openssl x509 -req -in gateway.csr -CA ca.pem -CAkey ca.key \
    -CAcreateserial -days 1 -sha256 -extfile gateway.ext -out cert.pem
```

Return `cert.pem` to the board alongside `key.pem`. Keep `ca.key` on the
signing host. If the application pins certificates, register the new
`cert.pem` fingerprint with its peers.

### Load the files

Launch the application with `LD_LIBRARY_PATH=/efw/lib` and
`OPENSSL_CONF=/efw/etc/openssl.cnf`. The loader must support the PKCS#11
provider's PEM format. For a quick check in the same board shell, run

```sh
python3 -c 'import ssl; ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain("cert.pem", "key.pem")'
```

## Build your first image

Use an x86-64 Linux host with Docker, Python 3.9+ and about 250 GiB free.
Check the [host prerequisites](docs/efw.md#1-初始化) before running these
commands from the repository root. Set `ARCHIVE` to the vendor tarball path.

```sh
./efw setup --archive "$ARCHIVE"
./efw build -j 4
```

Setup verifies the archive, prepares the pristine and patched SDK trees,
downloads the pinned Buildroot dependencies and builds the container images.
For a direct HTTPS download, use `./efw setup --sdk-url "$SDK_URL"` instead.

| Build | Command | Output under `output/` |
| --- | --- | --- |
| Verified boot, default profile 06 | `./efw build -j 4` | `build-06-*/profile-06/owner/` signing bundle |
| Stock unsigned profile 01 | `./efw build --profile 01` | `build-01-*/stock-01/update.img` |
| DICE lab variant of profile 06 | `./efw dice firmware` | Separate lab signing bundle, measurement only by default |

## Sign profile 06

Choose one signing workflow. Check the selected bundle and manifest digest
first. A failed build leaves the previous successful profile 06 selection
in place. DICE builds require [explicit bundle selection](dice/README.md#bind-an-owner-public-key).

**Local testing.** [Generate a test key and certificate](signing/README.md#sign-with-your-own-key),
set `KEY` and `CERT` to their paths, and choose a new output directory.

```sh
./efw sign --key "$KEY" --cert "$CERT" --out output/signed-01
./efw verify --cert "$CERT" --image output/signed-01/update.img
```

**Offline signing.** Run `./efw export-signing` and transfer the printed
handoff directory to the [signing host](signing/README.md#receiving-an-exported-signing-package).
Send both digests through an independent trusted channel. The signer needs
no SDK checkout. Authenticate the bundle and executable tools before
using a private key.

Profile 06 relies on the installed SPL to verify the boot chain. The signed
initramfs authenticates the read-only SquashFS root through dm-verity.
BootROM enforcement and rollback protection remain outside this profile.
Routine builds and board tests require no OTP or RPMB programming.

## Develop and test

Edit `sdk/development/` and repeat `./efw build` to reuse intermediate
outputs. Keep `sdk/pristine/` unchanged. Git ignores both trees, so export
source changes before committing them.

```sh
./efw export           # Preview the SDK changes
./efw export --write   # Update tracked patches, overlays and manifests
git status --short
git diff -- patches overlay manifest
```

- [SDK changes](docs/customizations.md) explains how profile 06 differs from stock.
- [SDK preparation](docs/preparation.md) and [clean release builds](generation/README.md) cover reproducible rebuilds.
- [Remote board tests](docs/local-development.md#test-on-the-windows-host) cover flashing and independent readback. Back up board data before updating.
- [DICE hardware results](dice/README.md#physical-dice-test-on-2026-12-15) cover OpenSSL challenge signing and TLS 1.3 client authentication across a warm reboot.

GitHub runs lightweight source checks. Full firmware builds require the
vendor SDK. Hardware tests also require the board and the matching test artifacts.

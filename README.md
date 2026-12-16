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

**Current limitation.** The firewall uses DICE only to derive the
hardware-bound TLS key. OP-TEE signs with that key, and the firewall CA
issues the gateway certificate. The firewall does not use the DICE
certificate chain, so peers cannot verify the board’s boot measurements
through TLS. A future release should verify the DICE chain and attestation
evidence against an approved firmware policy.

On a HUK-provisioned board running the [TLS-enabled lab firmware](dice/README.md#enable-tls-signing),
the firewall’s `--secure` workflow handles the CSR and certificate automatically.
No DeviceID enrollment is required. The older December 15 image still
requires enrollment until you update it.

For manual OpenSSL use, create `key.pem` and choose one of the two options below.

### Create the DICE key reference

```sh
openssl genpkey -algorithm EC -propquery provider=pkcs11 -pkeyopt dice:tls -out key.pem
```

`key.pem` references the board’s existing P-256 TLS key. The private key
stays in OP-TEE.

### Option A — Generate a self-signed certificate for testing

```sh
openssl req -new -x509 -key key.pem -subj /CN=rk3588 -days 365 -out cert.pem
```

### Option B — Generate a certificate signing request (CSR)

Use the subject and any subject alternative names required by your
application’s certificate authority (CA). This example uses `rk3588`.

```sh
openssl req -new -key key.pem -subj /CN=rk3588 -out request.csr
```

Send `request.csr` to the CA and save the issued certificate as `cert.pem`.

With either option, use `cert.pem` and `key.pem` together with the firmware’s
OpenSSL. Enrolled boards can also [export the original DICE certificate chain](dice/README.md#certificate-options).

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

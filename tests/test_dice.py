"""Exercise the wire protocol with ephemeral software fixtures only."""
import io
import tarfile
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import dice_probe as probe


def openssl(*args, data=b""):
    return subprocess.check_output(["openssl", *args], input=data)


def sign(key, context, nonce):
    public = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-65:]
    message = b"efw/lab/probe/v1/" + context.encode() + b"\0" + nonce
    sig = openssl("dgst", "-sha256", "-sign", key, data=message)
    size = sig[3]
    r = int.from_bytes(sig[4:4+size], "big")
    s = int.from_bytes(sig[6+size:], "big")
    return public + r.to_bytes(32, "big") + s.to_bytes(32, "big")


class ProbeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.keys = {}
        for c in "AB":
            key = Path(tmp.name) / c
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key)
            self.keys[c] = key
        self.challenges = [(c, os.urandom(32)) for c in "ABAB"]

    def responses(self, choices):
        return [sign(self.keys[k], c, nonce).hex()
                for k, (c, nonce) in zip(choices, self.challenges)]

    def test_verified_contexts_and_negatives(self):
        result = self.responses("ABAB")
        keys = probe.verify_run(self.challenges, result)
        self.assertNotEqual(keys["A"], keys["B"])
        for choices, reason in [("AAAA", "share"), ("ABBB", "Unstable")]:
            with self.assertRaisesRegex(ValueError, reason):
                probe.verify_run(self.challenges, self.responses(choices))
        for damaged in [result[1], result[2], "04"]:
            with self.assertRaises(ValueError):
                probe.verify_run(self.challenges, [damaged, *result[1:]])

    def test_missing_derivation_is_not_a_success(self):
        with self.assertRaisesRegex(ValueError, "HUK derivation unavailable"):
            probe.verify_run(self.challenges, ["TA_NO_DATA"] * 4)
        with self.assertRaisesRegex(ValueError, "Inconsistent"):
            probe.verify_run(self.challenges, ["TA_NO_DATA"] * 3 + ["04"])

    def test_readback_mismatch_before_staging(self):
        boot = "0" * 36
        info = ("ATK-DLRK3588 Board\n6.1.141\nvroot\n" + boot +
                "\ntmpfs /tmp tmpfs rw\noptee: revision 4.9\nready")
        expected = [probe.UBOOT_SHA + "  -", probe.VROOT_SHA + "  /dev/dm-0", boot]
        for i in range(3):
            values = expected.copy()
            values[i] = "changed"
            with patch.object(probe, "board", side_effect=[info, "\n".join(values)]), \
                    patch.object(probe, "probe_archive") as archive:
                with self.assertRaisesRegex(ValueError, "Unexpected boot partition"):
                    probe.run_test()
                archive.assert_not_called()

    def test_exact_staged_bytes(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(probe, "ROOT", Path(tmp)), \
                patch.object(probe, "diagnostic_client", return_value=b"probe"), \
                patch.dict(probe.PINS, {k: sha256(k.encode()).hexdigest() for k in probe.PINS}):
            folder = Path(tmp) / "output/dice-firmware-abc"
            for k in probe.PINS:
                (folder / k).parent.mkdir(parents=True, exist_ok=True)
                (folder / k).write_bytes(k.encode())
            selected, data = probe.probe_archive()
            self.assertEqual(selected, folder)
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(archive.getnames(), list(probe.FILES))
                self.assertEqual(archive.extractfile("probe").read(), b"probe")
                self.assertEqual(archive.extractfile(probe.TA).read(), probe.TA.encode())
            ta = folder / probe.TA
            ta.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Unexpected probe artifact"):
                probe.probe_archive()
            ta.rename(folder / "other")
            ta.symlink_to(folder / "other")
            with self.assertRaisesRegex(ValueError, "Invalid probe input"):
                probe.probe_archive()

    def test_unverified_vendor_fails_before_staging(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(probe, "ROOT", Path(tmp)):
            out = Path(tmp) / "output"
            out.mkdir()
            (out / ".dice-latest").write_text("dice-probe-fixture")
            info = ("ATK-DLRK3588 Board\n6.1.141\nvroot\n" + "0"*36 +
                    "\ntmpfs /tmp tmpfs rw\noptee: revision 3.13 (1e844e4c)\nready")
            with patch.object(probe, "board", return_value=info) as board:
                with self.assertRaisesRegex(ValueError, "upstream BL32 port"):
                    probe.run_test()
                board.assert_called_once()

class UpstreamPolicy(unittest.TestCase):
    def test_policy_drift(self):
        from dice.check import EXPECTED, validate
        config = "\n".join(k + "=" + v for k, v in EXPECTED.items())
        symbols = "00 T tee_otp_get_hw_unique_key\n01 T rockchip_otp_write_secure"
        linked = "platform_rk3588.o"
        validate(config, symbols, linked)
        for key in ("CFG_RK_SECURE_BOOT", "CFG_RPMB_FS", "CFG_RPMB_WRITE_KEY"):
            with self.assertRaises(ValueError):
                validate(config + "\n" + key + "=y", symbols, linked)
        for obj in ("rk_secure_boot.o", "tee_rpmb_fs.o"):
            with self.assertRaises(ValueError):
                validate(config, symbols, linked + " " + obj)
        with self.assertRaises(ValueError):
            validate(config, symbols.replace(" T ", " W "), linked)

    def test_readonly_boot_policy(self):
        from dice.check import EXPECTED, validate
        opts = dict(EXPECTED, CFG_CORE_DYN_SHM="n", CFG_EXTERNAL_DT="n")
        config = "\n".join(k + "=" + v for k, v in opts.items())
        symbols = "00 T tee_otp_get_hw_unique_key\n01 T rockchip_otp_read_secure"
        linked = "platform_rk3588.o"
        validate(config, symbols, linked, "readonly")
        for name in ("rockchip_otp_write_secure", "persist_huk", "generate_huk"):
            with self.assertRaisesRegex(ValueError, "provisioning"):
                validate(config, symbols + "\n02 T " + name, linked, "readonly")
            with self.assertRaisesRegex(ValueError, "provisioning"):
                validate(config, symbols, linked + " " + name, "readonly")
        for option in ("CFG_CORE_DYN_SHM", "CFG_EXTERNAL_DT", "CFG_RK_SECURE_BOOT",
                       "CFG_RPMB_FS", "CFG_RPMB_WRITE_KEY"):
            with self.assertRaises(ValueError):
                validate(config + "\n" + option + "=y", symbols, linked, "readonly")
        with self.assertRaises(ValueError):
            validate(config, symbols, linked, "unexpected")

    def test_load_bounds(self):
        from dice.check import validate_layout
        headers = """Entry point 0x8400000
 LOAD 0x010000 0x8400000 0x8400000 0x74000 0x9b000 RWE 0x10000
 LOAD 0x090000 0x8600000 0x8600000 0x05000 0x05000 RW 0x10000"""
        validate_layout(headers, 0x200000)
        for size in (0, 0x200001):
            with self.assertRaises(ValueError):
                validate_layout(headers, size)
        for bad in ("", headers.replace("RWE", "RW"),
                    headers.replace("0x8400000", "0x30000000", 1),
                    headers.replace("0x8600000", "0x9200000"),
                    headers.replace("0x05000 RW", "0xc00001 RW")):
            with self.assertRaises(ValueError):
                validate_layout(bad, 0x76000)


class BootTests(unittest.TestCase):
    def test_shared_memory_abi(self):
        with tempfile.TemporaryDirectory() as tmp:
            includes = Path(tmp) / "optee_include"
            includes.mkdir()
            for name in ("OpteeClientRPC.h", "teesmc.h", "teesmc_v2.h"):
                (includes / name).touch()
            exe = Path(tmp) / "shm"
            subprocess.run(["cc", "-Wall", "-Werror", "-I", tmp,
                            Path(__file__).with_name("dice-shm.c"), "-o", exe], check=True)
            subprocess.run([exe], check=True, capture_output=True)

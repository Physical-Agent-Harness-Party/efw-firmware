"""Exercise the wire protocol with ephemeral software fixtures only."""
import io
import json
import tarfile
from hashlib import sha256
import os
from pathlib import Path
import struct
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
        symbols += "\n02 T plat_init_soft_prng\n03 T platform_secure_ddr_region"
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
        symbols += "\n02 T plat_init_soft_prng\n03 T platform_secure_ddr_region"
        symbols += "\n04 T efw_measure_smc"
        linked = "platform_rk3588.o"
        validate(config, symbols, linked, "readonly")
        for name in ("efw_measure_smc", "plat_init_soft_prng", "platform_secure_ddr_region"):
            with self.assertRaisesRegex(ValueError, "Missing strong symbol"):
                validate(config, symbols.replace(name, "absent"), linked, "readonly")
        for name in ("rockchip_otp_write_secure", "persist_huk", "generate_huk", "provision_blank_huk"):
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
    def test_uboot_alternate_handlers(self):
        from dice.uboot import EXITS, verify_exits
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            config = ('CONFIG_ROCKCHIP_CMD=""\nCONFIG_CONSOLE_DISABLE_CLI=y\n'
                      'CONFIG_ROCKCHIP_FIT_NO_OTP=y\nCONFIG_FIT_SIGNATURE=y\n'
                      'CONFIG_CMD_BOOT_FIT=y\nCONFIG_ENV_IS_NOWHERE=y\n')
            (work / ".config").write_text(config)
            call = "4: 94000000 bl 800 <efw_disable_boot>"
            bodies = [f"0000 <{handler}>:\n 0: a9bf7bfd stp x29, x30, [sp, #-16]!\n {call}\n"
                      for handler, _ in EXITS.values()]
            self.assertEqual(len(bodies), 5)
            asm = work / "uboot.asm"
            asm.write_text("\n".join(bodies))
            verify_exits(work)
            for i, body in enumerate(bodies):
                for wrong in ("", body + "\n" + body,
                              body.replace(call, "4: 94000000 bl 810 <usb_gadget_initialize>\n " + call),
                              body.replace(call, "4: b9000001 str w1, [x0]\n " + call)):
                    asm.write_text("\n".join(bodies[:i] + [wrong] + bodies[i+1:]))
                    with self.assertRaises(ValueError):
                        verify_exits(work)
            asm.write_text("\n".join(bodies))
            for wrong in (config.replace("DISABLE_CLI=y", "DISABLE_CLI=n"), config + "CONFIG_CMD_GO=y\n"):
                (work / ".config").write_text(wrong)
                with self.assertRaises(ValueError):
                    verify_exits(work)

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

    def test_measurement_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            for header in ("optee_include/OpteeClientRPC.h", "optee_include/teesmc.h",
                           "u-boot/sha256.h"):
                path = Path(tmp) / header
                path.parent.mkdir(exist_ok=True)
                path.touch()
            exe = Path(tmp) / "measure"
            subprocess.run(["cc", "-Wall", "-Werror", "-I", tmp,
                            Path(__file__).with_name("dice-measure.c"), "-o", exe], check=True)
            subprocess.run([exe], check=True, capture_output=True)

    def test_selected_dtb(self):
        from dice.measure import selected_dtb, PANEL
        data = bytearray(512 * 5)
        struct.pack_into("<4s4xBBBxI", data, 0, b"RSCE", 1, 1, 1, 2)
        for i, name in enumerate((b"rk-kernel.dtb", PANEL), 1):
            struct.pack_into("<4s220s36xII", data, i * 512, b"ENTR", name, i + 2, 128)
            struct.pack_into(">IIB", data, (i + 2) * 512, 0xd00dfeed, 80, i)
        self.assertEqual(selected_dtb(data), data[2048:2128])
        for offset, value in ((0, b"X"), (12, b"\xff"), (516, PANEL), (1028, b"X"),
                              (1284, b"\x01"), (1288, b"\xff\xff"), (2048, b"X"),
                              (2055, b"\xff")):
            bad = data.copy()
            bad[offset:offset + len(value)] = value
            with self.assertRaises(ValueError):
                selected_dtb(bad)


class StatusTests(unittest.TestCase):
    def test_runtime_requires_denial_and_active_provider(self):
        record = bytes(280)
        lines = [record.hex(), record.hex(), "PASS identity TA denied both operations for both roles",
                 "default", "version: 3.5.10", "status: active", "pkcs11", "version: 1.3.0",
                 "status: active", "pkcs11 @ pkcs11"]
        for role in ("tls", "challenge"):
            lines.extend(["DICE identity unavailable or malformed", "cert=1",
                          f"Could not find private key from pkcs11:token=EFW-DICE;object={role};type=private",
                          "sign=1"])
        lines.append("boot")
        for profile in (probe.PREVIOUS, probe.CURRENT):
            pins = profile._replace(record=sha256(record).hexdigest())
            expected = lines.copy()
            if pins.ca:
                expected[2] = "PASS identity TA denied enrollment and all three operations for both roles"
                expected[-1:-1] = [pins.ca + "  -", "DICE enrollment request unavailable", "csr=1",
                                   "DICE identity unavailable or malformed", "tls-evidence=1",
                                   "DICE identity unavailable or malformed", "challenge-evidence=1"]
            probe.verify_runtime(expected, "boot", pins)
            for i in range(len(expected)):
                bad = expected.copy()
                bad[i] = "unexpected"
                with self.assertRaises(ValueError):
                    probe.verify_runtime(bad, "boot", pins)
            with self.assertRaises(ValueError):
                probe.verify_runtime(["ff"*280]*2 + expected[2:], "boot", pins)

    def test_runtime_stops_on_partition_mismatch(self):
        with patch.object(probe, "checked_boot", return_value=("boot", [])), \
                patch.object(probe, "board", return_value="wrong") as call:
            with self.assertRaisesRegex(ValueError, "Unexpected partition"):
                probe.runtime_test()
            self.assertEqual(call.call_count, 1)

    def test_record_and_boot_must_match(self):
        record = bytes(range(216))
        good = record.hex()
        other = "ff" + good[2:]
        with patch.object(probe, "STATUS_RECORD", sha256(record).hexdigest()):
            probe.verify_status([good, good, "boot"], "boot")
            for lines in ([good], [good, good, "reset"], [good, other, "boot"],
                          [other, other, "boot"], [good[:-2], good[:-2], "boot"],
                          ["z" * 432, "z" * 432, "boot"]):
                with self.assertRaises(ValueError):
                    probe.verify_status(lines, "boot")

    def test_status_rejects_old_port_and_wrong_uboot(self):
        boot = "0" * 36
        info = ("ATK-DLRK3588 Board\n6.1.141\nvroot\n" + boot +
                "\ntmpfs /tmp tmpfs rw\noptee: revision 4.11\nready")
        old = "\n".join([probe.UBOOT_SHA + "  -", probe.VROOT_SHA + "  /dev/dm-0", boot])
        for replies in ([info.replace("4.11", "4.9")], [info, old]):
            with patch.object(probe, "board", side_effect=replies), \
                    patch.object(probe, "diagnostic_client") as build:
                with self.assertRaises(ValueError):
                    probe.status_test()
                build.assert_not_called()

    def test_success_report_keeps_selected_build_metadata(self):
        for current in (False, True):
            version = "4.11" if current else "4.9"
            pins = probe.MEASUREMENT_PINS if current else probe.PINS
            info = ["model", "6.1.141", "vroot", "boot", "tmpfs", "optee: revision " + version, "ready"]
            with tempfile.TemporaryDirectory() as tmp, \
                    patch.object(probe, "status_test" if current else "checked_boot",
                                 return_value=("boot", info)), \
                    patch.object(probe, "probe_archive", return_value=(Path(tmp), b"archive")) as archive, \
                    patch.object(probe, "board", side_effect=["created", "a\nb\na\nb\nboot", ""]) as remote, \
                    patch.object(subprocess, "run"), patch("builtins.print"), \
                    patch.object(probe, "verify_run", return_value={"A": "a", "B": "b"}):
                probe.run_test(current)
                archive.assert_called_once_with(pins)
                script = remote.call_args_list[1].args[0]
                self.assertLess(script.index('boot_id)" = "boot"'), script.index("./supplicant"))
                report = json.loads((Path(tmp) / "first.json").read_text())
                self.assertEqual(report["ta_sha256"], pins[probe.TA])
                self.assertEqual(report["kernel"], info[1])
                self.assertEqual(report["tee"], info[-2])
                self.assertEqual(report, json.loads((Path(tmp) / "boot.json").read_text()))

    def test_measurement_probe_requires_same_boot_before_ta(self):
        with patch.object(probe, "checked_boot", return_value=("old", [])), \
                patch.object(probe, "diagnostic_client", return_value=b"status"), \
                patch.object(probe, "board", side_effect=["created", "x\nx\nnew", ""]), \
                patch.object(subprocess, "run"), patch.object(probe, "probe_archive") as archive:
            with self.assertRaisesRegex(ValueError, "boot changed"):
                probe.run_test(True)
            archive.assert_not_called()

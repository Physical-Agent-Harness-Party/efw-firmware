"""Adapt pinned sources only in the isolated build directory."""
from pathlib import Path
import shutil

mbed = Path("os/lib/libmbedtls")
config = mbed / "include/mbedtls_config_uta.h"
text = config.read_text()
anchor = "#define MBEDTLS_ECDSA_C"
assert text.count(anchor) == 1
config.write_text(text.replace(anchor, anchor + """
#define MBEDTLS_HMAC_DRBG_C
#define MBEDTLS_HKDF_C
#define MBEDTLS_ECDSA_DETERMINISTIC"""))
ta = Path("identity")
shutil.copytree("/src/dice/identity", ta)
for path in ("pkcs11/identity.h", "measure.h"):
    shutil.copy(Path("/src/dice") / path, ta)
shutil.copytree("upstream/include/dice", ta / "dice")
for config in ("mbedtls_ecdsa_p256/dice/config.h", "default/dice/profile_name.h"):
    shutil.copy(ta / "dice/config" / config, ta / "dice")
for name in ("dice.c", "utils.c", "clear_memory.c"):
    shutil.copy(Path("upstream/src") / name, ta)
# Keep upstream's seed-to-key operation and deterministic ECDSA. Replace
# the public-data DRBG for certificate blinding with the platform RNG.
s = Path("upstream/src/mbedtls_ops.c").read_text()
i = s.index("  // This implementation is deterministic")
j = s.index("  uint8_t tmp_buffer[DICE_MAX_CERTIFICATE_SIZE];", i)
s = s[:i] + s[j:]
s = s.replace("mbedtls_hmac_drbg_random, &drbg);", "identity_random, NULL);")
s = s.replace("  mbedtls_hmac_drbg_free(&drbg);", "")
assert "identity_random, NULL);" in s and "&drbg" not in s
# The pinned default profile has no name. Do not pass a literal NULL to strlen.
s = s.replace("strlen(DICE_PROFILE_NAME)", "0")
assert "#define DICE_PROFILE_NAME NULL" in (ta / "dice/profile_name.h").read_text()
s = s.replace("static DiceResult SetupKeyPair(", '#include "core.h"\nDiceResult SetupKeyPair(')
s = s.replace("static DiceResult GetIdFromKey(", "DiceResult GetIdFromKey(")
s = s.replace("static void GetNameFromId(", "void GetNameFromId(")
# Use the same canonical DER serial encoding as the TLS issuer and leaves.
setter = "mbedtls_x509write_crt_set_serial_raw("
assert s.count(setter) == 1
s = s.replace(setter, "set_dice_serial(")
(ta / "mbedtls_ops.c").write_text(s)

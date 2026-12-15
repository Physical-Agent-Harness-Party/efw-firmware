"""Compile only a digest and its short public identifier into factory BL32."""
from hashlib import sha256
from pathlib import Path
import sys

pin = bytes.fromhex(sys.argv[1])
if len(pin) != 32 or pin == sha256(b"0" * 64).digest() or not any(pin):
    raise ValueError("Invalid factory token digest")
Path(sys.argv[2]).write_text(
    f'#define FACTORY_ID "{pin.hex()[:24]}"\n'
    'static const uint8_t factory_pin[] = {' + ','.join(map(str, pin)) + '};\n')

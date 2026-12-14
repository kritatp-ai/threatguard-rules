"""Test vector shared with the Android app (core/rules tests in step 1.4).

Uses a fixed TEST key derived from a public phrase. It is NOT the real signing key and must
never be embedded in the app as a trusted key. Ed25519 signatures are deterministic, so the
output is always the same.

  python make_test_vector.py          write files into testvectors/
  python make_test_vector.py --check  exit 1 if testvectors/ differs from what would be generated
  python make_test_vector.py --print  print the files (used to copy them from a CI log)
"""

import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from build_bundle import build
from canonical import key_id, public_key_raw, signing_payload

OUT_DIR = Path(__file__).parent / "testvectors"
TEST_SEED_PHRASE = b"threatguard TEST key - DO NOT USE FOR REAL RULES"

# Fixed inputs, independent of rules/, so the vector never changes when real rules change.
RULES = [
    {"id": "tv-dom-1", "type": "domain", "value": "phishing-bank.test", "severity": "high", "action": "block_and_warn"},
    {"id": "tv-txt-1", "type": "text_pattern", "value": "บัญชีของคุณถูกระงับ", "severity": "medium", "action": "warn"},
]
CREATED_AT = datetime(2026, 1, 1, tzinfo=timezone.utc)
BASE_URL = "https://example.test/rules"


def test_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(TEST_SEED_PHRASE).digest())


def generate() -> dict:
    """Returns {file name: bytes}."""
    key = test_key()
    bundle_name, bundle_bytes, manifest = build(RULES, CREATED_AT, 7, BASE_URL, key)
    public_raw = public_key_raw(key)
    info = {
        "note": "TEST ONLY. Key derived from sha256(test_seed_phrase). Never trust this key in the app.",
        "test_seed_phrase": TEST_SEED_PHRASE.decode("ascii"),
        "public_key": base64.b64encode(public_raw).decode("ascii"),
        "key_id": key_id(public_raw),
        "signing_payload": signing_payload(manifest).decode("ascii"),
        "bundle_file": bundle_name,
    }
    return {
        "manifest.json": json.dumps(manifest, indent=2).encode("utf-8") + b"\n",
        bundle_name: bundle_bytes,
        "test_key.json": json.dumps(info, indent=2).encode("utf-8") + b"\n",
    }


def main() -> int:
    files = generate()
    mode = sys.argv[1] if len(sys.argv) > 1 else "--write"
    if mode == "--print":
        for name, data in files.items():
            print(f"----- BEGIN {name} -----")
            print(data.decode("utf-8"), end="" if data.endswith(b"\n") else "\n")
            print(f"----- END {name} -----")
        return 0
    if mode == "--check":
        problems = []
        for name, data in files.items():
            path = OUT_DIR / name
            if not path.exists():
                problems.append(f"missing {path}")
            elif path.read_bytes() != data:
                problems.append(f"differs: {path}")
        extra = {p.name for p in OUT_DIR.glob("*")} - set(files) if OUT_DIR.exists() else set()
        problems += [f"unexpected file testvectors/{name}" for name in sorted(extra)]
        for problem in problems:
            print(problem)
        return 1 if problems else 0
    if mode == "--write":
        OUT_DIR.mkdir(exist_ok=True)
        for name, data in files.items():
            (OUT_DIR / name).write_bytes(data)
        print(f"wrote {len(files)} files to {OUT_DIR}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())

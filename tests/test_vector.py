import base64
import json
import unittest

from canonical import sha256_hex, verify_manifest
from make_test_vector import OUT_DIR, generate


@unittest.skipUnless((OUT_DIR / "manifest.json").exists(), "testvectors/ not committed yet")
class CommittedVectorTest(unittest.TestCase):
    """The committed files are what the Android app tests against, so they must stay valid."""

    def test_committed_files_match_generator(self):
        for name, data in generate().items():
            self.assertEqual((OUT_DIR / name).read_bytes(), data, name)

    def test_committed_manifest_verifies_with_test_key(self):
        manifest = json.loads((OUT_DIR / "manifest.json").read_text(encoding="utf-8"))
        info = json.loads((OUT_DIR / "test_key.json").read_text(encoding="utf-8"))
        bundle = (OUT_DIR / info["bundle_file"]).read_bytes()
        self.assertEqual(manifest["bundle_sha256"], sha256_hex(bundle))
        self.assertTrue(verify_manifest(manifest, base64.b64decode(info["public_key"])))


if __name__ == "__main__":
    unittest.main()

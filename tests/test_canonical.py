import base64
import unittest

from canonical import (
    canonical_json,
    key_id,
    public_key_raw,
    sign_manifest,
    signing_payload,
    verify_manifest,
)
from make_test_vector import test_key


def sample_manifest(key) -> dict:
    return {
        "version": 1700000000,
        "created_at": "2026-01-01T00:00:00Z",
        "expires": "2026-01-08T00:00:00Z",
        "min_app_version": 1,
        "bundle_url": "https://example.test/rules/bundle-1700000000.json",
        "bundle_sha256": "0" * 64,
        "key_id": key_id(public_key_raw(key)),
    }


class CanonicalJsonTest(unittest.TestCase):
    def test_sorted_keys_no_whitespace_utf8(self):
        self.assertEqual(
            canonical_json({"b": 1, "a": "ไทย", "c": [1, 2]}),
            '{"a":"ไทย","b":1,"c":[1,2]}'.encode("utf-8"),
        )

    def test_slash_is_not_escaped(self):
        self.assertEqual(canonical_json({"u": "https://x.test/a"}), b'{"u":"https://x.test/a"}')

    def test_payload_excludes_signature(self):
        payload = signing_payload({"version": 2, "signature": "abc", "key_id": "k"})
        self.assertEqual(payload, b'{"key_id":"k","version":2}')

    def test_payload_rejects_floats_bools_and_non_ascii(self):
        for bad in ({"version": 1.5}, {"flag": True}, {"name": "ไทย"}, {"list": [1]}):
            with self.assertRaises(ValueError, msg=str(bad)):
                signing_payload(bad)


class SignatureTest(unittest.TestCase):
    def setUp(self):
        self.key = test_key()
        self.public_raw = public_key_raw(self.key)
        self.signed = sign_manifest(sample_manifest(self.key), self.key)

    def test_valid_signature_verifies(self):
        self.assertTrue(verify_manifest(self.signed, self.public_raw))

    def test_changing_any_field_breaks_the_signature(self):
        for field in ("version", "created_at", "expires", "min_app_version", "bundle_url", "bundle_sha256", "key_id"):
            tampered = dict(self.signed)
            tampered[field] = tampered[field] + 1 if isinstance(tampered[field], int) else tampered[field] + "x"
            self.assertFalse(verify_manifest(tampered, self.public_raw), field)

    def test_adding_a_field_breaks_the_signature(self):
        tampered = dict(self.signed, extra="x")
        self.assertFalse(verify_manifest(tampered, self.public_raw))

    def test_wrong_key_fails(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        other = public_key_raw(Ed25519PrivateKey.generate())
        self.assertFalse(verify_manifest(self.signed, other))

    def test_corrupt_signature_fails(self):
        raw = bytearray(base64.b64decode(self.signed["signature"]))
        raw[0] ^= 1
        tampered = dict(self.signed, signature=base64.b64encode(bytes(raw)).decode("ascii"))
        self.assertFalse(verify_manifest(tampered, self.public_raw))
        self.assertFalse(verify_manifest(dict(self.signed, signature="not base64!"), self.public_raw))

    def test_key_id_must_match_signing_key(self):
        manifest = dict(sample_manifest(self.key), key_id="0000000000000000")
        with self.assertRaises(ValueError):
            sign_manifest(manifest, self.key)


if __name__ == "__main__":
    unittest.main()

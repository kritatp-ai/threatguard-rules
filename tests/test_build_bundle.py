import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from build_bundle import RuleError, build, load_rules, validate_rule
from canonical import public_key_raw, sha256_hex, verify_manifest
from make_test_vector import test_key

NOW = datetime(2026, 12, 14, tzinfo=timezone.utc)
GOOD_RULE = {"id": "d1", "type": "domain", "value": "bad.test", "severity": "high", "action": "warn"}


def write_rules(directory: Path, name: str, rules) -> None:
    (directory / name).write_text(json.dumps(rules, ensure_ascii=False), encoding="utf-8")


class ValidateRuleTest(unittest.TestCase):
    def assert_rejected(self, **changes):
        with self.assertRaises(RuleError, msg=str(changes)):
            validate_rule({**GOOD_RULE, **changes}, "test.json")

    def test_good_rule_passes(self):
        validate_rule(GOOD_RULE, "test.json")

    def test_bad_fields_are_rejected(self):
        self.assert_rejected(severity="critical")
        self.assert_rejected(action="delete")
        self.assert_rejected(type="unknown")
        self.assert_rejected(typo="x")
        self.assert_rejected(value="HTTPS://Bad.test/")
        self.assert_rejected(expires="2026-13-40")
        self.assert_rejected(expires="2026-12-31T00:00:00")  # no time zone

    def test_value_formats_per_type(self):
        validate_rule({**GOOD_RULE, "type": "hash", "value": "a" * 64}, "t")
        validate_rule({**GOOD_RULE, "type": "domain_pattern", "value": "*bank*-login.test"}, "t")
        validate_rule({**GOOD_RULE, "type": "phone_number", "value": "+66000000000"}, "t")
        validate_rule({**GOOD_RULE, "type": "permission_combo", "value": ["a.B", "c.D"]}, "t")
        self.assert_rejected(type="hash", value="A" * 64)
        self.assert_rejected(type="domain_pattern", value="no-wildcard.test")
        self.assert_rejected(type="phone_number", value="0812345678")
        self.assert_rejected(type="permission_combo", value=["only.One"])


class LoadRulesTest(unittest.TestCase):
    def test_duplicate_ids_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_rules(Path(tmp), "a.json", [GOOD_RULE])
            write_rules(Path(tmp), "b.json", [GOOD_RULE])
            with self.assertRaises(RuleError):
                load_rules(Path(tmp), NOW)

    def test_expired_rules_are_left_out_and_result_is_sorted(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_rules(Path(tmp), "a.json", [
                {**GOOD_RULE, "id": "z"},
                {**GOOD_RULE, "id": "old", "expires": "2026-12-13"},
                {**GOOD_RULE, "id": "a", "expires": "2026-12-14"},  # valid until end of that day
            ])
            self.assertEqual([r["id"] for r in load_rules(Path(tmp), NOW)], ["a", "z"])

    def test_repo_rules_are_valid(self):
        rules = load_rules(Path(__file__).parent.parent / "rules", NOW)
        self.assertGreaterEqual(len(rules), 5)


class BuildTest(unittest.TestCase):
    def test_manifest_matches_bundle_and_verifies(self):
        key = test_key()
        name, bundle_bytes, manifest = build([GOOD_RULE], NOW, 7, "https://x.test/r/", key)
        self.assertEqual(name, f"bundle-{manifest['version']}.json")
        self.assertEqual(manifest["bundle_url"], f"https://x.test/r/{name}")
        self.assertEqual(manifest["bundle_sha256"], sha256_hex(bundle_bytes))
        self.assertEqual(manifest["expires"], "2026-12-21T00:00:00Z")
        self.assertEqual(json.loads(bundle_bytes)["version"], manifest["version"])
        self.assertTrue(verify_manifest(manifest, public_key_raw(key)))


if __name__ == "__main__":
    unittest.main()

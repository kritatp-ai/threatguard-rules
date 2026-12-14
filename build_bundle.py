"""Build the rules bundle and a signed manifest.json from rules/*.json.

Usage:
  RULES_SIGNING_KEY=<base64> python build_bundle.py --out site --base-url https://<user>.github.io/threatguard-rules

Output in --out: manifest.json, bundle-<version>.json, .nojekyll
The format is described in docs/RULES_FORMAT.md.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from canonical import (
    canonical_json,
    key_id,
    private_key_from_b64,
    public_key_raw,
    sha256_hex,
    sign_manifest,
    verify_manifest,
)

BUNDLE_FORMAT = 1
MIN_APP_VERSION = 1

RULE_TYPES = {"hash", "cert_fingerprint", "domain", "domain_pattern", "permission_combo", "text_pattern", "phone_number"}
SEVERITIES = {"low", "medium", "high"}
ACTIONS = {"warn", "block_and_warn"}
ALLOWED_FIELDS = {"id", "type", "value", "severity", "action", "expires", "description"}

VALUE_PATTERNS = {
    "hash": re.compile(r"^[0-9a-f]{64}$"),
    "cert_fingerprint": re.compile(r"^[0-9a-f]{64}$"),
    "domain": re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$"),
    "domain_pattern": re.compile(r"^[a-z0-9*.-]*\*[a-z0-9*.-]*$"),
    "phone_number": re.compile(r"^\+[0-9]{6,15}$"),
}


class RuleError(ValueError):
    pass


def format_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_expires(value: str) -> datetime:
    """Accepts a date (YYYY-MM-DD, end of that day UTC) or an ISO-8601 time with a zone."""
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        return datetime.fromisoformat(value).replace(tzinfo=timezone.utc) + timedelta(days=1)
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise RuleError(f"expires needs a time zone (e.g. ...Z): {value!r}")
    return moment


def validate_rule(rule, source: str) -> dict:
    if not isinstance(rule, dict):
        raise RuleError(f"{source}: each rule must be a JSON object")
    rule_id = rule.get("id")
    where = f"{source} rule {rule_id!r}"
    if not isinstance(rule_id, str) or not rule_id:
        raise RuleError(f"{source}: rule without a valid id")
    unknown = set(rule) - ALLOWED_FIELDS
    if unknown:
        raise RuleError(f"{where}: unknown fields {sorted(unknown)}")
    if rule.get("type") not in RULE_TYPES:
        raise RuleError(f"{where}: type must be one of {sorted(RULE_TYPES)}")
    if rule.get("severity") not in SEVERITIES:
        raise RuleError(f"{where}: severity must be one of {sorted(SEVERITIES)}")
    if rule.get("action") not in ACTIONS:
        raise RuleError(f"{where}: action must be one of {sorted(ACTIONS)}")

    value = rule.get("value")
    if rule["type"] == "permission_combo":
        if not isinstance(value, list) or len(value) < 2 or not all(isinstance(p, str) and p for p in value):
            raise RuleError(f"{where}: permission_combo value must be a list of 2 or more permission names")
    else:
        if not isinstance(value, str) or not value:
            raise RuleError(f"{where}: value must be a non-empty string")
        pattern = VALUE_PATTERNS.get(rule["type"])
        if pattern and not pattern.fullmatch(value):
            raise RuleError(f"{where}: value {value!r} is not a valid {rule['type']}")

    if "expires" in rule:
        if not isinstance(rule["expires"], str):
            raise RuleError(f"{where}: expires must be a string")
        try:
            parse_expires(rule["expires"])
        except ValueError as error:
            raise RuleError(f"{where}: bad expires: {error}") from error
    return rule


def load_rules(rules_dir: Path, now: datetime) -> list:
    """Reads and checks every rules/*.json file. Expired rules are left out."""
    rules = []
    seen_ids = set()
    files = sorted(rules_dir.glob("*.json"))
    if not files:
        raise RuleError(f"no rule files in {rules_dir}")
    for path in files:
        try:
            content = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as error:
            raise RuleError(f"{path.name}: invalid JSON: {error}") from error
        if not isinstance(content, list):
            raise RuleError(f"{path.name}: file must contain a JSON list of rules")
        for rule in content:
            validate_rule(rule, path.name)
            if rule["id"] in seen_ids:
                raise RuleError(f"{path.name}: duplicate rule id {rule['id']!r}")
            seen_ids.add(rule["id"])
            if "expires" in rule and parse_expires(rule["expires"]) <= now:
                print(f"skip expired rule {rule['id']} ({rule['expires']})")
                continue
            rules.append(rule)
    return sorted(rules, key=lambda r: r["id"])


def build(rules: list, created_at: datetime, expires_days: int, base_url: str, signing_key) -> tuple:
    """Returns (bundle file name, bundle bytes, signed manifest)."""
    version = int(created_at.timestamp())
    bundle = {
        "format": BUNDLE_FORMAT,
        "version": version,
        "created_at": format_time(created_at),
        "rules": rules,
    }
    bundle_bytes = canonical_json(bundle)
    bundle_name = f"bundle-{version}.json"
    public_raw = public_key_raw(signing_key)
    manifest = {
        "version": version,
        "created_at": format_time(created_at),
        "expires": format_time(created_at + timedelta(days=expires_days)),
        "min_app_version": MIN_APP_VERSION,
        "bundle_url": f"{base_url.rstrip('/')}/{bundle_name}",
        "bundle_sha256": sha256_hex(bundle_bytes),
        "key_id": key_id(public_raw),
    }
    signed = sign_manifest(manifest, signing_key)
    # Self-check: never publish something the app would reject.
    if not verify_manifest(signed, public_raw):
        raise RuntimeError("signature self-check failed")
    return bundle_name, bundle_bytes, signed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--rules-dir", type=Path, default=Path("rules"))
    parser.add_argument("--expires-days", type=int, default=7)
    args = parser.parse_args()

    key_text = os.environ.get("RULES_SIGNING_KEY", "")
    if not key_text.strip():
        print("error: environment variable RULES_SIGNING_KEY is not set", file=sys.stderr)
        return 1
    try:
        signing_key = private_key_from_b64(key_text)
    except ValueError as error:
        # Don't echo the key itself.
        print(f"error: RULES_SIGNING_KEY is not a valid key: {error}", file=sys.stderr)
        return 1

    created_at = datetime.now(timezone.utc).replace(microsecond=0)
    try:
        rules = load_rules(args.rules_dir, created_at)
    except RuleError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    bundle_name, bundle_bytes, manifest = build(rules, created_at, args.expires_days, args.base_url, signing_key)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / bundle_name).write_bytes(bundle_bytes)
    manifest_bytes = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    (args.out / "manifest.json").write_bytes(manifest_bytes)
    (args.out / ".nojekyll").write_bytes(b"")

    print(f"version {manifest['version']}, key_id {manifest['key_id']}, {len(rules)} rules")
    print(f"{bundle_name}: {len(bundle_bytes)} bytes, sha256 {manifest['bundle_sha256']}")
    print(f"manifest.json: {len(manifest_bytes)} bytes, expires {manifest['expires']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

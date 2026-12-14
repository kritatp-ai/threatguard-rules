"""Canonical JSON and Ed25519 helpers shared by every script.

The Android app (core/rules) must produce exactly the same canonical bytes, so the rules here
are deliberately strict: manifest values may only be ASCII strings or integers.
"""

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


def canonical_json(obj) -> bytes:
    """Keys sorted, no whitespace, UTF-8 (non-ASCII characters are not escaped)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signing_payload(manifest: dict) -> bytes:
    """Bytes that are signed: every manifest field except `signature`, as canonical JSON."""
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    for key, value in unsigned.items():
        if not key.isascii():
            raise ValueError(f"manifest key must be ASCII: {key!r}")
        # bool is a subclass of int in Python, but JSON would write true/false; not allowed.
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise ValueError(f"manifest field {key!r} must be an ASCII string or an integer")
        if isinstance(value, str) and not value.isascii():
            raise ValueError(f"manifest field {key!r} must be ASCII")
    return canonical_json(unsigned)


def private_key_from_b64(text: str) -> Ed25519PrivateKey:
    raw = base64.b64decode(text.strip(), validate=True)
    if len(raw) != 32:
        raise ValueError("Ed25519 private key must be 32 bytes (base64 of the raw seed)")
    return Ed25519PrivateKey.from_private_bytes(raw)


def private_key_to_b64(key: Ed25519PrivateKey) -> str:
    raw = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return base64.b64encode(raw).decode("ascii")


def public_key_raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_id(public_raw: bytes) -> str:
    """First 16 hex characters of SHA-256 of the raw 32-byte public key."""
    return hashlib.sha256(public_raw).hexdigest()[:16]


def sign_manifest(manifest: dict, key: Ed25519PrivateKey) -> dict:
    """Returns a copy of the manifest with `signature` set. `key_id` must match the key."""
    expected_id = key_id(public_key_raw(key))
    if manifest.get("key_id") != expected_id:
        raise ValueError(f"manifest key_id {manifest.get('key_id')!r} does not match the signing key {expected_id!r}")
    signed = {k: v for k, v in manifest.items() if k != "signature"}
    signed["signature"] = base64.b64encode(key.sign(signing_payload(signed))).decode("ascii")
    return signed


def verify_manifest(manifest: dict, public_raw: bytes) -> bool:
    try:
        signature = base64.b64decode(manifest["signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, signing_payload(manifest))
        return True
    except (InvalidSignature, KeyError, ValueError):
        return False


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

"""Create a new Ed25519 key pair for signing rules.

Prints the keys to the screen only. Nothing is written to disk.
Run it in Codespaces: python gen_keys.py
"""

import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from canonical import key_id, private_key_to_b64, public_key_raw


def main() -> None:
    key = Ed25519PrivateKey.generate()
    public_raw = public_key_raw(key)

    print("=== PUBLIC (safe to share, embed in the app) ===")
    print(f"public_key: {base64.b64encode(public_raw).decode('ascii')}")
    print(f"key_id:     {key_id(public_raw)}")
    print()
    print("=== PRIVATE (SECRET: never commit, never paste in chat) ===")
    print("Put this in the repo secret RULES_SIGNING_KEY (main key) or keep it offline (backup key):")
    print(private_key_to_b64(key))
    print()
    print("After copying: run `clear`, then delete this Codespace.")


if __name__ == "__main__":
    main()

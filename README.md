# threatguard-rules

Signed rule bundles for the AI Threat Guard Android app, published with GitHub Pages.
Format: [docs/RULES_FORMAT.md](docs/RULES_FORMAT.md)

| Script | Purpose |
|---|---|
| `gen_keys.py` | Create an Ed25519 key pair (prints only, writes nothing) |
| `build_bundle.py` | Validate `rules/*.json`, build the bundle and a signed `manifest.json` (key from `RULES_SIGNING_KEY`) |
| `make_test_vector.py` | Regenerate / check `testvectors/` (test key only) |

Tests: `python -m unittest discover -s tests -t .`

# Vendored upstream

## inf512-v1 (`third_party/inf512-v1/`)

- Source repo: `InfinitumCorp/infinitum-crypto`, branch `feat/inf512-v1`
- Upstream commit SHA: `6d7b7751354059ee594cf3635e9cdf07780da371`
- Vendored at: 2026-12-06
- Files copied **byte-identical** (verified with `cmp`): `src/format.ts`, `src/node.ts`,
  `src/web.ts`, `src/index.ts`, `vectors/inf512-v1.json`, `README.md`,
  `SECURITY-ENCRYPTION.md`. The upstream `LICENSE` was not present as a standalone
  file in the source repo at that commit, so none is added here.
- Envelope bytes are **frozen**: do not edit these files. `vectors/inf512-v1.json`
  is the contract every implementation must reproduce.
- This service consumes the reference through a thin Python port,
  `server/inf5.py` (the web service itself is standard-library Python and the engine
  venv already ships the `cryptography` wheel). The port reproduces
  `third_party/inf512-v1/vectors/inf512-v1.json` exactly and produces envelopes
  byte-identical to the Node reference — see `tests/test_inf5_parity.py`.

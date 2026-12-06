# Security: encryption at rest (inf512-v1) for Zerkalo Russia

**There is no "AES-512".** inf512-v1 means *512-bit key material*: a 64-byte (512-bit)
master key, AES-256-GCM, AES-256-XTS (which consumes a 512-bit key as two 256-bit halves),
and SHA-512-based HKDF/HMAC. The frozen envelope and shared known-answer vectors come from
[InfinitumCorp/infinitum-crypto](https://github.com/InfinitumCorp/infinitum-crypto),
vendored **unmodified** at `third_party/inf512-v1/` (upstream commit in
`third_party/UPSTREAM.md`). `server/inf5.py` is a thin Python port over `cryptography`
that reproduces the vectors exactly; `tests/test_inf5_parity.py` proves byte-identical
envelopes with the vendored Node reference.

## What is covered

Everything the service persists per person under `ZERKALO_DATA`, when
`INF512_MASTER_KEY` is configured:

| Data | File(s) | How |
|---|---|---|
| Run status/metadata (`meta.json`: name, proposition, headline, confidence, support numbers) | `<data>/users/<cid-hash>/<run>/meta.json` | INF5 GCM envelope |
| What the person described (scenario) | `scenario.yaml` | INF5 GCM envelope |
| The person's brief (news, research, transcripts) | `brief.md` | INF5 GCM envelope |
| Engine artifacts after a run finishes (report HTML, summary/forecast JSON under `out/`) | sealed in place when the run reaches a terminal state | INF5 GCM envelope |

Every envelope's HKDF info string binds the product and the file name:
`inf512-v1|zerkalo-ru|atrest|<name>` — an envelope written for `brief.md` will not open
under `scenario.yaml` even with the right master key. Fresh random salt per envelope gives
each one its own subkey; GCM nonces are fresh random 96-bit values.

## Master key

- `INF512_MASTER_KEY` env var on the server: exactly 64 bytes as 128 hex chars or base64.
  Generate with `python -c "import secrets; print(secrets.token_hex(64))"`.
- One key per deployment (set once per user/org/device would also work — envelopes are
  independent). It lives in `/etc/zerkalo.env` (mode 0640, root-owned, readable by the
  service user only) on the server, referenced by the systemd unit. It is **never
  committed** to this repo.
- Rotation: re-seal by writing new envelopes (the API's read path re-seals plaintext and
  files can be re-written with `seal_gcm` under a new key); old backups keep their old key.
  A key-change procedure script is deliberately not included yet — see limits below.

## Migration

The pinned zerkalo engine is not inf512-aware and reads its inputs straight from disk,
so during a run (`queued`/`running`) files are intentionally plaintext. When a run ends
(`done`/`failed`) `seal_run()` seals meta/scenario/brief and everything under `out/`.
Legacy directories written before the key existed migrate transparently: the first read
of a finished run's meta through the API seals the whole directory. Reads of migrated or
sealed data decrypt through the same API path — nothing user-visible changes.

## Deliberately NOT covered (honest scope)

- **Transport**: TLS terminates at nginx (Let's Encrypt); sign-in tokens travel over
  HTTPS only. This repo does not cover transport beyond that.
- **Searchable/deterministic fields**: run listing shows name/proposition/status from
  decrypted metadata at request time; there is no encrypted-index search.
- **Backups**: `/var/backups/zerkalo/*.tgz` copy the data dir as-is, so a backup taken
  after this change contains only sealed envelopes, but older backups contain plaintext;
  nothing re-encrypts backup archives themselves.
- **In-memory exposure**: decrypted report bytes live in process memory while serving a
  ticket; keys live in process memory by definition.
- **Rollback/reordering of whole envelopes**: per-envelope authentication does not stop
  an attacker who can replace an entire file with an older valid envelope. The data dir
  is root-owned mode 0700 which mitigates, but no manifest exists.
- **XTS + HMAC** (`seal_xts`/`open_xts`): implemented in the port and covered by vectors,
  but not used by this service (no large local stores/files-at-sector paths here).
- **Third-party internals**: llama.cpp model cache, nginx logs, systemd journals,
  Python bytecode caches. Also the engine itself while it runs (its inputs must be
  readable by design until it exits).
- Not FIPS validated. No claim about side-channel resistance of the host.

## Tests

- KAT from `third_party/inf512-v1/vectors/inf512-v1.json` (sha512, HMAC, HKDF, GCM
  envelopes byte-identical, XTS raw + envelopes), tamper/wrong-key/wrong-info negatives,
  migration, master-key decode/fallback — `tests/test_inf5.py`.
- Cross-language parity vs the vendored Node reference — `tests/test_inf5_parity.py`
  (skipped cleanly when node/tsc unavailable).
- End-to-end through the real HTTP path with a stub Cumulus ID and mock model:
  encrypted mode seals every stored file, the API still serves plaintext values, legacy
  dirs migrate, reports still open via one-time tickets — `tests/test_app.py::test_encrypted_at_rest_and_migration`;
  without `INF512_MASTER_KEY` behaviour is unchanged (plaintext, negative-tested).

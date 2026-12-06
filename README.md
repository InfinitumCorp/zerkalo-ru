# zerkalo-ru

Zerkalo™ in Russia, by **Infinitum Corporation®**: a web service where people sign in with Cumulus ID
Russia, describe a scenario, and get a forecast report. Runs happen on this server with a **local
open-weight model**, so what people enter never leaves it, and Claude is never used. This repo holds the
web service and the Russia server setup. The engine stays in
[InfinitumCorp/zerkalo](https://github.com/InfinitumCorp/zerkalo), pinned by commit in `site.env`.
No secrets are in this repo.

## What runs where

| | |
|---|---|
| Server | `zerkalo-russia`, Yandex Cloud, Ubuntu 24.04, **4 vCPU / 8 GB** / 30 GB SSD, `infinitum-product-sg` |
| Public name | `https://ru-zerkalo.infinitumcorporation.ai` (Cloudflare DNS only, not proxied) |
| Web service | `server/app.py` (Python standard library) as `zerkalo.service`, user `zerkalo`, on `127.0.0.1:7360` behind nginx. Serves `web/` and the `/v1` API |
| Engine | `python -m zerkalo run` per scenario, in its own Python environment with pydantic, networkx and pyyaml only. The `anthropic` SDK is never installed |
| Model | llama.cpp `llama-server` (build pinned in `site.env`) as `llama.service`, user `llama`, on `127.0.0.1:8081`, serving Qwen3-4B Q4_K_M (Apache-2.0) |
| Sign-in | Cumulus ID Russia, `https://ru-id.cumuluscloud.app`, client `zerkalo`, with "Create a Cumulus ID" in the same flow |
| Data | `/var/lib/zerkalo/users/<hash of the Cumulus ID>/<run>/`: scenario, brief, results and report, **encrypted at rest with inf512-v1** (512-bit key material: 64-byte master key, AES-256-GCM; see `SECURITY-ENCRYPTION.md`). Nightly copy at 00:20 UTC to `/var/backups/zerkalo` (7 kept), then the daily disk snapshot |
| Limits | One run at a time per person, 5 a day (`DAILY_RUNS`), at most 300 simulated people and 24 reasoning agents, 12 rounds. Runs are queued and run one after another |
| TLS | Let's Encrypt (webroot, no email). Until the certificate exists, HTTP answers 503 so no sign-in token goes over plain HTTP |

**No Claude in Russia**: the service refuses to start if `ANTHROPIC_API_KEY` is set, if the `anthropic`
package can be imported, or if `ZERKALO_OPEN_WEIGHTS_URL` is unset. Every scenario names the local model,
never a Claude model, and geo-routing is off.

Reports are shown in a sandboxed iframe (no scripts) through a one-time link that lasts a minute, because
an iframe cannot carry the sign-in token.

**Encryption at rest**: stored runs are sealed as inf512-v1 envelopes (AES-256-GCM under a 64-byte master
key from `INF512_MASTER_KEY`) by `server/inf5.py`, a port of the reference at `third_party/inf512-v1/`.
Without the key everything behaves as before (plaintext) and one warning is logged. Scope and limits:
`SECURITY-ENCRYPTION.md`. There is no "AES-512"; inf512-v1 means 512-bit key material.

**Speed**: a 4-billion-parameter model on 4 CPU cores is slow. Expect a small run (120 people, 8 reasoning
agents, 6 rounds) to take tens of minutes to a few hours. A bigger server or a GPU makes it faster; a bigger
model (for example Qwen3-8B) needs 16 GB.

## Deploy or upgrade

```bash
# bump SOURCE_SHA in site.env to a newer InfinitumCorp/zerkalo main commit, then:
bash scripts/deploy.sh
bash scripts/check.sh
```

`deploy.sh` downloads the pinned commit, the Linux Python wheels, llama.cpp and the model on the PC,
checks the SHA-256 of llama.cpp and the model, uploads the model once (resuming after dropped
connections), uploads the package and runs `scripts/setup.sh` over SSH. `setup.sh` is safe to re-run.

## First time

1. Create the server (4 vCPU, 8 GB, 30 GB SSD; otherwise the standard shape in `infra/yandex-cloud.md` in
   InfinitumCorp/infinitum-revenue), reserve a static IP, add its disk to `daily-data-servers`.
2. Make sure Cumulus ID Russia has the `zerkalo` client with origin `https://ru-zerkalo.infinitumcorporation.ai`
   (`packages/cid/src/id-clients.ts` in InfinitumCorp/infinitum-nexus).
3. Add `zerkalo-russia` to `~/.ssh/config` on the PC (user `yc-user`, key `yandex_infinitum`).
4. `bash scripts/deploy.sh`.
5. Add a DNS-only `A` record `ru-zerkalo.infinitumcorporation.ai` → the static IP, then run
   `bash scripts/deploy.sh` again for HTTPS.
6. Run the `check` workflow by hand (Actions → check → Run workflow) to test from outside.

## Checks and tests

- `tests/test_app.py` runs offline with a stub Cumulus ID and Zerkalo's mock model. It covers sign-in,
  input limits, one run all the way to its report, other people's runs staying hidden, one-time report
  links, deletion, refusing to start with a Claude key, encryption at rest (sealed files on disk with
  `INF512_MASTER_KEY` set, plaintext fallback without it) and migration of pre-inf512 data.
- `tests/test_inf5.py` + `tests/test_inf5_parity.py` check the inf512-v1 crypto port against the shared
  known-answer vectors, tamper/wrong-key negatives, and byte-for-byte parity with the vendored Node
  reference (`third_party/inf512-v1/`).
- CI builds the package and runs the tests on every push.
- `scripts/check.sh` is the live check: health on the local model, the sign-in issuer, `/v1` needing
  sign-in, HTTP → HTTPS, HSTS and CSP.

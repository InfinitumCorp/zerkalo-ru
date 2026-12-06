"""Cross-language parity: the Python port must produce byte-identical inf512-v1
envelopes to the vendored Node reference (third_party/inf512-v1/src).

The test shells out to ``node``. The reference TypeScript is compiled with tsc into a
temporary directory (Node's built-in type stripping does not rewrite ``./format.js``
specifiers to ``.ts``); the vendored files themselves are never modified. Skipped with
a clear mark when node or the tsc checkout is unavailable, so the suite still runs on
machines without the toolchain.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
VENDOR = REPO / "third_party" / "inf512-v1"

NODE = shutil.which("node")


def _find_tsc() -> Path | None:
    """tsc from a sibling checkout of the reference repo, or the local node_modules."""
    here = Path(__file__).resolve()
    for base in (*here.parents[1:4],):
        candidate = base / "node_modules" / "typescript" / "bin" / "tsc"
        if candidate.is_file():
            return candidate
    # sibling repo checkout: <workspace>/repos/zerkalo-ru/../infinitum-crypto
    sibling = here.parents[2] / "infinitum-crypto" / "node_modules" / "typescript" / "bin" / "tsc"
    if sibling.is_file():
        return sibling
    return None


TSC = _find_tsc()

pytestmark = pytest.mark.skipif(NODE is None or TSC is None,
                                reason="node + typescript (tsc) not available for parity check")


def _compile_reference(out_dir: Path) -> None:
    """Compile the vendored TS unmodified into out_dir via tsc."""
    type_roots = TSC.parents[1].parent / "@types"
    cmd = [str(NODE), str(TSC),
           "--outDir", str(out_dir), "--target", "es2022", "--module", "nodenext",
           "--moduleResolution", "nodenext",
           "--types", "node",
           "--typeRoots", str(type_roots),
           "--skipLibCheck", str(VENDOR / "format.ts"), str(VENDOR / "node.ts")]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if result.returncode != 0:
        detail = (result.stdout + result.stderr).strip()[:500]
        raise RuntimeError(f"tsc failed: {detail}")


_DRIVER = r"""
import { sealGcm, sealXts } from "./ref/node.js";

const master = Uint8Array.from(JSON.parse(process.argv[2]));
const cases = JSON.parse(process.argv[3]);
const out = [];
for (const c of cases) {
  const salt = Uint8Array.from(c.salt);
  const pt = Uint8Array.from(c.pt);
  let env;
  if (c.alg === 1) {
    const nonce = Uint8Array.from(c.nonce);
    env = sealGcm(master, c.info, pt, { salt, nonce });
  } else {
    const tweak = Uint8Array.from(c.tweak);
    env = sealXts(master, c.info, pt, tweak, { salt });
  }
  out.push(Array.from(env));
}
console.log(JSON.stringify(out));
"""


def test_parity_with_node_reference():
    """Random fixed-master cases sealed in Python must equal the Node reference's
    envelope bytes exactly — GCM and XTS+HMAC alike."""
    import secrets

    sys_path = str(REPO / "server")
    if sys_path not in __import__("sys").path:
        __import__("sys").path.insert(0, sys_path)
    import inf5

    master = list(secrets.token_bytes(64))
    cases = []
    for i in range(4):
        size = (0, 16, 42)[i] if i < 3 else 333
        cases.append({
            "alg": 1, "info": f"inf512-v1|zerkalo-ru|parity|case-{i}",
            "salt": list(secrets.token_bytes(32)), "nonce": list(secrets.token_bytes(12)),
            "pt": list(secrets.token_bytes(size)),
        })
    for i in range(2):
        cases.append({
            "alg": 2, "info": f"inf512-v1|zerkalo-ru|parity|xts-{i}",
            "salt": list(secrets.token_bytes(32)), "tweak": list(secrets.token_bytes(16)),
            "pt": list(secrets.token_bytes(16 + i * 27)),
        })

    got = []
    for c in cases:
        kwargs = {"salt": bytes(c["salt"])}
        if c["alg"] == 1:
            kwargs["nonce"] = bytes(c["nonce"])
            env = inf5.seal_gcm(bytes(master), c["info"], bytes(c["pt"]), **kwargs)
        else:
            kwargs["tweak"] = bytes(c["tweak"])
            env = inf5.seal_xts(bytes(master), c["info"], bytes(c["pt"]), **kwargs)
        got.append(list(env))

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        _compile_reference(td_path / "ref")
        driver = td_path / "driver.mjs"
        driver.write_text(_DRIVER, encoding="utf-8")
        result = subprocess.run(
            [str(NODE), str(driver), json.dumps(master), json.dumps(cases)],
            capture_output=True, text=True, timeout=120, cwd=td, env=dict(os.environ),
        )
        if result.returncode != 0:
            raise RuntimeError(f"node driver failed: {result.stderr.strip()[:800]}")
        want = json.loads(result.stdout.strip().splitlines()[-1])

    assert got == want, "Python and Node envelopes differ"

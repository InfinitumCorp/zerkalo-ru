"""Zerkalo Russia: a small web service in front of the zerkalo command line.

People sign in with Cumulus ID Russia; each run happens on this server with a local open-weight model
(llama.cpp's OpenAI-compatible server), and its files stay under ZERKALO_DATA. Standard library only.
It refuses to start if a Claude key or the anthropic package is present, so nothing can fall back to Claude.

Stored runs are encrypted at rest with inf512-v1 ("512-bit key material": a 64-byte master key, AES-256-GCM
envelopes, HKDF-SHA-512) when INF512_MASTER_KEY is set; without it behaviour is unchanged (plaintext plus
one logged warning). The pinned zerkalo engine is not inf512-aware and reads its inputs from disk, so
files are written plaintext while a run is queued/running and sealed once it reaches a terminal state;
legacy plaintext directories migrate transparently on read. See SECURITY-ENCRYPTION.md.

Env: HOST, PORT, ZERKALO_DATA, CID_ISSUER, ZERKALO_PYTHON, ZERKALO_OPEN_WEIGHTS_URL, ZERKALO_MODEL,
ZERKALO_CONCURRENCY, ZERKALO_DAILY_RUNS, ZERKALO_RUN_TIMEOUT, INF512_MASTER_KEY, ZERKALO_MOCK (tests only).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import queue
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inf5  # local module: thin port of third_party/inf512-v1

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
ENV = os.environ
HOST = ENV.get("HOST", "127.0.0.1")
PORT = int(ENV.get("PORT", "7360"))
DATA = Path(ENV.get("ZERKALO_DATA", "/var/lib/zerkalo"))
ISSUER = ENV.get("CID_ISSUER", "https://ru-id.cumuluscloud.app").rstrip("/")
PYTHON = ENV.get("ZERKALO_PYTHON", sys.executable)
LLM_URL = ENV.get("ZERKALO_OPEN_WEIGHTS_URL", "")
MODEL = ENV.get("ZERKALO_MODEL", "qwen3-4b")
CONCURRENCY = int(ENV.get("ZERKALO_CONCURRENCY", "2"))
DAILY = int(ENV.get("ZERKALO_DAILY_RUNS", "5"))
TIMEOUT = int(ENV.get("ZERKALO_RUN_TIMEOUT", str(6 * 3600)))
MOCK = ENV.get("ZERKALO_MOCK") == "1"
WEB = Path(__file__).resolve().parent.parent / "web"
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       f"frame-src 'self'; form-action {ISSUER}; base-uri 'none'; frame-ancestors 'none'")
RUN_ID = re.compile(r"^[a-z0-9]{16}$")
LIMITS = {"name": 120, "proposition": 400, "context": 4000, "brief": 20000, "language": 40, "label": 40,
          "source": 120, "text": 2000}


def master_key() -> bytes | None:
    """The inf512-v1 master key (INF512_MASTER_KEY, 64 bytes hex/base64), or None.

    None means: store plaintext and have said so once at startup. A malformed value
    also falls back to plaintext (inf5.load_master logs the warning)."""
    return inf5.load_master(ENV)


def seal_run(run: Path) -> None:
    """Encrypt a finished run's files at rest (inf512-v1 GCM when a master key is set).

    The engine reads scenario.yaml/brief.md directly from disk while queued/running,
    so everything is written plaintext and sealed only here, once the run is over."""
    m = master_key()
    if m is None:
        if not hasattr(seal_run, "_warned"):
            logging.getLogger("zerkalo").warning(
                "INF512_MASTER_KEY is not set; stored runs are kept as plaintext. "
                "Set it to a 64-byte hex key to enable inf512-v1 encryption at rest.")
            seal_run._warned = True
        return
    store = inf5.Store(m)
    for name in ("meta.json", "scenario.yaml", "brief.md"):
        f = run / name
        if not f.is_file():
            continue
        data = f.read_bytes()
        if not inf5.has_inf5_header(data):
            store.write(f, data)
    out = run / "out"
    if out.is_dir():
        for f in sorted(out.rglob("*")):
            if f.is_file() and not inf5.has_inf5_header((data := f.read_bytes())):
                try:
                    store.write(f, data)
                except OSError:
                    pass


def refuse_claude() -> None:
    """No Claude in Russia: no key, no SDK, and the open-weight server must be set."""
    if not MOCK and not LLM_URL:
        sys.exit("ZERKALO_OPEN_WEIGHTS_URL must be set (the local model server)")
    if ENV.get("ANTHROPIC_API_KEY"):
        sys.exit("ANTHROPIC_API_KEY must not be set on the Russia server")
    probe = subprocess.run([PYTHON, "-c", "import anthropic"], capture_output=True)
    if probe.returncode == 0:
        sys.exit("the anthropic package must not be installed for the Russia server")


# ---------------------------------------------------------------- sign-in
_seen: dict[str, tuple[float, dict]] = {}
_seen_lock = threading.Lock()


def who(token: str) -> dict | None:
    """Cumulus ID profile for a bearer token (checked at the issuer, cached for 5 minutes)."""
    if not token or len(token) > 4096:
        return None
    key = hashlib.sha256(token.encode()).hexdigest()
    now = time.time()
    with _seen_lock:
        hit = _seen.get(key)
        if hit and hit[0] > now:
            return hit[1]
    req = urllib.request.Request(f"{ISSUER}/api/id/userinfo",
                                 headers={"authorization": f"Bearer {token}", "accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            body = json.loads(res.read())
    except (urllib.error.URLError, ValueError, TimeoutError):
        return None
    if not isinstance(body, dict) or not isinstance(body.get("cid"), str) or not body["cid"]:
        return None
    prof = {"cid": body["cid"], "username": body.get("username"), "email": body.get("email")}
    with _seen_lock:
        if len(_seen) > 5000:
            _seen.clear()
        _seen[key] = (now + 300, prof)
    return prof


def user_dir(cid: str) -> Path:
    d = DATA / "users" / hashlib.sha256(cid.encode()).hexdigest()[:32]
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


# ---------------------------------------------------------------- runs
jobs: "queue.Queue[Path]" = queue.Queue()
# One-time report links for the page's iframe: an iframe cannot send the bearer token.
_tickets: dict[str, tuple[float, Path]] = {}
_tickets_lock = threading.Lock()
_meta_lock = threading.Lock()


def _store() -> "inf5.Store | None":
    m = master_key()
    return inf5.Store(m) if m else None


def read_meta(run: Path) -> dict:
    f = run / "meta.json"
    try:
        raw = f.read_bytes()
    except OSError:
        return {}
    s = _store()
    # With a master key, Store.read opens INF5 envelopes and migrates legacy
    # plaintext in place on first access. Without one, files stay as they are.
    try:
        data = (s.read(f, name="meta.json") if s else raw).decode("utf-8")
        meta = json.loads(data)
    except (OSError, ValueError, inf5.Inf5Error):
        return {}
    # A legacy (pre-inf512) directory migrates as a whole the first time it is read
    # after it finished, so no plaintext copy lingers next to sealed runs. Never
    # mid-run: the engine reads scenario.yaml/brief.md from disk until it exits.
    if s and not inf5.has_inf5_header(raw) and meta.get("status") not in ("queued", "running"):
        try:
            seal_run(run)
        except OSError:
            pass
    return meta


def write_meta(run: Path, **kv) -> dict:
    with _meta_lock:
        m = read_meta(run)
        m.update(kv)
        s = _store()
        blob = json.dumps(m, ensure_ascii=False).encode("utf-8")
        f = run / "meta.json"
        # Keep plaintext meta while the run is queued/running (the engine must be able
        # to read scenario.yaml/brief.md from disk; nothing secrets-harmful is written
        # mid-run), and keep whichever form the file already had otherwise.
        running = m.get("status") in ("queued", "running")
        raw = f.read_bytes() if f.exists() else b""
        try:
            if s and not running and (not raw or inf5.has_inf5_header(raw)):
                s.write(f, blob, name="meta.json")
            else:
                tmp = run / f"meta.json.{os.getpid()}.{threading.get_ident()}.tmp"
                tmp.write_bytes(blob)
                tmp.replace(f)
        except OSError as e:
            logging.getLogger("zerkalo").warning("could not persist %s meta update: %s", run.name, e)
            if kv.get("status") == "done":
                # Never lose a finished run over an encryption hiccup: retry once as plaintext.
                tmp = run / f"meta.json.{os.getpid()}.{threading.get_ident()}.tmp"
                tmp.write_bytes(blob)
                tmp.replace(f)
        return m


def clean(v, field: str) -> str:
    s = str(v or "").strip()
    if len(s) > LIMITS[field]:
        raise ValueError(f"{field} is too long (max {LIMITS[field]} characters)")
    return s


def num(v, lo: float, hi: float, default: float) -> float:
    try:
        x = float(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, x))


def scenario_from(body: dict) -> tuple[dict, str]:
    name = clean(body.get("name"), "name")
    proposition = clean(body.get("proposition"), "proposition")
    p = body.get("premise") or {}
    text = clean(p.get("text"), "text")
    if not name or not proposition or not text:
        raise ValueError("name, proposition and the message under test are required")
    sc = {
        "name": name,
        "proposition": proposition,
        "goal": "decrease" if body.get("goal") == "decrease" else "increase",
        "context": clean(body.get("context"), "context"),
        "language": clean(body.get("language"), "language") or "Russian",
        "n_agents": int(num(body.get("n_agents"), 20, 300, 120)),
        "n_llm_agents": int(num(body.get("n_llm_agents"), 0, 24, 8)),
        "rounds": int(num(body.get("rounds"), 2, 12, 6)),
        "random_seed": int(num(body.get("random_seed"), 0, 1_000_000, 7)),
        "geo_routing": False,
        "premise": {
            "label": clean(p.get("label"), "label") or "A",
            "source": clean(p.get("source"), "source") or "Owned outlet",
            "text": text,
            "stance": num(p.get("stance"), -1, 1, 0.8),
            "reach": num(p.get("reach"), 0, 1, 0.15),
            "inject_round": int(num(p.get("inject_round"), 1, 12, 2)),
        },
        "models": {"agent": MODEL, "analyst": MODEL, "concurrency": CONCURRENCY},
    }
    sc["n_llm_agents"] = min(sc["n_llm_agents"], sc["n_agents"])
    return sc, clean(body.get("brief"), "brief")


def runs_today(udir: Path) -> int:
    today = datetime.now(timezone.utc).date().isoformat()
    return sum(1 for r in udir.iterdir() if r.is_dir() and read_meta(r).get("created", "").startswith(today))


def busy(udir: Path) -> bool:
    return any(read_meta(r).get("status") in ("queued", "running") for r in udir.iterdir() if r.is_dir())


def worker() -> None:
    """One run at a time: the model server is the bottleneck on a small machine."""
    while True:
        run = jobs.get()
        try:
            execute(run)
        except Exception as e:  # keep the worker alive
            write_meta(run, status="failed", error=f"internal error: {type(e).__name__}")
            seal_run(run)
        finally:
            jobs.task_done()


def execute(run: Path) -> None:
    write_meta(run, status="running", started=now_iso())
    out = run / "out"
    out.mkdir(exist_ok=True)
    env = {k: v for k, v in ENV.items() if not k.startswith(("ANTHROPIC", "AWS_", "GOOGLE"))}
    env.update({"ZERKALO_LLM": "open-weights", "ZERKALO_OPEN_WEIGHTS_URL": LLM_URL, "INFINITUM_GEO_ENABLED": "0",
                "ZERKALO_SETTINGS_PATH": str(DATA / "settings.json"), "PYTHONIOENCODING": "utf-8"})
    cmd = [PYTHON, "-m", "zerkalo", "run", str(run / "scenario.yaml"), "--out", str(out)] + (["--mock"] if MOCK else [])
    with open(run / "run.log", "w", encoding="utf-8") as log:
        try:
            rc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, env=env, timeout=TIMEOUT, cwd=run).returncode
        except subprocess.TimeoutExpired:
            write_meta(run, status="failed", error="the run took too long", finished=now_iso())
            seal_run(run)
            return
    reports = sorted(out.glob("*/report.html"))
    if rc != 0 or not reports:
        write_meta(run, status="failed", error=f"zerkalo exited with {rc}", finished=now_iso())
        seal_run(run)
        return
    summary = {}
    for f in ("summary.json", "forecast.json"):
        p = reports[-1].parent / f
        if p.exists():
            try:
                summary[f[:-5]] = json.loads(p.read_text(encoding="utf-8"))
            except ValueError:
                pass
    fc = summary.get("forecast") or {}
    sm = summary.get("summary") or {}
    write_meta(run, status="done", finished=now_iso(), report=str(reports[-1].relative_to(run)),
               headline=fc.get("headline"), confidence=fc.get("confidence"),
               baseline=sm.get("baseline_support"), final=sm.get("final_support"))
    # The run is over: nothing reads these files raw any more, so seal them at rest.
    seal_run(run)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def requeue() -> None:
    """After a restart, runs that were queued or cut off go back in the queue."""
    root = DATA / "users"
    if not root.exists():
        return
    for run in sorted(root.glob("*/*/meta.json")):
        if read_meta(run.parent).get("status") in ("queued", "running"):
            write_meta(run.parent, status="queued")
            jobs.put(run.parent)


# ---------------------------------------------------------------- http
class Handler(BaseHTTPRequestHandler):
    server_version = "zerkalo"
    sys_version = ""

    def log_message(self, fmt, *args):  # no request logs: they would hold people's activity
        pass

    def send(self, code: int, body, ctype="application/json; charset=utf-8", extra: dict | None = None):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(data)))
        self.send_header("cache-control", "no-store")
        self.send_header("x-content-type-options", "nosniff")
        self.send_header("referrer-policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def profile(self) -> dict | None:
        h = self.headers.get("authorization", "")
        return who(h[7:].strip()) if h.lower().startswith("bearer ") else None

    def static(self, path: str):
        name = "index.html" if path in ("/", "") else path.lstrip("/")
        f = (WEB / name).resolve()
        if not f.is_relative_to(WEB.resolve()) or not f.is_file():
            return self.send(404, {"error": "not_found"})
        page = f.read_bytes()
        if f.name == "index.html":
            page = page.replace(b"{{CID_ISSUER}}", ISSUER.encode())
        self.send(200, page, TYPES.get(f.suffix, "application/octet-stream"),
                  {"content-security-policy": CSP, "x-frame-options": "DENY"})

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            return self.send(200, {"ok": True, "product": "zerkalo", "llm": "mock" if MOCK else "open-weights",
                                   "model": MODEL, "queued": jobs.qsize()})
        m = re.fullmatch(r"/r/([A-Za-z0-9_-]{32,64})", path)
        if m:
            with _tickets_lock:
                exp, rep = _tickets.pop(m.group(1), (0, None))
            if not rep or exp < time.time() or not rep.is_file():
                return self.send(404, {"error": "expired"})
            raw = rep.read_bytes()
            if inf5.has_inf5_header(raw):
                s = _store()
                raw = s.read(rep) if s else b""
            return self.send(200, raw, "text/html; charset=utf-8",
                             {"content-security-policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
                              "x-frame-options": "SAMEORIGIN"})
        if not path.startswith("/v1/"):
            return self.static(path)
        me = self.profile()
        if not me:
            return self.send(401, {"error": "sign_in_required"})
        udir = user_dir(me["cid"])
        if path == "/v1/runs":
            runs = [dict(read_meta(r), id=r.name) for r in udir.iterdir() if r.is_dir() and (r / "meta.json").exists()]
            runs.sort(key=lambda m: m.get("created", ""), reverse=True)
            return self.send(200, {"runs": runs, "dailyLimit": DAILY})
        m = re.fullmatch(r"/v1/runs/([a-z0-9]{16})(/report)?", path)
        if not m:
            return self.send(404, {"error": "not_found"})
        run = udir / m.group(1)
        meta = read_meta(run)
        if not meta:
            return self.send(404, {"error": "not_found"})
        if not m.group(2):
            return self.send(200, dict(meta, id=run.name))
        if meta.get("status") != "done":
            return self.send(409, {"error": "not_finished"})
        rep = (run / meta["report"]).resolve()
        if not rep.is_relative_to(run.resolve()) or not rep.is_file():
            return self.send(404, {"error": "not_found"})
        # The page shows it in a sandboxed iframe through a one-time link that lasts a minute.
        ticket = secrets.token_urlsafe(32)
        with _tickets_lock:
            now = time.time()
            for k in [k for k, (e, _) in _tickets.items() if e < now]:
                del _tickets[k]
            _tickets[ticket] = (now + 60, rep)
        return self.send(200, {"url": f"/r/{ticket}"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        me = self.profile()
        if not me:
            return self.send(401, {"error": "sign_in_required"})
        length = int(self.headers.get("content-length") or 0)
        if length > 64_000:
            return self.send(413, {"error": "too_large"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self.send(400, {"error": "bad_json"})
        udir = user_dir(me["cid"])
        if path == "/v1/runs":
            if busy(udir):
                return self.send(429, {"error": "one run at a time: wait for the current one to finish"})
            if runs_today(udir) >= DAILY:
                return self.send(429, {"error": f"daily limit of {DAILY} runs reached"})
            try:
                sc, brief = scenario_from(body if isinstance(body, dict) else {})
            except ValueError as e:
                return self.send(400, {"error": str(e)})
            run = udir / secrets.token_hex(8)
            run.mkdir(mode=0o700)
            if brief:
                (run / "brief.md").write_text(brief, encoding="utf-8")
                sc["seed_files"] = ["brief.md"]
            # YAML is a superset of JSON, so the zerkalo loader reads this as it is.
            (run / "scenario.yaml").write_text(json.dumps(sc, ensure_ascii=False, indent=1), encoding="utf-8")
            meta = write_meta(run, status="queued", created=now_iso(), name=sc["name"], proposition=sc["proposition"])
            jobs.put(run)
            return self.send(202, dict(meta, id=run.name))
        m = re.fullmatch(r"/v1/runs/([a-z0-9]{16})/delete", path)
        if m:
            run = udir / m.group(1)
            st = read_meta(run).get("status")
            if not st:
                return self.send(404, {"error": "not_found"})
            if st in ("queued", "running"):
                return self.send(409, {"error": "still running"})
            shutil.rmtree(run)
            return self.send(200, {"deleted": m.group(1)})
        return self.send(404, {"error": "not_found"})


def main() -> None:
    refuse_claude()
    if master_key() is None:
        logging.getLogger("zerkalo").warning(
            "INF512_MASTER_KEY is not set; stored runs are kept as plaintext. "
            "Set it to a 64-byte hex key to enable inf512-v1 encryption at rest.")
    (DATA / "users").mkdir(parents=True, exist_ok=True, mode=0o700)
    threading.Thread(target=worker, daemon=True).start()
    requeue()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"zerkalo web on {HOST}:{PORT} (issuer {ISSUER}, model {MODEL}{', MOCK' if MOCK else ''})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()

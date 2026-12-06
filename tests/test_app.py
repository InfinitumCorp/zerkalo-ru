"""End to end, offline: a stub Cumulus ID, the web service in mock mode, one run to a finished report.
Needs the zerkalo package importable (PYTHONPATH) and its dependencies; never calls a model."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
TOKENS = {"alice-token": {"cid": "cid-alice", "username": "alice"}, "bob-token": {"cid": "cid-bob", "username": "bob"}}


class Issuer(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        tok = self.headers.get("authorization", "")[7:]
        if self.path == "/api/id/userinfo" and tok in TOKENS:
            data = json.dumps(TOKENS[tok]).encode()
            self.send_response(200)
        else:
            data = b'{"error":"unauthorized"}'
            self.send_response(401)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(data)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(url, method="GET", token=None, body=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={**({"authorization": f"Bearer {token}"} if token else {}), "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.issuer = ThreadingHTTPServer(("127.0.0.1", 0), Issuer)
        threading.Thread(target=cls.issuer.serve_forever, daemon=True).start()
        cls.data = tempfile.mkdtemp()
        cls.port = free_port()
        env = {k: v for k, v in os.environ.items() if not k.startswith("ANTHROPIC")}
        env.pop("INF512_MASTER_KEY", None)
        env.update(PORT=str(cls.port), ZERKALO_DATA=cls.data, ZERKALO_MOCK="1",
                   CID_ISSUER=f"http://127.0.0.1:{cls.issuer.server_address[1]}",
                   PYTHONPATH=os.environ.get("PYTHONPATH", "."))
        cls.proc = subprocess.Popen([sys.executable, str(ROOT / "server" / "app.py")], env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        cls.base = f"http://127.0.0.1:{cls.port}"
        for _ in range(50):
            try:
                urllib.request.urlopen(cls.base + "/healthz", timeout=1)
                break
            except OSError:
                time.sleep(0.2)
        else:
            cls.proc.kill()
            raise RuntimeError(cls.proc.stdout.read())

    @classmethod
    def tearDownClass(cls):
        cls.proc.kill()
        cls.proc.wait()
        cls.proc.stdout.close()
        cls.issuer.shutdown()

    def test_refuses_claude(self):
        env = dict(os.environ, PORT=str(free_port()), ZERKALO_DATA=self.data, ZERKALO_MOCK="1", ANTHROPIC_API_KEY="x")
        r = subprocess.run([sys.executable, str(ROOT / "server" / "app.py")], env=env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("ANTHROPIC_API_KEY", r.stderr)
        env.pop("ANTHROPIC_API_KEY"); env.pop("ZERKALO_MOCK")
        env.pop("ZERKALO_OPEN_WEIGHTS_URL", None)
        r = subprocess.run([sys.executable, str(ROOT / "server" / "app.py")], env=env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("ZERKALO_OPEN_WEIGHTS_URL", r.stderr)

    def test_health_and_page(self):
        code, body, _ = call(self.base + "/healthz")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["product"], "zerkalo")
        code, body, hdr = call(self.base + "/")
        self.assertEqual(code, 200)
        self.assertIn(f'data-issuer="http://127.0.0.1:{self.issuer.server_address[1]}"'.encode(), body)
        self.assertIn("script-src 'self'", hdr.get("content-security-policy", ""))

    def test_sign_in_required(self):
        self.assertEqual(call(self.base + "/v1/runs")[0], 401)
        self.assertEqual(call(self.base + "/v1/runs", token="wrong")[0], 401)
        self.assertEqual(call(self.base + "/v1/runs", "POST", "wrong", {})[0], 401)

    def test_bad_input(self):
        self.assertEqual(call(self.base + "/v1/runs", "POST", "bob-token", {"name": "x"})[0], 400)
        code, body, _ = call(self.base + "/v1/runs", "POST", "bob-token",
                             {"name": "x" * 500, "proposition": "p", "premise": {"text": "t"}})
        self.assertEqual(code, 400)
        self.assertEqual(call(self.base + "/static/../../etc/passwd")[0], 404)

    def _wait_terminal(self, rid, token="alice-token"):
        for _ in range(300):
            meta = json.loads(call(f"{self.base}/v1/runs/{rid}", token=token)[1])
            if meta["status"] in ("done", "failed"):
                return meta
            time.sleep(0.5)
        return meta

    def test_run_to_report(self):
        body = {"name": "Weekend street", "proposition": "Residents support the weekend pedestrian zone",
                "brief": "The council proposes closing Main Street to cars on weekends.",
                "n_agents": 40, "n_llm_agents": 4, "rounds": 3, "premise": {"text": "Quieter streets, busier shops."}}
        code, out, _ = call(self.base + "/v1/runs", "POST", "alice-token", body)
        self.assertEqual(code, 202, out)
        rid = json.loads(out)["id"]
        self.assertEqual(call(self.base + "/v1/runs", "POST", "alice-token", body)[0], 429)  # one at a time
        self.assertEqual(call(f"{self.base}/v1/runs/{rid}", token="bob-token")[0], 404)  # not Bob's
        meta = self._wait_terminal(rid)
        self.assertEqual(meta["status"], "done", meta)
        # No master key configured in this server: everything stays plaintext (negative fallback).
        import inf5
        run_dir = next((Path(self.data) / "users").glob(f"*/{rid}"))
        self.assertFalse(inf5.has_inf5_header((run_dir / "scenario.yaml").read_bytes()))
        scenario = json.loads((run_dir / "scenario.yaml").read_text())
        self.assertFalse(scenario["geo_routing"])
        self.assertNotIn("claude", json.dumps(scenario["models"]))
        code, out, _ = call(f"{self.base}/v1/runs/{rid}/report", token="alice-token")
        url = json.loads(out)["url"]
        code, html, hdr = call(self.base + url)
        self.assertEqual(code, 200)
        self.assertIn(b"<html", html.lower())
        self.assertTrue(hdr["content-security-policy"].startswith("sandbox"))
        self.assertEqual(call(self.base + url)[0], 404)  # one-time link
        self.assertEqual(call(f"{self.base}/v1/runs/{rid}/delete", "POST", "alice-token", {})[0], 200)
        self.assertEqual(call(f"{self.base}/v1/runs/{rid}", token="alice-token")[0], 404)

    def test_encrypted_at_rest_and_migration(self):
        """With INF512_MASTER_KEY set: stored runs are INF5 envelopes on disk, served
        decrypted through the API; a legacy plaintext directory migrates on read."""
        import inf5
        port = free_port()
        data = tempfile.mkdtemp()
        master = os.urandom(64).hex()
        env = {k: v for k, v in os.environ.items() if not k.startswith("ANTHROPIC")}
        env.update(PORT=str(port), ZERKALO_DATA=data, ZERKALO_MOCK="1",
                   CID_ISSUER=f"http://127.0.0.1:{self.issuer.server_address[1]}",
                   PYTHONPATH=os.environ.get("PYTHONPATH", "."), INF512_MASTER_KEY=master)
        proc = subprocess.Popen([sys.executable, str(ROOT / "server" / "app.py")], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            base = f"http://127.0.0.1:{port}"
            for _ in range(50):
                try:
                    urllib.request.urlopen(base + "/healthz", timeout=1)
                    break
                except OSError:
                    time.sleep(0.2)
            else:
                raise RuntimeError(proc.stdout.read())
            # Seed a legacy plaintext run directory (pre-inf512 data).
            udir = Path(data) / "users" / __import__("hashlib").sha256(b"cid-alice").hexdigest()[:32]
            legacy = udir / ("a" * 16)
            legacy.mkdir(parents=True)
            (legacy / "meta.json").write_text(json.dumps({"status": "done", "created": "2026-01-01T00:00:00+00:00",
                                                          "name": "Legacy", "report": "out/legacy/report.html"}))
            (legacy / "out" / "legacy").mkdir(parents=True)
            (legacy / "out" / "legacy" / "report.html").write_text("<html><body>old report</body></html>")
            (legacy / "scenario.yaml").write_text('{"name": "Legacy"}')
            code, out, _ = call(base + "/v1/runs", "POST", "alice-token",
                                {"name": "Sealed street", "proposition": "Residents support encryption",
                                 "n_agents": 40, "n_llm_agents": 4, "rounds": 3,
                                 "premise": {"text": "Secret stays secret."}})
            self.assertEqual(code, 202, out)
            rid = json.loads(out)["id"]
            meta = None
            for _ in range(300):
                meta = json.loads(call(f"{base}/v1/runs/{rid}", token="alice-token")[1])
                if meta["status"] in ("done", "failed"):
                    break
                time.sleep(0.5)
            self.assertEqual(meta["status"], "done", meta)
            # Everything stored under that run is an INF5 envelope on disk.
            run_dir = udir / rid
            for name in ("meta.json", "scenario.yaml"):
                raw = (run_dir / name).read_bytes()
                self.assertTrue(inf5.has_inf5_header(raw), name)
            sealed_any_out = any(inf5.has_inf5_header(f.read_bytes())
                                 for f in (run_dir / "out").rglob("*") if f.is_file())
            self.assertTrue(sealed_any_out, "engine artifacts under out/ stay plaintext after the run")
            # The API still serves the plaintext values from the envelopes.
            meta_api = json.loads(call(f"{base}/v1/runs/{rid}", token="alice-token")[1])
            self.assertEqual(meta_api["name"], "Sealed street")
            # Legacy directory migrated to envelopes on read...
            self.assertTrue(inf5.has_inf5_header((legacy / "meta.json").read_bytes()), "legacy meta.json")
            self.assertTrue(inf5.has_inf5_header((legacy / "scenario.yaml").read_bytes()), "legacy scenario.yaml")
            code, listing, _ = call(base + "/v1/runs", token="alice-token")
            names = [r["id"] for r in json.loads(listing)["runs"]]
            self.assertIn(("a" * 16), names)
            self.assertIn(rid, names)
            # ...and its report still opens through a one-time ticket, now sealed on disk.
            code, out, _ = call(f"{base}/v1/runs/{'a' * 16}/report", token="alice-token")
            url = json.loads(out)["url"]
            code, html, _ = call(base + url)
            self.assertEqual(code, 200)
            self.assertIn(b"<html", html.lower())
            self.assertTrue(inf5.has_inf5_header((legacy / "out" / "legacy" / "report.html").read_bytes()))
        finally:
            proc.kill()
            proc.wait()
            proc.stdout.close()


if __name__ == "__main__":
    unittest.main()

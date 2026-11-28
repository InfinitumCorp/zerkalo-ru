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
        env.update(PORT=str(cls.port), ZERKALO_DATA=cls.data, ZERKALO_MOCK="1",
                   CID_ISSUER=f"http://127.0.0.1:{cls.issuer.server_address[1]}")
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

    def test_run_to_report(self):
        body = {"name": "Weekend street", "proposition": "Residents support the weekend pedestrian zone",
                "brief": "The council proposes closing Main Street to cars on weekends.",
                "n_agents": 40, "n_llm_agents": 4, "rounds": 3, "premise": {"text": "Quieter streets, busier shops."}}
        code, out, _ = call(self.base + "/v1/runs", "POST", "alice-token", body)
        self.assertEqual(code, 202, out)
        rid = json.loads(out)["id"]
        self.assertEqual(call(self.base + "/v1/runs", "POST", "alice-token", body)[0], 429)  # one at a time
        self.assertEqual(call(f"{self.base}/v1/runs/{rid}", token="bob-token")[0], 404)  # not Bob's
        for _ in range(300):
            meta = json.loads(call(f"{self.base}/v1/runs/{rid}", token="alice-token")[1])
            if meta["status"] in ("done", "failed"):
                break
            time.sleep(0.5)
        self.assertEqual(meta["status"], "done", meta)
        scenario = json.loads((Path(self.data) / "users").glob(f"*/{rid}/scenario.yaml").__next__().read_text())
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


if __name__ == "__main__":
    unittest.main()

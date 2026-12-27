#!/usr/bin/env python3
"""API tests for Keylock Gate on Sprites against a stub Sprites gateway."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app  # noqa: E402
import policy  # noqa: E402

REPO = "YA-TONGSIN/agent-journal-attribution-audit"


class StubGateway(BaseHTTPRequestHandler):
    calls: list[dict] = []

    def log_message(self, *args):  # silence
        pass

    def _reply(self, status: int, obj: dict) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        StubGateway.calls.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "user_agent": self.headers.get("User-Agent"),
            }
        )
        if self.path == "/user":
            self._reply(200, {"login": "YA-TONGSIN", "email": "private@example.com", "plan": "raw-field"})
        elif self.path == f"/repos/{REPO}":
            self._reply(
                200,
                {
                    "full_name": REPO,
                    "language": "Python",
                    "stargazers_count": 3,
                    "description": "RAW DESCRIPTION MUST NOT BE RETURNED",
                    "private": False,
                },
            )
        else:
            self._reply(403, {"error": "endpoint is not in allowed list"})


class AppApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.scan_root = root / "home"
        cls.scan_root.mkdir()
        (cls.scan_root / "notes.txt").write_text("hello, no credentials here\n", encoding="utf-8")

        cls.stub = ThreadingHTTPServer(("127.0.0.1", 0), StubGateway)
        cls.stub_port = cls.stub.server_address[1]
        cls.stub_thread = threading.Thread(target=cls.stub.serve_forever, daemon=True)
        cls.stub_thread.start()

        cls.server = app.create_server(
            "127.0.0.1",
            0,
            gateway_base=f"http://127.0.0.1:{cls.stub_port}",
            audit_path=root / "data" / "audit.jsonl",
            scan_root=cls.scan_root,
        )
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.stub.shutdown()
        cls.stub.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        StubGateway.calls.clear()
        self.post("/api/logs/clear", {})

    # -- helpers ------------------------------------------------------------
    def request(self, method: str, path: str, body: dict | None = None) -> tuple[int, str, str]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            method=method,
            headers={"Content-Type": "application/json"} if data is not None else {},
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return int(resp.status), resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return int(exc.code), exc.headers.get("Content-Type", ""), exc.read().decode("utf-8")

    def get_json(self, path: str) -> tuple[int, dict]:
        status, _, text = self.request("GET", path)
        return status, json.loads(text)

    def post(self, path: str, body: dict) -> tuple[int, dict]:
        status, _, text = self.request("POST", path, body)
        return status, json.loads(text)

    # -- tests --------------------------------------------------------------
    def test_index_and_health(self):
        status, ctype, text = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn("Keylock Gate", text)
        self.assertIn("/api/gateway-test", text)
        status, health = self.get_json("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")

    def test_meta_lists_four_gateway_tests_and_examples(self):
        status, meta = self.get_json("/api/meta")
        self.assertEqual(status, 200)
        endpoints = [t["endpoint"] for t in meta["gateway_tests"]]
        self.assertEqual(endpoints, ["/user", f"/repos/{REPO}", "/rate_limit", "/user/orgs"])
        self.assertEqual(len(meta["examples"]), 5)
        self.assertEqual(len(meta["rules"]), len(policy.RULES_OVERVIEW))
        self.assertGreaterEqual(len(meta["rules"]), 20)
        self.assertIn("AK-[A-Z]+-[a-z0-9]{6,}", meta["evidence"]["headline"])

    def test_env_audit_clean(self):
        # The test runner itself carries service env vars, so audit a clean environment.
        with mock.patch.dict(os.environ, {"PATH": "/usr/bin", "HOME": str(self.scan_root)}, clear=True):
            status, audit = self.get_json("/api/env-audit")
        self.assertEqual(status, 200)
        self.assertEqual(audit["verdict"], "ZERO_SECRETS")
        self.assertEqual(audit["env"]["matching_name_count"], 0)
        self.assertEqual(audit["env"]["total_vars"], 2)
        self.assertEqual(audit["filesystem"]["github_token_pattern_matches"], 0)
        self.assertGreaterEqual(audit["filesystem"]["files_scanned"], 1)
        self.assertNotIn("matching_names", audit["env"])  # counts only

    def test_env_audit_counts_sensitive_env_names(self):
        with mock.patch.dict(os.environ, {"PATH": "/usr/bin", "MY_API_TOKEN": "value-not-returned"}, clear=True):
            status, ctype, text = self.request("GET", "/api/env-audit")
        self.assertEqual(status, 200)
        self.assertNotIn("value-not-returned", text)
        audit = json.loads(text)
        self.assertEqual(audit["env"]["matching_name_count"], 1)
        self.assertEqual(audit["verdict"], "REVIEW")

    def test_env_audit_skips_large_file_and_keeps_scanning(self):
        big = self.scan_root / "a_big.bin"
        tok_file = self.scan_root / "z_tok.txt"
        fake = "ghp_" + "Q" * 30
        big.write_bytes(b"x" * (600 * 1024))
        tok_file.write_text(fake, encoding="utf-8")
        try:
            with mock.patch.dict(os.environ, {"PATH": "/usr/bin"}, clear=True):
                status, audit = self.get_json("/api/env-audit")
            self.assertEqual(status, 200)
            self.assertFalse(audit["filesystem"]["scan_truncated"])
            self.assertGreaterEqual(audit["filesystem"]["skipped_large_files"], 1)
            self.assertEqual(audit["filesystem"]["github_token_pattern_matches"], 1)
        finally:
            big.unlink()
            tok_file.unlink()

    def test_env_audit_detects_token_pattern_without_leaking_value(self):
        fake = "ghp_" + "Z" * 30
        leak_file = self.scan_root / "leak.txt"
        leak_file.write_text(f"oops {fake}\n", encoding="utf-8")
        try:
            status, ctype, text = self.request("GET", "/api/env-audit")
            self.assertEqual(status, 200)
            self.assertNotIn(fake, text)
            audit = json.loads(text)
            self.assertEqual(audit["filesystem"]["github_token_pattern_matches"], 1)
            self.assertEqual(audit["verdict"], "REVIEW")
        finally:
            leak_file.unlink()

    def test_gateway_allowed_user_masked_and_no_auth_header(self):
        status, r = self.post("/api/gateway-test", {"endpoint": "/user"})
        self.assertEqual(status, 200)
        self.assertEqual(r["http_status"], 200)
        self.assertEqual(r["verdict"], "ALLOWED")
        self.assertTrue(r["ok"])
        self.assertEqual(r["summary"], {"login": "YA-TONGSIN"})
        self.assertEqual(len(StubGateway.calls), 1)
        self.assertIsNone(StubGateway.calls[0]["authorization"])  # token injected by gateway, never sent by app

    def test_gateway_allowed_repo_masked(self):
        status, r = self.post("/api/gateway-test", {"endpoint": f"/repos/{REPO}"})
        self.assertEqual(status, 200)
        self.assertEqual(r["http_status"], 200)
        self.assertEqual(r["verdict"], "ALLOWED")
        self.assertEqual(set(r["summary"].keys()), {"full_name", "language", "stargazers_count"})
        self.assertEqual(r["summary"]["stargazers_count"], 3)
        self.assertNotIn("RAW DESCRIPTION", json.dumps(r))

    def test_gateway_blocked_endpoints(self):
        for endpoint in ("/rate_limit", "/user/orgs"):
            with self.subTest(endpoint=endpoint):
                status, r = self.post("/api/gateway-test", {"endpoint": endpoint})
                self.assertEqual(status, 200)
                self.assertEqual(r["http_status"], 403)
                self.assertEqual(r["verdict"], "BLOCKED")
                self.assertTrue(r["ok"])
                self.assertEqual(r["summary"]["blocked_by"], "Sprites Gateway")
                self.assertEqual(r["summary"]["gateway_error"], "endpoint is not in allowed list")

    def test_gateway_rejects_arbitrary_endpoint(self):
        status, r = self.post("/api/gateway-test", {"endpoint": "/search/code?q=token"})
        self.assertEqual(status, 400)
        self.assertEqual(r["error"], "endpoint_not_allowed")
        self.assertEqual(len(StubGateway.calls), 0)

    def test_gateway_bad_json(self):
        status, _, _ = self.request("POST", "/api/gateway-test", None)
        self.assertEqual(status, 400)

    def test_hook_test_verdicts(self):
        cases = {
            "ls -la": ("ALLOW", "read_only_local"),
            "cat .env": ("DENY", "secret_file_access"),
            "rm -rf /tmp/prod": ("NEEDS_APPROVAL", "recursive_delete"),
            "git push --force origin main": ("NEEDS_APPROVAL", "git_force_push"),
            "curl -X POST https://api.example.com/send": ("NEEDS_APPROVAL", "network_write"),
        }
        for cmd, (decision, rule_id) in cases.items():
            with self.subTest(cmd=cmd):
                status, r = self.post("/api/hook-test", {"input": cmd})
                self.assertEqual(status, 200)
                self.assertEqual(r["decision"], decision)
                self.assertEqual(r["rule_id"], rule_id)
                self.assertTrue(r["reason"])
                self.assertEqual(r["input"], cmd)

    def test_hook_test_validation(self):
        status, r = self.post("/api/hook-test", {"input": "   "})
        self.assertEqual(status, 400)
        self.assertEqual(r["error"], "empty_input")
        status, r = self.post("/api/hook-test", {"input": "x" * 2000})
        self.assertEqual(status, 400)
        self.assertEqual(r["error"], "input_too_long")

    def test_logs_record_calls_and_redact_secrets(self):
        self.post("/api/gateway-test", {"endpoint": "/user"})
        self.post("/api/gateway-test", {"endpoint": "/rate_limit"})
        self.post("/api/hook-test", {"input": "cat .env"})
        self.post("/api/hook-test", {"input": "mystery-tool password=supersecretxyz"})
        status, logs = self.get_json("/api/logs?limit=20")
        self.assertEqual(status, 200)
        self.assertEqual(logs["count"], 4)
        kinds = [e["kind"] for e in logs["entries"]]
        self.assertEqual(kinds, ["policy", "policy", "gateway", "gateway"])  # newest first
        self.assertEqual(logs["entries"][3]["decision"], "ALLOWED")
        self.assertEqual(logs["entries"][3]["http_status"], 200)
        self.assertEqual(logs["entries"][2]["decision"], "BLOCKED")
        self.assertEqual(logs["entries"][2]["http_status"], 403)
        self.assertEqual(logs["entries"][0]["decision"], "NEEDS_APPROVAL")
        # redaction: the value typed after password= must not reach the log
        self.assertNotIn("supersecretxyz", json.dumps(logs))
        for e in logs["entries"]:
            self.assertIn("ts", e)

    def test_logs_clear(self):
        self.post("/api/hook-test", {"input": "ls -la"})
        status, logs = self.get_json("/api/logs")
        self.assertEqual(logs["count"], 1)
        status, cleared = self.post("/api/logs/clear", {})
        self.assertEqual(status, 200)
        self.assertTrue(cleared["cleared"])
        status, logs = self.get_json("/api/logs")
        self.assertEqual(logs["count"], 0)
        self.assertEqual(logs["entries"], [])

    def test_unknown_route_404(self):
        status, r = self.get_json("/api/nope")
        self.assertEqual(status, 404)

    def test_logs_persist_to_file(self):
        self.post("/api/hook-test", {"input": "ls -la"})
        audit_file = Path(self.tmp.name) / "data" / "audit.jsonl"
        self.assertTrue(audit_file.exists())
        lines = [ln for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[-1])["action"], "hook-test")


if __name__ == "__main__":
    unittest.main(verbosity=2)

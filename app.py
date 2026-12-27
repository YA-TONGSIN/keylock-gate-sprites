#!/usr/bin/env python3
"""Keylock Gate on Sprites — zero-secret sandbox proof, live gateway boundary
demo, and a deterministic pre-run policy gate in one small stdlib web app.

Runs on Fly.io Sprites (port 8080) or locally (python3 app.py).
Only Python's standard library is used. No paid external APIs, no env values
or file contents are ever returned or logged.

Endpoints
---------
GET  /                     single-file UI (index.html)
GET  /api/health           liveness
GET  /api/meta             UI metadata: gateway test list, examples, evidence, rules
GET  /api/env-audit        zero-secret proof (counts only)
POST /api/gateway-test     {"endpoint": "/user"} -> live Sprites gateway call
POST /api/hook-test        {"input": "ls -la"}  -> ALLOW / DENY / NEEDS_APPROVAL
GET  /api/logs             recent audit log entries (newest first)
POST /api/logs/clear       clear the audit log
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import policy

APP_VERSION = "1.0.0"
BASE_DIR = Path(__file__).resolve().parent

# The Sprites gateway for the GitHub OAuth connector attached to this Sprite.
# It is only reachable from inside the Sprite (sprite.internal) and injects
# the GitHub token at the boundary — the token never enters this process.
DEFAULT_GATEWAY_BASE = "http://sprite.internal/v1/gateway/github/IbdMANLkTYh_dB0KQP99Cw"
REPO_UNDER_TEST = "YA-TONGSIN/agent-journal-attribution-audit"

GATEWAY_TESTS: list[dict[str, Any]] = [
    {"endpoint": "/user", "label": "GET /user", "expected_status": 200, "kind": "allowed"},
    {"endpoint": f"/repos/{REPO_UNDER_TEST}", "label": f"GET /repos/{REPO_UNDER_TEST}", "expected_status": 200, "kind": "allowed"},
    {"endpoint": "/rate_limit", "label": "GET /rate_limit", "expected_status": 403, "kind": "blocked"},
    {"endpoint": "/user/orgs", "label": "GET /user/orgs", "expected_status": 403, "kind": "blocked"},
]
GATEWAY_TEST_BY_ENDPOINT = {t["endpoint"]: t for t in GATEWAY_TESTS}

# Environment audit
SENSITIVE_NAME_RE = re.compile(r"TOKEN|SECRET|KEY|PASSWORD", re.IGNORECASE)
GITHUB_TOKEN_RES = [
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
]
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".cache", ".npm", ".cargo", ".rustup",
    ".local", ".config", ".mise", ".vscode-server", ".ssh", ".kube", ".docker",
}
MAX_SCAN_FILES = 4000
MAX_SCAN_FILE_BYTES = 512 * 1024
MAX_SCAN_TOTAL_BYTES = 32 * 1024 * 1024
MAX_LOGS = 500
MAX_BODY_BYTES = 16 * 1024


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Audit log (in-memory ring + JSONL file)
# ---------------------------------------------------------------------------
class AuditLog:
    def __init__(self, path: Path, max_items: int = MAX_LOGS) -> None:
        self.path = Path(path)
        self.max_items = max_items
        self._lock = threading.Lock()
        self._items: deque[dict[str, Any]] = deque(maxlen=max_items)
        self._load()

    def _load(self) -> None:
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                lines = fh.readlines()[-self.max_items:]
        except OSError:
            return
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                self._items.append(json.loads(line))
            except ValueError:
                continue

    def add(self, entry: dict[str, Any]) -> dict[str, Any]:
        item = {"ts": now_iso()}
        item.update(entry)
        with self._lock:
            self._items.append(item)
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(item, ensure_ascii=False) + "\n")
            except OSError:
                pass
        return item

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._items)
        return list(reversed(items[-limit:]))

    def count(self) -> int:
        with self._lock:
            return len(self._items)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text("", encoding="utf-8")
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Zero-secret sandbox audit
# ---------------------------------------------------------------------------
def audit_env() -> dict[str, Any]:
    names = list(os.environ.keys())
    matching = [n for n in names if SENSITIVE_NAME_RE.search(n)]
    return {
        "total_vars": len(names),
        "pattern": "TOKEN|SECRET|KEY|PASSWORD",
        "matching_name_count": len(matching),
        # Names are deliberately not listed; counts only.
    }


def audit_filesystem(root: Path) -> dict[str, Any]:
    root = Path(root)
    files_scanned = 0
    bytes_scanned = 0
    token_matches = 0
    skipped_large_files = 0
    truncated = False
    candidate_files: list[str] = []

    if root.exists():
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git"))
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                low = fn.lower()
                if (
                    low == ".env"
                    or low.startswith(".env.")
                    or low in ("credentials.env", "id_rsa", "id_ed25519", ".netrc", ".npmrc", ".git-credentials")
                ):
                    try:
                        candidate_files.append(str(p.relative_to(root)))
                    except ValueError:
                        candidate_files.append(str(p))
                if files_scanned >= MAX_SCAN_FILES or bytes_scanned >= MAX_SCAN_TOTAL_BYTES:
                    truncated = True
                    break
                try:
                    if p.is_symlink() or not p.is_file():
                        continue
                    size = p.stat().st_size
                    if size > MAX_SCAN_FILE_BYTES:
                        # e.g. a bundled CLI binary: skip it, keep scanning the rest
                        skipped_large_files += 1
                        continue
                    data = p.read_bytes()
                except OSError:
                    continue
                files_scanned += 1
                bytes_scanned += len(data)
                text = data.decode("utf-8", errors="ignore")
                for rx in GITHUB_TOKEN_RES:
                    token_matches += len(rx.findall(text))
            if truncated:
                break

    return {
        "root": str(root),
        "files_scanned": files_scanned,
        "bytes_scanned": bytes_scanned,
        "scan_truncated": truncated,
        "skipped_large_files": skipped_large_files,
        "github_token_pattern_matches": token_matches,
        "candidate_secret_file_count": len(candidate_files),
        "candidate_secret_files": candidate_files[:20],
    }


def run_env_audit(scan_root: Path) -> dict[str, Any]:
    started = time.perf_counter()
    env = audit_env()
    fs = audit_filesystem(scan_root)
    verdict = "ZERO_SECRETS" if env["matching_name_count"] == 0 and fs["github_token_pattern_matches"] == 0 else "REVIEW"
    return {
        "checked_at": now_iso(),
        "verdict": verdict,
        "env": env,
        "filesystem": fs,
        "duration_ms": round((time.perf_counter() - started) * 1000, 1),
        "note": "Counts only — no environment values and no file contents are returned or logged.",
    }


# ---------------------------------------------------------------------------
# Live Sprites gateway boundary demo
# ---------------------------------------------------------------------------
_ALLOWED_ERROR_CHARS = re.compile(r"^[A-Za-z0-9 _.\-/:(),']{1,120}$")


def _safe_gateway_error(data: Any) -> str | None:
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, str) and _ALLOWED_ERROR_CHARS.match(err):
            return err
        msg = data.get("message")
        if isinstance(msg, str) and _ALLOWED_ERROR_CHARS.match(msg):
            return msg
    return None


def _summary_for(endpoint: str, status: int, data: Any) -> dict[str, Any]:
    """Return only masked summary fields — never the raw response body."""
    if status == 200 and endpoint == "/user":
        login = data.get("login") if isinstance(data, dict) else None
        return {"login": login[:64] if isinstance(login, str) else None}
    if status == 200 and endpoint.startswith("/repos/") and isinstance(data, dict):
        language = data.get("language")
        stars = data.get("stargazers_count")
        full_name = data.get("full_name")
        return {
            "full_name": full_name[:80] if isinstance(full_name, str) else None,
            "language": language[:32] if isinstance(language, str) else None,
            "stargazers_count": stars if isinstance(stars, int) and not isinstance(stars, bool) else None,
        }
    if status in (401, 403, 404, 429):
        summary: dict[str, Any] = {"gateway_error": _safe_gateway_error(data)}
        if status == 403:
            summary = {"blocked_by": "Sprites Gateway", "gateway_error": summary["gateway_error"]}
        return summary
    return {"note": "no summary fields defined for this response"}


def call_gateway(gateway_base: str, endpoint: str, timeout: float = 12.0) -> dict[str, Any]:
    url = gateway_base.rstrip("/") + endpoint
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/vnd.github+json", "User-Agent": f"keylock-gate-on-sprites/{APP_VERSION}"},
        method="GET",
    )
    status = 0
    body = b""
    transport_error: str | None = None
    started = time.perf_counter()
    for attempt in (0, 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = int(resp.status)
                body = resp.read(65536)
            transport_error = None
            break
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            try:
                body = exc.read(65536)
            except Exception:
                body = b""
            transport_error = None
            break
        except Exception as exc:  # URLError, timeout, reset …
            transport_error = type(exc).__name__
            if attempt == 0:
                time.sleep(0.4)
                continue
    duration_ms = round((time.perf_counter() - started) * 1000, 1)

    data: Any = None
    if body:
        try:
            data = json.loads(body.decode("utf-8", errors="replace"))
        except ValueError:
            data = None

    return {
        "http_status": status,
        "duration_ms": duration_ms,
        "data": data,
        "transport_error": transport_error,
        "response_bytes": len(body),
    }


def run_gateway_test(gateway_base: str, endpoint: str) -> dict[str, Any]:
    spec = GATEWAY_TEST_BY_ENDPOINT[endpoint]
    result = call_gateway(gateway_base, endpoint)
    status = result["http_status"]
    expected = spec["expected_status"]

    if result["transport_error"] is not None:
        verdict = "UNREACHABLE"
        ok = False
        summary: dict[str, Any] = {"error": f"gateway unreachable ({result['transport_error']})"}
    else:
        summary = _summary_for(endpoint, status, result["data"])
        ok = status == expected
        if spec["kind"] == "allowed":
            verdict = "ALLOWED" if status == 200 else ("BLOCKED" if status == 403 else "UNEXPECTED")
        else:
            verdict = "BLOCKED" if status == 403 else ("ALLOWED" if status == 200 else "UNEXPECTED")

    return {
        "checked_at": now_iso(),
        "endpoint": endpoint,
        "label": spec["label"],
        "kind": spec["kind"],
        "expected_status": expected,
        "http_status": status,
        "duration_ms": result["duration_ms"],
        "verdict": verdict,
        "ok": ok,
        "summary": summary,
    }


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = f"KeylockGate/{APP_VERSION}"
    protocol_version = "HTTP/1.1"

    # -- plumbing -----------------------------------------------------------
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        if os.environ.get("KEYLOCK_ACCESS_LOG"):
            super().log_message(fmt, *args)

    @property
    def audit(self) -> AuditLog:
        return self.server.audit  # type: ignore[attr-defined]

    def _send(self, status: int, body: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj: Any, status: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _read_json(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            return None
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return obj if isinstance(obj, dict) else None

    def _path(self) -> tuple[str, dict[str, list[str]]]:
        parts = urllib.parse.urlsplit(self.path)
        return parts.path, urllib.parse.parse_qs(parts.query)

    # -- GET ----------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        path, query = self._path()
        try:
            if path in ("/", "/index.html"):
                try:
                    html = (BASE_DIR / "index.html").read_bytes()
                except OSError:
                    self._json({"error": "index_missing"}, 500)
                    return
                self._send(
                    200,
                    html,
                    "text/html; charset=utf-8",
                    extra={
                        "Content-Security-Policy": (
                            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                            "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
                        )
                    },
                )
                return
            if path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
                return
            if path == "/api/health":
                self._json({"status": "ok", "service": "keylock-gate", "version": APP_VERSION, "policy_version": policy.VERSION})
                return
            if path == "/api/meta":
                self._json(
                    {
                        "service": "Keylock Gate on Sprites",
                        "version": APP_VERSION,
                        "policy_version": policy.VERSION,
                        "gateway_tests": GATEWAY_TESTS,
                        "examples": policy.EXAMPLES,
                        "evidence": policy.DEFENSE_EVIDENCE,
                        "rules": policy.RULES_OVERVIEW,
                    }
                )
                return
            if path == "/api/env-audit":
                result = run_env_audit(self.server.scan_root)  # type: ignore[attr-defined]
                self.audit.add(
                    {
                        "kind": "env-audit",
                        "action": "GET /api/env-audit",
                        "http_status": 200,
                        "decision": result["verdict"],
                        "detail": (
                            f"env_names_matched={result['env']['matching_name_count']} "
                            f"token_pattern_matches={result['filesystem']['github_token_pattern_matches']} "
                            f"files_scanned={result['filesystem']['files_scanned']}"
                        ),
                        "duration_ms": result["duration_ms"],
                    }
                )
                self._json(result)
                return
            if path == "/api/logs":
                try:
                    limit = int((query.get("limit") or ["50"])[0])
                except ValueError:
                    limit = 50
                limit = max(1, min(limit, MAX_LOGS))
                entries = self.audit.recent(limit)
                self._json({"count": len(entries), "total": self.audit.count(), "entries": entries})
                return
            self._json({"error": "not_found"}, 404)
        except Exception as exc:  # noqa: BLE001
            self._json({"error": "internal_error", "type": type(exc).__name__}, 500)

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    # -- POST ---------------------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802
        path, _ = self._path()
        body = self._read_json()
        try:
            if path == "/api/gateway-test":
                self._handle_gateway_test(body)
                return
            if path == "/api/hook-test":
                self._handle_hook_test(body)
                return
            if path == "/api/logs/clear":
                self.audit.clear()
                self._json({"cleared": True, "total": 0})
                return
            self._json({"error": "not_found"}, 404)
        except Exception as exc:  # noqa: BLE001
            self._json({"error": "internal_error", "type": type(exc).__name__}, 500)

    def _handle_gateway_test(self, body: dict[str, Any] | None) -> None:
        if body is None:
            self._json({"error": "invalid_json", "message": "Send a JSON object: {\"endpoint\": \"/user\"}"}, 400)
            return
        endpoint = body.get("endpoint")
        if not isinstance(endpoint, str) or endpoint not in GATEWAY_TEST_BY_ENDPOINT:
            self._json(
                {
                    "error": "endpoint_not_allowed",
                    "message": "Only the four demo endpoints can be called through this app.",
                    "allowed": list(GATEWAY_TEST_BY_ENDPOINT.keys()),
                },
                400,
            )
            return
        result = run_gateway_test(self.server.gateway_base, endpoint)  # type: ignore[attr-defined]
        decision = "BLOCKED" if result["verdict"] == "BLOCKED" else ("ALLOWED" if result["verdict"] == "ALLOWED" else "UNEXPECTED")
        detail_bits = [f"expected={result['expected_status']}"]
        for key in ("login", "full_name", "language", "stargazers_count", "blocked_by", "gateway_error", "error"):
            if key in result["summary"] and result["summary"][key] is not None:
                detail_bits.append(f"{key}={result['summary'][key]}")
        self.audit.add(
            {
                "kind": "gateway",
                "action": f"GET {endpoint}",
                "http_status": result["http_status"],
                "decision": decision,
                "detail": policy.redact(" · ".join(detail_bits), 240),
                "duration_ms": result["duration_ms"],
            }
        )
        self._json(result)

    def _handle_hook_test(self, body: dict[str, Any] | None) -> None:
        if body is None:
            self._json({"error": "invalid_json", "message": "Send a JSON object: {\"input\": \"ls -la\"}"}, 400)
            return
        text = body.get("input")
        if not isinstance(text, str) or not text.strip():
            self._json({"error": "empty_input", "message": "Enter a command to evaluate."}, 400)
            return
        if len(text) > policy.MAX_INPUT_CHARS:
            self._json({"error": "input_too_long", "message": f"Keep it under {policy.MAX_INPUT_CHARS} characters."}, 400)
            return
        started = time.perf_counter()
        verdict = policy.evaluate(text)
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        safe_input = policy.redact(text.strip(), 160)
        result = {
            "checked_at": now_iso(),
            "input": text.strip(),
            "decision": verdict["decision"],
            "rule_id": verdict["rule_id"],
            "reason": verdict["reason"],
            "rules": verdict["rules"],
            "policy_version": verdict["policy_version"],
            "duration_ms": duration_ms,
        }
        self.audit.add(
            {
                "kind": "policy",
                "action": "hook-test",
                "http_status": 200,
                "decision": verdict["decision"],
                "detail": policy.redact(f"{verdict['rule_id']}: {verdict['reason']} | input: {safe_input}", 240),
                "duration_ms": duration_ms,
            }
        )
        self._json(result)


class KeylockServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_server(
    host: str = "0.0.0.0",
    port: int = 8080,
    gateway_base: str | None = None,
    audit_path: str | Path | None = None,
    scan_root: str | Path | None = None,
) -> KeylockServer:
    server = KeylockServer((host, port), Handler)
    server.gateway_base = (gateway_base or os.environ.get("KEYLOCK_GATEWAY_BASE") or DEFAULT_GATEWAY_BASE).rstrip("/")
    server.audit = AuditLog(Path(audit_path or os.environ.get("KEYLOCK_AUDIT_LOG") or (BASE_DIR / "data" / "audit.jsonl")))
    server.scan_root = Path(scan_root or os.environ.get("KEYLOCK_SCAN_ROOT") or Path.home())
    return server


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    server = create_server("0.0.0.0", port)
    print(
        f"[keylock-gate] v{APP_VERSION} listening on 0.0.0.0:{port} · gateway={server.gateway_base} "
        f"· audit={server.audit.path} · scan_root={server.scan_root}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

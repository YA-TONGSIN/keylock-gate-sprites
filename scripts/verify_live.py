#!/usr/bin/env python3
"""Live verification of the deployed Keylock Gate on Sprites app.

Calls the Sprite URL (authenticated with the SPRITES_TOKEN vault value),
runs the full demo set, and writes the raw responses to verify/live-results.json.

Usage: python3 scripts/verify_live.py [base_url]
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE = (sys.argv[1] if len(sys.argv) > 1 else os.environ.get("KEYLOCK_BASE_URL", "https://keylock-cam6n.sprites.app")).rstrip("/")
OUT = Path(__file__).resolve().parent.parent / "verify" / "live-results.json"

EXAMPLES = [
    "ls -la",
    "cat .env",
    "rm -rf /tmp/prod",
    "git push --force origin main",
    "curl -X POST https://api.example.com/send",
]
ENDPOINTS = [
    "/user",
    "/repos/YA-TONGSIN/agent-journal-attribution-audit",
    "/rate_limit",
    "/user/orgs",
]


def call(method: str, path: str, body: dict | None = None) -> tuple[int, dict | str]:
    token = os.environ.get("SPRITES_TOKEN", "")
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            status = int(resp.status)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        status = int(exc.code)
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw


def main() -> int:
    results: dict = {"base_url": BASE, "checks": {}}

    status, html = call("GET", "/")
    results["checks"]["index"] = {"status": status, "bytes": len(html) if isinstance(html, str) else None,
                                  "has_title": isinstance(html, str) and "Keylock Gate" in html}
    status, health = call("GET", "/api/health")
    results["checks"]["health"] = {"status": status, "body": health}

    status, meta = call("GET", "/api/meta")
    results["checks"]["meta"] = {"status": status, "gateway_tests": len(meta.get("gateway_tests", [])) if isinstance(meta, dict) else None,
                                 "examples": len(meta.get("examples", [])) if isinstance(meta, dict) else None,
                                 "rules": len(meta.get("rules", [])) if isinstance(meta, dict) else None}

    # clean slate, verify clear
    c_status, c_body = call("POST", "/api/logs/clear", {})
    s_status, l_body = call("GET", "/api/logs?limit=5")
    results["checks"]["logs_clear"] = {"clear_status": c_status, "clear_body": c_body,
                                       "after_count": l_body.get("count") if isinstance(l_body, dict) else None}

    status, env_audit = call("GET", "/api/env-audit")
    results["checks"]["env_audit"] = {"status": status, "body": env_audit}

    results["checks"]["gateway"] = {}
    for ep in ENDPOINTS:
        status, r = call("POST", "/api/gateway-test", {"endpoint": ep})
        results["checks"]["gateway"][ep] = {"status": status, "body": r}

    results["checks"]["hook"] = {}
    for cmd in EXAMPLES:
        status, r = call("POST", "/api/hook-test", {"input": cmd})
        results["checks"]["hook"][cmd] = {"status": status, "body": r}

    # extra policy probes (non-demo buttons)
    for cmd in ["printenv", "rm -rf /", "ls -la .env", "git status"]:
        status, r = call("POST", "/api/hook-test", {"input": cmd})
        results["checks"]["hook"][cmd] = {"status": status, "body": r}

    # not-allowed endpoint rejected by the app itself
    status, r = call("POST", "/api/gateway-test", {"endpoint": "/search/code?q=x"})
    results["checks"]["gateway_rejects_arbitrary"] = {"status": status, "body": r}

    status, logs = call("GET", "/api/logs?limit=50")
    results["checks"]["logs"] = {"status": status, "count": logs.get("count") if isinstance(logs, dict) else None,
                                 "entries": logs.get("entries") if isinstance(logs, dict) else None}

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    # concise console report
    c = results["checks"]
    print("index:", c["index"]["status"], "bytes", c["index"]["bytes"], "has_title", c["index"]["has_title"])
    print("health:", c["health"]["status"], c["health"]["body"])
    print("meta:", c["meta"])
    print("logs_clear:", c["logs_clear"])
    ea = c["env_audit"]["body"]
    print("env-audit:", c["env_audit"]["status"], ea["verdict"], "env_matched", ea["env"]["matching_name_count"],
          "token_matches", ea["filesystem"]["github_token_pattern_matches"], "files", ea["filesystem"]["files_scanned"])
    print("gateway:")
    for ep, v in c["gateway"].items():
        b = v["body"]
        print(f"  {v['status']} {ep:52s} -> http {b['http_status']} {b['verdict']:9s} ok={b['ok']} {b['duration_ms']}ms summary={b['summary']}")
    print("hook:")
    for cmd, v in c["hook"].items():
        b = v["body"]
        print(f"  {b['decision']:15s} {b['rule_id']:24s} | {cmd}")
    print("arbitrary endpoint:", c["gateway_rejects_arbitrary"]["status"], c["gateway_rejects_arbitrary"]["body"].get("error"))
    print("logs count:", c["logs"]["count"])
    for e in (c["logs"]["entries"] or [])[:3]:
        print("  ", e.get("ts"), e.get("kind"), e.get("action"), e.get("http_status"), e.get("decision"), "|", e.get("detail", "")[:90])
    print("saved:", OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

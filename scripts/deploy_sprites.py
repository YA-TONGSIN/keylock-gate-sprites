#!/usr/bin/env python3
"""Deploy Keylock Gate on Sprites to the `keylock` Sprite (idempotent).

Steps:
  1. Upload app files to /home/sprite/keylock-gate via fs/write
  2. chown them to sprite:sprite (root exec)
  3. Configure the http service (port 8080) to run app.py on start
  4. Restart the service and wait until it is ready

The Sprites token is read from the SPRITES_TOKEN vault-backed environment
variable; it is never written to a file or printed.
"""
from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from pathlib import Path

SPRITE = os.environ.get("KEYLOCK_SPRITE", "keylock")
API = "https://api.sprites.dev/v1"
ROOT = Path(__file__).resolve().parent.parent
REMOTE_DIR = "/home/sprite/keylock-gate"
FILES = [
    "app.py",
    "policy.py",
    "index.html",
    "tests/test_policy.py",
    "tests/test_app.py",
    "README.md",
    "DEMO_SCRIPT.md",
    "SOCIAL_POST_DRAFT.md",
    "DEPLOY_NOTES.md",
    "scripts/deploy_sprites.py",
    "scripts/verify_live.py",
    "scripts/sprite_exec.py",
    "verify/live-results.json",
]


def headers(content_type: str = "application/json") -> dict[str, str]:
    return {
        "Authorization": f"Bearer {os.environ['SPRITES_TOKEN']}",
        "Sprites-Api-Version": "2026-12-01",
        "Content-Type": content_type,
    }


def api(method: str, path: str, body: dict | None = None, raw: bytes | None = None, ctype: str = "application/json") -> tuple[int, str]:
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(API + path, data=data, method=method, headers=headers(ctype))
    with urllib.request.urlopen(req, timeout=60) as resp:
        return int(resp.status), resp.read().decode("utf-8", errors="replace")


def upload_files() -> None:
    for rel in FILES:
        src = ROOT / rel
        if not src.exists():
            print(f"  skip (missing): {rel}")
            continue
        remote = f"{REMOTE_DIR}/{rel}"
        q = urllib.parse.quote(remote)
        status, body = api("PUT", f"/sprites/{SPRITE}/fs/write?path={q}&mkdirParents=true", raw=src.read_bytes(), ctype="application/octet-stream")
        print(f"  {rel:28s} -> HTTP {status} {body[:90]}")


def chown() -> None:
    cmd = f"chown -R sprite:sprite {REMOTE_DIR} && echo CHOWN_OK"
    status, body = api("POST", f"/sprites/{SPRITE}/exec", {"command": cmd, "user": "root", "timeout_ms": 20000})
    print("  chown:", "OK" if "CHOWN_OK" in body else body[:200])


def set_service() -> None:
    definition = {
        "description": "Keylock Gate on Sprites — zero-secret sandbox proof, live Sprites gateway boundary demo and deterministic pre-run policy gate (single-page UI + JSON API on port 8080).",
        "endpoint": {"port": 8080, "protocol": "http"},
        "process": {"argv": ["python3", f"{REMOTE_DIR}/app.py"], "cwd": REMOTE_DIR},
        "restart": "always",
        "desired_state": "running",
    }
    status, _ = api("PUT", f"/sprites/{SPRITE}/services/http", definition)
    print(f"  PUT services/http -> HTTP {status}")


def restart_and_wait() -> None:
    status, _ = api("POST", f"/sprites/{SPRITE}/services/http/restart", {})
    print(f"  restart -> HTTP {status}")
    for _ in range(20):
        time.sleep(1.0)
        _, body = api("GET", f"/sprites/{SPRITE}/services/http")
        doc = json.loads(body)
        doc = doc.get("data", doc)
        runtime = doc.get("runtime") or {}
        if runtime.get("ready") and runtime.get("running"):
            print("  service ready:", runtime.get("status"))
            return
    print("  WARNING: service not ready after 20s")


def main() -> int:
    print("Uploading files…")
    upload_files()
    chown()
    print("Configuring service…")
    set_service()
    restart_and_wait()
    print("Done. Next: python3 scripts/verify_live.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

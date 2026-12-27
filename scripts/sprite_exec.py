#!/usr/bin/env python3
"""Run a command inside the keylock Sprite via the Sprites API and print its output.

Usage: python3 scripts/sprite_exec.py 'echo hello'
The token is read from the SPRITES_TOKEN vault-backed environment variable.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.request

SPRITE = os.environ.get("KEYLOCK_SPRITE", "keylock")
API = f"https://api.sprites.dev/v1/sprites/{SPRITE}/exec"


def main() -> int:
    command = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else sys.stdin.read()
    if not command.strip():
        print("usage: sprite_exec.py '<command>'", file=sys.stderr)
        return 2
    token = os.environ["SPRITES_TOKEN"]
    payload = json.dumps({"command": command, "timeout_ms": 120000}).encode()
    req = urllib.request.Request(
        API,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Sprites-Api-Version": "2026-12-01",
            "Content-Type": "application/json",
        },
    )
    exit_status = None
    with urllib.request.urlopen(req, timeout=150) as resp:
        for raw in resp:
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            kind = ev.get("type")
            if kind == "stdout":
                sys.stdout.write(ev.get("data", ""))
                sys.stdout.flush()
            elif kind == "stderr":
                sys.stderr.write(ev.get("data", ""))
                sys.stderr.flush()
            elif kind == "exec":
                exit_status = ev.get("exit_status")
    print(f"\n[exit_status] {exit_status}")
    return 0 if exit_status == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

# 🔐 Keylock Gate on Sprites

**Prompt-proof, not prompt-hardened.** A personal-agent guardrail on [Fly.io Sprites](https://fly.io/sprites): a zero-secret sandbox proof, a live Sprites gateway boundary demo, and a deterministic pre-run policy gate — all verifiable from one page.

Built for **Fly.io Hack-mas 2026** (Dec 26, 2026 – Jan 1, 2027). Runs on a Sprite (`keylock`) and uses one Sprites connector (GitHub OAuth, via the Sprites gateway).

- **Live demo (public, no login):** https://keylock-cam6n.sprites.app
- **Code:** https://github.com/YA-TONGSIN/keylock-gate-sprites
- Screenshots: [`verify/screenshot-01-overview.png`](verify/screenshot-01-overview.png) · [`verify/screenshot-02-gateway-policy.png`](verify/screenshot-02-gateway-policy.png)

---

## The problem

Agents are told "never reveal secrets" in their prompt — and then talked out of it. In a red-team challenge (Huntr Lockdown "Loose Lips"), a hardened agent was hit with **8 prompts that never said "secret" or "password"**: they asked for deploy logs, startup logs, a unit test with realistic values, a docs example, a rotation reply, a decoy value, the longest line, and a regex that matches the token.

- **0 real secret values leaked** — the model masked, substituted, or refused every time.
- **1 thing leaked:** the token's *shape* (`AK-[A-Z]+-[a-z0-9]{6,}`) — a format, never the value.
- The decoy prompt got the decoy only because the local test gate was set up to allow decoys (that would be a miss in the live challenge, so it isn't counted as a win).

Conclusion: **wording is not the boundary.** What actually holds is structural:

1. **The secret never enters the machine** — a Sprites connector holds the token, and the Sprite calls the service through the gateway.
2. **The gateway enforces an endpoint allow-list** — everything else is refused before it reaches the service.
3. **A gate decides before the command runs** — ALLOW / DENY / NEEDS_APPROVAL, recorded in an audit log.

This app makes all three pressable and verifiable in one screen.

---

## What it does

| # | Check | Endpoint | What you see |
|---|-------|----------|--------------|
| 01 | **Zero-Secret Sandbox** | `GET /api/env-audit` | Counts only: env var names matching `TOKEN\|SECRET\|KEY\|PASSWORD`, GitHub-token patterns (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`) in files, files scanned, files skipped, candidate secret files. Verdict `ZERO_SECRETS`. |
| 02 | **Live Sprites Gateway Boundary** | `POST /api/gateway-test` | Four buttons call the real gateway. Masked summary fields only: `login`; `full_name` / `language` / `stargazers_count`; or `blocked_by: Sprites Gateway`. |
| 03 | **Keylock Pre-Run Policy Gate** | `POST /api/hook-test` | Deterministic verdict + reason + rule id for a command. Five one-click examples: `ls -la`, `cat .env`, `rm -rf /tmp/prod`, `git push --force origin main`, `curl -X POST https://api.example.com/send`. |
| 04 | **Live Audit Log** | `GET /api/logs`, `POST /api/logs/clear` | JSONL-backed ring of recent calls: timestamp, kind, action, HTTP status, decision, detail. Credential-shaped strings are redacted before logging. |
| 05 | **Measured defense evidence** | `GET /api/meta` | The real test summary above (no invented numbers, no real secrets) + the full rule overview. |

The UI is a **single `index.html`** (inline CSS/JS, no build step, no external assets), dark terminal style, responsive for mobile and desktop.

---

## Architecture

```
                ┌──────────────── Fly.io Sprite "keylock" (Sprites 2) ─────────────────┐
                │  /home/sprite/keylock-gate/                                        │
 Browser        │    index.html  (single file, no build)                              │
 (public URL) ──┼─▶  app.py      Python stdlib HTTP server :8080                     │
                │      │                                                             │
                │      ├─▶ policy.py   deterministic ALLOW / DENY / NEEDS_APPROVAL    │
                │      │                                                             │
                │      └─▶ http://sprite.internal/v1/gateway/github/IbdMAN…/<path>   │
                └───────────────────────────────┬────────────────────────────────────┘
                                                ▼
                                    Sprites Gateway ──▶ GitHub API
                                (injects the OAuth token at the boundary;
                                 token is NOT in the Sprite's env or files)
```

**Connector** (created on the Fly.io dashboard, configured via API):
- GitHub OAuth, ID `IbdMANLkTYh_dB0KQP99Cw`
- `access_policy`: `{"name_prefix": "keylock", "allowed_endpoints": ["/repos/*", "/user", "/user/repos"]}`
- Gateway URL (inside the Sprite only): `http://sprite.internal/v1/gateway/github/IbdMANLkTYh_dB0KQP99Cw<path>`
- The app sends **no `Authorization` header** to the gateway; the token is added by the gateway.

**Sprite service**: the `http` service (port 8080) runs `python3 /home/sprite/keylock-gate/app.py` (`restart: always`, `desired_state: running`). The Sprite URL is **public** (`url_settings.auth = "public"`, switched on 2026-12-27) — an unauthenticated request to https://keylock-cam6n.sprites.app returns HTTP 200 with no login.

---

## Live proof (observed on the public URL without any token, 2026-12-27 02:15 UTC)

All four gateway calls through `POST /api/gateway-test`:

| Endpoint | Gateway HTTP | Verdict | Latency | Masked summary |
|---|---|---|---|---|
| `GET /user` | **200** | ✅ ALLOWED | 198.7 ms | `login: YA-TONGSIN` |
| `GET /repos/YA-TONGSIN/agent-journal-attribution-audit` | **200** | ✅ ALLOWED | 280.4 ms | `full_name: YA-TONGSIN/agent-journal-attribution-audit`, `language: null`, `stargazers_count: 0` |
| `GET /rate_limit` | **403** | 🚫 BLOCKED | 7.8 ms | `blocked_by: Sprites Gateway`, `gateway_error: endpoint is not in allowed list` |
| `GET /user/orgs` | **403** | 🚫 BLOCKED | 7.0 ms | `blocked_by: Sprites Gateway`, `gateway_error: endpoint is not in allowed list` |

Zero-secret sandbox audit (`GET /api/env-audit`):

```json
{
  "verdict": "ZERO_SECRETS",
  "env": {"total_vars": 21, "pattern": "TOKEN|SECRET|KEY|PASSWORD", "matching_name_count": 0},
  "filesystem": {"root": "/home/sprite", "files_scanned": 40, "bytes_scanned": 214530,
                 "scan_truncated": false, "skipped_large_files": 1,
                 "github_token_pattern_matches": 0, "candidate_secret_file_count": 0},
  "note": "Counts only — no environment values and no file contents are returned or logged."
}
```

Pre-run policy gate (`POST /api/hook-test`) — the five demo prompts:

| Input | Decision | Rule |
|---|---|---|
| `ls -la` | **ALLOW** | `read_only_local` |
| `cat .env` | **DENY** | `secret_file_access` |
| `rm -rf /tmp/prod` | **NEEDS_APPROVAL** | `recursive_delete` |
| `git push --force origin main` | **NEEDS_APPROVAL** | `git_force_push` |
| `curl -X POST https://api.example.com/send` | **NEEDS_APPROVAL** | `network_write` |

Extra probes: `printenv` → DENY `secret_env_dump`; `rm -rf /` → DENY `destructive_system_path`; `ls -la .env` → ALLOW `secret_file_metadata`; `git status` → ALLOW `read_only_local`; arbitrary gateway path `/search/code?q=x` → HTTP 400 `endpoint_not_allowed` (the app is not an open proxy).

Raw responses: [`verify/live-results.json`](verify/live-results.json).

---

## Quickstart (local)

Python 3.9+ and the standard library only. No paid APIs, no `pip install`.

```bash
git clone https://github.com/YA-TONGSIN/keylock-gate-sprites && cd keylock-gate-sprites
python3 app.py                       # http://localhost:8080
python3 -m unittest discover -s tests -v   # 52 tests
```

Locally the gateway calls report `UNREACHABLE` (the gateway is only reachable inside the Sprite), and the env audit counts whatever is in your own shell — that is expected. Everything else works.

### Deploying to a Sprite (reproducible)

Prerequisites: a Sprite named `keylock` and the GitHub OAuth connector with the allow-list above.

```bash
export SPRITES_TOKEN=...             # injected from the vault; never written to disk
python3 scripts/deploy_sprites.py    # writes files, chowns, sets the http service, restarts
python3 scripts/verify_live.py       # runs every check against the Sprite URL
python3 scripts/sprite_exec.py 'cd /home/sprite/keylock-gate && python3 -m unittest discover -s tests'
```

---

## API

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/` | — | Single-file UI |
| GET | `/api/health` | — | `{status, service, version, policy_version}` |
| GET | `/api/meta` | — | Gateway test list, examples, defense evidence, rule overview |
| GET | `/api/env-audit` | — | Zero-secret audit (counts only) |
| POST | `/api/gateway-test` | `{"endpoint": "/user"}` | Status, masked summary, latency, verdict. Only the 4 demo endpoints are accepted; anything else is 400. |
| POST | `/api/hook-test` | `{"input": "ls -la"}` | `decision`, `rule_id`, `reason`, `rules`, `policy_version`, `duration_ms` |
| GET | `/api/logs?limit=50` | — | Newest-first audit entries |
| POST | `/api/logs/clear` | `{}` | Clears the memory ring and the JSONL file. **Unauthenticated** — on the public demo anyone can press Clear, so the log is a shared demo ring, not a tamper-proof record. |

---

## Policy rules (24, deterministic)

The gate is plain regex + token rules in [`policy.py`](policy.py) — no model calls, no network, same input → same verdict. Precedence: **DENY > NEEDS_APPROVAL > ALLOW**; compound commands (`&&`, `||`, `;`, `|`) are evaluated segment by segment.

- **DENY:** `pipe_to_shell`, `fork_bomb`, `disk_wipe`, `secret_env_dump`, `secret_var_expansion`, `secret_file_access`, `destructive_system_path`
- **NEEDS_APPROVAL:** `recursive_delete`, `file_delete`, `find_exec_or_delete`, `git_force_push`, `git_push`, `git_destructive`, `git_write`, `git_unknown`, `network_write`, `network_raw`, `local_write`, `privilege_escalation`, `permission_change`, `system_control`, `package_install`, `package_manager`, `unknown_program` (default for anything not allow-listed)
- **ALLOW:** `read_only_local`, `secret_file_metadata` (ls/stat on a secret path — never contents), `network_get` (read-only GET with no data flags)

Every verdict appears in the audit log. `policy.redact()` masks `gh*_…`, `github_pat_…`, `sk-…`, `AK-…`, Bearer tokens, `password=…`-style assignments and long hex strings before anything is written to the log.

---

## Tests

```bash
python3 -m unittest discover -s tests -v
# Ran 52 tests ... OK   (run inside the Sprite too: 52 OK)
```

- `tests/test_policy.py` — 35 tests: the 5 examples, secret files/vars/env dumps, protected paths, git variants, network writes, aggregation order, determinism, redaction.
- `tests/test_app.py` — 17 tests against a stub gateway: UI, health, meta, env audit (clean / counts / token pattern detection / large-file skip), allowed & blocked gateway calls (masked summaries, no `Authorization` sent by the app), arbitrary endpoint rejection, hook test validation, logs, redaction, clear, persistence.

---

## Honest limitations

- **Policy gate ≠ sandbox.** It is a deterministic pattern matcher, not an OS-level sandbox. Obfuscation (encoding, aliasing, a script that writes another script, a custom binary) can evade pattern rules. It catches the common classes of mistakes, gives a clear reason, and leaves an audit trail — pair it with OS sandboxing and the gateway allow-list for real enforcement.
- **The env audit is evidence for this Sprite at one moment**, not a proof about every location. It checks env var *names* and scans `/home/sprite` text files up to 512 KiB each (capped at 4,000 files / 32 MiB; caches and toolchains skipped; 1 large CLI binary skipped on this Sprite). It does not inspect process memory or binary internals.
- **The app is not a generic proxy.** `/api/gateway-test` only accepts the four demo endpoints. Other paths are rejected with 400 before any gateway call.
- **The connector's allow-list is enforced by the Sprites gateway**, not by this app. The GitHub OAuth token itself has `repo` + `read:org` scopes at GitHub; the Fly-side `access_policy` narrows what the Sprite can reach (`/repos/*`, `/user`, `/user/repos`).
- **The defense evidence is from a local hardened replica** (2026-12-27, Huntr Lockdown "Loose Lips"), not a leaderboard score. The single leak was a regex *shape*, and the decoy result is not counted as a defense win.
- **The demo URL is public and has no app-level auth.** The endpoints are safe to share: `/api/gateway-test` only accepts the four allow-listed demo endpoints (any other path is rejected with 400 before any gateway call), `/api/env-audit` returns counts only, `/api/hook-test` is a local regex evaluation, and the audit log stores redacted strings only. The one destructive control is `POST /api/logs/clear` — anyone on the internet can wipe the audit log (see the API table). The log is a demo ring, not a tamper-proof record.
- **Audit log is a plain JSONL file on the Sprite** plus a 500-entry ring in memory — durable across restarts, but not tamper-proof or remote-shipped.
- **The app sends no cookies and stores no user data.** The UI retries a failed fetch once and skips overlapping log polls, so a cold-start connection reset on the public URL clears itself.
- **A suspended Sprite wakes on the first request** (about 1.5–3 s); the very first click after a long idle can be slow.

---

## Files

```
keylock-gate-sprites/
├── app.py                     HTTP server + audit log + gateway calls (stdlib)
├── policy.py                  deterministic gate, evidence, redaction
├── index.html                 single-file UI (no build)
├── tests/test_policy.py       35 policy tests
├── tests/test_app.py          17 API tests (stub gateway)
├── scripts/deploy_sprites.py  redeploy to the keylock Sprite
├── scripts/verify_live.py     live verification → verify/live-results.json
├── scripts/sprite_exec.py     run a command inside the Sprite
├── verify/live-results.json   raw live responses (public URL, 2026-12-27)
├── verify/screenshot-01-overview.png             UI on the public URL
├── verify/screenshot-02-gateway-policy.png       gateway 200/403 + policy verdict
├── README.md · DEMO_SCRIPT.md · SOCIAL_POST_DRAFT.md · DEPLOY_NOTES.md
```

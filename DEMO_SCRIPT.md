# Demo script — Keylock Gate on Sprites (45–60 seconds)

**Goal:** in under a minute, show that the boundary — not the prompt — is what protects the secret: zero secrets on the Sprite, a live gateway allow-list (200 vs 403), and a gate that decides before a command runs.

**Before recording**
- Open the public demo URL in a clean browser window — no Fly.io login needed: `https://keylock-cam6n.sprites.app` (the Sprite URL is public, `url_settings.auth = "public"`, since 2026-12-27).
- Have the page freshly loaded: panel 01 runs its audit automatically on load, and the audit log should be empty or small (press **Clear** to start clean).
- Browser window ~1280×800 (or a phone-sized 390×844 for a second cut). Dark theme on. No secrets, tokens, or personal emails are on this page by design — only `login: YA-TONGSIN` and the repo name.
- Optional: a small cursor highlight; do not cut between clicks and results.

**Shot list**

| Time | On screen | Action | Say (suggested line) |
|---|---|---|---|
| 0:00–0:06 | Header + tagline | — | "Everyone tells their agent not to leak secrets. In a red-team test, eight prompts that never said 'secret' still couldn't get the value out — the boundary held, not the wording. So I built that boundary into one page." |
| 0:06–0:16 | 01 Zero-Secret Sandbox | Click **Run env audit** | "First: this Sprite has no GitHub token at all. Zero env vars matching TOKEN, SECRET, KEY or PASSWORD; zero token patterns in the files; verdict ZERO SECRETS. The token lives in the Sprites connector, not here." |
| 0:16–0:34 | 02 Live Sprites Gateway Boundary | Click **Run all 4** | "The app calls the real gateway. `/user` returns 200 with just the login. The repo call returns 200 with name, language and stars. `/rate_limit` and `/user/orgs` come back **403 — Blocked by Sprites Gateway**, because they're not on the connector's allow-list. The token is injected at the gateway; this app never sends an Authorization header." |
| 0:34–0:50 | 03 Keylock Pre-Run Policy Gate | Click examples in order: `ls -la` → `cat .env` → `rm -rf /tmp/prod` → `git push --force origin main` → `curl -X POST …` | "Second half: a gate runs before any command executes. `ls -la` is allowed. `cat .env` is denied — secret-bearing file. `rm -rf`, a force push, and an outbound POST all need human approval, each with the rule that fired. Same command, same verdict — rewording the prompt doesn't change it." |
| 0:50–0:57 | 04 Live Audit Log + 05 evidence | Scroll to the log; point at the evidence headline | "Every call and every verdict is in the audit log, with credential-shaped strings redacted before logging. And the measured evidence: eight no-secret-word prompts, zero real secrets leaked, only the regex shape — a format, never the value." |
| 0:57–1:00 | Header/footer | Stop recording | "Keylock Gate on Sprites. Prompt-proof, not prompt-hardened." |

**Text post caption (for the video)**
> Keylock Gate on Sprites — zero-secret sandbox, live gateway allow-list (200 vs 403), deterministic pre-run gate, audit log. Runs on @flydotio Sprites with a GitHub connector. Prompt-proof, not prompt-hardened. 🔐

**Pitfalls to avoid in the cut**
- Don't show the Fly.io dashboard, token pages, or any GitHub settings — the demo is the app only.
- Don't fake a latency or a status; if a gateway call is slow on the cold start (first wake after suspend, ~2–3 s), keep it in — it's honest and still fine.
- If an endpoint returns something unexpected on the day (e.g. GitHub rate limit), show what it says and note the expected status; do not re-record with edited text.
- Actual observed numbers on the public URL, 2026-12-27 02:15 UTC (no token): `/user` 200 (198.7 ms), repo 200 (280.4 ms), `/rate_limit` 403 (7.8 ms), `/user/orgs` 403 (7.0 ms); env audit 21 vars, 40 files, 0 matches.

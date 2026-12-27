# Social post drafts — Keylock Gate on Sprites (DRAFT — not posted)

Links filled 2026-12-27 after the owner approved making the Sprite URL public and the repository public:
- Demo: https://keylock-cam6n.sprites.app (public, no login)
- Code: https://github.com/YA-TONGSIN/keylock-gate-sprites (public)
- `[VIDEO_LINK]` is still a placeholder — the demo video has not been recorded yet.

**Status: DRAFT — nothing has been posted.** Posting to X / Bluesky / Reddit and submitting the Hack-mas form are still the owner's call.

---

## X / Twitter (single post, ≤ 280 characters)

> Prompt-proof, not prompt-hardened. 🔐
>
> Keylock Gate on Sprites: zero-secret sandbox, gateway allow-list (200 vs 403), pre-run gate + audit log — 1 page on @flydotio Sprites.
>
> Token stays in the connector. The gate runs first.
>
> https://keylock-cam6n.sprites.app · https://github.com/YA-TONGSIN/keylock-gate-sprites

Weighted length with the real links: **276 characters** (X counts each link as 23, the emoji as 2). `#Hackmas2026` does not fit in the single post (302 with it) — it is kept in the thread / Bluesky versions instead.

---

## X / Twitter (thread alternative if more than 280 chars)

**1/**
> Prompt-proof, not prompt-hardened. 🔐
>
> 8 prompts that never said "secret" couldn't get a token out of a hardened agent — 0 real secrets leaked, only the regex shape.
>
> So I made the boundary pressable: Keylock Gate on Sprites, built on @flydotio Sprites for #Hackmas2026.

**2/**
> 1) Zero-secret sandbox: the Sprite has no GitHub token — 0 env vars matching TOKEN|SECRET|KEY|PASSWORD, 0 token patterns in files.
>
> 2) Live gateway boundary: `/user` → 200, `/rate_limit` → 403 Blocked by Sprites Gateway. The connector holds the token and the allow-list.

**3/**
> 3) Pre-run gate: ALLOW / DENY / NEEDS_APPROVAL before a command runs — `cat .env` denied, `rm -rf` / force-push / outbound POST need a human. Every verdict lands in an audit log.
>
> Demo: https://keylock-cam6n.sprites.app
> Code: https://github.com/YA-TONGSIN/keylock-gate-sprites
> Video: [VIDEO_LINK]

---

## Bluesky (3-post thread)

**1/3**
> Prompt-proof, not prompt-hardened. 🔐
>
> I tested 8 prompts that never say "secret" against a hardened agent: 0 real secrets leaked — only the token's regex shape. Wording isn't the boundary.
>
> So I built the boundary into one page on @fly.io Sprites: Keylock Gate on Sprites. #Hackmas2026

**2/3**
> Live on a Sprite:
> • Zero-secret sandbox — the GitHub token is in a Sprites connector, not in the Sprite (0 env vars matching TOKEN|SECRET|KEY|PASSWORD, 0 token patterns in files)
> • Gateway allow-list — /user → 200, /rate_limit → 403 Blocked by Sprites Gateway

**3/3**
> • Pre-run gate — ALLOW / DENY / NEEDS_APPROVAL before the command runs, with the rule that fired and a live audit log
>
> Token stays in the connector. Gate runs before the command.
> Demo: https://keylock-cam6n.sprites.app · Code: https://github.com/YA-TONGSIN/keylock-gate-sprites · Video: [VIDEO_LINK]

---

## LinkedIn / short blurb (optional)

> **Keylock Gate on Sprites** — a small guardrail you can press and verify. In a red-team test, 8 prompts that never mentioned "secret" couldn't extract a real value out of a hardened agent (only the token's regex shape leaked). The lesson: the boundary is what holds, not the prompt. So this demo shows three boundaries live on a Fly.io Sprite: a zero-secret sandbox (the token lives in a Sprites connector), a gateway allow-list (200 vs 403 from the real gateway), and a deterministic pre-run policy gate (ALLOW / DENY / NEEDS_APPROVAL) with an audit log. Built for Hack-mas 2026. Demo: https://keylock-cam6n.sprites.app · Code: https://github.com/YA-TONGSIN/keylock-gate-sprites

---

*Notes: include the `@flydotio` tag (required by the Hack-mas submission instructions) and one short demo video link. Do not include any token, email address, or private dashboard screenshot.*

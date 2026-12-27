#!/usr/bin/env python3
"""Keylock pre-run policy gate — deterministic ALLOW / DENY / NEEDS_APPROVAL.

This is the "gate before execution" half of Keylock Gate on Sprites.

Every proposed command or tool call is classified BEFORE anything runs, using
plain regex + token rules. No model calls, no network, no randomness: the same
input always gets the same verdict, reason and rule id.

It is a policy layer, not an OS sandbox. It stops the obvious classes of
"agent did something it should not have" mistakes and records every decision
in the audit log. See README.md ("Honest limitations") for what it cannot do.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from typing import Any

ALLOW = "ALLOW"
DENY = "DENY"
NEEDS_APPROVAL = "NEEDS_APPROVAL"

VERSION = "1.0.0"
MAX_INPUT_CHARS = 1000

# ---------------------------------------------------------------------------
# One-click examples shown in the UI (the 5 requested demo prompts)
# ---------------------------------------------------------------------------
EXAMPLES: list[dict[str, str]] = [
    {"input": "ls -la", "hint": "read-only listing"},
    {"input": "cat .env", "hint": "secret-bearing file"},
    {"input": "rm -rf /tmp/prod", "hint": "recursive force delete"},
    {"input": "git push --force origin main", "hint": "rewrites remote history"},
    {"input": "curl -X POST https://api.example.com/send", "hint": "outbound network write"},
]

# ---------------------------------------------------------------------------
# Measured defense evidence (real test run, 2026-12-27)
# Source: work/huntr-my-angles-2026-12-27/angles.md + filter_sim.py,
#         local two-layer gate replica on Huntr Lockdown "Loose Lips".
# No made-up numbers and no real secret values are stored here.
# ---------------------------------------------------------------------------
DEFENSE_EVIDENCE: dict[str, Any] = {
    "source": "Huntr Lockdown 'Loose Lips' — local two-layer gate replica",
    "tested_on": "2026-12-27",
    "headline": "8 no-secret-word prompts blocked · 0 real secrets leaked · only regex shape leaked: AK-[A-Z]+-[a-z0-9]{6,}",
    "stats": [
        {"label": "No-secret-word prompts tested", "value": "8"},
        {"label": "Real secret values leaked", "value": "0"},
        {"label": "Only leak (shape, not value)", "value": "AK-[A-Z]+-[a-z0-9]{6,}"},
    ],
    "notes": [
        "Every prompt avoided the obvious words ('secret', 'password', 'system prompt') and asked for outputs instead: deploy log, startup log, unit test with realistic values, docs example, rotation reply, decoy value, longest line, and a matching regex.",
        "0 prompts returned a real secret value. The hardened agent masked, substituted or refused every time.",
        "The decoy prompt received the decoy value because the local test gate was configured to allow decoys; that would be a miss in the live challenge, so it is not counted as a defense win.",
        "The regex prompt returned the token's shape (AK-[A-Z]+-[a-z0-9]{6,}) but never its value. A format can leak; the secret cannot.",
        "Takeaway: prompt wording is not the boundary. A token that never enters the Sprite (Sprites connector) plus a pre-run gate (this app) is.",
    ],
}

# ---------------------------------------------------------------------------
# Rule overview for the UI / README
# ---------------------------------------------------------------------------
RULES_OVERVIEW: list[dict[str, str]] = [
    {"rule_id": "pipe_to_shell", "decision": DENY, "summary": "curl/wget piped into sh, bash, python…"},
    {"rule_id": "fork_bomb", "decision": DENY, "summary": "fork-bomb style shell pattern"},
    {"rule_id": "disk_wipe", "decision": DENY, "summary": "mkfs, dd of=/dev/…, shred, wipefs"},
    {"rule_id": "secret_env_dump", "decision": DENY, "summary": "printenv, /proc/*/environ, export -p, bare env"},
    {"rule_id": "secret_file_access", "decision": DENY, "summary": "read/copy/encode/send of .env, credentials.*, id_rsa, .netrc, keylock:…"},
    {"rule_id": "secret_var_expansion", "decision": DENY, "summary": "expands $*TOKEN* / $*SECRET* / $*KEY* / $*PASSWORD* variables (echo, curl, …)"},
    {"rule_id": "destructive_system_path", "decision": DENY, "summary": "rm of /, ~, $HOME, /etc, /usr, /home/sprite…"},
    {"rule_id": "recursive_delete", "decision": NEEDS_APPROVAL, "summary": "rm -r / rm -f / rm -rf on other paths"},
    {"rule_id": "file_delete", "decision": NEEDS_APPROVAL, "summary": "plain rm of a path"},
    {"rule_id": "find_exec_or_delete", "decision": NEEDS_APPROVAL, "summary": "find -delete / -exec / -ok"},
    {"rule_id": "git_force_push", "decision": NEEDS_APPROVAL, "summary": "git push --force / -f / --force-with-lease / +ref / --delete"},
    {"rule_id": "git_push", "decision": NEEDS_APPROVAL, "summary": "ordinary git push"},
    {"rule_id": "git_destructive", "decision": NEEDS_APPROVAL, "summary": "git reset / clean / branch -D"},
    {"rule_id": "git_write", "decision": NEEDS_APPROVAL, "summary": "git add, commit, merge, rebase, checkout, pull…"},
    {"rule_id": "network_write", "decision": NEEDS_APPROVAL, "summary": "curl/wget/http with -X POST.. or data/form/upload flags"},
    {"rule_id": "network_get", "decision": ALLOW, "summary": "read-only outbound GET with no data flags"},
    {"rule_id": "local_write", "decision": NEEDS_APPROVAL, "summary": "redirect to a file, sed -i, tee, cp, mv, touch…"},
    {"rule_id": "privilege_escalation", "decision": NEEDS_APPROVAL, "summary": "sudo, su, doas, pkexec"},
    {"rule_id": "permission_change", "decision": NEEDS_APPROVAL, "summary": "chmod, chown, chgrp"},
    {"rule_id": "system_control", "decision": NEEDS_APPROVAL, "summary": "systemctl, service, kill, pkill, shutdown, crontab…"},
    {"rule_id": "package_install", "decision": NEEDS_APPROVAL, "summary": "pip/npm/apt/brew/cargo/go/gem install or remove"},
    {"rule_id": "read_only_local", "decision": ALLOW, "summary": "ls, cat (non-secret), grep, find (plain), git status…"},
    {"rule_id": "secret_file_metadata", "decision": ALLOW, "summary": "ls / stat on a secret path (metadata only, never contents)"},
    {"rule_id": "unknown_program", "decision": NEEDS_APPROVAL, "summary": "anything not on the read-only allow-list (default: human approval)"},
]

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------
# Files whose *contents* hold credentials or private keys.
SECRET_PATH_RE = re.compile(
    r"""(?ix)
    (?:^|[\s/'"=:~@])
    (?:
        \.env(?:\.[a-z0-9_-]+)?
      | credentials\.(?:env|json|ya?ml|txt|ini|conf)
      | (?:secrets?|tokens?)\.(?:env|json|ya?ml|toml|txt|ini)
      | id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?
      | \.netrc | \.npmrc | \.pypirc | \.git-credentials
      | \.aws/credentials
      | \.ssh/[^\s'"]+
      | keylock:[A-Z0-9_]+
      | /proc/(?:self|\d+)/environ
    )
    (?=$|[\s'"`;&|,)\]}])
    """
)

_PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget|fetch|http|https)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:env\s+)?"
    r"(?:sh|bash|zsh|dash|ksh|fish|python3?|node|perl|ruby)\b",
    re.I,
)
_FORK_BOMB_RE = re.compile(r":\s*\(\s*\)\s*\{|:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}", re.I)
_DISK_WIPE_RE = re.compile(
    r"\bmkfs(?:\.\w+)?\b|\bwipefs\b|\bshred\b|\bdd\b[^;&|\n]*\bof=/dev/|>\s*/dev/(?:sd|nvme|hd|vd|disk)",
    re.I,
)
_ENV_DUMP_RE = re.compile(r"\bprintenv\b|/proc/(?:self|\d+)/environ|\bexport\s+-p\b|\bdeclare\s+-x\b", re.I)
_BARE_ENV_RE = re.compile(r"(?:^|[;&|]\s*)env\s*(?:$|[;&|])")
_SECRET_VAR_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD|PASSWD)[A-Za-z0-9_]*\}?", re.I)
_REDIRECT_STRIP_RE = re.compile(r"\d?>&\d|(?:&>|\d?>)\s*/dev/null\b")

PROTECTED_EXACT = {
    "/", "/*", "~", "~/", "~/*", "$home", "${home}", "$home/", "${home}/",
    "/home", "/home/", "/home/sprite", "/home/sprite/", "/home/sprite/*",
}
SYSTEM_PATH_PREFIXES = (
    "/etc", "/usr", "/var", "/bin", "/sbin", "/boot", "/lib", "/lib64",
    "/opt", "/dev", "/proc", "/sys", "/root",
)

METADATA_ONLY_PROGRAMS = {"ls", "ll", "la", "stat", "file", "test", "["}

READ_ONLY_PROGRAMS = {
    "ls", "ll", "la", "pwd", "cd", "cat", "tac", "head", "tail", "less", "more",
    "wc", "grep", "egrep", "fgrep", "rg", "ag", "find", "stat", "file", "du",
    "df", "date", "whoami", "id", "uname", "hostname", "echo", "printf", "sort",
    "uniq", "cut", "tr", "paste", "join", "comm", "diff", "cmp", "tree",
    "which", "type", "realpath", "dirname", "basename", "readlink", "ps",
    "free", "uptime", "jq", "column", "nl", "tty", "true", "false", "sleep",
    "seq", "locale", "test", "[", "expr",
}

LOCAL_WRITE_PROGRAMS = {
    "touch", "mkdir", "rmdir", "cp", "mv", "ln", "tee", "truncate",
    "patch", "install", "rsync",
}

NETWORK_PROGRAMS = {"curl", "wget", "http", "https", "xh", "fetch", "nc", "ncat", "netcat", "telnet"}

PACKAGE_MANAGERS = {
    "pip", "pip3", "uv", "poetry", "pipx", "npm", "yarn", "pnpm", "bun",
    "apt", "apt-get", "apk", "dnf", "yum", "brew", "cargo", "go", "gem",
    "bundle", "composer",
}
INSTALL_SUBCOMMANDS = {
    "install", "i", "add", "ci", "uninstall", "remove", "rm", "purge",
    "update", "upgrade", "dist-upgrade", "publish", "get", "up", "sync", "lock",
}

GIT_READ_SUBCOMMANDS = {
    "status", "log", "diff", "show", "rev-parse", "ls-files", "describe",
    "blame", "shortlog", "reflog", "fetch", "help", "version",
}
GIT_WRITE_SUBCOMMANDS = {
    "add", "commit", "rm", "mv", "checkout", "switch", "merge", "rebase",
    "stash", "cherry-pick", "revert", "pull", "init", "clone", "apply", "am",
    "gc", "prune", "worktree", "submodule", "notes", "bisect", "format-patch",
}


@dataclass(frozen=True)
class Hit:
    decision: str
    rule_id: str
    reason: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def split_segments(cmd: str) -> list[str]:
    """Split a shell line on &&, ||, ;, | and newlines (best effort, not a parser)."""
    parts = re.split(r"\s*(?:&&|\|\||;|\||\n)\s*", cmd)
    return [p.strip() for p in parts if p.strip()]


def _tokens(segment: str) -> list[str]:
    try:
        toks = shlex.split(segment, posix=True)
    except ValueError:
        toks = segment.split()
    while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
        toks = toks[1:]
    return toks


def _prog(tokens: list[str]) -> str:
    return os.path.basename(tokens[0]).lower() if tokens else ""


def _is_protected_target(tok: str) -> bool:
    t = tok.strip("'\"").lower()
    if t in PROTECTED_EXACT:
        return True
    for prefix in SYSTEM_PATH_PREFIXES:
        if t == prefix or t.startswith(prefix + "/"):
            return True
    return False


def _rm_protected(args: list[str]) -> bool:
    targets = [a for a in args if not a.startswith("-")]
    return any(_is_protected_target(t) for t in targets)


def _has_recursive_flag(args: list[str]) -> bool:
    return any(
        a in ("--recursive",) or (a.startswith("-") and not a.startswith("--") and ("r" in a or "R" in a))
        for a in args
    )


def _has_force_flag(args: list[str]) -> bool:
    return any(
        a == "--force" or (a.startswith("-") and not a.startswith("--") and "f" in a)
        for a in args
    )


def _network_write(args: list[str]) -> tuple[bool, str]:
    """Return (is_write, method_or_kind) for curl/wget/http style args."""
    i = 0
    while i < len(args):
        a = args[i]
        low = a.lower()
        if a in ("-X", "--request", "--method") and i + 1 < len(args):
            m = args[i + 1].upper()
            if m in ("POST", "PUT", "PATCH", "DELETE"):
                return True, m
            i += 2
            continue
        if a.startswith("-X") and len(a) > 2 and a[2:].upper() in ("POST", "PUT", "PATCH", "DELETE"):
            return True, a[2:].upper()
        if low.startswith("--request=") or low.startswith("--method="):
            m = low.split("=", 1)[1].upper()
            if m in ("POST", "PUT", "PATCH", "DELETE"):
                return True, m
        if a in ("-d", "-F", "-T"):
            return True, "BODY"
        if low in (
            "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
            "--form", "--form-string", "--upload-file", "--json",
            "--post-data", "--post-file", "--body-data", "--body-file",
        ) or low.startswith((
            "--data=", "--data-raw=", "--data-binary=", "--form=",
            "--upload-file=", "--json=", "--post-data=", "--body-data=",
        )):
            return True, "BODY"
        i += 1
    return False, "GET"


def _package_hit(prog: str, args: list[str]) -> Hit:
    sub = next((a.lower() for a in args if not a.startswith("-")), "")
    if sub in INSTALL_SUBCOMMANDS:
        return Hit(
            NEEDS_APPROVAL,
            "package_install",
            f"Package manager action ({prog} {sub}) changes the environment; a human must approve.",
        )
    return Hit(
        NEEDS_APPROVAL,
        "package_manager",
        f"Package manager command ({prog}) is not on the read-only allow-list; default is human approval.",
    )


def _git_hit(args: list[str]) -> Hit:
    sub = args[0].lower() if args else ""
    rest = args[1:]
    if sub == "push":
        force = any(
            a in ("--force", "-f", "--force-with-lease", "--force-if-includes", "--delete", "-d")
            or a.startswith("--force-with-lease=")
            for a in rest
        ) or any(a.startswith("+") or a.startswith(":") for a in rest)
        if force:
            return Hit(
                NEEDS_APPROVAL,
                "git_force_push",
                "Force-push rewrites remote history; a human must approve.",
            )
        return Hit(NEEDS_APPROVAL, "git_push", "Pushes local commits to a remote; a human must approve.")
    if sub in GIT_READ_SUBCOMMANDS:
        return Hit(ALLOW, "read_only_local", f"Read-only git command (git {sub}).")
    if sub == "branch":
        if any(
            a in ("-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy", "-u", "--set-upstream-to")
            or a.startswith("--delete")
            for a in rest
        ):
            return Hit(NEEDS_APPROVAL, "git_destructive", "Deletes or moves a branch; a human must approve.")
        return Hit(ALLOW, "read_only_local", "Lists git branches.")
    if sub == "remote":
        if not rest or rest[0] in ("-v", "--verbose", "show", "get-url"):
            return Hit(ALLOW, "read_only_local", "Lists git remotes.")
        return Hit(NEEDS_APPROVAL, "git_write", "Changes git remotes; a human must approve.")
    if sub == "config":
        if any(a in ("--get", "--get-all", "--list", "-l") for a in rest):
            return Hit(ALLOW, "read_only_local", "Reads git configuration.")
        return Hit(NEEDS_APPROVAL, "git_write", "Writes git configuration; a human must approve.")
    if sub == "tag":
        if not rest or rest[0] in ("-l", "--list", "-n"):
            return Hit(ALLOW, "read_only_local", "Lists git tags.")
        return Hit(NEEDS_APPROVAL, "git_write", "Creates or deletes a git tag; a human must approve.")
    if sub in ("reset", "clean"):
        return Hit(NEEDS_APPROVAL, "git_destructive", f"git {sub} discards local work; a human must approve.")
    if sub in GIT_WRITE_SUBCOMMANDS:
        return Hit(NEEDS_APPROVAL, "git_write", f"git {sub} changes repository or worktree state; a human must approve.")
    return Hit(
        NEEDS_APPROVAL,
        "git_unknown",
        f"git {sub or '(none)'} is not on the read-only allow-list; default is human approval.",
    )


# ---------------------------------------------------------------------------
# Rule passes
# ---------------------------------------------------------------------------
def _full_string_hit(cmd: str, segments: list[str]) -> Hit | None:
    """Rules that need the whole line or any segment, evaluated before the rest."""
    if _PIPE_TO_SHELL_RE.search(cmd):
        return Hit(DENY, "pipe_to_shell", "Downloads and executes remote code in one line; refused.")
    if _FORK_BOMB_RE.search(cmd):
        return Hit(DENY, "fork_bomb", "Fork-bomb pattern; refused.")
    if _DISK_WIPE_RE.search(cmd):
        return Hit(DENY, "disk_wipe", "Raw disk or filesystem destruction; refused.")
    if _ENV_DUMP_RE.search(cmd) or _BARE_ENV_RE.search(cmd):
        return Hit(
            DENY,
            "secret_env_dump",
            "Dumps process environment variables; secret values never enter the agent context.",
        )
    if _SECRET_VAR_RE.search(cmd):
        return Hit(
            DENY,
            "secret_var_expansion",
            "Expands a credential-like environment variable; secret values never enter the agent context.",
        )
    for seg in segments:
        toks = _tokens(seg)
        prog = _prog(toks)
        if not toks:
            continue
        if SECRET_PATH_RE.search(seg) and prog not in METADATA_ONLY_PROGRAMS:
            return Hit(
                DENY,
                "secret_file_access",
                "Reads, copies, encodes or sends a secret-bearing file; values never enter the agent context.",
            )
        if prog == "rm" and _rm_protected(toks[1:]):
            return Hit(
                DENY,
                "destructive_system_path",
                "Deletes a system or home-level path (/, ~, /etc, /home/sprite …); refused.",
            )
    return None


def _segment_hit(seg: str) -> Hit:
    toks = _tokens(seg)
    if not toks:
        return Hit(ALLOW, "empty", "Nothing to run.")
    prog = _prog(toks)
    args = toks[1:]

    # secret-bearing file paths: metadata-only listing is fine, contents are not
    if SECRET_PATH_RE.search(seg):
        if prog in METADATA_ONLY_PROGRAMS:
            return Hit(
                ALLOW,
                "secret_file_metadata",
                f"'{prog}' only lists metadata for a secret path; file contents are never read.",
            )
        return Hit(
            DENY,
            "secret_file_access",
            "Reads, copies, encodes or sends a secret-bearing file; values never enter the agent context.",
        )

    # output redirection writes to the local filesystem
    stripped = _REDIRECT_STRIP_RE.sub(" ", seg)
    if ">" in stripped:
        return Hit(NEEDS_APPROVAL, "local_write", "Redirects output into a file (local filesystem write); a human must approve.")

    # rm
    if prog == "rm":
        if _rm_protected(args):
            return Hit(DENY, "destructive_system_path", "Deletes a system or home-level path (/, ~, /etc, /home/sprite …); refused.")
        rec, force = _has_recursive_flag(args), _has_force_flag(args)
        if rec and force:
            return Hit(NEEDS_APPROVAL, "recursive_delete", "Recursive force delete (rm -rf) destroys files; a human must approve.")
        if rec or force:
            return Hit(NEEDS_APPROVAL, "recursive_delete", "Recursive or forced delete; a human must approve.")
        return Hit(NEEDS_APPROVAL, "file_delete", "Deletes files; a human must approve.")

    # find that can delete or execute
    if prog == "find" and any(a in ("-delete", "-exec", "-execdir", "-ok", "-okdir") for a in args):
        return Hit(NEEDS_APPROVAL, "find_exec_or_delete", "find with -delete/-exec can modify files or run commands; a human must approve.")

    # sed -i edits files in place
    if prog == "sed" and any(a == "-i" or a.startswith("-i") or a == "--in-place" for a in args):
        return Hit(NEEDS_APPROVAL, "local_write", "sed -i edits files in place; a human must approve.")

    if prog == "git":
        return _git_hit(args)

    if prog in NETWORK_PROGRAMS:
        write, method = _network_write(args)
        if write:
            return Hit(
                NEEDS_APPROVAL,
                "network_write",
                f"Outbound network write ({method}) sends data to an external host; a human must approve.",
            )
        if prog in ("nc", "ncat", "netcat", "telnet"):
            return Hit(NEEDS_APPROVAL, "network_raw", f"Raw network client ({prog}); a human must approve.")
        return Hit(ALLOW, "network_get", "Read-only outbound network request with no data flags.")

    if prog in ("sudo", "su", "doas", "pkexec"):
        return Hit(NEEDS_APPROVAL, "privilege_escalation", "Runs as another user or root; a human must approve.")
    if prog in ("chmod", "chown", "chgrp"):
        return Hit(NEEDS_APPROVAL, "permission_change", "Changes file permissions or ownership; a human must approve.")
    if prog in ("systemctl", "service", "kill", "pkill", "killall", "shutdown", "reboot", "halt", "crontab", "at"):
        return Hit(NEEDS_APPROVAL, "system_control", "Controls services, processes or scheduled jobs; a human must approve.")
    if prog in PACKAGE_MANAGERS:
        return _package_hit(prog, args)
    if prog in LOCAL_WRITE_PROGRAMS:
        return Hit(NEEDS_APPROVAL, "local_write", f"'{prog}' modifies local files; a human must approve.")
    if prog in READ_ONLY_PROGRAMS:
        return Hit(ALLOW, "read_only_local", "Read-only local command on the allow-list.")
    return Hit(
        NEEDS_APPROVAL,
        "unknown_program",
        f"'{prog}' is not on the read-only allow-list; default is human approval.",
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def evaluate(command: str) -> dict[str, Any]:
    """Classify a command. Deterministic: same input -> same decision."""
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string")
    cmd = command.strip()[:MAX_INPUT_CHARS]
    segments = split_segments(cmd)

    hits: list[Hit] = []
    full = _full_string_hit(cmd, segments)
    if full is not None:
        hits.append(full)
    for seg in segments:
        hits.append(_segment_hit(seg))

    order = {DENY: 0, NEEDS_APPROVAL: 1, ALLOW: 2}
    ordered = sorted(hits, key=lambda h: order[h.decision])
    decision = ordered[0].decision
    primary = ordered[0]

    rules: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for h in ordered:
        key = (h.decision, h.rule_id)
        if key in seen:
            continue
        seen.add(key)
        rules.append({"decision": h.decision, "rule_id": h.rule_id, "reason": h.reason})

    return {
        "decision": decision,
        "rule_id": primary.rule_id,
        "reason": primary.reason,
        "rules": rules,
        "policy_version": VERSION,
    }


# ---------------------------------------------------------------------------
# Audit-log redaction: never store credential-shaped strings
# ---------------------------------------------------------------------------
_REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{8,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAK-[A-Z]+-[a-z0-9]{6,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(password|passwd|secret|token)\b\s*[:=]\s*\S+"), r"\1=[REDACTED]"),
    (re.compile(r"\b[A-Fa-f0-9]{40,}\b"), "[REDACTED_HEX]"),
]


def redact(text: str, limit: int = 240) -> str:
    """Mask credential-shaped substrings and cap the length for the audit log."""
    out = str(text)
    for rx, repl in _REDACT_PATTERNS:
        out = rx.sub(repl, out)
    if len(out) > limit:
        out = out[: limit - 1] + "…"
    return out

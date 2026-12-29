"""Secrets that appeared in agent sessions: which ones, where, and whether they are still in use.

Only a keyed fingerprint and a short hint are kept, never the value. The key is random and stays in the data
directory, so a fingerprint cannot be tried against a list of common passwords on another computer.

Unlike `redact`, which masks anything that might be a secret, this names a finding that a person should act on.
It therefore accepts only formats that a provider issues, and connection strings with a password.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from .config import Settings
from .store import Store
from .textutil import now_ts

MAX_FILE = 1_000_000


@dataclass(frozen=True)
class Kind:
    id: str
    name: str
    literals: tuple[bytes, ...]  # searched first: a plain search is many times faster than an expression
    pattern: str  # `value` is the secret; `back` says how far before the literal the match may start
    replace: str  # where a person replaces it
    back: int = 0


_TOKEN = r"(?<![A-Za-z0-9_-])(?P<value>%s)(?![A-Za-z0-9_-])"
KINDS = [
    Kind("github", "GitHub token", (b"ghp_", b"gho_", b"ghs_", b"ghu_", b"github_pat_"),
         _TOKEN % r"gh[posu]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}", "https://github.com/settings/tokens"),
    Kind("gitlab", "GitLab token", (b"glpat-",), _TOKEN % r"glpat-[A-Za-z0-9_-]{20,}", "https://gitlab.com/-/user_settings/personal_access_tokens"),
    Kind("anthropic", "Anthropic key", (b"sk-ant-",), _TOKEN % r"sk-ant-[a-z0-9]+-[A-Za-z0-9_-]{40,}", "https://platform.claude.com/settings/keys"),
    Kind("openai", "OpenAI key", (b"sk-proj-", b"sk-svcacct-"), _TOKEN % r"sk-(?:proj|svcacct)-[A-Za-z0-9_-]{40,}", "https://platform.openai.com/api-keys"),
    Kind("stripe", "Stripe live key", (b"sk_live_", b"rk_live_"), _TOKEN % r"[sr]k_live_[A-Za-z0-9]{20,}", "https://dashboard.stripe.com/apikeys"),
    Kind("slack", "Slack token", (b"xoxb-", b"xoxp-", b"xapp-"), _TOKEN % r"(?:xox[bp]|xapp)-[A-Za-z0-9-]{24,}", "https://api.slack.com/apps"),
    Kind("google", "Google API key", (b"AIza",), _TOKEN % r"AIza[A-Za-z0-9_-]{35}", "https://console.cloud.google.com/apis/credentials"),
    Kind("npm", "npm token", (b"npm_",), _TOKEN % r"npm_[A-Za-z0-9]{36}", "https://www.npmjs.com/settings/~/tokens"),
    Kind("huggingface", "Hugging Face token", (b"hf_",), _TOKEN % r"hf_[A-Za-z0-9]{34,}", "https://huggingface.co/settings/tokens"),
    Kind("sendgrid", "SendGrid key", (b"SG.",), _TOKEN % r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}", "https://app.sendgrid.com/settings/api_keys"),
    # An access key id is a name, not a secret. Only the secret half counts.
    Kind("aws", "AWS secret access key", (b"ccess_key", b"ccessKey", b"CCESS_KEY"),
         r"(?i:secret_?access_?key)[\\\"'\s:=]{1,8}(?P<value>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])", "https://console.aws.amazon.com/iam/home#/security_credentials", 8),
    Kind("private-key", "Private key", (b"PRIVATE KEY-----",),
         r"PRIVATE KEY-----(?:\\+[rn]|\s)+(?P<value>[A-Za-z0-9+/=\\\r\n]{200,})", ""),
    Kind("database", "Database password", (b"mongodb://", b"mongodb+srv://", b"postgres://", b"postgresql://", b"mysql://", b"redis://", b"rediss://", b"amqp://", b"amqps://"),
         r"(?P<scheme>[a-z+]+)://(?P<user>[^\s:/@\"'\\<>${}]*):(?P<value>[^\s:/@\"'\\<>${}]{6,})@(?P<host>[A-Za-z0-9.-]+)", ""),
]  # fmt: skip
BY_ID = {k.id: k for k in KINDS}
_COMPILED = {k.id: re.compile(k.pattern.encode()) for k in KINDS}
_PLACEHOLDER = re.compile(
    rb"example|redacted|placeholder|your[_-]|changeme|dummy|sample|xxxx|\*\*\*|\.\.\.|^(?:password|passw0rd|secret|postgres|mysecret\w*)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Hit:
    kind: str
    fingerprint: str
    hint: str
    at: int


def key_of(settings: Settings) -> bytes:
    path = settings.home / "fingerprint.key"
    if not path.is_file():
        path.write_bytes(secrets.token_bytes(32))
    return path.read_bytes()


def find(data, key: bytes) -> Iterator[Hit]:
    """Every secret in a block of bytes or a memory map."""
    for kind in KINDS:
        pattern, done = _COMPILED[kind.id], -1
        for literal in kind.literals:
            at = data.find(literal)
            while at >= 0:
                if at >= done and (match := _match(pattern, data, at, kind.back)) and _is_real(kind, match):
                    value = re.sub(rb"\\+[rn]|\s", b"", match["value"])
                    print_ = hmac.new(key, kind.id.encode() + b"\0" + value, hashlib.sha256).hexdigest()[:16]
                    yield Hit(kind.id, print_, _hint(kind, match, value), match.start())
                    done = match.end()
                at = data.find(literal, at + 1)


def _match(pattern: re.Pattern[bytes], data, at: int, back: int):
    for start in range(at, max(-1, at - back - 1), -1):
        if match := pattern.match(data, start):
            return match
    return None


def _is_real(kind: Kind, match: re.Match[bytes]) -> bool:
    value = match["value"]
    if kind.id == "aws":
        # Keys of a session expire by themselves, within hours. They come with a token, and their id starts with ASIA.
        data, near = match.string, slice(max(0, match.start() - 300), match.end() + 300)
        if re.search(rb"ASIA[A-Z0-9]{16}|(?i:session_?token)", data[near]):
            return False
    if _PLACEHOLDER.search(value) or len(set(value)) < (5 if kind.id == "database" else 12):
        return False
    if kind.id == "database":
        # A password for this computer or for a container next to it protects nothing outside.
        host = match["host"].decode().lower()
        return "." in host and not re.match(r"127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.", host) \
            and not host.endswith((".local", ".internal", ".test", ".example.com", ".example"))  # fmt: skip
    return True


def _hint(kind: Kind, match: re.Match[bytes], value: bytes) -> str:
    """Enough for the owner to recognise it. Providers show the last characters of a key for the same reason."""
    if kind.id == "database":
        return f"{match['user'].decode('utf-8', 'replace')[:40]} at {match['host'].decode()[:100]}"
    return "" if kind.id == "private-key" else f"ends in {value[-4:].decode('ascii', 'replace')}"


# --- what is known about each secret -----------------------------------------------------------------------
STATES = {
    "in_use": "Still in a file on this computer",
    "unknown": "Not checked, or not found in the files checked",
    "replaced": "No longer in the file that held it",
    "closed": "You marked it as replaced",
    "ignored": "You marked it as harmless",
}


def listing(store: Store) -> list[dict]:
    """One entry per secret, with how it came into the session and what happened to it since."""
    actions = {
        r["call_id"]: r
        for r in store.rows(
            "SELECT s.call_id, a.id, a.ts, a.project, a.kind, json_extract(a.doc, '$.command') AS command,"
            " json_extract(a.doc, '$.file_path') AS file_path, json_extract(a.doc, '$.tool') AS tool"
            " FROM (SELECT DISTINCT call_id FROM sightings WHERE call_id IS NOT NULL) s"
            " JOIN actions a ON json_extract(a.doc, '$.call_id') = s.call_id"
        )
    }
    marks = {r["key"]: r for r in store.rows("SELECT * FROM marks")}
    check = last_check(store)
    grouped: dict[str, list[dict]] = defaultdict(list)
    for r in store.rows("SELECT * FROM sightings ORDER BY modified, path, line"):
        grouped[r["fingerprint"]].append(r)
    out = []
    for print_, seen in grouped.items():
        kind = BY_ID.get(seen[0]["kind"])
        if kind is None:
            continue
        mark = marks.get("secret:" + print_)
        files = check["found"].get(print_, []) if check else []
        held = check["held"].get(print_, []) if check else []
        state = "in_use" if files else "replaced" if held else "unknown"
        if mark and mark["state"] == "ignored":
            state = "ignored"
        elif mark and mark["state"] == "closed" and not files:
            state = "closed"
        shown = {c["id"]: c for s in seen if (c := actions.get(s["call_id"]))}
        times = sorted(s["ts"] for s in seen if s["ts"])
        out.append({
            "key": "secret:" + print_, "kind": kind.id, "name": kind.name, "hint": seen[0]["hint"], "replace_at": kind.replace or None,
            "state": state, "contradicted": bool(mark and mark["state"] == "closed" and files),
            "count": sum(s["count"] for s in seen),
            "sessions": sorted({s["session_id"] for s in seen if s["session_id"]}),
            "places": sorted({s["place"] for s in seen}),
            "copies": [{"path": s["path"], "line": s["line"], "place": s["place"]} for s in seen][:50],
            "actions": sorted(shown.values(), key=lambda c: c["ts"] or "")[:10],
            "projects": sorted({s["project"] for s in seen if s["project"]}),
            "origins": list(dict.fromkeys(s["origin"] for s in seen if s["origin"]))[:5],
            "first_ts": times[0] if times else None, "last_ts": times[-1] if times else seen[-1]["modified"],
            "files": files, "held": held, "checked_at": check["at"] if check else None, "note": mark["note"] if mark else None,
        })  # fmt: skip
    order = list(STATES)
    return sorted(out, key=lambda e: (order.index(e["state"]), -len(e["sessions"]), e["name"], e["key"]))


def last_check(store: Store) -> dict | None:
    row = store.one("SELECT value FROM meta WHERE key = 'secret_check'")
    return json.loads(row["value"]) if row else None


def candidates(store: Store, configs: Iterable[Path] = ()) -> list[Path]:
    """Files that could still hold a secret: those that a session read as sensitive, `.env` files at the root of
    a project, and the agents' own settings."""
    paths: dict[str, Path] = {}

    def add(path: Path) -> None:
        try:
            if path.is_file() and path.stat().st_size <= MAX_FILE:
                paths.setdefault(str(path.resolve()).lower(), path)
        except OSError:
            pass

    for r in store.rows(
        "SELECT DISTINCT json_extract(doc, '$.file_path') AS path FROM actions"
        " WHERE json_extract(doc, '$.sensitive_read') AND json_extract(doc, '$.file_path') IS NOT NULL"
    ):
        add(Path(r["path"]))
    for r in store.rows("SELECT DISTINCT project FROM actions WHERE project IS NOT NULL"):
        try:
            for file in Path(r["project"]).glob(".env*"):
                add(file)
        except OSError:
            continue
    for path in configs:
        add(path)
    return list(paths.values())


def check_files(store: Store, settings: Settings, files: list[Path]) -> dict:
    """Read these files once and note which of the exposed secrets they still hold. Runs only when the user asks."""
    key, before = key_of(settings), last_check(store)
    exposed = {r["fingerprint"] for r in store.rows("SELECT DISTINCT fingerprint FROM sightings")}
    found: dict[str, list[str]] = defaultdict(list)
    unread = []
    for file in files:
        try:
            for hit in find(file.read_bytes(), key):
                if hit.fingerprint in exposed and str(file) not in found[hit.fingerprint]:
                    found[hit.fingerprint].append(str(file))
        except OSError:
            unread.append(str(file))
    # A secret that a file held at an earlier check, and that no file holds now, was replaced.
    held = {k: list(v) for k, v in (before or {}).get("held", {}).items()}
    for print_, where in ((before or {}).get("found", {})).items():
        held[print_] = sorted({*held.get(print_, []), *where})
    # A file that could not be read this time proves nothing about what it held.
    held = {k: v for k, v in held.items() if k in exposed and not set(v) & set(unread)}
    result = {
        "at": now_ts(),
        "files": len(files),
        "unread": unread,
        "found": {k: v for k, v in found.items() if v},
        "held": held,
    }
    with store.tx() as db:
        db.execute("INSERT OR REPLACE INTO meta VALUES ('secret_check', ?)", (json.dumps(result),))
    return result

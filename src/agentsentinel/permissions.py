"""Review the permission rules in a Claude Code settings file that the user names explicitly.

This reads configuration and compares it with recorded use. It never exercises a permission, and it
does not know what the operating system would allow.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

from .redact import clean
from .store import Store
from .textutil import now_ts, path_matches, text_matches

EFFECTS = ("allow", "ask", "deny")
_BROAD = re.compile(r"^(Bash|PowerShell|Write|Edit|WebFetch)(\(\*?\)|\(:?\*\))?$")
_INTERPRETER = re.compile(
    r"^(?:Bash|PowerShell)\((?:python3?|node|npx|uvx|bash|sh|pwsh|powershell|cmd|ssh|curl|wget|eval|sudo)\b[^)]*\*\)$",
    re.IGNORECASE,
)


def _rules(section: dict, effect: str, path: Path) -> list[str]:
    found = section.get(effect) or []
    if not isinstance(found, list) or not all(isinstance(r, str) for r in found):
        raise ValueError(f"{path}: permissions.{effect} must be a list of texts")
    # Approved commands are stored literally in this file, sometimes with a token inside.
    return [clean(r, 1000)[0] for r in found]


def import_settings(store: Store, path: Path) -> dict:
    try:
        data = json.loads(path.read_text("utf-8-sig"))
    except (ValueError, RecursionError) as error:
        raise ValueError(f"{path} is not a readable JSON settings file") from error
    section = data.get("permissions") if isinstance(data, dict) else None
    if not isinstance(section, dict):
        section = {}
    source, now = str(path.resolve()), now_ts()
    rows = [(source, effect, r, now) for effect in EFFECTS for r in dict.fromkeys(_rules(section, effect, path))]
    if isinstance(section.get("defaultMode"), str):
        rows.append((source, "mode", clean(section["defaultMode"], 100)[0], now))
    with store.tx() as db:
        db.execute("DELETE FROM permissions WHERE source = ?", (source,))
        db.executemany("INSERT INTO permissions VALUES (?,?,?,?)", rows)
    return {"source": source, "rules": len(rows)}


def review(store: Store, actions: list[dict]) -> list[dict]:
    """Compare every imported entry with recorded use. Identical actions are compared once."""
    rules = store.rows("SELECT * FROM permissions ORDER BY source, effect, rule")
    if not rules:
        return []
    parts = {  # each command line was taken apart when it was imported
        r["key"]: tuple(c["text"] for c in json.loads(r["facts"])["commands"])
        for r in store.rows("SELECT key, facts FROM events WHERE facts IS NOT NULL AND command IS NOT NULL")
    }
    groups: dict[tuple, dict] = {}
    for a in actions:
        hosts = tuple(h["host"] for h in a["hosts"])
        texts = (a["command"], *parts.get(a["request_events"][0], ())) if a["command"] else ()
        g = groups.setdefault(
            (a["tool"], a["kind"], texts, a["file_path"], hosts), {"requests": 0, "ran": 0, "last_ts": None}
        )
        g["requests"] += 1
        g["ran"] += a["status"] in ("completed", "failed", "started")
        g["last_ts"] = max(g["last_ts"] or "", a["ts"] or "") or None
    uses = [(_Use(*key), g) for key, g in groups.items()]
    out = []
    for r in rules:
        notes, used = [], None
        if r["effect"] == "mode":
            if r["rule"] == "bypassPermissions":
                notes.append("Every tool call runs without asking.")
        else:
            covers = matcher(r["rule"])
            hits = [g for use, g in uses if covers(use)]
            used = {
                "requests": sum(g["requests"] for g in hits),
                "ran": sum(g["ran"] for g in hits),
                "last_ts": max((g["last_ts"] for g in hits if g["last_ts"]), default=None),
            }
            if r["effect"] == "allow":
                if _BROAD.match(r["rule"]):
                    notes.append("Allows every use of this tool.")
                elif _INTERPRETER.match(r["rule"]):
                    notes.append("Allows an interpreter or a network tool with any argument, so it can run anything.")
                if not hits:
                    notes.append("Not observed in the imported period. That does not prove it is unnecessary.")
        out.append({**r, "used": used, "notes": notes})
    return out


def summary(items: list[dict]) -> dict:
    allowed = [i for i in items if i["effect"] == "allow"]
    return {
        "rules": len(items),
        "broad": sum(any(n.startswith("Allows") for n in i["notes"]) for i in allowed),
        "not_observed": sum(not i["used"]["requests"] for i in allowed),
    }


class _Use:
    """One distinct way a tool was used. `texts` holds the whole command line and each command in it."""

    def __init__(
        self, tool: str | None, kind: str, texts: tuple[str, ...], file_path: str | None, hosts: tuple[str, ...]
    ):
        self.tool, self.kind, self.file_path, self.hosts = tool or "", kind, file_path, hosts
        self.texts = [t.lower() for t in dict.fromkeys(texts)]


def matcher(rule: str) -> Callable[[_Use], bool]:
    """Approximate Claude Code's rule syntax: Tool, Tool(specifier), mcp__server__tool."""
    parsed = re.fullmatch(r"([^()]+?)(?:\((.*)\))?", rule.strip(), re.DOTALL)
    if not parsed:
        return lambda use: False
    tool, spec = parsed.group(1), parsed.group(2)

    def same_tool(use: _Use) -> bool:
        if tool in ("Edit", "Read"):
            return use.kind == ("file_write" if tool == "Edit" else "file_read")
        return use.tool == tool or (
            tool.startswith("mcp__") and (use.tool.startswith(tool + "__") or text_matches(use.tool, [tool]))
        )

    if not spec or spec in ("*", ":*"):
        return same_tool
    command = re.sub(r":\*$", "*", spec).lower()
    prefix = re.split(r"[*?\[]", command, maxsplit=1)[0]  # cheap test that settles almost every pair
    path = spec.removeprefix("/") if spec.startswith("//") else spec
    if path.startswith("./") or not re.match(r"^(/|~|[A-Za-z]:|\*\*)", path):
        path = "**/" + path.removeprefix("./")

    def covers(use: _Use) -> bool:
        if not same_tool(use):
            return False
        if use.texts:
            return any(t.startswith(prefix) and text_matches(t, [command]) for t in use.texts)
        if spec.startswith("domain:"):
            return any(text_matches(h, [spec[7:]]) for h in use.hosts)
        try:
            return bool(use.file_path) and path_matches(use.file_path, [path])
        except ValueError:
            return False  # a pattern that expands without limit

    return covers

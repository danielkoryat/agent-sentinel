"""What to do now, in order. Every step names one thing to do and the condition under which it closes by itself.

A step is not a second list of findings: it is derived from the cases, the secrets, the setup and the ledger each
time something changes. When its condition no longer holds, it moves to `done` with the date. So "done" means that
the tool looked again and the problem was gone, not that somebody pressed a button.
"""

from __future__ import annotations

import json
from collections import Counter

from . import exposure, inventory, skillcheck, witness
from .config import Settings
from .store import Store
from .textutil import now_ts, shift

ORDER = ["critical", "high", "medium", "low", "info"]
# At equal severity: what a stranger could use now, then what already happened, then what could happen.
URGENCY = ["secrets", "records", "cases", "setup", "approvals", "parties"]
LATER_DAYS = 7


def plural(n: int, noun: str, many: str | None = None) -> str:
    return f"{n:,} {noun if n == 1 else many or noun + 's'}"


def _step(
    key: str,
    area: str,
    severity: str,
    title: str,
    because: str,
    do: str,
    closes: str,
    link: str,
    count: int = 1,
    **more,
) -> dict:
    return {"key": key, "area": area, "severity": severity, "title": title, "because": because, "do": do, "closes_when": closes,
            "link": link, "count": count, **more}  # fmt: skip


def current(store: Store, settings: Settings, cases: list[dict], parties: dict) -> list[dict]:
    out = [*_records(witness.compare(store, settings)), *_secrets(exposure.listing(store)), *_setup(inventory.report(store)), *_skills(skillcheck.report(store)),
           *_approvals(store), *_cases(cases, parties), *_parties(parties, cases)]  # fmt: skip
    return sorted(
        out, key=lambda s: (ORDER.index(s["severity"]), URGENCY.index(s["area"]))
    )  # stable: cases keep their rank


def _records(w: dict) -> list[dict]:
    out = []
    if w["not_in_transcript"]:
        n = sum(x["count"] for x in w["not_in_transcript"])
        out.append(_step("records:lost", "records", "high", f"{plural(n, 'call')} missing from the transcripts",
            "The hook saw them being asked for, but the agent's transcript does not hold them. The file was cut, edited or deleted.",
            "Open the ledger. It names the sessions; look for what happened to their transcript files.", "The transcripts hold the calls again, or the ledger entries expire.", "#/setup?tab=ledger", n))  # fmt: skip
    if w["breaks"]:
        out.append(_step("records:chain", "records", "high", "The ledger was changed",
            f"The chain of hashes breaks at {plural(len(w['breaks']), 'place')}. A line was removed, edited or not written completely.",
            "Treat the ledger before that line as unreliable, and check who could write to it.", "The damaged part expires.", "#/setup?tab=ledger", len(w["breaks"])))  # fmt: skip
    missed = sum(x["count"] for x in w["not_witnessed"])
    if missed and missed >= max(5, w["calls"] * 0.02):
        out.append(_step("records:unseen", "records", "medium", f"The hook missed {plural(missed, 'call')}",
            "The transcripts hold calls that the hook never saw, in sessions where it was working. A guard that did not run cannot protect.",
            "Look at which tools it missed. Then reconnect it with `agentsentinel connect claude`.", "New sessions show no missed calls.", "#/setup?tab=ledger", missed))  # fmt: skip
    return out


def _secrets(found: list[dict]) -> list[dict]:
    out = []
    live = [s for s in found if s["state"] == "in_use"]
    if live:
        exposed = (
            "It appeared in an agent session, so it is in a transcript in plain text and went to the model provider. Your files still hold the same value."
            if len(live) == 1
            else "They appeared in agent sessions, so they are in transcripts in plain text and went to the model provider. Your files still hold the same values."
        )
        out.append(_step("secrets:in-use", "secrets", "high", f"Replace {plural(len(live), 'key')} that your agents exposed",
            f"{_names(live)}. {exposed}",
            "Create a new key at the provider, put it in the file, then delete the old one.", "A new check no longer finds the old value in your files.", "#/secrets", len(live)))  # fmt: skip
    unknown = [s for s in found if s["state"] == "unknown"]
    if unknown:
        checked = unknown[0]["checked_at"]
        out.append(_step("secrets:unknown", "secrets", "medium", f"Decide about {plural(len(unknown), 'key')} that appeared in sessions",
            f"{_names(unknown)}. " + ("They are not in the files that were checked. They may still work." if checked else "It is not known whether they are still in use."),
            "Go through the list. Replace what still works, and mark the rest." if checked else "Run the check: it compares them with your .env and settings files, on this computer.",
            "Each one is replaced or marked.", "#/secrets", len(unknown)))  # fmt: skip
    return out


def _names(found: list[dict]) -> str:
    counts = Counter(s["name"] for s in found)
    parts = [f"{n} × {name}" if n > 1 else name for name, n in counts.most_common(4)]
    return ", ".join(parts) + (" and others" if len(counts) > 4 else "")


def _setup(report: dict) -> list[dict]:
    if not report["read"]:
        return [_step("setup:unread", "setup", "low", "Check how your agents are set up",
            "The settings of the agents have not been read yet: MCP servers, hooks, plugins, skills and saved permissions.",
            "Run `agentsentinel scan --setup`, or select Check setup.", "The setup was read.", "#/setup")]  # fmt: skip
    out, seen = [], {}
    for f in report["findings"]:
        if f["state"] == "open":
            seen.setdefault(f["check"], []).append(f)
    for check, found in seen.items():
        first = found[0]
        names = [f["path"] for f in found] if len(found) > 1 else [first["path"], *first["names"]]
        count = sum(max(1, len(f["names"])) for f in found)
        out.append(_step(f"setup:{check}", "setup", first["severity"], first["title"], first["why"], first["fix"],
            "The next reading of the settings no longer finds it.", f"#/setup?check={check}", count, source=first["source"], risk=first["risk"], names=names[:8]))  # fmt: skip
    changed = [i for i in report["items"] if i["review"] != "reviewed"]
    if report["reviewed_at"] and changed:
        runs = any(i["runs"] for i in changed)
        out.append(_step("setup:changed", "setup", "medium" if runs else "low", f"{plural(len(changed), 'thing')} your agents can use changed",
            "They are new or different since you last looked. A changed skill or server can act differently from the one you accepted.",
            "Look at what changed, then mark it as reviewed.", "You mark the present state as reviewed.", "#/setup", len(changed),
            names=[i["label"] for i in changed[:8]]))  # fmt: skip
    elif not report["reviewed_at"] and report["items"]:
        out.append(_step("setup:first", "setup", "low", "Look once through what your agents can use",
            f"{plural(len(report['items']), 'item')}: MCP servers, hooks, plugins, skills and instructions. Afterwards only changes are shown.",
            "Remove what you do not use, then mark the rest as reviewed.", "You mark the list as reviewed.", "#/setup", len(report["items"])))  # fmt: skip
    return out


def _skills(report: dict) -> list[dict]:
    """Nothing until the user has run the check once: it is optional."""
    look = [i for i in report["items"] if i["look"]]
    if not look:
        return []
    return [_step("setup:skills", "setup", "low", f"{plural(len(look), 'skill')} worth a look",
        "SkillSpector pointed to passages in them. Most such passages are harmless, for example a guide that names a password file.",
        "Read the marked passage of each skill. Accept it, or delete the skill.", "Each one is accepted, changed or removed.",
        "#/setup?tab=skills", len(look), names=[i["name"] for i in look[:8]])]  # fmt: skip


def _approvals(store: Store) -> list[dict]:
    since = shift(now_ts(), -7 * 86400)
    counts = {r["by"]: r["n"] for r in store.rows(
        "SELECT json_extract(doc, '$.approval.by') AS by, COUNT(*) AS n FROM actions WHERE ts >= ?"
        " AND status IN ('completed', 'failed', 'started') GROUP BY 1", (since,))}  # fmt: skip
    total, mode = sum(v for k, v in counts.items() if k != "unknown"), counts.get("mode", 0)
    if total < 100 or mode < total * 0.5:
        return []
    return [_step("approvals:mode", "approvals", "medium", f"{round(100 * mode / total)}% of last week's actions ran without any check",
        f"{mode:,} actions ran because the permission mode allows everything. You approved {counts.get('person', 0):,}. In that mode neither you nor a classifier looks at a command before it runs.",
        "Start sessions in auto mode, where a classifier judges each action and stops the dangerous ones.", "Fewer than half of a week's actions run this way.",
        "#/activity?approver=mode", mode, source="https://claude.com/blog/auto-mode-default-in-claude-code", risk="ASI09")]  # fmt: skip


def _undecided(cases: list[dict], parties: dict) -> list[dict]:
    """Cases that exist only because the user has not said yet which services are theirs."""
    names = {p["key"] for p in parties["items"] if p["waiting"] and p["group"] != "suspicious"}
    return [] if parties["reviewed"] else [c for c in cases if c["disposition"] == "open" and c.get("party") in names]


def _cases(cases: list[dict], parties: dict) -> list[dict]:
    later = {c["id"] for c in _undecided(cases, parties)}
    waiting = [c for c in cases if c["disposition"] == "open" and c["id"] not in later]
    out = [
        _step(
            "case:" + c["id"],
            "cases",
            c["severity"],
            c["title"],
            c["conclusion"],
            f"Open the case and answer one question: {c['story']['question']}" if c["story"] else "Open the case.",
            "You decide the case.",
            f"#/cases/{c['id']}",
            c["count"],
            project=c["project"],
            headline=c["headline"],
        )
        for c in waiting
        if c["severity"] in ("critical", "high")
    ]
    if rest := [c for c in waiting if c["severity"] == "medium"]:
        out.append(_step("cases:medium", "cases", "medium", f"{plural(len(rest), 'more case')} of medium severity", f"For example: {rest[0]['title']}.",
            "Go through them when the cases above are done.", "You decide them.", "#/cases?severity=medium", len(rest)))  # fmt: skip
    return out


def _parties(parties: dict, cases: list[dict]) -> list[dict]:
    waiting = [p for p in parties["items"] if p["waiting"] and p["group"] != "suspicious"]
    if parties["reviewed"] or not waiting:
        return []
    held = _undecided(cases, parties)
    severity = min((c["severity"] for c in held), key=ORDER.index, default="low")
    because = f"Your agents dealt with {plural(len(waiting), 'service')} that you have not decided about."
    if held:
        because += f" {plural(len(held), 'open case')} {'is' if len(held) == 1 else 'are'} only about that. One list settles them together."
    return [_step("parties:first", "parties", severity, "Say which services you use on purpose", because,
        "Tick the ones you know. After that, only the others open a case.", "You finish the list.", "#/third-parties", len(waiting),
        names=[p["name"] for p in waiting[:8]])]  # fmt: skip


# --- open, later, done ------------------------------------------------------------------------------------------------
def sync(store: Store, found: list[dict]) -> None:
    """Note which steps are open now. One that was open before and is not any more is done."""
    now, keys = now_ts(), {s["key"] for s in found}
    with store.tx() as db:
        for s in found:
            db.execute(
                "INSERT INTO steps(key, title, area, severity, first_seen, closed_at) VALUES (?,?,?,?,?,NULL)"
                " ON CONFLICT(key) DO UPDATE SET title = excluded.title, severity = excluded.severity,"
                " first_seen = CASE WHEN closed_at IS NULL THEN first_seen ELSE excluded.first_seen END, closed_at = NULL",
                (s["key"], s["title"], s["area"], s["severity"], now),
            )
        for r in store.rows("SELECT key FROM steps WHERE closed_at IS NULL"):
            if r["key"] not in keys:
                db.execute("UPDATE steps SET closed_at = ? WHERE key = ?", (now, r["key"]))
        db.execute("DELETE FROM steps WHERE closed_at < ?", (shift(now, -90 * 86400),))
        db.execute("INSERT OR REPLACE INTO meta VALUES ('steps', ?)", (json.dumps(found),))


def listing(store: Store) -> dict:
    row = store.one("SELECT value FROM meta WHERE key = 'steps'")
    found = json.loads(row["value"]) if row else []
    dates = {r["key"]: r for r in store.rows("SELECT * FROM steps")}
    marks = {r["key"]: r for r in store.rows("SELECT * FROM marks WHERE key LIKE 'step:%'")}
    now, out, later = now_ts(), [], []
    for s in found:
        s["first_seen"] = dates[s["key"]]["first_seen"] if s["key"] in dates else None
        mark = marks.get("step:" + s["key"])
        # A postponed step returns after a week, or at once when it got worse.
        if mark and shift(mark["updated_at"], LATER_DAYS * 86400) > now and mark["seen"] == s["severity"]:
            later.append(s)
        else:
            out.append(s)
    done = store.rows("SELECT * FROM steps WHERE closed_at IS NOT NULL ORDER BY closed_at DESC LIMIT 50")
    return {"open": out, "later": later, "done": done}

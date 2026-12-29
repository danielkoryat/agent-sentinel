"""Two records of the same work, kept by two programs: the agent writes the transcript, the hook writes the ledger.

Like double-entry bookkeeping, neither is proof alone, but a difference between them is a finding:

in both               the call is accounted for
only in the ledger    the transcript lost a record, or somebody removed it
only in the transcript  the hook did not run, so nothing that depends on it was checked
"""

from __future__ import annotations

import os
from collections import Counter, defaultdict

from . import guard
from .config import Settings
from .store import Store
from .textutil import now_ts, parse_ts, shift

SETTLE = 600  # seconds after which a transcript should hold a call that the ledger has


def folder(settings: Settings) -> str:
    return os.path.join(settings.home, "guard")


def compare(store: Store, settings: Settings) -> dict:
    entries, breaks = guard.read_ledger(folder(settings))
    calls = [e for e in entries if e.get("call") and e.get("session")]
    empty = {"connected": bool(entries), "since": entries[0]["ts"] if entries else None, "last": entries[-1]["ts"] if entries else None,
             "calls": len(calls), "both": 0, "not_witnessed": [], "not_in_transcript": [], "asked": 0, "breaks": breaks[:20], "sessions": 0,
             "median_ms": sorted(e.get("ms", 0) for e in entries)[len(entries) // 2] if entries else None}  # fmt: skip
    if not calls:
        return empty
    by_session: dict[str, dict[str, dict]] = defaultdict(dict)
    for e in calls:
        by_session[e["session"]][e["call"]] = e
    marks = ",".join("?" for _ in by_session)
    known: dict[str, dict[str, dict]] = defaultdict(dict)
    for r in store.rows(
        f"SELECT session_id, call_id, MIN(ts) AS ts, MAX(tool) AS tool FROM events WHERE call_id IS NOT NULL AND session_id IN ({marks})"
        " GROUP BY session_id, call_id", list(by_session)
    ):  # fmt: skip
        known[r["session_id"]][r["call_id"]] = r
    row = store.one("SELECT MAX(started_at) AS at FROM imports WHERE adapter = 'numbat' AND status != 'error'")
    scanned = row["at"] if row else None
    both, unseen, lost = 0, [], []
    for session, seen in by_session.items():
        first, last = min(e["ts"] for e in seen.values()), max(e["ts"] for e in seen.values())
        recorded = known.get(session, {})
        both += len(seen.keys() & recorded.keys())
        # Only while the hook was at work in this session: it may have been connected in the middle of it.
        missed = [r for call, r in recorded.items() if call not in seen and r["ts"] and first <= r["ts"] <= last]
        if missed:
            unseen.append(
                {
                    "session": session,
                    "count": len(missed),
                    "tools": dict(Counter(r["tool"] or "?" for r in missed)),
                    "first_ts": min(r["ts"] for r in missed),
                }
            )
        gone = [e for call, e in seen.items() if call not in recorded and scanned and shift(e["ts"], SETTLE) < scanned]
        if gone:
            lost.append({"session": session, "count": len(gone), "tools": dict(Counter(e["tool"] for e in gone)), "asked": sorted({r for e in gone for r in e.get("asked", [])}),
                         "first_ts": min(e["ts"] for e in gone), "whole_session": not recorded})  # fmt: skip
    return {**empty, "both": both, "sessions": len(by_session), "asked": sum(bool(e.get("asked")) for e in calls),
            "not_witnessed": sorted(unseen, key=lambda x: -x["count"]), "not_in_transcript": sorted(lost, key=lambda x: -x["count"])}  # fmt: skip


def preview(store: Store) -> dict | None:
    """How often a hook that asks would have interrupted the user in the last 30 days, with the present policy."""
    row = store.one(
        "SELECT COUNT(DISTINCT date(ts, 'localtime')) AS days,"
        " COALESCE(SUM(verdict IN ('ask', 'deny', 'conflict')"
        " AND json_extract(doc, '$.policy.severity') IN ('high', 'critical')), 0) AS questions"
        " FROM actions WHERE json_extract(doc, '$.agent') = 'claude-code' AND ts >= ?",
        (shift(now_ts(), -30 * 86400),),
    )
    return {**row, "per_day": round(row["questions"] / row["days"], 1)} if row["days"] else None


def trim(settings: Settings, before: str | None) -> int:
    """Drop entries older than the retention period, or all. The rest of the chain stays valid from its first line."""
    path = os.path.join(folder(settings), "ledger.jsonl")
    if not os.path.isfile(path):
        return 0
    with guard._lock(os.path.join(folder(settings), "ledger.lock")):
        if before is None:
            os.unlink(path)
            return 0
        entries, _ = guard.read_ledger(folder(settings))
        if not entries or parse_ts(entries[0]["ts"]) >= parse_ts(before):
            return 0
        with open(path, "rb") as file:
            lines = file.readlines()
        cut = next((i for i, line in enumerate(lines) if _time(line) >= before), len(lines))
        with open(path + ".tmp", "wb") as file:
            file.writelines(lines[cut:])
        os.replace(path + ".tmp", path)
        return cut


def _time(line: bytes) -> str:
    import json

    try:
        return json.loads(line)["ts"]
    except (ValueError, KeyError, TypeError):
        return ""

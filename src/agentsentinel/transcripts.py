"""A second reader for the agents' transcripts. It takes what Numbat does not export:

- who let each call run: a person, a saved rule, a hook, the classifier of auto mode, or a permission mode
  that asks nobody;
- secrets that ended up in the text, as fingerprints (see `exposure`).

Transcripts take gigabytes, so files are searched for fixed strings, in several processes, and read again only
after they change. Claude Code's format is internal. A record in another form is left out, never guessed.
"""

from __future__ import annotations

import json
import mmap
import os
import re
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from . import exposure
from .config import Settings
from .redact import clean
from .store import Store
from .textutil import fmt_ts, norm_ts, now_ts, parse_ts, shift

READER = 2  # increase when the result for an unchanged file differs
WORKERS = 3
SMALL = 80_000_000  # below this, starting processes costs more than it saves

APPROVERS = {
    "person": "You",
    "rule": "A rule you saved",
    "hook": "A hook",
    "classifier": "Auto mode",
    "mode": "Nobody: the permission mode allowed it",
    "tool": "The agent's own safety check",
    "unknown": "Not recorded",
}
_SESSION = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_CALL = re.compile(
    rb'"tool_use_id":\s?"([\w-]{4,100})"|"type":\s?"tool_use","id":\s?"([\w-]{4,100})"|"call_id":\s?"([\w-]{4,100})"'
)


def files_of(kind: str, value: str) -> list[Path]:
    home = Path.home()
    if kind == "path":
        root = Path(value)
        return [root] if root.is_file() else sorted(root.rglob("*.jsonl"))
    roots = {
        "claude": Path(os.environ.get("CLAUDE_CONFIG_DIR") or home / ".claude") / "projects",
        "codex": Path(os.environ.get("CODEX_HOME") or home / ".codex") / "sessions",
    }
    return sorted(roots[value].rglob("*.jsonl")) if value in roots and roots[value].is_dir() else []


def read(store: Store, settings: Settings, kind: str, value: str, full: bool = False) -> dict:
    """Read the changed files of one source and replace what was stored from them."""
    source = f"{kind}:{value}"
    oldest = parse_ts(shift(now_ts(), -86400 * settings.retention_days)).timestamp()
    known = {r["path"]: r for r in store.rows("SELECT * FROM files_read WHERE source = ?", (source,))}
    todo, size = [], 0
    for path in files_of(kind, value):
        try:
            info = path.stat()
        except OSError:
            continue
        old = known.get(str(path))
        same = old and (old["size"], old["mtime"], old["reader"]) == (info.st_size, info.st_mtime_ns, READER)
        if info.st_size and info.st_mtime >= oldest and (full or not same):
            todo.append((str(path), info.st_size, info.st_mtime_ns))
            size += info.st_size
    key = exposure.key_of(settings)
    todo.sort(key=lambda t: -t[1])
    jobs = [(path, key) for path, _, _ in todo]
    failed = []
    with store.tx() as db:
        for (path, length, mtime), result in zip(todo, _run(jobs, size), strict=True):
            if "error" in result:
                failed.append({"path": path, "error": result["error"]})
                continue
            for table in ("approvals", "sightings", "files_read"):
                db.execute(f"DELETE FROM {table} WHERE path = ?", (path,))
            # A resumed session repeats earlier records. They say the same, so the last one read may stay.
            db.executemany(
                "INSERT OR REPLACE INTO approvals VALUES (?,?,?,?,?)",
                [(call, path, *rest) for call, rest in result["approvals"].items()],
            )
            modified = fmt_ts(parse_ts("1970-01-01T00:00:00Z") + _seconds(mtime / 1e9))
            db.executemany(
                "INSERT INTO sightings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(s["fingerprint"], s["kind"], s["hint"], path, session_of(path), s["place"], s["call_id"], s["line"], s["count"], modified, s["ts"], s["project"], s["origin"])
                 for s in result["secrets"]],
            )  # fmt: skip
            db.execute("INSERT INTO files_read VALUES (?,?,?,?,?)", (path, source, length, mtime, READER))
    return {"files": len(todo) - len(failed), "bytes": size, "failed": failed}


def _seconds(n: float):
    from datetime import timedelta

    return timedelta(seconds=n)


def _run(jobs: list[tuple[str, bytes]], size: int):
    if size < SMALL or len(jobs) < 2:
        return map(read_file, jobs)
    return _parallel(jobs)


def _parallel(jobs):
    with ProcessPoolExecutor(WORKERS) as pool:
        yield from pool.map(read_file, jobs)


def session_of(path: str) -> str | None:
    found = _SESSION.findall(path)
    return found[-1] if found else None


def read_file(job: tuple[str, bytes]) -> dict:
    path, key = job
    try:
        with open(path, "rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return {"approvals": _approvals(data), "secrets": _secrets(data, key)}
    except (OSError, ValueError) as error:
        return {"error": f"{type(error).__name__}: {error}"[:200]}


def _lines_with(data, literal: bytes):
    """Every line that holds this text, once, with its position."""
    at = data.find(literal)
    while at >= 0:
        start = data.rfind(b"\n", 0, at) + 1
        end = data.find(b"\n", at)
        end = len(data) if end < 0 else end
        yield start, data[start:end]
        at = data.find(literal, end)


# --- approvals ----------------------------------------------------------------------------------------------
def _approvals(data) -> dict[str, tuple]:
    modes = []
    for start, line in _lines_with(data, b'"permissionMode"'):
        record = _record(line)
        if isinstance(record.get("permissionMode"), str):
            modes.append((start, record["permissionMode"][:40]))
    out, mode, at = {}, None, 0
    for start, line in _lines_with(data, b'"permissionDecision"'):
        while at < len(modes) and modes[at][0] <= start:
            mode, at = modes[at][1], at + 1
        # Only the record's own field counts. An MCP server chooses the content of its results and could put a
        # field of this name there.
        record = _record(line)
        decision = record.get("permissionDecision")
        message = record.get("message")
        blocks = message.get("content") if isinstance(message, dict) else None
        if not isinstance(decision, dict) or not isinstance(blocks, list):
            continue
        calls = [b["tool_use_id"] for b in blocks if isinstance(b, dict) and isinstance(b.get("tool_use_id"), str)]
        if len(calls) == 1:  # with several results it would not be clear whose decision this is
            out[calls[0][:200]] = (str(decision.get("decision"))[:20], *approver(decision, mode))
    return out


def _record(line: bytes) -> dict:
    try:
        value = json.loads(line)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def approver(decision: dict, mode: str | None = None) -> tuple[str, str | None]:
    """Who decided, and a detail, from Claude Code's `permissionDecision` (seen in versions 2.1.295 to 2.1.358)."""
    source, reason = decision.get("source"), decision.get("reasonType")
    if isinstance(source, str) and source.startswith("user"):
        return "person", {"user_permanent": "and asked not to be asked again"}.get(source)
    if reason in ("rule", "hook", "classifier"):
        detail = decision.get("classifierCategory") if reason == "classifier" else None
        return reason, str(detail)[:80] if detail else None
    if source == "hook":
        return "hook", None
    if reason == "mode":
        return "mode", mode
    if reason == "safetyCheck":
        return "tool", None
    return "unknown", None


# --- secrets ------------------------------------------------------------------------------------------------
def _secrets(data, key: bytes) -> list[dict]:
    found: dict[tuple, dict] = {}
    for hit in exposure.find(data, key):
        start = data.rfind(b"\n", 0, hit.at) + 1
        end = data.find(b"\n", hit.at)
        line = data[start : len(data) if end < 0 else end]
        place = _place(line)
        entry = found.get((hit.fingerprint, place))
        if entry:
            entry["count"] += 1
            continue
        call = _CALL.search(line)
        found[(hit.fingerprint, place)] = {
            "fingerprint": hit.fingerprint, "kind": hit.kind, "hint": hit.hint, "place": place, "count": 1,
            "line": data[:start].count(b"\n") + 1 if start < 50_000_000 else _line_number(data, start),
            "call_id": (call_id := (call[1] or call[2] or call[3]).decode() if call else None),
            "ts": _time_of(line), "project": _project_of(line) or _project_of(data[:20_000]), "origin": _origin(data, call_id),
        }  # fmt: skip
    return list(found.values())


_WHEN = re.compile(rb'"timestamp":\s?"([0-9T:.Z+-]{19,35})"')
_WHERE = re.compile(rb'"cwd":\s?("(?:[^"\\]|\\.){1,600}")')


def _time_of(line: bytes) -> str | None:
    found = _WHEN.findall(line)
    # The record's own time comes after its message; a time inside the message has escaped quotes.
    return norm_ts(found[-1].decode()) if found else None


def _project_of(line: bytes) -> str | None:
    found = _WHERE.search(line)
    try:
        return json.loads(found[1]) if found else None
    except ValueError:
        return None


def _origin(data, call_id: str | None) -> str | None:
    """The masked command, file or tool that a result belongs to. It stands earlier in the same file."""
    if not call_id:
        return None
    for mark in (b'"id":"%s"', b'"id": "%s"', b'"call_id":"%s"', b'"call_id": "%s"'):
        at = data.find(mark % call_id.encode())
        if at < 0:
            continue
        end = data.find(b"\n", at)
        record = _record(data[data.rfind(b"\n", 0, at) + 1 : len(data) if end < 0 else end])
        message = record.get("message")
        blocks = message.get("content") if isinstance(message, dict) else [record.get("payload")]  # Claude, or Codex
        for b in blocks if isinstance(blocks, list) else []:
            if isinstance(b, dict) and call_id in (b.get("id"), b.get("call_id")):
                given = b.get("input") or b.get("arguments")
                given = _record(given.encode()) if isinstance(given, str) else given if isinstance(given, dict) else {}
                if isinstance(given.get("command"), list):
                    given["command"] = " ".join(map(str, given["command"]))
                text = next(
                    (given[k] for k in ("command", "file_path", "url", "path") if isinstance(given.get(k), str)),
                    b.get("name"),
                )
                return clean(str(text), 400)[0]
    return None


def _line_number(data, end: int) -> int:
    step, count = 16_000_000, 1
    for at in range(0, end, step):
        count += data[at : min(end, at + step)].count(b"\n")
    return count


def _place(line: bytes) -> str:
    """Which part of the conversation it is. Text inside a JSON string has its quotes escaped, so these marks
    are the record's own."""
    if b'"type":"tool_result"' in line or b'"toolUseResult":' in line or b'function_call_output"' in line:
        return "tool output"
    if b'"type":"tool_use"' in line or b'"function_call"' in line:
        return "a command or tool call"
    if b'"type":"assistant"' in line:
        return "the agent's answer"
    if b'"type":"user"' in line and b'"role":"user"' in line:
        return "your message"
    return "session data"

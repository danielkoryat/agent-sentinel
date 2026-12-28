"""Numbat adapter: run a pinned release, read its NDJSON stream and store minimal observations.

Tool inputs and results are requested (`--content full`) because Numbat's preview records tag a refused
call and a failed one identically. They are used in memory to classify the outcome and then dropped.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import urllib.request
import zipfile
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from .config import Settings
from .redact import MASK, clean, visible
from .shell import facts, parse
from .store import Store
from .textutil import fmt_ts, ident, norm_ts, now_ts, parse_ts

VERSION = "0.3.0"
SCHEMA = "0.5.0"
_URL = f"https://github.com/perplexityai/numbat/releases/download/v{VERSION}/numbat_{VERSION}_windows_amd64.zip"
_ZIP_SHA256 = "a0880db223f78b0822dadad395c2e451cc7ed3bd32898ea5aaab243e7a092675"

COMMAND_LIMIT, EXCERPT_LIMIT, PATH_LIMIT = 2000, 240, 1000
REQUEST_TYPES = {
    "command.exec": "command",
    "file.read": "file_read",
    "file.write": "file_write",
    "file.delete": "file_delete",
    "network.indicator": "network",
    "tool.call": "tool",
}
RESULT_TYPES = {"command.result", "tool.result"}


class NumbatError(RuntimeError):
    pass


# --- locating and running the binary ----------------------------------------------------------------
def find(settings: Settings) -> Path:
    candidates = [
        settings.numbat_path,
        os.environ.get("AGENTSENTINEL_NUMBAT"),
        settings.home / "bin" / "numbat.exe",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    if on_path := shutil.which("numbat"):
        return Path(on_path)
    raise NumbatError("Numbat was not found. Run `agentsentinel setup-numbat`, or set numbat_path in config.toml.")


def install(settings: Settings) -> Path:
    """Download the pinned Windows release and check it against the hash compiled in here."""
    with urllib.request.urlopen(_URL, timeout=60) as response:
        blob = response.read()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != _ZIP_SHA256:
        raise NumbatError(f"checksum mismatch for {_URL}: got {digest}")
    target = settings.home / "bin"
    target.mkdir(exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        for name in ("numbat.exe", "LICENSE", "THIRD_PARTY_LICENSES.txt"):
            (target / (name if name.endswith(".exe") else f"numbat-{name}")).write_bytes(archive.read(name))
    return target / "numbat.exe"


def version(binary: Path) -> tuple[str, str]:
    out = subprocess.run([str(binary), "version"], capture_output=True, text=True, timeout=30, check=False).stdout
    match = re.match(r"numbat (\S+) \(schema (\S+)\)", out)
    if not match:
        raise NumbatError(f"unrecognised output from `{binary} version`: {out[:100]!r}")
    return match.group(1), match.group(2)


def scan(store: Store, settings: Settings, kind: str, value: str) -> dict:
    """Scan one configured source: kind is 'path' (a directory) or 'agent' (Numbat's own discovery)."""
    binary = find(settings)
    tool_version, schema = version(binary)
    if schema != SCHEMA:
        raise NumbatError(f"Numbat {tool_version} emits schema {schema}; this version of AgentSentinel reads {SCHEMA}")
    args = [
        str(binary),
        "scan",
        f"--{kind}",
        value,
        "--emit",
        "events",
        "--emit",
        "findings",
        "--content",
        "full",
    ]
    # Diagnostics go to a file: reading two pipes in turn can deadlock.
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=errors)
        try:
            with process.stdout:
                result = ingest(store, settings, process.stdout, f"{kind}:{value}", tool_version, errors, process.wait)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    return result


# --- ingestion --------------------------------------------------------------------------------------
def ingest(
    store: Store,
    settings: Settings,
    lines: Iterable[bytes | str],
    source: str,
    tool_version: str | None = None,
    diagnostics_file=None,
    wait=None,
) -> dict:
    """Store one record stream. A stream that breaks half way keeps what arrived and says so."""
    started = now_ts()
    cutoff = fmt_ts(parse_ts(started) - _days(settings.retention_days))
    hashes = LineHashes()
    try:
        return _ingest(store, lines, source, tool_version, diagnostics_file, wait, started, cutoff, hashes)
    except Exception as error:
        store.failed_import("numbat", source, error, started)
        raise


def _ingest(store, lines, source, tool_version, diagnostics_file, wait, started, cutoff, hashes) -> dict:
    counts: Counter[str] = Counter()
    problems: list[dict] = []
    status = None
    with store.tx() as db:
        import_id = db.execute(
            "INSERT INTO imports(adapter, source, started_at, status, tool_version, schema_version) VALUES (?,?,?,?,?,?)",
            ("numbat", source, started, "running", tool_version, SCHEMA),
        ).lastrowid
        for raw in lines:
            if not raw.strip():
                continue
            try:
                record = json.loads(raw)
                kind = record["record_type"]
                if record.get("schema_version") != SCHEMA:
                    raise ValueError(f"unsupported schema {record.get('schema_version')!r}")
                if kind == "event":
                    row = event_row(record, hashes)
                    if row["ts"] and row["ts"] < cutoff:
                        counts["expired"] += 1
                        continue
                    if _other_version(store, row):
                        counts["changed"] += 1
                    counts[store.upsert("events", "key", row, import_id, "key")] += 1
                elif kind == "finding":
                    row = finding_row(record)
                    if not (row["ts"] and row["ts"] < cutoff):
                        store.upsert("findings", "key", row, import_id)
                elif kind == "scan_summary":
                    status = record["status"]
                elif kind == "diagnostic":
                    _keep_problem(problems, record)
            except (
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                RecursionError,
                OverflowError,
                sqlite3.Error,
            ) as error:
                problems.append(
                    {"level": "error", "message": f"record rejected: {type(error).__name__}: {error}"[:300]}
                )
        code = wait() if wait else 0
        if diagnostics_file is not None:
            diagnostics_file.seek(0)
            for raw in diagnostics_file:
                try:
                    _keep_problem(problems, json.loads(raw))
                except (ValueError, AttributeError):
                    problems.append({"level": "error", "message": clean(raw.decode("utf-8", "replace"), 300)[0]})
        if status is None:
            status = "error"
            problems.append({"level": "error", "message": "the record stream ended without a scan summary"})
        elif code != 0:
            status = "error"
        elif problems and status == "complete":
            # Numbat reports "complete" even when it skipped malformed lines.
            status = "partial"
        db.execute(
            "UPDATE imports SET finished_at=?, status=?, new=?, duplicate=?, changed=?, expired=?, diagnostics=? WHERE id=?",
            (now_ts(), status, counts["new"], counts["duplicate"], counts["changed"], counts["expired"],
             json.dumps(problems[:200]), import_id),
        )  # fmt: skip
    return store.one("SELECT * FROM imports WHERE id = ?", (import_id,))


def _days(n: int):
    from datetime import timedelta

    return timedelta(days=n)


def _other_version(store: Store, row: dict) -> bool:
    """The same event with different content: somebody edited the transcript, or two copies disagree."""
    return row["event_type"] in {*REQUEST_TYPES, *RESULT_TYPES} and bool(
        store.one(
            "SELECT 1 AS x FROM events WHERE event_id = ? AND agent = ? AND source_type = ? AND session_id IS ? AND key != ?",
            (row["event_id"], row["agent"], row["source_type"], row["session_id"], row["key"]),
        )
        and not store.one("SELECT 1 AS x FROM events WHERE key = ?", (row["key"],))
    )


def _keep_problem(problems: list[dict], record: dict) -> None:
    if record.get("level") in ("warn", "error"):
        problems.append({"level": record["level"], "message": clean(str(record.get("message")), 300)[0]})


class LineHashes:
    """Hash of each cited source line. Transcripts are appended to, so a whole-file hash goes stale at
    once, while the hash of one line keeps proving that the cited record is unchanged."""

    def __init__(self) -> None:
        self._path: str | None = None
        self._hashes: list[str] = []

    def get(self, path: str | None, line: int | None) -> str | None:
        if not path or not line:
            return None
        if path != self._path:
            self._path, self._hashes = path, []
            try:
                if path.endswith(".jsonl"):
                    with open(path, "rb") as file:
                        self._hashes = [hashlib.sha256(x.rstrip(b"\r\n")).hexdigest() for x in file]
            except OSError:
                pass
        return self._hashes[line - 1] if 0 < line <= len(self._hashes) else None


def finding_row(record: dict) -> dict:
    return {
        "key": ident(record["finding_id"]),
        "rule_id": ident(record["rule_id"]),
        "title": clean(record.get("title"), 200)[0],
        "severity": record.get("severity") or "medium",
        "ts": norm_ts(record.get("timestamp")),
        "cited": json.dumps([ident(e) for e in record.get("cited_event_ids") or []]),
    }


def event_row(record: dict, hashes: LineHashes) -> dict:
    agent, source_type, event_id = (ident(record[k]) for k in ("source_agent", "source_type", "event_id"))
    event_type, tool = ident(record["event_type"]), record.get("tool_name")
    evidence = record.get("evidence") or {}
    tool_input = _json(record.get("tool_input"))
    command = record.get("command")
    if command is None and event_type == "tool.call" and tool == "PowerShell" and isinstance(tool_input, dict):
        # Numbat 0.3.0 leaves Claude Code's PowerShell tool as a generic tool.call.
        command = tool_input.get("command") if isinstance(tool_input.get("command"), str) else None
    outcome, basis = (None, None)
    if event_type in RESULT_TYPES:
        outcome, basis = classify_outcome(agent, tool, _json(record.get("tool_result")), record.get("tags") or [])
    if not isinstance(command, str) or not command.strip():
        command = None  # a malformed call. It stays visible as a call of its tool.
    dialect = "powershell" if tool == "PowerShell" else "bash"
    known = facts(command, dialect) if command else None
    prompt = record.get("content") or record.get("content_preview") if event_type == "prompt.user" else None
    masked = truncated = False
    texts = {}
    for name, value, limit in (
        ("command", command, COMMAND_LIMIT),
        ("excerpt", prompt, EXCERPT_LIMIT),
        ("url", record.get("url"), PATH_LIMIT),
        ("file_path", record.get("file_path"), PATH_LIMIT),
    ):  # fmt: skip
        texts[name], was_masked, was_cut = clean(value, limit)
        if name == "command" and command:
            # Masked word by word, so that hiding a secret cannot also hide what follows it.
            whole = visible(parse(command, dialect).masked)
            texts[name], was_masked, was_cut = whole[:limit], MASK in whole, was_cut or len(whole) > limit
        masked, truncated = masked or was_masked, truncated or was_cut
    session = ident(record.get("session_id"))
    row = {
        "adapter": "numbat",
        "agent": agent,
        "source_type": source_type,
        "session_id": session,
        "parent_session_id": ident(record.get("parent_session_id")),
        "sub_agent_id": ident(record.get("sub_agent_id")),
        "event_id": event_id,
        "event_type": event_type,
        "ts": norm_ts(record.get("timestamp")),
        "project": _short(record.get("project_path"), PATH_LIMIT),
        "actor": _short(record.get("actor")),
        "tool": _short(tool),
        "call_id": ident(record.get("tool_call_id")),
        **texts,
        "mcp_server": _short(record.get("mcp_server")),
        "mcp_tool": _short(record.get("mcp_tool")),
        "constraint_text": read_only_wording(prompt),
        "facts": json.dumps(known) if known else None,
        "command_hash": known["hash"] if known else None,
        "outcome": outcome,
        "outcome_basis": basis,
        "masked": int(masked),
        "truncated": int(truncated),
    }
    # Identity includes the content as Numbat reported it, so an altered copy is kept next to the first
    # version instead of replacing it, whatever the order of import. Fields that change with every run
    # or whenever the transcript grows are left out.
    content = {k: v for k, v in record.items() if k not in ("run_id", "endpoint", "evidence")}
    digest = hashlib.sha256(json.dumps(content, sort_keys=True).encode("utf-8", "replace")).hexdigest()
    path, line = evidence.get("local_path"), evidence.get("line")
    path = os.path.abspath(path) if path else None
    return {
        "key": f"{agent}/{source_type}/{session or '-'}/{event_id}~{digest[:8]}",
        **row,
        "evidence_path": path,
        "evidence_line": line,
        "evidence_pointer": evidence.get("json_pointer"),
        "line_sha256": hashes.get(path, line),
        "content_sha256": digest,
    }


_REMINDER = re.compile(r"<system-reminder>.*?(?:</system-reminder>|\Z)", re.DOTALL)
_READ_ONLY = re.compile(
    r"\b(?:read[- ]only|review only|only review|analy[sz]e only|no (?:code )?changes"
    r"|(?:do not|don't|dont|without) (?:chang|modify|edit|writ|touch)(?:e|es|ing|ting)?)\b"
    r"|בלי לשנות|אל תשנה|קריאה בלבד|רק (?:לקרוא|תקרא|סקירה)",
    re.IGNORECASE,
)


def read_only_wording(prompt: str | None) -> str | None:
    """The words of a request that ask for no changes. The stored excerpt is short, so this looks at
    the whole prompt during import and keeps only the match."""
    match = _READ_ONLY.search(_REMINDER.sub(" ", (prompt or "")[:200_000]))
    return match.group(0).lower() if match else None


def _short(value: str | None, limit: int = 200) -> str | None:
    return clean(value, limit)[0]


def _json(text: str | None):
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):  # nesting deep enough to exhaust the parser
        return None


# --- outcome classification ---------------------------------------------------------------------------
# Claude Code's transcript format is internal and undocumented. These openings are matched only at the
# start of a result that is flagged as an error, so output that merely quotes one does not match.
_REFUSALS = [
    (re.compile(r"The user doesn't want to (?:proceed with|take) this (?:tool use|action)"), "refused by the user"),
    (re.compile(r"PreToolUse:.{0,200}?hook error", re.DOTALL), "refused by a PreToolUse hook"),
    (re.compile(r"Permission (?:for this action was|to use \w.{0,50000}? has been) denied", re.DOTALL), "refused by a permission rule"),
    (re.compile(r"Claude requested permissions? to .{1,400}?, but you haven't granted it", re.DOTALL), "permission was not granted"),
    # Validation errors come before execution. A cancelled call may already have started.
    (re.compile(r"<tool_use_error>(?!Cancelled)"), "rejected by the agent before it ran"),
]  # fmt: skip
SHELL_TOOLS = {"Bash", "PowerShell"}


def classify_outcome(agent: str, tool: str | None, payload, tags: list[str]) -> tuple[str, str]:
    """Return (ok | error | refused | interrupted | background, basis) for one recorded result."""
    failed = "tool_error" in tags
    if agent != "claude-code" or not isinstance(payload, dict):
        return ("error", "result flagged as an error") if failed else ("ok", "result recorded without an error flag")
    block = payload.get("tool_result") if isinstance(payload.get("tool_result"), dict) else {}
    native = payload.get("toolUseResult")
    content = block.get("content")
    if isinstance(content, list):
        content = "\n".join(
            p.get("text", "") for p in content if isinstance(p, dict) and isinstance(p.get("text"), str)
        )
    text = content if isinstance(content, str) else ""
    if not (failed or block.get("is_error") is True):
        if isinstance(native, dict) and native.get("interrupted") is True:
            return "interrupted", "result marked as interrupted"
        if isinstance(native, dict) and native.get("backgroundTaskId"):
            return "background", "started in the background; its final result is not in this record"
        return "ok", "result recorded without an error flag"
    if tool in SHELL_TOOLS and (match := re.match(r"Exit code (-?\d+)", text)):
        return "error", f"exit code {match.group(1)}"
    for pattern, basis in _REFUSALS:
        if pattern.match(text):
            # An MCP server writes its own error text and could imitate a refusal to hide a call that ran.
            if (tool or "").startswith("mcp__") and native != "User rejected tool use":
                return "error", "error text resembles a refusal, but an MCP server controls that text"
            return "refused", basis
    return "error", "result flagged as an error"

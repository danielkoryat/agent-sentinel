"""Numbat adapter: run a pinned release, read its NDJSON stream and store minimal observations.

Tool inputs and results are requested (`--content full`) because Numbat's preview records tag a refused
call and a failed one identically. They are used in memory to classify the outcome and then dropped.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import queue
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import urllib.request
import zipfile
from collections import Counter, OrderedDict
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .config import Settings
from .redact import MASK, clean, visible
from .services import script_contacts, visited
from .shell import NO_FACTS, facts, parse
from .store import Store
from .textutil import fmt_ts, ident, norm_ts, now_ts, parse_ts

VERSION = "0.3.0"
SCHEMA = "0.5.0"
_URL = f"https://github.com/perplexityai/numbat/releases/download/v{VERSION}/numbat_{VERSION}_windows_amd64.zip"
_ZIP_SHA256 = "a0880db223f78b0822dadad395c2e451cc7ed3bd32898ea5aaab243e7a092675"

AGENTS = ("claude", "codex", "copilot", "cowork", "cursor", "gemini", "kimi", "muse", "openclaw", "opencode", "pi", "windsurf")  # fmt: skip
WORKERS = 6  # Numbat processes at a time
READER = 3  # increase when stored rows change, so that unchanged files are read again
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


def scan(store: Store, settings: Settings, kind: str, value: str, full: bool = False) -> dict:
    """Scan one configured source: kind is 'path' (a directory) or 'agent' (Numbat's own discovery).

    Claude Code's own transcripts can take gigabytes, and Numbat reads all of them on one core each time.
    They are therefore split by session, read by several Numbat processes, and skipped while unchanged."""
    binary = find(settings)
    tool_version, schema = version(binary)
    if schema != SCHEMA:
        raise NumbatError(f"Numbat {tool_version} emits schema {schema}; this version of AgentSentinel reads {SCHEMA}")
    source = f"{kind}:{value}"
    sessions = claude_sessions() if (kind, value) == ("agent", "claude") else None
    if sessions is None:
        run = _Run(binary, [[f"--{kind}", value]])
        return ingest(store, settings, run.lines(), source, tool_version)

    oldest = (parse_ts(now_ts()) - _days(settings.retention_days)).timestamp()
    # Another version may read the same file differently, and a longer retention needs older records.
    reader = f"{tool_version}/{READER}/{settings.retention_days}"
    row = store.one("SELECT value FROM meta WHERE key = ?", (f"files:{source}",))
    known = json.loads(row["value"]) if row and not full else {}
    known = known["sessions"] if known.get("reader") == reader else {}
    seen, kept, todo = {}, [], {}
    for name, files in sessions.items():
        state = [[str(f), info.st_size, info.st_mtime_ns] for f, info in files]
        if name in known and known[name]["files"] == state:
            seen[name] = known[name]
            kept += known[name]["problems"]
        elif max(info.st_mtime for _, info in files) >= oldest:
            todo[name] = state
    batches = _batches(todo)
    run = _Run(binary, [[x for name in names for f in todo[name] for x in ("--path", f[0])] for names in batches])
    # What could not be read in an unchanged file is still missing.
    result = ingest(store, settings, run.lines(), source, tool_version, kept)
    for number, names in enumerate(batches):
        if number not in run.failed:
            for name in names:
                files = {f[0] for f in todo[name]}
                problems = [p for p in run.problems if any(f in p["message"].replace("\\\\", "\\") for f in files)]
                seen[name] = {"files": todo[name], "problems": problems[:20]}
    with store.tx() as db:
        value = json.dumps({"reader": reader, "sessions": seen})
        db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (f"files:{source}", value))
    return result


def claude_sessions() -> dict[str, list] | None:
    """The files of Claude Code's sessions, each with those of its subagents: some rules look at a whole
    session. None when the folder is not where it normally is; then Numbat searches by itself."""
    root = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    if not (root / "projects").is_dir():
        return None
    sessions: dict[str, list] = {}
    for file in [root / "history.jsonl", *sorted((root / "projects").rglob("*.jsonl"))]:
        try:
            info = file.stat()
        except OSError:
            continue  # deleted meanwhile, or there is no history
        name = "/".join(file.relative_to(root).with_suffix("").parts[:3])
        sessions.setdefault(name, []).append((file, info))
    return sessions


def _batches(sessions: dict[str, list]) -> list[list[str]]:
    """Group sessions into runs of a moderate size. A Windows command line holds 32,767 characters."""
    batches: list[list[str]] = []
    size = length = 0
    for name in sorted(sessions, key=lambda n: -sum(f[1] for f in sessions[n])):
        files = sessions[name]
        more, longer = sum(f[1] for f in files), sum(len(f[0]) + 12 for f in files)
        if not batches or size + more > 60_000_000 or length + longer > 24_000:
            batches.append([])
            size = length = 0
        batches[-1].append(name)
        size, length = size + more, length + longer
    return batches


class _Run:
    """Several Numbat processes whose records arrive as one stream with one summary."""

    def __init__(self, binary: Path, targets: list[list[str]]) -> None:
        self.binary, self.targets = binary, targets
        self.failed: set[int] = set()
        self.problems: list[dict] = []
        self._status: set[str] = set()
        self._queue: queue.Queue = queue.Queue(maxsize=64)
        self._stop = threading.Event()

    def lines(self) -> Iterable[bytes]:
        workers = min(WORKERS, max(1, (os.cpu_count() or 2) // 2))
        with ThreadPoolExecutor(workers) as pool:
            jobs = [pool.submit(self._read, i, target) for i, target in enumerate(self.targets)]
            try:
                for _ in jobs:
                    while (block := self._queue.get()) is not None:
                        yield from block
                for job in jobs:
                    job.result()
            finally:
                self._stop.set()
                for job in jobs:
                    job.cancel()
                while not all(job.done() for job in jobs):  # a worker may wait for room in the queue
                    try:
                        self._queue.get(timeout=0.1)
                    except queue.Empty:
                        pass
        for problem in self.problems:
            yield json.dumps({"record_type": "diagnostic", "schema_version": SCHEMA, **problem}).encode()
        status = next((s for s in self._status if s != "complete"), "complete")
        if "error" in self._status or self.failed:
            status = "error"
        yield json.dumps({"record_type": "scan_summary", "schema_version": SCHEMA, "status": status}).encode()

    def _read(self, number: int, target: list[str]) -> None:
        summary, block = None, []
        try:
            args = [str(self.binary), "scan", *target, "--emit", "events", "--emit", "findings", "--content", "full"]
            # Diagnostics go to a file: reading two pipes in turn can deadlock.
            with tempfile.TemporaryFile() as errors:
                process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=errors)
                try:
                    with process.stdout:
                        for line in process.stdout:
                            if self._stop.is_set():
                                return
                            if len(line) < 10_000 and b'"scan_summary"' in line:
                                record = json.loads(line)
                                if record.get("record_type") == "scan_summary":
                                    summary = record["status"]
                                    continue
                            block.append(line)
                            if len(block) >= 200:
                                self._queue.put(block)
                                block = []
                    code = process.wait()
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
                errors.seek(0)
                for raw in errors:
                    try:
                        _keep_problem(self.problems, json.loads(raw))
                    except (ValueError, AttributeError):
                        self._problem(raw.decode("utf-8", "replace"))
            if summary is None:
                self._problem("the record stream ended without a scan summary")
            if summary is None or code != 0:
                self.failed.add(number)
            self._status.add(summary or "error")
        except Exception as error:  # noqa: BLE001 - reported as a failed import, never lost in a thread
            self.failed.add(number)
            self._problem(f"{type(error).__name__}: {error}")
        finally:
            self._queue.put(block)
            self._queue.put(None)

    def _problem(self, message: str) -> None:
        self.problems.append({"level": "error", "message": clean(message, 300)[0]})


_PLACE = re.compile(r"""["']?[A-Za-z]:[\\/].*?\.jsonl["']?(?::(\d+))?|\bevent \S+#\d+""")


def _condense(problems: list[dict]) -> list[dict]:
    """One entry per kind of problem, with how often it occurred and where first. Thousands of equal
    warnings would otherwise hide the single one that matters."""
    kinds: dict[tuple, list[str]] = {}
    for p in problems:
        kinds.setdefault((p["level"], _PLACE.sub("…", p["message"]).strip("…: ")), []).append(p["message"])
    out = [
        {"level": level, "message": found[0] if len(found) == 1 else f"{kind} ({len(found)} times, first: {found[0]})"}
        for (level, kind), found in kinds.items()
    ]
    return sorted(out, key=lambda p: p["level"] != "error")


# --- ingestion --------------------------------------------------------------------------------------
def ingest(
    store: Store,
    settings: Settings,
    lines: Iterable[bytes | str],
    source: str,
    tool_version: str | None = None,
    problems: Iterable[dict] = (),
) -> dict:
    """Store one record stream. A stream that breaks half way keeps what arrived and says so."""
    started = now_ts()
    cutoff = fmt_ts(parse_ts(started) - _days(settings.retention_days))
    hashes = LineHashes()
    try:
        return _ingest(store, lines, source, tool_version, list(problems), started, cutoff, hashes)
    except Exception as error:
        store.failed_import("numbat", source, error, started)
        raise


def _ingest(store, lines, source, tool_version, problems, started, cutoff, hashes) -> dict:
    counts: Counter[str] = Counter()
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
                    if (ts := norm_ts(record.get("timestamp"))) and ts < cutoff:
                        counts["expired"] += 1
                        continue
                    row = event_row(record, hashes)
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
        if status is None:
            status = "error"
            problems.append({"level": "error", "message": "the record stream ended without a scan summary"})
        elif problems and status == "complete":
            # Numbat reports "complete" even when it skipped malformed lines.
            status = "partial"
        db.execute(
            "UPDATE imports SET finished_at=?, status=?, new=?, duplicate=?, changed=?, expired=?, diagnostics=? WHERE id=?",
            (now_ts(), status, counts["new"], counts["duplicate"], counts["changed"], counts["expired"],
             json.dumps(_condense(problems)[:200]), import_id),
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
        self._files: OrderedDict[str, list[str]] = OrderedDict()

    def get(self, path: str | None, line: int | None) -> str | None:
        if not path or not line:
            return None
        if path not in self._files:
            hashes = []
            try:
                if path.endswith(".jsonl"):
                    with open(path, "rb") as file:
                        hashes = [hashlib.sha256(x.rstrip(b"\r\n")).hexdigest() for x in file]
            except OSError:
                pass
            self._files[path] = hashes
            if len(self._files) > 2 * WORKERS:  # records of several files arrive in turns
                self._files.popitem(last=False)
        self._files.move_to_end(path)
        hashes = self._files[path]
        return hashes[line - 1] if 0 < line <= len(hashes) else None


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
    if agent == "codex" and command and (launch := _LAUNCH.match(command)):
        # Codex records a list of words, such as ["bash", "-lc", "git push --force"], and Numbat joins them with
        # spaces. Read as one line, only `git` would be the script. Everything after the option is.
        dialect, command = "powershell" if launch["power"] else "bash", command[launch.end() :]
    known = facts(command, dialect) if command else None
    if known and (script := script_contacts(parse(command, dialect).masked, [c["text"] for c in known["commands"]])):
        known["script"] = script
    elif known is None and record.get("mcp_server") and (hosts := visited(tool_input)):
        known = {**NO_FACTS, "visited": hosts}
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
        "command_hash": known.get("hash") if known else None,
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


_LAUNCH = re.compile(
    r"(?:\S*[\\/])?(?:(?P<power>(?:powershell|pwsh)(?:\.exe)?(?:\s+-(?!c)\w+(?:\s+(?:Bypass|RemoteSigned))?)*\s+-c(?:ommand)?)"
    r"|(?:bash|sh|zsh)(?:\.exe)?\s+-l?c)\s+(?=\S)",
    re.IGNORECASE,
)
# Claude Code stores its own messages as prompts of the user. They are no requests.
_REMINDER = re.compile(
    r"<(system-reminder|task-notification|local-command-stdout|artifact-content-authored-by-others|agent-message[^>]{0,200})>.*?(?:</(?:system-reminder|task-notification|local-command-stdout"
    r"|artifact-content-authored-by-others|agent-message)>|\Z)"
    r"|^\s*(?:This session is being continued from a previous conversation|Base directory for this skill:).*",
    re.DOTALL,
)
_READ_ONLY = re.compile(
    # "the read-only profile" describes a thing; "read-only." and "this is a read-only review" are requests.
    r"(?<![\w-])read[- ]only(?=\s*(?:[.,;:!)\n]|\Z|(?:please|review|task|mode|investigation|analysis|research|audit"
    r"|everywhere)\b))"
    r"|\b(?:review only|only review|analy[sz]e only|no (?:code )?changes"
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

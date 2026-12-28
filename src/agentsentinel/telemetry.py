"""File importers for evidence that does not come from the agent.

Both read a file the user exported. Neither collects anything, changes Windows settings or needs
elevated rights.

Sysmon: XML as written by `wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml` or Event Viewer.
Network: NDJSON in the small format described in docs/data-model.md.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections import Counter
from pathlib import Path

from defusedxml import ElementTree

from .config import Settings
from .numbat import _days
from .redact import clean, visible
from .shell import command_hash, decode_agent_launch, parse
from .store import Store
from .textutil import fmt_ts, ident, norm_host, norm_ip, norm_ts, now_ts, parse_ts

MAX_FILE = 512 * 1024 * 1024
_EVENT_START = re.compile(rb"<Event[\s>]")
_EVENT_END = b"</Event>"
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _run(store: Store, settings: Settings, adapter: str, path: Path, rows) -> dict:
    if path.stat().st_size > MAX_FILE:
        raise ValueError(f"{path} is larger than {MAX_FILE // 2**20} MB; export a shorter time range")
    started = now_ts()
    try:
        return _import(store, settings, adapter, path, rows, started)
    except Exception as error:
        store.failed_import(adapter, str(path.resolve()), error, started)
        raise


def _import(store: Store, settings: Settings, adapter: str, path: Path, rows, started: str) -> dict:
    counts: Counter[str] = Counter()
    problems: list[dict] = []
    cutoff = fmt_ts(parse_ts(now_ts()) - _days(settings.retention_days))
    with store.tx() as db:
        import_id = db.execute(
            "INSERT INTO imports(adapter, source, started_at, status) VALUES (?,?,?,'running')",
            (adapter, str(path.resolve()), started),
        ).lastrowid
        for table, key, row in rows(path, problems):
            if row["ts"] < cutoff:
                counts["expired"] += 1
            else:
                try:
                    counts[store.upsert(table, key, row, import_id)] += 1
                except (OverflowError, UnicodeError, sqlite3.Error) as error:
                    problems.append({"level": "warn", "message": f"record not stored: {type(error).__name__}"})
        read = counts["new"] + counts["duplicate"] + counts["changed"] + counts["expired"]
        if not read:
            problems.append({"level": "error", "message": "no supported records were found in the file"})
        status = "error" if not read else "partial" if any(p["level"] != "info" for p in problems) else "complete"
        db.execute(
            "UPDATE imports SET finished_at=?, status=?, new=?, duplicate=?, changed=?, expired=?, diagnostics=? WHERE id=?",
            (now_ts(), status, counts["new"], counts["duplicate"], counts["changed"], counts["expired"],
             json.dumps(problems[:200]), import_id),
        )  # fmt: skip
    return store.one("SELECT * FROM imports WHERE id = ?", (import_id,))


def import_sysmon(store: Store, settings: Settings, path: Path) -> dict:
    return _run(store, settings, "sysmon", path, _sysmon_rows)


def import_network(store: Store, settings: Settings, path: Path) -> dict:
    return _run(store, settings, "network", path, _network_rows)


def _int(value) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if 0 <= number < 2**63 else None


def _guid(value: str | None) -> str | None:
    value = value.strip("{}").lower() if isinstance(value, str) else ""
    return value if re.fullmatch(r"[0-9a-f-]{36}", value) and value.strip("0-") else None


def _image(value: str | None) -> str | None:
    return clean(value, 400)[0] if value and value != "<unknown process>" else None


_AGENT_IMAGE = re.compile(r"[\\/](claude|codex)(\.exe)?$", re.IGNORECASE)
_RUNTIME = re.compile(r"[\\/](node|bun)(\.exe)?$", re.IGNORECASE)
_AGENT_SCRIPT = re.compile(
    r"claude-code|@anthropic-ai|@openai[\\/]codex|[\\/](?:claude|codex)(?:\.js)?[\"'\s]", re.IGNORECASE
)


def _is_agent(image: str | None, command_line: str | None) -> int | None:
    """1 or 0, and None when it cannot be decided: an npm installation of an agent runs as node, and only
    its command line tells it from any other program."""
    if _AGENT_IMAGE.search(image or ""):
        return 1
    if not image or image == "<unknown process>":
        return None
    if not _RUNTIME.search(image):
        return 0
    return int(bool(_AGENT_SCRIPT.search(command_line + " "))) if command_line else None


def _events(data: bytes, problems: list[dict]):
    """Yield (offset, bytes) of every complete <Event>. An unfinished one is reported, not merged."""
    end = -1
    start = _EVENT_START.search(data)
    while start:
        following = _EVENT_START.search(data, start.end())
        if end < start.end():
            end = data.find(_EVENT_END, start.end())
        if end < 0:
            problems.append({"level": "warn", "message": f"the file ends inside the event at byte {start.start()}"})
            return
        if following and following.start() < end:
            problems.append({"level": "warn", "message": f"incomplete event at byte {start.start()}"})
        else:
            yield start.start(), data[start.start() : end + len(_EVENT_END)]
        start = following


def _sysmon_rows(path: Path, problems: list[dict]):
    data = path.read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        data = data.decode("utf-16", "replace").encode("utf-8", "replace")
    skipped: Counter[str] = Counter()
    line, counted_to = 1, 0
    for start, chunk in _events(data, problems):
        line += data.count(b"\n", counted_to, start)
        counted_to = start
        try:
            root = ElementTree.fromstring(chunk)
        except Exception as error:  # noqa: BLE001 - defusedxml and expat raise unrelated types
            problems.append({"level": "warn", "message": clean(f"unreadable event at byte {start}: {error}", 300)[0]})
            continue
        system = root.find(f"{_NS}System")
        event_id = _int(system.findtext(f"{_NS}EventID")) if system is not None else None
        fields = {d.get("Name"): d.text for d in root.iterfind(f"{_NS}EventData/{_NS}Data")}
        ts, guid = norm_ts(fields.get("UtcTime")), _guid(fields.get("ProcessGuid"))
        if event_id not in (1, 3, 22):
            skipped[str(event_id)] += 1
            continue
        if not ts or (event_id == 1 and not guid):
            problems.append(
                {"level": "warn", "message": f"Sysmon event {event_id} without a usable time or ProcessGuid"}
            )
            continue
        where = {"evidence_path": str(path.resolve()), "evidence_line": line}
        if event_id == 1:
            kind, command = decode_agent_launch(fields.get("CommandLine"))
            parsed = parse(command, "bash") if command else None
            row = {
                "guid": guid,
                "parent_guid": _guid(fields.get("ParentProcessGuid")),
                "pid": _int(fields.get("ProcessId")),
                "image": _image(fields.get("Image")),
                # Kept because the agent often started before Sysmon did, so its own start is missing.
                "parent_image": _image(fields.get("ParentImage")),
                "ts": ts,
                "is_agent": _is_agent(fields.get("Image"), fields.get("CommandLine")),
                "parent_is_agent": _is_agent(fields.get("ParentImage"), fields.get("ParentCommandLine")),
                "launch_kind": kind,
                # Only a command recovered from an agent launch is kept; other command lines are dropped.
                "agent_command": visible(parsed.masked)[:2000] if parsed else None,
                "command_hash": command_hash(command, parsed) if parsed else None,
            }
            # Two files can describe one process differently. Both versions are kept, so the order of
            # import does not decide which one counts.
            row["key"] = f"{guid}~{hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()[:8]}"
            yield "processes", "key", {**row, **where}
            continue
        if event_id == 3 and (fields.get("Initiated") or "true").lower() != "true":
            skipped["3 (inbound)"] += 1
            continue
        host = norm_host(fields.get("DestinationHostname") if event_id == 3 else fields.get("QueryName"))
        if event_id == 22 and not host:
            problems.append({"level": "warn", "message": f"DNS query without a usable name at byte {start}"})
            continue
        ip = norm_ip(fields.get("DestinationIp")) if event_id == 3 else None
        found = {norm_ip(part) for part in (fields.get("QueryResults") or "").split(";")} - {None}
        port = _int(fields.get("DestinationPort")) if event_id == 3 else None
        record = _int(system.findtext(f"{_NS}EventRecordID"))
        yield (
            "network",
            "key",
            {
                "key": _digest(
                    "sysmon",
                    event_id,
                    record,
                    ts,
                    guid,
                    host,
                    ip,
                    port,
                    fields.get("SourcePort"),
                    fields.get("Protocol"),
                ),
                "source": "sysmon-dns" if event_id == 22 else "sysmon",
                "ts": ts,
                "host": host,
                # Sysmon finds the name of a connection by reverse lookup. It is often not the name the
                # program asked for, so it is never compared with the hosts in a command.
                "host_basis": "query" if event_id == 22 else "reverse_dns" if host else None,
                "answers": json.dumps(sorted(found)) if event_id == 22 and found else None,
                "ip": ip,
                "port": port,
                "protocol": fields.get("Protocol") if event_id == 3 else "dns",
                "process_guid": guid,
                "pid": _int(fields.get("ProcessId")),
                "image": _image(fields.get("Image")),
                "session_id": None,
                **where,
            },
        )
    if damaged := skipped.pop("None", 0):
        problems.append({"level": "warn", "message": f"{damaged} event(s) without a readable EventID"})
    if skipped:
        kinds = ", ".join(f"{n} of type {k}" for k, n in sorted(skipped.items()))
        problems.append({"level": "info", "message": f"not used: {kinds}"})


def _network_rows(path: Path, problems: list[dict]):
    with open(path, encoding="utf-8-sig", errors="replace") as file:
        for number, line in enumerate(file, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                ts = norm_ts(record["timestamp"])
                host, ip = norm_host(record.get("host")), norm_ip(record.get("ip"))
                if not ts or not (host or ip):
                    raise ValueError("a timestamp and a host or ip are required")
                source = ident(record.get("source") or "unnamed", 60)
                protocol = record.get("protocol")
                protocol = ident(protocol, 20).lower() if isinstance(protocol, str) else None
                session = record.get("session_id")
                if session is not None and not isinstance(session, str):
                    raise ValueError("session_id must be a string")
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
                problems.append(
                    {"level": "warn", "message": clean(f"line {number}: {type(error).__name__}: {error}", 300)[0]}
                )
                continue
            port, guid = _int(record.get("port")), _guid(record.get("process_guid"))
            image = _image(record.get("image")) if isinstance(record.get("image"), str) else None
            yield (
                "network",
                "key",
                {
                    "key": _digest(
                        "network",
                        source,
                        record.get("id"),
                        ts,
                        guid,
                        host,
                        ip,
                        port,
                        session,
                        protocol,
                        _int(record.get("pid")),
                        image,
                    ),
                    "source": source,
                    "ts": ts,
                    "host": host,
                    "host_basis": "reported" if host else None,
                    "answers": None,
                    "ip": ip,
                    "port": port,
                    "protocol": protocol,
                    "process_guid": guid,
                    "pid": _int(record.get("pid")),
                    "image": image,
                    "session_id": ident(session),
                    "evidence_path": str(path.resolve()),
                    "evidence_line": number,
                },
            )


def _digest(*parts) -> str:
    return "net-" + hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:24]

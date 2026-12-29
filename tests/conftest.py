import itertools
import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agentsentinel import analyze, demo, numbat, policy, transcripts
from agentsentinel.config import Settings
from agentsentinel.engine import Engine
from agentsentinel.store import Store

FIXTURE = Path(__file__).parent / "fixtures" / "numbat-demo.ndjson"
NOW = datetime(2026, 12, 1, 18, 0, tzinfo=UTC)  # the time scripts/record_fixture.py used
NOW_TS = "2026-12-01T18:00:00.000Z"
REAL_ENV = dict(os.environ)  # browsers need the real profile folders; `isolated` hides them
FOREVER = 36500  # days; fixtures have fixed dates


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    """No test may touch the user's own data directory or transcripts."""
    monkeypatch.setenv("AGENTSENTINEL_HOME", str(tmp_path / "default-home"))
    for name in ("USERPROFILE", "HOME", "LOCALAPPDATA", "CLAUDE_CONFIG_DIR", "CODEX_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "user"))


@pytest.fixture
def settings(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    return Settings(home, retention_days=FOREVER)


@pytest.fixture
def store():
    s = Store(":memory:")
    yield s
    s.close()


@pytest.fixture
def engine(tmp_path):
    """An engine that holds the recorded demo."""
    home = tmp_path / "home"
    home.mkdir()
    files = tmp_path / "files"
    files.mkdir()
    paths = demo.write(files, NOW)
    user = json.dumps(str(paths["user"]))
    (home / "config.toml").write_text(f"retention_days = {FOREVER}\nsimulated = true\nuser_home = {user}\n", "utf-8")
    paths["guard"].rename(home / "guard")
    e = Engine(home)
    e.settings.policy_path.write_text(demo.POLICY, "utf-8")
    numbat.ingest(e.store, e.settings, FIXTURE.read_bytes().splitlines(), "path:fixture")
    transcripts.read(e.store, e.settings, "path", str(paths["transcripts"]))
    e.import_file("sysmon", paths["sysmon"])
    e.import_file("network", paths["network"])
    e.import_file("permissions", paths["settings"])
    e.demo_paths = paths
    yield e
    e.close()


_ids = itertools.count(1)


def record(event_type="command.exec", ts="2026-12-01T10:00:00Z", **fields) -> dict:
    """One Numbat event with the fields the tests care about."""
    return {
        "record_type": "event", "schema_version": numbat.SCHEMA, "event_id": f"ev-{next(_ids)}", "event_type": event_type,
        "timestamp": ts, "source_agent": "claude-code", "source_type": "artifact", "session_id": "s1", "project_path": "C:/work/app",
        "evidence": {"local_path": "C:/fixture/x.jsonl", "line": 1}, **fields,
    }  # fmt: skip


def call(command="git status", call_id="c1", tool="Bash", **fields) -> dict:
    return record(command=command, tool_call_id=call_id, tool_name=tool, **fields)


def result(
    call_id="c1", content="ok", error=False, native=None, tool="Bash", ts="2026-12-01T10:00:05Z", **fields
) -> dict:
    payload = {"toolUseResult": native, "tool_result": {"content": content, "is_error": error}}
    kind = "command.result" if tool == "Bash" else "tool.result"
    return record(kind, ts, tool_call_id=call_id, tool_name=tool, tool_result=json.dumps(payload),
                  tags=["tool_error"] if error else [], **fields)  # fmt: skip


SUMMARY = {"record_type": "scan_summary", "schema_version": numbat.SCHEMA, "status": "complete"}


def ingest(store, settings, *records, summary=True):
    lines = [json.dumps(r) if isinstance(r, dict) else r for r in records]
    return numbat.ingest(store, settings, lines + ([json.dumps(SUMMARY)] if summary else []), "path:test")


def analyzed(store, settings, text='version = 1\nname = "t"\nextends = ["personal"]\n'):
    return analyze.compute(store, settings, policy.load_text(text, settings.home))


def real_numbat() -> str | None:
    local = Path(__file__).parent.parent / ".tools" / f"numbat-{numbat.VERSION}" / "numbat.exe"
    found = os.environ.get("AGENTSENTINEL_NUMBAT") or (str(local) if local.is_file() else None)
    return found

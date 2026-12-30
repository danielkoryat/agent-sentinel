"""SQLite storage.

`events`, `findings`, `network`, `processes` and `permissions` hold imported observations. `actions`,
`contacts`, `links` and `cases` are derived and rebuilt on every analysis, so a late or repeated import gives the
same result as an import in order. `feedback` and `decisions` belong to the user and are never rebuilt.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from contextlib import contextmanager
from pathlib import Path

from .textutil import now_ts

SCHEMA_VERSION = 2
_SCHEMA = """
CREATE TABLE sources(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, added_at TEXT NOT NULL,
  UNIQUE(kind, value));
CREATE TABLE imports(id INTEGER PRIMARY KEY, adapter TEXT NOT NULL, source TEXT NOT NULL, started_at TEXT NOT NULL,
  finished_at TEXT, status TEXT NOT NULL, tool_version TEXT, schema_version TEXT, new INTEGER DEFAULT 0,
  duplicate INTEGER DEFAULT 0, changed INTEGER DEFAULT 0, expired INTEGER DEFAULT 0, diagnostics TEXT DEFAULT '[]');
CREATE TABLE events(key TEXT PRIMARY KEY, adapter TEXT NOT NULL, agent TEXT NOT NULL, source_type TEXT NOT NULL,
  session_id TEXT, parent_session_id TEXT, sub_agent_id TEXT, event_id TEXT NOT NULL, event_type TEXT NOT NULL,
  ts TEXT, project TEXT, actor TEXT, tool TEXT, call_id TEXT, command TEXT, file_path TEXT, url TEXT,
  mcp_server TEXT, mcp_tool TEXT, excerpt TEXT, constraint_text TEXT, facts TEXT, command_hash TEXT, outcome TEXT, outcome_basis TEXT, masked INTEGER, truncated INTEGER,
  evidence_path TEXT, evidence_line INTEGER, evidence_pointer TEXT, line_sha256 TEXT,
  content_sha256 TEXT NOT NULL, first_import INTEGER NOT NULL, last_import INTEGER NOT NULL);
CREATE INDEX events_session ON events(session_id, ts);
CREATE INDEX events_ts ON events(ts);
CREATE TABLE findings(key TEXT PRIMARY KEY, rule_id TEXT NOT NULL, title TEXT, severity TEXT, ts TEXT,
  cited TEXT NOT NULL, first_import INTEGER NOT NULL, last_import INTEGER NOT NULL);
CREATE TABLE network(key TEXT PRIMARY KEY, source TEXT NOT NULL, ts TEXT NOT NULL, host TEXT, host_basis TEXT, ip TEXT,
  port INTEGER, answers TEXT,
  protocol TEXT, process_guid TEXT, pid INTEGER, image TEXT, session_id TEXT, evidence_path TEXT, evidence_line INTEGER,
  first_import INTEGER NOT NULL, last_import INTEGER NOT NULL);
CREATE INDEX network_ts ON network(ts);
CREATE TABLE processes(key TEXT PRIMARY KEY, guid TEXT NOT NULL, parent_guid TEXT, pid INTEGER, image TEXT, parent_image TEXT,
  ts TEXT, is_agent INTEGER, parent_is_agent INTEGER, launch_kind TEXT, agent_command TEXT, command_hash TEXT,
  evidence_path TEXT, evidence_line INTEGER, first_import INTEGER NOT NULL, last_import INTEGER NOT NULL);
CREATE TABLE permissions(source TEXT NOT NULL, effect TEXT NOT NULL, rule TEXT NOT NULL, imported_at TEXT NOT NULL,
  PRIMARY KEY(source, effect, rule));
CREATE TABLE actions(id TEXT PRIMARY KEY, ts TEXT, session_id TEXT, project TEXT, kind TEXT, status TEXT, verdict TEXT,
  doc TEXT NOT NULL);
CREATE INDEX actions_ts ON actions(ts);
CREATE TABLE links(network_key TEXT PRIMARY KEY, level TEXT NOT NULL, doc TEXT NOT NULL);
CREATE TABLE cases(id TEXT PRIMARY KEY, kind TEXT NOT NULL, rank REAL NOT NULL, first_ts TEXT, last_ts TEXT,
  doc TEXT NOT NULL, members TEXT NOT NULL);
CREATE TABLE feedback(case_id TEXT PRIMARY KEY, disposition TEXT NOT NULL, note TEXT, updated_at TEXT NOT NULL,
  seen TEXT NOT NULL);
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

# `contacts` is derived from the actions. `approvals` and `sightings` come from the second reader of transcripts and
# are replaced file by file. `decisions` and `marks` belong to the user, like `feedback`.
_ADDED = """
CREATE TABLE IF NOT EXISTS contacts(action_id TEXT NOT NULL, party TEXT NOT NULL, host TEXT, flow TEXT NOT NULL, via TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS contacts_party ON contacts(party, action_id);
CREATE TABLE IF NOT EXISTS decisions(party TEXT PRIMARY KEY, decision TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS files_read(path TEXT PRIMARY KEY, source TEXT NOT NULL, size INTEGER, mtime INTEGER, reader INTEGER);
CREATE TABLE IF NOT EXISTS approvals(call_id TEXT PRIMARY KEY, path TEXT NOT NULL, decision TEXT, approver TEXT NOT NULL, detail TEXT);
CREATE INDEX IF NOT EXISTS approvals_path ON approvals(path);
CREATE TABLE IF NOT EXISTS sightings(fingerprint TEXT NOT NULL, kind TEXT NOT NULL, hint TEXT, path TEXT NOT NULL, session_id TEXT,
  place TEXT NOT NULL, call_id TEXT, line INTEGER, count INTEGER NOT NULL, modified TEXT NOT NULL, ts TEXT, project TEXT, origin TEXT);
CREATE INDEX IF NOT EXISTS sightings_path ON sightings(path);
CREATE TABLE IF NOT EXISTS inventory(key TEXT PRIMARY KEY, hash TEXT NOT NULL, doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS skill_checks(hash TEXT PRIMARY KEY, doc TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accepted(key TEXT PRIMARY KEY, hash TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS marks(key TEXT PRIMARY KEY, state TEXT NOT NULL, note TEXT, seen TEXT, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS steps(key TEXT PRIMARY KEY, title TEXT NOT NULL, area TEXT NOT NULL, severity TEXT NOT NULL, first_seen TEXT NOT NULL,
  closed_at TEXT);
"""

OBSERVATION_TABLES = ("events", "findings", "network", "processes")


class Store:
    def __init__(self, path: Path | str):
        # The web server calls in from worker threads; every use is serialized by its caller.
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=15)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA secure_delete = ON")
        self._migrate()

    def _migrate(self) -> None:
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(f"database schema {version} is newer than this version of AgentSentinel supports")
        if 0 < version < SCHEMA_VERSION:
            raise RuntimeError(
                "this database comes from an earlier development version. Delete sentinel.db in the data directory "
                "and scan again; your policy is in a separate file"
            )
        if version == 0:
            self.db.executescript(f"BEGIN; {_SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;")
        # Added after version 2; an existing database gets them without a new scan.
        self.db.executescript(_ADDED)
        # Every imported event looks for other versions of itself.
        self.db.execute("CREATE INDEX IF NOT EXISTS events_id ON events(event_id)")

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def tx(self):
        try:
            yield self.db
        except BaseException:
            self.db.rollback()
            raise
        self.db.commit()

    def rows(self, sql: str, args: Iterable = ()) -> list[dict]:
        return [dict(r) for r in self.db.execute(sql, tuple(args))]

    def one(self, sql: str, args: Iterable = ()) -> dict | None:
        row = self.db.execute(sql, tuple(args)).fetchone()
        return dict(row) if row else None

    def docs(self, sql: str, args: Iterable = ()) -> list[dict]:
        return [json.loads(r["doc"]) for r in self.db.execute(sql, tuple(args))]

    def upsert(self, table: str, key: str, row: dict, import_id: int, compare: str | None = None) -> str:
        """Insert or refresh one observation; return 'new', 'duplicate' or 'changed'."""
        old = self.one(f"SELECT * FROM {table} WHERE {key} = ?", (row[key],))
        if old is None:
            row = {**row, "first_import": import_id, "last_import": import_id}
            marks = ", ".join("?" for _ in row)
            self.db.execute(f"INSERT INTO {table}({', '.join(row)}) VALUES ({marks})", tuple(row.values()))
            return "new"
        fields = [compare] if compare else list(row)
        changed = any(old[f] != row[f] for f in fields)
        row = {**row, "last_import": import_id}
        sets = ", ".join(f"{f} = ?" for f in row)
        self.db.execute(f"UPDATE {table} SET {sets} WHERE {key} = ?", (*row.values(), row[key]))
        return "changed" if changed else "duplicate"

    def failed_import(self, adapter: str, source: str, error: BaseException, started: str) -> None:
        """An import that broke must stay visible in the coverage."""
        note = json.dumps([{"level": "error", "message": f"{type(error).__name__}: {error}"[:300]}])
        with self.tx() as db:
            db.execute(
                "INSERT INTO imports(adapter, source, started_at, finished_at, status, diagnostics) VALUES (?,?,?,?,'error',?)",
                (adapter, source, started, now_ts(), note),
            )

    def purge(self, before: str | None) -> dict[str, int]:
        """Delete observations older than `before`, or everything when None."""
        counts = {}
        with self.tx() as db:
            for table in OBSERVATION_TABLES:
                if before is None:
                    counts[table] = db.execute(f"DELETE FROM {table}").rowcount
                else:
                    # A record without a time ages from the import that first stored it.
                    age = f"COALESCE(ts, (SELECT started_at FROM imports WHERE id = {table}.first_import))"
                    counts[table] = db.execute(f"DELETE FROM {table} WHERE {age} < ?", (before,)).rowcount
            if before is None:
                for table in (
                    "actions",
                    "links",
                    "cases",
                    "feedback",
                    "contacts",
                    "decisions",
                    "marks",
                    "inventory",
                    "accepted",
                    "skill_checks",
                    "steps",
                    "approvals",
                    "sightings",
                    "files_read",
                    "imports",
                    "sources",
                    "permissions",
                    "meta",
                ):
                    db.execute(f"DELETE FROM {table}")
            else:
                db.execute("DELETE FROM sightings WHERE modified < ?", (before,))
                latest = "SELECT MAX(id) FROM imports GROUP BY adapter, source"
                db.execute(f"DELETE FROM imports WHERE started_at < ? AND id NOT IN ({latest})", (before,))
        if before is None or sum(counts.values()):
            self.db.execute("VACUUM")
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return counts

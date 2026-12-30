"""One entry point for the command line, the web API and the MCP server."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
from functools import wraps
from pathlib import Path

from . import (
    analyze,
    config,
    connect,
    export,
    exposure,
    inventory,
    live,
    numbat,
    permissions,
    policy,
    skillcheck,
    steps,
    telemetry,
    transcripts,
    witness,
)
from .numbat import _days
from .redact import clean
from .store import Store
from .textutil import fmt_ts, now_ts, parse_ts


class Conflict(RuntimeError):
    pass


def locked(method):
    @wraps(method)
    def run(self, *args, **kwargs):
        with self.lock:
            return method(self, *args, **kwargs)

    return run


class Engine:
    def __init__(self, home: str | Path | None = None):
        self.settings = config.load(home)
        self.lock = threading.RLock()
        self.store = Store(self.settings.db_path)
        self.skills = skillcheck.Runner(self.store, self.lock, self._skills_done)

    def close(self) -> None:
        self.skills.stop()
        self.store.close()

    # --- collecting ---------------------------------------------------------------------------------
    @locked
    def scan(self, kind: str, value: str, full: bool = False) -> dict:
        if kind == "path":
            value = str(Path(value).expanduser().resolve())
            if not Path(value).exists():
                raise FileNotFoundError(value)
        result = self._read(kind, value, full)
        with self.store.tx() as db:
            db.execute("INSERT OR IGNORE INTO sources(kind, value, added_at) VALUES (?,?,?)", (kind, value, now_ts()))
        self.refresh()
        return result

    def _read(self, kind: str, value: str, full: bool) -> dict:
        """One source: the transcripts of an agent or of a folder, or the settings of all agents."""
        if kind == "setup":
            found = inventory.scan(self.store, self.settings)
            return {
                "adapter": "setup",
                "status": "complete",
                "new": found["items"],
                "duplicate": 0,
                "changed": 0,
                "expired": 0,
                "diagnostics": [],
            }
        result = _import_doc(numbat.scan(self.store, self.settings, kind, value, full))
        second = transcripts.read(self.store, self.settings, kind, value, full)
        # A file that only one of the two readers could read is a gap as well.
        result["diagnostics"] += [
            {"level": "error", "message": f"approvals and secrets not read: {f['path']}: {f['error']}"}
            for f in second["failed"][:20]
        ]
        return result

    @locked
    def rescan(self, full: bool = False) -> list[dict]:
        """Scan again only what the user configured earlier from the command line."""
        results = [
            self._read(s["kind"], s["value"], full)
            # The settings last: they are looked for in the projects that the transcripts name.
            for s in self.store.rows("SELECT kind, value FROM sources ORDER BY kind = 'setup', id")
        ]
        self.refresh()
        return results

    @locked
    def import_file(self, kind: str, path: str | Path) -> dict:
        path = Path(path).expanduser()
        if kind == "permissions":
            result = permissions.import_settings(self.store, path)
            self.refresh()
            return result
        run = {"sysmon": telemetry.import_sysmon, "network": telemetry.import_network}[kind]
        result = run(self.store, self.settings, path)
        self.refresh()
        return _import_doc(result)

    @locked
    def refresh(self) -> dict:
        oldest = fmt_ts(parse_ts(now_ts()) - _days(self.settings.retention_days))
        self.store.purge(oldest)
        witness.trim(self.settings, oldest)
        loaded = policy.load(self.settings.policy_path)
        live.write_filter(self.settings.home, loaded)
        result = analyze.run(self.store, self.settings, loaded)
        self._sync_steps()
        export.write(self)
        return result

    def _sync_steps(self) -> None:
        found = steps.current(
            self.store, self.settings, analyze.list_cases(self.store), analyze.third_parties(self.store, self.settings)
        )
        steps.sync(self.store, found)

    @locked
    def purge(self, before: str | None) -> dict:
        counts = self.store.purge(before)
        if before is None:
            witness.trim(self.settings, None)
            shutil.rmtree(self.settings.export_dir, ignore_errors=True)
            if self.settings.export_dir.exists():
                raise RuntimeError(
                    f"The database is empty, but another program holds files in {self.settings.export_dir}. Close it and repeat."
                )
        else:
            self.refresh()
        return counts

    # --- reading --------------------------------------------------------------------------------------
    @locked
    def briefing(self, days: float = 1) -> dict:
        return {**analyze.briefing(self.store, self.settings, days), "steps": steps.listing(self.store)["open"]}

    @locked
    def overview(self, days: float = 30) -> dict:
        """Counts for the charts of the first screen."""
        return analyze.overview(self.store, self.settings, days)

    @locked
    def cases(self, state: str | None = None) -> list[dict]:
        return analyze.list_cases(self.store, state)

    @locked
    def case(self, case_id: str) -> dict:
        return analyze.case_detail(self.store, case_id, policy.load(self.settings.policy_path))

    @locked
    def mark(self, case_id: str, disposition: str, note: str | None = None) -> dict:
        result = analyze.set_feedback(self.store, case_id, disposition, clean(note, 1000)[0])
        self._sync_steps()
        export.write_review(self, case_id)
        return result

    @locked
    def actions(
        self,
        *,
        q=None,
        session=None,
        project=None,
        kind=None,
        status=None,
        verdict=None,
        party=None,
        approver=None,
        limit=100,
        offset=0,
    ) -> dict:
        where, args = ["1=1"], []
        for column, value in (
            ("session_id", session),
            ("project", project),
            ("kind", kind),
            ("status", status),
            ("verdict", verdict),
        ):
            if value:
                where.append(f"{column} = ?")
                args.append(value)
        if verdict == "flagged":  # any rule matched
            where[-1] = "verdict IN ('deny', 'ask', 'conflict')"
            args.pop()
        if approver:
            where.append("json_extract(doc, '$.approval.by') = ? AND status IN ('completed', 'failed', 'started')")
            args.append(approver)
        if party:
            where.append("id IN (SELECT action_id FROM contacts WHERE party = ?)")
            args.append(party)
        if q:
            needle = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            fields = ("command", "file_path", "url", "tool", "mcp", "project")
            where.append("(" + " OR ".join(f"json_extract(doc, '$.{f}') LIKE ? ESCAPE '\\'" for f in fields) + ")")
            args += [f"%{needle}%"] * len(fields)
        clause = " AND ".join(where)
        total = self.store.one(f"SELECT COUNT(*) AS n FROM actions WHERE {clause}", args)["n"]
        items = self.store.docs(
            f"SELECT doc FROM actions WHERE {clause} ORDER BY ts DESC, id LIMIT ? OFFSET ?", [*args, limit, offset]
        )
        return {"total": total, "items": analyze.in_words(self.store, items, policy.load(self.settings.policy_path))}

    @locked
    def sessions(self) -> list[dict]:
        counts = {
            r["session_id"]: r
            for r in self.store.rows(
                "SELECT session_id, COUNT(*) AS actions, SUM(verdict = 'deny') AS denied FROM actions GROUP BY session_id"
            )
        }
        empty = {"actions": 0, "denied": 0}
        out = []
        for s in analyze.sessions(self.store):
            c = counts.get(s["id"], empty)
            out.append({**s, "actions": c["actions"], "denied": c["denied"]})
        return sorted(out, key=lambda s: s["end"] or "", reverse=True)

    @locked
    def timeline(self, session_id: str) -> list[dict]:
        """Prompts, actions and attributed connections of one session, in order."""
        prompts = self.store.rows(
            "SELECT key, ts, excerpt, truncated, 'prompt' AS type FROM events WHERE session_id = ? AND event_type = 'prompt.user'",
            (session_id,),
        )
        found = self.store.docs("SELECT doc FROM actions WHERE session_id = ?", (session_id,))
        acts = [
            {**a, "type": "action"} for a in analyze.in_words(self.store, found, policy.load(self.settings.policy_path))
        ]
        records = []
        for r in self.store.rows("SELECT n.*, l.doc AS link FROM network n JOIN links l ON l.network_key = n.key"):
            link = json.loads(r.pop("link"))
            if link.get("session_id") == session_id:
                records.append({**r, "link": link, "type": "network"})
        return sorted(prompts + acts + records, key=lambda x: (x["ts"] or "", x["type"] != "prompt"))

    # --- what to do ------------------------------------------------------------------------------------
    @locked
    def steps(self) -> dict:
        return {"simulated": self.settings.simulated, **steps.listing(self.store)}

    @locked
    def secrets(self) -> list[dict]:
        return exposure.listing(self.store)

    @locked
    def check_secrets(self) -> dict:
        """Compare the exposed secrets with the user's own files. Reads those files, so only on request."""
        files = exposure.candidates(self.store, inventory.config_files(self.store))
        result = exposure.check_files(self.store, self.settings, files)
        self._sync_steps()
        export.write_steps(self)
        return {"files": result["files"], "unread": len(result["unread"]), "found": len(result["found"])}

    @locked
    def setup(self) -> dict:
        return {
            "simulated": self.settings.simulated,
            **inventory.report(self.store),
            "skills": {**skillcheck.report(self.store), "progress": dict(self.skills.state)},
            "ledger": witness.compare(self.store, self.settings),
            "preview": witness.preview(self.store),
            "connected": {} if self.settings.simulated else connect.connected(self.settings),
        }

    def check_skills(self, again: bool = False) -> dict:
        """Start SkillSpector for new and changed skills. The first time it downloads the program."""
        return self.skills.start(again)

    def _skills_done(self) -> None:
        self._sync_steps()
        export.write_steps(self)

    @locked
    def accept_setup(self, keys: list[str] | None = None) -> dict:
        """The user has looked at what the agents can use. Later changes stand out against this."""
        inventory.accept(self.store, keys)
        self._sync_steps()
        export.write_steps(self)
        return self.setup()

    @locked
    def set_mark(self, key: str, state: str, note: str | None = None) -> None:
        """A decision of the user about a secret, a finding in the setup, or a step."""
        area = key.split(":")[0]
        if state not in {
            "secret": ("closed", "ignored", "open"),
            "setup": ("accepted", "open"),
            "step": ("later", "open"),
            "skill": ("accepted", "open"),
        }.get(area, ()):
            raise ValueError(f"{state!r} is not a decision about {area!r}")
        known = {
            "secret": lambda: {s["key"]: "" for s in exposure.listing(self.store)},
            "setup": lambda: {f["key"]: f["seen"] for f in inventory.report(self.store)["findings"]},
            "skill": lambda: {i["key"]: "" for i in skillcheck.report(self.store)["items"]},
            "step": lambda: {
                "step:" + s["key"]: s["severity"] for part in ("open", "later") for s in steps.listing(self.store)[part]
            },
        }[area]()
        if key not in known:
            raise analyze.NotFound(key)
        with self.store.tx() as db:
            if state == "open":
                db.execute("DELETE FROM marks WHERE key = ?", (key,))
            else:
                db.execute(
                    "INSERT OR REPLACE INTO marks VALUES (?,?,?,?,?)",
                    (key, state, clean(note, 1000)[0], known[key], now_ts()),
                )
        self._sync_steps()
        export.write_steps(self)

    @locked
    def preflight(self, tool: str, given: dict, project: str | None = None) -> dict:
        """What the user's policy says about a call that has not run."""
        return live.preflight(tool, given, project, self.settings.home)

    @locked
    def third_parties(self, days: float | None = None) -> dict:
        since = fmt_ts(parse_ts(now_ts()) - _days(days)) if days else None
        return analyze.third_parties(self.store, self.settings, since)

    @locked
    def decide(self, choices: dict[str, str | None], finish: bool = False) -> dict:
        """Approve third parties or mark them as not allowed. Nothing is blocked; this only changes the cases."""
        analyze.decide(self.store, self.settings, choices, finish)
        self._sync_steps()
        export.write_decisions(self)
        return self.third_parties()

    @locked
    def coverage(self) -> dict:
        return {
            **analyze.coverage(self.store, self.settings),
            "sources": self.store.rows("SELECT kind, value FROM sources"),
        }

    @locked
    def permission_review(self) -> list[dict]:
        return analyze.permission_review(self.store)

    @locked
    def evidence_source(self, key: str) -> dict:
        """Look at the original line again: does it still say what was imported?"""
        row = self.store.one(
            "SELECT evidence_path AS path, evidence_line AS line, line_sha256 FROM events WHERE key = ?", (key,)
        )
        row = row or self.store.one(
            "SELECT evidence_path AS path, evidence_line AS line, NULL AS line_sha256 FROM network WHERE key = ?",
            (key,),
        )
        if not row:
            raise analyze.NotFound(key)
        out = {
            "key": key,
            "path": row["path"],
            "line": row["line"],
            "state": "missing",
            "text": None,
            "truncated": False,
        }
        if not row["path"] or not row["line"]:
            return {**out, "state": "no file reference"}
        try:
            with open(row["path"], "rb") as file:
                raw = next((x for i, x in enumerate(file, 1) if i == row["line"]), None)
        except OSError:
            return out
        if raw is None:
            return {**out, "state": "changed"}
        same = hashlib.sha256(raw.rstrip(b"\r\n")).hexdigest() == row["line_sha256"]
        text, _, cut = clean(raw.decode("utf-8", "replace").strip(), 6000)
        state = "not hashed at import" if not row["line_sha256"] else "unchanged since import" if same else "changed"
        return {**out, "state": state, "text": text, "truncated": cut}

    # --- policy ---------------------------------------------------------------------------------------
    @locked
    def policy(self) -> dict:
        loaded = policy.load(self.settings.policy_path)
        text = self.settings.policy_path.read_text("utf-8")
        return {"path": str(self.settings.policy_path), "text": text, "sha256": _sha(text), **_policy_doc(loaded)}

    @locked
    def preview_policy(self, text: str) -> dict:
        """What would change, without saving anything."""
        loaded = policy.load_text(text, self.settings.home)
        built = analyze.compute(self.store, self.settings, loaded)
        now = {r["id"]: r["verdict"] for r in self.store.rows("SELECT id, verdict FROM actions")}
        then = {a["id"]: a["policy"]["verdict"] for a in built["actions"]}
        old = {c["id"]: c for c in self.store.docs("SELECT doc FROM cases")}
        new = {c["id"]: c for c in built["cases"]}

        def brief(c: dict) -> dict:
            return {k: c[k] for k in ("id", "title", "project", "severity", "count")}

        return {
            **_policy_doc(loaded),
            "actions_changed": sum(now.get(k) != v for k, v in then.items()),
            "cases_added": [brief(c) for k, c in new.items() if k not in old],
            "cases_removed": [brief(c) for k, c in old.items() if k not in new],
        }

    @locked
    def save_policy(self, text: str, base_sha256: str) -> dict:
        path = self.settings.policy_path
        if _sha(path.read_text("utf-8")) != base_sha256:
            raise Conflict("the policy file changed on disk after it was loaded")
        policy.load_text(text, self.settings.home)
        shutil.copyfile(path, path.with_suffix(".toml.bak"))
        temporary = path.with_suffix(".toml.tmp")
        temporary.write_text(text, "utf-8", newline="\n")
        os.replace(temporary, path)
        self.refresh()
        return self.policy()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _policy_doc(loaded: policy.Policy) -> dict:
    return {
        "layers": loaded.layers,
        "warnings": loaded.warnings,
        "rules": [
            {**x.rule.model_dump(exclude_defaults=True), "severity": x.rule.severity, "layer": x.layer_name}
            for x in loaded.rules
        ],
    }


def _import_doc(row: dict) -> dict:
    return {**row, "diagnostics": json.loads(row["diagnostics"])}

"""Rebuild derived data from stored observations, and summarize it."""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

from . import actions as actions_mod
from . import cases as cases_mod
from . import correlate, explain, permissions, services
from .cases import plural
from .config import Settings
from .policy import Policy
from .store import Store
from .textutil import is_loopback, now_ts, parse_ts, shift, text_matches


class NotFound(KeyError):
    pass


DISPOSITIONS = ("open", "confirmed", "expected", "false_positive", "resolved")


def run(store: Store, settings: Settings, policy: Policy) -> dict:
    """Recompute actions, links and cases in one transaction."""
    built = compute(store, settings, policy)
    with store.tx() as db:
        for table in ("actions", "contacts", "links", "cases"):
            db.execute(f"DELETE FROM {table}")
        db.executemany(
            "INSERT INTO actions VALUES (?,?,?,?,?,?,?,?)",
            [
                (a["id"], a["ts"], a["session_id"], a["project"], a["kind"], a["status"], a["policy"]["verdict"], json.dumps(a))
                for a in built["actions"]
            ],
        )  # fmt: skip
        db.executemany(
            "INSERT INTO contacts VALUES (?,?,?,?,?)",
            [(a["id"], c["key"], c["host"], c["flow"], c["via"]) for a in built["actions"] for c in a["contacts"]],
        )
        db.executemany(
            "INSERT INTO links VALUES (?,?,?)", [(k, x["level"], json.dumps(x)) for k, x in built["links"].items()]
        )
        _insert_cases(db, built["cases"])
        for key, value in (
            ("orphan_results", built["orphans"]),
            ("analyzed_at", now_ts()),
            ("policy_files", {str(p): _file_hash(p) for p in (settings.policy_path, *policy.files)}),
            ("permission_review", permissions.review(store, built["actions"])),
        ):
            db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, json.dumps(value)))
    return {"actions": len(built["actions"]), "cases": len(built["cases"]), "network": len(built["links"])}


def _insert_cases(db, cases: list[dict]) -> None:
    db.executemany(
        "INSERT INTO cases VALUES (?,?,?,?,?,?,?)",
        [
            (c["id"], c["kind"], cases_mod.rank(c), c["first_ts"], c["last_ts"], json.dumps(_without_members(c)), json.dumps(c["members"]))
            for c in cases
        ],
    )  # fmt: skip


def _without_members(case: dict) -> dict:
    return {k: v for k, v in case.items() if k != "members"}


def _file_hash(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


_PROMPTS = "SELECT * FROM events WHERE event_type = 'prompt.user' ORDER BY ts, key"


def compute(store: Store, settings: Settings, policy: Policy) -> dict:
    actions, extra = actions_mod.build(store, policy)
    session_rows = sessions(store)
    processes = store.rows("SELECT * FROM processes ORDER BY ts, guid")
    linked = correlate.link_processes(actions, processes)
    by_id = {a["id"]: a for a in actions}
    for guid, link in linked.items():
        # A shell that Sysmon saw starting is execution evidence for a request without a result.
        action = by_id.get(link["action_id"])
        if action and link["level"] == "strong":
            action.setdefault("process_guids", []).append(guid)
            if action["status"] == "refused":
                action["status"], action["conflicting_results"] = "started", True
                action["status_basis"] = "the transcript says it was stopped, but a process with this command started"
            elif action["status"] == "proposed":
                action["status"] = "started"
                action["status_basis"] = "no result is recorded, but process telemetry shows that the shell started"
    network = store.rows("SELECT * FROM network ORDER BY ts, key")
    correlate.resolve_names(network)
    links = correlate.link_network(network, actions, linked, session_rows)
    ctx = {"network_times": [parse_ts(o["ts"]).timestamp() for o in network]}
    cases, owner = cases_mod.policy_cases(actions, policy, ctx)
    findings = store.rows("SELECT * FROM findings ORDER BY ts, key")
    cases += cases_mod.upstream_cases(findings, actions, owner, ctx)
    prompts = store.rows(_PROMPTS)
    cases += cases_mod.mismatch_cases(prompts, actions, ctx)
    cases += cases_mod.network_cases(network, links, actions, settings.known_hosts, actions_mod.named_hosts(store))
    cases += _third_party_cases(store, settings, actions, ctx)
    known = {r["key"] for r in store.rows("SELECT key FROM events UNION ALL SELECT key FROM network")}
    tagged = {x.rule.id for x in policy.rules if "sensitive_read" in x.rule.tags}
    for case in cases:
        cases_mod.check(case, known)
        case["area"] = cases_mod.area_of(case, (case.get("rule") or {}).get("id") in tagged)
    _tell(store, cases, actions, prompts, policy)
    return {"actions": actions, "links": links, "cases": cases, "orphans": extra["orphan_results"]}


def _tell(store: Store, cases: list[dict], found: list[dict], prompts: list[dict], policy: Policy | None) -> None:
    """Add to each case what happened in plain words. Cases about third parties need no policy."""
    wanted = {i for c in cases for i in c["action_ids"]}
    actions = {a["id"]: a for a in found if a["id"] in wanted}
    asked = explain.requests(prompts)
    keys = {a["request_events"][0] for a in actions.values()}
    facts = explain.load_facts(
        r for r in store.rows("SELECT key, facts FROM events WHERE facts IS NOT NULL") if r["key"] in keys
    )
    for case in cases:
        told = [actions[i] for i in case["action_ids"]]
        case["story"] = explain.story(case, told, facts, asked, policy)
        case["headline"] = case["story"]["headline"] if case["story"] else None
        if case["story"] and case["story"]["signs_in"]:
            cases_mod.used_to_sign_in(case, told)


def _third_party_cases(store: Store, settings: Settings, actions: list[dict], ctx: dict) -> list[dict]:
    chosen = {r["party"]: r["decision"] for r in store.rows("SELECT * FROM decisions")}
    found = cases_mod.third_party_cases(actions, chosen, settings.known_hosts, services_reviewed(store), ctx)
    return [{**case, "area": cases_mod.area_of(case)} for case in found]


def sessions(store: Store) -> list[dict]:
    rows = store.rows(
        "SELECT session_id AS id, agent, MIN(ts) AS start, MAX(ts) AS end, COUNT(*) AS events,"
        " MAX(parent_session_id) AS parent FROM events WHERE session_id IS NOT NULL GROUP BY session_id, agent ORDER BY start"
    )
    projects: dict[str, str] = {}
    for r in store.rows(
        "SELECT session_id, project FROM events WHERE project IS NOT NULL ORDER BY ts, evidence_line, key"
    ):
        projects.setdefault(r["session_id"], r["project"])
    return [{**r, "project": projects.get(r["id"])} for r in rows]


# --- cases with the user's feedback -------------------------------------------------------------------
def with_feedback(store: Store, docs: list[dict]) -> list[dict]:
    marks = {
        r["case_id"]: r for r in store.rows("SELECT f.*, c.members FROM feedback f JOIN cases c ON c.id = f.case_id")
    }
    for case in docs:
        case.setdefault("story", None)  # written before stories existed; the next scan adds it
        case.setdefault("headline", None)
        mark = marks.get(case["id"])
        state, note, newer = "open", None, False
        if mark:
            state, note = mark["disposition"], mark["note"]
            # Compare what the case holds, not its dates: an old action can be imported late, and a request
            # that was open at review time can turn out to have run.
            newer = not set(json.loads(mark["members"])) <= set(json.loads(mark["seen"]))
            # "expected" covers future repeats. Any other decision covers only what was reviewed.
            if newer and state != "expected":
                state = "open"
        case["disposition"], case["note"], case["activity_since_review"] = state, note, newer
    return docs


def list_cases(store: Store, state: str | None = None, since: str | None = None) -> list[dict]:
    docs = store.docs("SELECT doc FROM cases ORDER BY rank DESC, last_ts DESC, id")
    docs = with_feedback(store, docs)
    return [
        c
        for c in docs
        if (not state or c["disposition"] == state) and (not since or not c["last_ts"] or c["last_ts"] >= since)
    ]


def set_feedback(store: Store, case_id: str, disposition: str, note: str | None) -> dict:
    if disposition not in DISPOSITIONS:
        raise ValueError(f"disposition must be one of {', '.join(DISPOSITIONS)}")
    case = store.one("SELECT members FROM cases WHERE id = ?", (case_id,))
    if not case:
        raise NotFound(case_id)
    with store.tx() as db:
        db.execute(
            "INSERT OR REPLACE INTO feedback VALUES (?,?,?,?,?)",
            (case_id, disposition, (note or "")[:1000] or None, now_ts(), case["members"]),
        )
    return case_detail(store, case_id)


def in_words(store: Store, actions: list[dict], policy: Policy) -> list[dict]:
    """Add what each action does in plain words, for the few that are shown at a time."""
    keys = [a["request_events"][0] for a in actions]
    facts = {}
    for i in range(0, len(keys), 500):
        part = keys[i : i + 500]
        facts |= explain.load_facts(
            store.rows(f"SELECT key, facts FROM events WHERE key IN ({','.join('?' * len(part))})", part)
        )
    return [{**a, "plain": explain.plain(a, facts.get(a["request_events"][0]), policy)} for a in actions]


def case_detail(store: Store, case_id: str, policy: Policy | None = None) -> dict:
    """With a policy, each action also gets its description in words."""
    docs = with_feedback(store, store.docs("SELECT doc FROM cases WHERE id = ?", (case_id,)))
    if not docs:
        raise NotFound(case_id)
    case = docs[0]
    marks = ",".join("?" for _ in case["action_ids"]) or "NULL"
    found = store.docs(f"SELECT doc FROM actions WHERE id IN ({marks}) ORDER BY ts", case["action_ids"])
    case["actions"] = in_words(store, found, policy) if policy else found
    keys = list(dict.fromkeys(k for c in case["claims"] for k in c["evidence"]))
    case["evidence"] = evidence(store, keys)
    return case


def evidence(store: Store, keys: list[str]) -> list[dict]:
    marks = ",".join("?" for _ in keys) or "NULL"
    events = store.rows(
        "SELECT key, 'transcript' AS origin, source_type, event_type, ts, tool, command, file_path, url, excerpt, outcome,"
        f" outcome_basis, session_id, evidence_path AS path, evidence_line AS line FROM events WHERE key IN ({marks})",
        keys,
    )
    records = store.rows(
        "SELECT key, 'network' AS origin, source AS source_type, 'network.connection' AS event_type, ts, host, ip, port, image,"
        f" session_id, evidence_path AS path, evidence_line AS line FROM network WHERE key IN ({marks})",
        keys,
    )
    return sorted(events + records, key=lambda e: e["ts"] or "")


# --- destinations -----------------------------------------------------------------------------------------
_STAGE = {"mentioned": 0, "requested": 1, "looked_up": 2, "observed": 3}


def destinations(store: Store, settings: Settings) -> list[dict]:
    """Per host and project, how strong the evidence of contact is."""
    table: dict[tuple, dict] = {}

    def entry(host: str, project: str | None) -> dict:
        return table.setdefault(
            (host, project),
            {"host": host, "project": project, "stage": "mentioned", "first_ts": None, "last_ts": None,
             "unnamed": False, "statuses": Counter(), "tools": Counter(), "observed": 0, "links": Counter(), "images": Counter()},
        )  # fmt: skip

    def touch(e: dict, ts: str | None, stage: str) -> None:
        if ts:
            e["first_ts"] = min(e["first_ts"] or ts, ts)
            e["last_ts"] = max(e["last_ts"] or ts, ts)
        if _STAGE[stage] > _STAGE[e["stage"]]:
            e["stage"] = stage

    acts = store.docs("SELECT doc FROM actions ORDER BY ts")
    by_id = {a["id"]: a for a in acts}
    for a in acts:
        for h in a["hosts"]:
            e = entry(h["host"], a["project"])
            touch(e, a["ts"], h["stage"])
            e["statuses"][a["status"]] += 1
            e["tools"][a["tool"] or "?"] += 1
    projects = {s["id"]: s["project"] for s in sessions(store)}
    for o in store.rows("SELECT n.*, l.doc AS link FROM network n JOIN links l ON l.network_key = n.key ORDER BY n.ts"):
        link = json.loads(o["link"])
        action = by_id.get(link["action_id"])
        project = action["project"] if action else projects.get(link.get("session_id"))
        host = link["host"] or o["ip"]
        if not host or is_loopback(host):
            continue
        e = entry(host, project)
        lookup = o["protocol"] == "dns"
        touch(e, o["ts"], "looked_up" if lookup else "observed")
        e["observed"] += not lookup
        e["unnamed"] = link["host_basis"] in (None, "reverse_dns")
        e["links"][link["level"]] += 1
        if o["image"]:
            e["images"][o["image"].replace("\\", "/").rsplit("/", 1)[-1]] += 1
    out = [
        {**e, **{k: dict(e[k]) for k in ("statuses", "tools", "links", "images")},
         "known": text_matches(e["host"], settings.known_hosts)}
        for e in table.values()
    ]  # fmt: skip
    return sorted(out, key=lambda e: e["last_ts"] or "", reverse=True)


# --- third parties ----------------------------------------------------------------------------------------
def services_reviewed(store: Store) -> bool:
    """Whether the user has finished the first list of services."""
    return store.one("SELECT 1 AS x FROM meta WHERE key = 'services_reviewed'") is not None


def decide(store: Store, settings: Settings, choices: dict[str, str | None], finish: bool) -> None:
    """Record what the user thinks of some third parties, and rebuild only the cases that follow from it."""
    known = {r["party"] for r in store.rows("SELECT DISTINCT party FROM contacts UNION SELECT party FROM decisions")}
    known |= {s["key"] for s in third_parties(store, settings)["items"]}
    for key, choice in choices.items():
        if choice is not None and choice not in services.DECISIONS:
            raise ValueError(f"a decision must be one of {', '.join(services.DECISIONS)}")
        if key not in known:
            raise NotFound(key)
    now = now_ts()
    with store.tx() as db:
        for key, choice in choices.items():
            if choice is None:
                db.execute("DELETE FROM decisions WHERE party = ?", (key,))
            else:
                db.execute("INSERT OR REPLACE INTO decisions VALUES (?,?,?)", (key, choice, now))
        if finish:
            db.execute("INSERT OR IGNORE INTO meta VALUES ('services_reviewed', ?)", (json.dumps(now),))
        acts = store.docs(
            "SELECT doc FROM actions WHERE id IN (SELECT action_id FROM contacts WHERE flow != 'named')"
            " OR json_extract(doc, '$.sensitive_read') ORDER BY ts, id"
        )
        ctx = {
            "network_times": [parse_ts(r["ts"]).timestamp() for r in store.rows("SELECT ts FROM network ORDER BY ts")]
        }
        db.execute("DELETE FROM cases WHERE kind = 'third_party'")
        cases = _third_party_cases(store, settings, acts, ctx)
        _tell(store, cases, acts, store.rows(_PROMPTS), None)
        _insert_cases(db, cases)


def third_parties(store: Store, settings: Settings, since: str | None = None) -> dict:
    """Who the agents dealt with: by which way, from which projects, and in which direction."""
    table: dict[str, dict] = {}
    skipped: set[str] = set()

    def entry(key: str, host: str | None) -> dict:
        return table.setdefault(key, {
            **services.describe(key, host), "actions": 0, "refused": 0, "flow": "named", "flows": Counter(), "via": Counter(),
            "projects": {}, "hosts": {}, "observed": 0, "first_ts": None, "last_ts": None,
        })  # fmt: skip

    def note(target: dict, ts: str | None, flow: str, stopped: bool = False) -> None:
        if ts:
            target["first_ts"] = min(target["first_ts"] or ts, ts)
            target["last_ts"] = max(target["last_ts"] or ts, ts)
        if not stopped and services.FLOWS.index(flow) > services.FLOWS.index(target["flow"]):
            target["flow"] = flow

    def part(e: dict, kind: str, name: str | None, **more) -> dict:
        blank = {"actions": 0, "flow": "named", "first_ts": None, "last_ts": None, **more}
        return e[kind].setdefault(name, blank)

    order = services.FLOWS
    grouped: dict[tuple, list[dict]] = defaultdict(list)
    for r in store.rows(
        "SELECT c.*, a.ts, a.project, a.status FROM contacts c JOIN actions a ON a.id = c.action_id"
        " WHERE (? IS NULL OR a.ts >= ?) ORDER BY a.ts", (since, since)
    ):  # fmt: skip
        grouped[(r["party"], r["action_id"])].append(r)
    for (key, _), rows in grouped.items():
        # One action can name several hosts of one party. It counts once, with the strongest thing it asked for.
        lead = max(rows, key=lambda r: order.index(r["flow"]))
        stopped = lead["status"] == "refused"
        e = entry(key, lead["host"])
        e["actions"] += 1
        e["refused"] += stopped
        e["flows"][lead["flow"]] += not stopped
        e["via"][lead["via"]] += 1
        note(e, lead["ts"], lead["flow"], stopped)
        p = part(e, "projects", lead["project"])
        p["actions"] += 1
        note(p, lead["ts"], lead["flow"], stopped)
        for r in rows:
            if r["host"]:
                h = part(e, "hosts", r["host"], observed=0)
                h["actions"] += 1
                note(h, r["ts"], r["flow"], stopped)
    for d in destinations(store, settings):
        if not services.is_outside(d["host"]):
            skipped.add(d["host"])
        elif d["observed"] and set(d["links"]) - {"none"} and (since is None or d["last_ts"] >= since):
            # Only connections tied to an agent. Other programs use the network too.
            key = services.identify(d["host"])["key"]
            e = entry(key, d["host"])
            h = part(e, "hosts", d["host"], observed=0)
            for target in (e, h, part(e, "projects", d["project"])):
                note(target, d["last_ts"], "used")
            h["observed"] += d["observed"]
            e["observed"] += d["observed"]
    chosen = {r["party"]: r for r in store.rows("SELECT * FROM decisions")}
    by_party = {c["party"]: c["id"] for c in store.docs("SELECT doc FROM cases WHERE kind = 'third_party'")}
    items = []
    for key, e in table.items():
        mark = chosen.get(key)
        settled = services.in_settings(e, settings.known_hosts, list(e["hosts"]))
        group = services.group_of(e, mark["decision"] if mark else None, settled)
        items.append({
            **e, "group": group,
            "decided_by": "you" if mark else "settings" if settled else None,
            "decided_at": mark["updated_at"] if mark else None,
            # Reading a page needs no decision. Anything that sends, installs or cannot be told apart does.
            "waiting": group in ("known", "unfamiliar", "suspicious") and e["actions"] > 0 and e["flow"] in ("sent", "code", "used"),
            "case_id": by_party.get(key),
            "flows": {k: v for k, v in e["flows"].items() if v}, "via": dict(e["via"]),
            "projects": _busiest([{"project": k, **v} for k, v in e["projects"].items()]),
            "hosts": _busiest([{"host": k, **v} for k, v in e["hosts"].items()])[:100], "host_count": len(e["hosts"]),
        })  # fmt: skip
    items.sort(key=lambda e: (-order.index(e["flow"]), -e["actions"], e["name"].lower()))
    return {
        "simulated": settings.simulated,
        "reviewed": services_reviewed(store),
        "left_out": len(skipped),
        "items": items,
    }


def _busiest(items: list[dict]) -> list[dict]:
    return sorted(items, key=lambda x: -x["actions"])


BASELINE_SESSIONS = 3


def new_destinations(store: Store, settings: Settings, since: str, until: str) -> list[dict]:
    """Hosts first seen in a project in this period. "New" needs earlier sessions to compare with."""
    earlier: Counter[str | None] = Counter(s["project"] for s in sessions(store) if s["start"] and s["start"] < since)
    return [
        {**d, "baseline_sessions": earlier[d["project"]], "baseline_ok": earlier[d["project"]] >= BASELINE_SESSIONS}
        for d in destinations(store, settings)
        if d["project"] and not d["known"] and d["first_ts"] and since <= d["first_ts"] <= until
        and (d["links"] or set(d["statuses"]) - {"refused"})
    ]  # fmt: skip


def _freshness(store: Store, settings: Settings, imports: list[dict], now: str) -> list[str]:
    gaps = []
    scans = {r["source"]: r["finished_at"] for r in imports if r["adapter"] == "numbat" and r["finished_at"]}
    if old := [ts for ts in scans.values() if ts < shift(now, -86400)]:
        days = int((parse_ts(now) - parse_ts(min(old))).total_seconds() // 86400)
        which = (
            "The last scan of transcripts was"
            if len(scans) == 1
            else f"{len(old)} of {len(scans)} sources were last scanned"
        )
        gaps.append(
            f"{which} {plural(days, 'day')} ago{' or less' if len(old) > 1 else ''}. Later activity there is missing."
        )
    meta = {
        r["key"]: json.loads(r["value"])
        for r in store.rows("SELECT * FROM meta WHERE key IN ('analyzed_at', 'policy_files')")
    }
    finished = [r["finished_at"] for r in imports if r["finished_at"]]
    if finished and max(finished) > meta.get("analyzed_at", ""):
        gaps.append(
            "Some imported records have not been analyzed yet, so results are out of date. Check the policy file for errors."
        )
    elif any(_file_hash(Path(p)) != digest for p, digest in meta.get("policy_files", {}).items()):
        gaps.append("A policy file changed after the last analysis, so results follow the previous version.")
    return gaps


def _unclear_records(store: Store) -> list[tuple[int, str]]:
    def count(sql: str) -> int:
        return store.one(sql)["n"]

    return [
        (count("SELECT COUNT(*) AS n FROM events WHERE ts IS NULL"), "without a usable time. Totals leave them out; cases do not."),
        (count("SELECT COUNT(*) AS n FROM events WHERE json_extract(facts, '$.partial')"),
         "with a command too long or unusual to be read completely, so a rule may have missed something."),
        (count("SELECT COUNT(*) AS n FROM (SELECT 1 FROM events WHERE event_type NOT LIKE 'session.%'"
               " GROUP BY agent, source_type, session_id, event_id HAVING COUNT(*) > 1)"),
         "with more than one version: a transcript was edited, or two copies disagree. All versions are kept."),
        (count("SELECT COUNT(*) AS n FROM (SELECT 1 FROM processes GROUP BY guid HAVING COUNT(*) > 1)"),
         "of a process start that contradict each other, so nothing is linked through that process."),
    ]  # fmt: skip


# --- coverage and briefing ---------------------------------------------------------------------------------
def coverage(store: Store, settings: Settings, now: str | None = None) -> dict:
    """What was and was not visible. Shown next to every summary."""
    latest = store.rows(
        "SELECT * FROM imports WHERE id IN (SELECT MAX(id) FROM imports GROUP BY adapter, source) ORDER BY id DESC"
    )
    for r in latest:
        r["diagnostics"] = json.loads(r["diagnostics"])
    span = store.one("SELECT MIN(ts) AS start, MAX(ts) AS end, COUNT(DISTINCT session_id) AS sessions FROM events")
    net = store.one("SELECT MIN(ts) AS start, MAX(ts) AS end, COUNT(*) AS records FROM network")
    procs = store.one("SELECT COUNT(*) AS records FROM processes")
    levels = {r["level"]: r["n"] for r in store.rows("SELECT level, COUNT(*) AS n FROM links GROUP BY level")}
    unnamed = store.one(
        "SELECT COUNT(*) AS n FROM links WHERE json_extract(doc, '$.host_basis') IS NULL"
        " OR json_extract(doc, '$.host_basis') = 'reverse_dns'"
    )["n"]
    orphans = store.one("SELECT value FROM meta WHERE key = 'orphan_results'")
    orphan_count = len(json.loads(orphans["value"])) if orphans else 0
    no_result = store.one("SELECT COUNT(*) AS n FROM actions WHERE status = 'proposed'")["n"]
    gaps = []
    if not span["sessions"]:
        gaps.append("No agent sessions have been imported.")
    for r in latest:
        if r["status"] != "complete":
            count = sum(d["level"] != "info" for d in r["diagnostics"])
            gaps.append(
                f"The last {r['adapter']} import was {r['status']}: {plural(count, 'problem')}. The Coverage view names the source."
            )
    gaps += _freshness(store, settings, latest, now or now_ts())
    if not net["records"]:
        gaps.append("No network telemetry. Hosts were named or requested by the agent, not observed.")
    if not procs["records"]:
        gaps.append("No process telemetry. Actions of child processes are not visible.")
    if orphan_count:
        gaps.append(
            f"{plural(orphan_count, 'result')} without a matching request: part of a transcript is missing or past the retention period."
        )
    if unnamed:
        gaps.append(
            f"{plural(unnamed, 'connection')} known only by address, so not compared with the hosts in commands."
            " Sysmon event 22 supplies the names."
        )
    for count, text in _unclear_records(store):
        if count:
            gaps.append(f"{plural(count, 'record')} {text}")
    if no_result:
        gaps.append(f"{plural(no_result, 'request')} without a recorded result.")
    agents = [r["agent"] for r in store.rows("SELECT DISTINCT agent FROM events ORDER BY agent")]
    if other := [a for a in agents if a != "claude-code"]:
        gaps.append(
            f"For {', '.join(other)}, who allowed a call is not recorded, and a refused call can look like a failed one."
        )
    gaps.append("Not covered at all: hosted sessions, what a remote MCP server does, and agents that were not scanned.")
    return {
        "period": {"start": span["start"], "end": span["end"]},
        "sessions": span["sessions"],
        "network": net,
        "processes": procs["records"],
        "links": levels,
        "imports": latest,
        "gaps": gaps,
        "retention_days": settings.retention_days,
        "simulated": settings.simulated,
    }


def permission_review(store: Store) -> list[dict]:
    row = store.one("SELECT value FROM meta WHERE key = 'permission_review'")
    return json.loads(row["value"]) if row else []


def briefing(store: Store, settings: Settings, days: float = 1, now: str | None = None) -> dict:
    now = now or now_ts()
    since, before = shift(now, -86400 * days), shift(now, -2 * 86400 * days)
    acts = store.docs("SELECT doc FROM actions WHERE ts >= ? AND ts <= ? ORDER BY ts", (before, now))
    current = [a for a in acts if a["ts"] >= since]
    previous = [a for a in acts if a["ts"] < since]
    found = [c for c in list_cases(store, since=since)]
    fresh = new_destinations(store, settings, since, now)
    per_agent: dict[str, Counter] = defaultdict(Counter)
    for a in current:
        per_agent[a["agent"]][a["status"]] += 1
    return {
        "simulated": settings.simulated,
        "from": since,
        "to": now,
        "totals": _totals(current),
        "previous_totals": _totals(previous),
        "by_agent": {k: dict(v) for k, v in per_agent.items()},
        "cases": [c for c in found if c["disposition"] in ("open", "confirmed")],
        "set_aside": sum(c["disposition"] not in ("open", "confirmed") for c in found),
        "new_destinations": fresh,
        "coverage": coverage(store, settings, now),
        "permissions": permissions.summary(permission_review(store)),
    }


def overview(store: Store, settings: Settings, days: float) -> dict:
    """What the charts of the first screen show, counted by the database. Times are grouped by local day, or by
    hour for a short period."""
    now = now_ts()
    since = shift(now, -days * 86400)
    hourly = days <= 2
    bucket = "strftime('%Y-%m-%dT%H:00', ts, 'localtime')" if hourly else "date(ts, 'localtime')"
    flagged = "SUM(verdict IN ('deny', 'ask', 'conflict'))"
    cases = [c for c in list_cases(store, since=since) if c["disposition"] in ("open", "confirmed")]
    return {
        "simulated": settings.simulated,
        "from": since,
        "to": now,
        "hourly": hourly,
        "totals": store.one(
            f"SELECT COUNT(*) AS actions, COUNT(DISTINCT session_id) AS sessions, COALESCE({flagged}, 0) AS flagged,"
            " COALESCE(SUM(status = 'refused'), 0) AS refused FROM actions WHERE ts >= ?",
            (since,),
        ),
        "series": store.rows(
            f"SELECT {bucket} AS at, COUNT(*) AS actions, {flagged} AS flagged, SUM(status = 'refused') AS refused"
            " FROM actions WHERE ts >= ? GROUP BY 1 ORDER BY 1",
            (since,),
        ),
        "kinds": store.rows(
            "SELECT kind, COUNT(*) AS actions FROM actions WHERE ts >= ? GROUP BY kind ORDER BY 2 DESC", (since,)
        ),
        "approvals": store.rows(
            f"SELECT json_extract(doc, '$.approval.by') AS by, COUNT(*) AS actions, {flagged} AS flagged FROM actions"
            " WHERE ts >= ? AND status IN ('completed', 'failed', 'started') GROUP BY 1 ORDER BY 2 DESC",
            (since,),
        ),
        "map": risk_map(cases),
        "rules": store.rows(
            "SELECT json_extract(r.value, '$.id') AS id, COUNT(*) AS actions, SUM(a.status = 'refused') AS refused,"
            " MAX(a.ts) AS last_ts FROM actions a, json_each(a.doc, '$.policy.rules') r WHERE a.ts >= ? GROUP BY 1"
            " ORDER BY 2 DESC",
            (since,),
        ),
        "cases": cases,
    }


def risk_map(cases: list[dict]) -> list[dict]:
    """For each project and kind of harm: how many actions, in which open cases, and how bad at worst."""
    cells: dict[tuple, dict] = {}
    for c in cases:
        if c["severity"] == "info":
            continue
        for project, count in (c.get("by_project") or {c["project"] or "": c["count"]}).items():
            key = (project.lower(), c.get("area", "other"))
            cell = cells.setdefault(
                key, {"project": project or None, "area": key[1], "actions": 0, "cases": 0, "severity": c["severity"]}
            )
            cell["actions"] += count
            cell["cases"] += 1
            cell["severity"] = max(cell["severity"], c["severity"], key=cases_mod.SEVERITY.index)
    return list(cells.values())


def _totals(items: list[dict]) -> dict:
    return {
        "actions": len(items),
        "sessions": len({a["session_id"] for a in items}),
        "ran": sum(a["status"] in actions_mod.RAN for a in items),
        "refused": sum(a["status"] == "refused" for a in items),
        "no_result": sum(a["status"] == "proposed" for a in items),
        "outside_project": sum(bool(a["outside_project"]) for a in items),
    }

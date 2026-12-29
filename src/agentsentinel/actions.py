"""Turn stored events into actions: one request, its recorded outcome and the evidence for both."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict

from .numbat import REQUEST_TYPES, RESULT_TYPES
from .policy import Policy
from .services import contacts, mcp_owners
from .shell import NO_FACTS
from .store import Store
from .textutil import host_of, outside_project

# proposed     a request is recorded and no result is
# refused      the record says the call was stopped before it ran
# started      it began; the final result is unknown
# completed    a result without an error flag
# failed       a result with an error flag; partial effects are possible
STATUS = {
    "ok": "completed",
    "error": "failed",
    "refused": "refused",
    "interrupted": "started",
    "background": "started",
}
RAN = {"started", "completed", "failed"}
_CERTAINTY = ["ok", "error", "background", "interrupted", "refused"]


def named_hosts(store: Store) -> dict[str, set[str]]:
    """For every request event with a command, everything in its full text that looks like a host."""
    rows = store.rows("SELECT key, facts FROM events WHERE facts IS NOT NULL")
    return {r["key"]: set(json.loads(r["facts"])["names"]) for r in rows}


def build(store: Store, policy: Policy) -> tuple[list[dict], dict]:
    events = store.rows("SELECT * FROM events ORDER BY ts, session_id, evidence_line, key")
    projects: dict[str, str] = {}
    results: dict[tuple, list[dict]] = defaultdict(list)
    groups: dict[tuple, list[dict]] = defaultdict(list)
    request_calls: set[tuple] = set()
    for e in events:
        if e["project"] and e["session_id"]:
            projects.setdefault(e["session_id"], e["project"])
        if e["event_type"] in RESULT_TYPES and e["call_id"]:
            results[(e["agent"], e["call_id"])].append(e)
        elif e["event_type"] == "network.indicator" and e["actor"] == "system" and not e["tool"] and not e["call_id"]:
            continue  # an address in the session's own metadata, such as the link of a pull request
        elif e["event_type"] in REQUEST_TYPES:
            target = e["file_path"] or e["url"] or ""
            # A call id is unique per agent, so the same call seen by a hook and in a transcript, or
            # copied into a resumed session, is one action with several records.
            key = (e["agent"], e["call_id"], e["event_type"], target) if e["call_id"] else (e["key"],)
            # An edited copy of a transcript must not take the place of what was recorded first.
            groups[(*key, e["command_hash"] or e["command"])].append(e)
            if e["call_id"]:
                request_calls.add((e["agent"], e["call_id"]))
    owners = mcp_owners({(e["mcp_server"], e["mcp_tool"]) for e in events if e["mcp_server"]})
    approvals = {r["call_id"]: r for r in store.rows("SELECT * FROM approvals")}
    actions = [_action(key, group, results, projects, policy, owners, approvals) for key, group in groups.items()]
    actions.sort(key=lambda a: (a["ts"] or "", a["id"]))
    orphans = [e["key"] for call, found in results.items() if call not in request_calls for e in found]
    return actions, {"orphan_results": orphans, "session_projects": projects}


def policy_facts(
    kind: str, tool: str | None, project: str | None, parsed: dict, file: str | None, hosts: list, server: str | None
) -> dict:
    """One call in the form that a policy judges. Used for past calls and for live ones."""
    paths = dict.fromkeys([file] if file else [p for c in parsed["commands"] for p in c["paths"]])
    return {
        "kind": kind,
        "tool": tool,
        "project": project,
        "commands": [
            {**c, "paths": [(p, outside_project(p, project)) for p in c["paths"]]} for c in parsed["commands"]
        ],
        "paths": [(p, outside_project(p, project)) for p in paths],
        "hosts": hosts,
        "mcp_server": server,
    }


def _approval(request: dict, approvals: dict) -> dict:
    """Who let the call run, or stopped it. Only Claude Code records that."""
    found = approvals.get(request["call_id"]) if request["agent"] == "claude-code" else None
    if not found:
        return {"by": "unknown", "detail": None}
    return {"by": found["approver"], "detail": found["detail"]}


def _is_sensitive(decision) -> bool:
    found = decision.rules + decision.overridden
    return any(r.rule.effect != "allow" and "sensitive_read" in r.rule.tags for r in found)


def _action(
    key: tuple, group: list[dict], results: dict, projects: dict, policy: Policy, owners: dict, approvals: dict
) -> dict:
    first = group[0]
    found = results.get((first["agent"], first["call_id"]), []) if first["call_id"] else []
    # Later results supersede earlier ones: a background command can report more than once. A refusal
    # cannot undo a result that shows the call ran.
    ran = [e for e in found if e["outcome"] != "refused"]
    final = (ran or found or [None])[-1]
    # Several versions of one result: a copy of the transcript was edited. None of them is more credible,
    # so the choice is fixed and the contradiction is reported.
    versions = [
        e for e in found if final and e["event_id"] == final["event_id"] and e["source_type"] == final["source_type"]
    ]
    if len({e["outcome"] for e in versions}) > 1:
        final = min(versions, key=lambda e: _CERTAINTY.index(e["outcome"]))
        contradiction = True
    else:
        contradiction = bool(ran) and len(ran) < len(found)
    status = STATUS[final["outcome"]] if final else "proposed"
    parsed = json.loads(first["facts"]) if first["facts"] else NO_FACTS
    command = first["command"]
    project = projects.get(first["session_id"]) or first["project"]
    kind = REQUEST_TYPES[first["event_type"]]
    if command is not None:
        kind = "command"
    elif first["mcp_server"] and kind == "tool":
        kind = "mcp"
    hosts, paths = [], []
    if command:
        hosts = [
            {"host": h, "stage": "mentioned"} for h in dict.fromkeys(h for c in parsed["commands"] for h in c["hosts"])
        ]
        paths = [
            (p, outside_project(p, project)) for p in dict.fromkeys(p for c in parsed["commands"] for p in c["paths"])
        ]
    elif first["url"] and (host := host_of(first["url"])):
        hosts = [{"host": host, "stage": "requested"}]
    elif visited := parsed.get("visited"):
        hosts = [{"host": h, "stage": "requested"} for h in visited]
    if first["file_path"]:
        paths = [(first["file_path"], outside_project(first["file_path"], project))]
    facts = policy_facts(
        kind, first["tool"], project, parsed, first["file_path"], [h["host"] for h in hosts], first["mcp_server"]
    )
    decision = policy.decide(facts)
    sensitive = _is_sensitive(decision)

    def names_secret(part: dict) -> bool:
        if not sensitive or not part["paths"]:
            return False
        paths = [(p, outside_project(p, project)) for p in part["paths"]]
        alone = {**facts, "commands": [{**part, "paths": paths}], "paths": paths, "hosts": part["hosts"]}
        return _is_sensitive(policy.decide(alone))

    doc = {
        "id": "act-" + hashlib.sha256("\0".join(map(str, key)).encode()).hexdigest()[:16],
        "ts": first["ts"],
        "ended_ts": final["ts"] if final else None,
        "agent": first["agent"],
        "session_id": first["session_id"],
        "also_in_sessions": sorted({e["session_id"] for e in group if e["session_id"]} - {first["session_id"]}),
        "sub_agent_id": first["sub_agent_id"],
        "project": project,
        "kind": kind,
        "tool": first["tool"],
        "call_id": first["call_id"],
        "command": command,
        "command_hash": first["command_hash"],
        "file_path": first["file_path"],
        "url": first["url"],
        "mcp": f"{first['mcp_server']}/{first['mcp_tool']}" if first["mcp_server"] else None,
        "outside_project": paths[0][1] if first["file_path"] else None,
        "hosts": hosts,
        "implied_hosts": parsed["implied"],
        "partly_parsed": parsed["partial"],
        "status": status,
        "status_basis": final["outcome_basis"] if final else "no result is recorded for this request",
        "conflicting_results": contradiction,
        "approval": _approval(first, approvals),
        "sensitive_read": sensitive and kind in ("file_read", "command"),
        "path_from_command_text": bool(command and paths),
        "policy": decision.doc(),
        "masked": any(e["masked"] for e in group),
        "truncated": any(e["truncated"] for e in group),
        "request_events": [e["key"] for e in group],
        "result_events": [e["key"] for e in found],
        "event_ids": sorted({e["event_id"] for e in group}),
    }
    doc["contacts"] = contacts(doc, parsed, owners, names_secret)
    return doc

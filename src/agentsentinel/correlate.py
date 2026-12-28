"""Attribute network observations to agent actions, or decline to.

Levels:
  exact      the source itself recorded the session id
  strong     a process lineage leads to an agent-launched shell whose command text and start time match
             exactly one action
  tentative  one candidate remains, but a link in the chain rests on timing or on a host name alone
  none       no basis, or several candidates; the candidates are listed and none is chosen

Closeness in time never raises a level by itself.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict

from .redact import MASK
from .textutil import parse_ts

# The programs that an agent can run as.
AGENT_HOST = re.compile(r"[\\/](claude|codex|node|bun)(\.exe)?$", re.IGNORECASE)
# Programs that Windows itself starts from. A chain that ends here is complete.
SYSTEM_PARENT = re.compile(
    r"[\\/](explorer|services|svchost|wininit|winlogon|userinit|taskhostw|sihost|runtimebroker)\.exe$", re.IGNORECASE
)
START_SLACK = 2.0  # seconds between a transcript timestamp and the process start it caused
OPEN_ENDED = 600.0  # how long a request without a result may plausibly have been waiting
NEARBY = 60.0


def _seconds(value: str) -> float:
    return parse_ts(value).timestamp()


def _window(action: dict, after: float) -> tuple[float, float]:
    """When something caused by this action may have started."""
    start = _seconds(action["ts"])
    end = _seconds(action["ended_ts"]) + after if action["ended_ts"] else start + OPEN_ENDED
    return start - START_SLACK, end


class _Shells:
    """Shell actions, indexed so that a busy machine does not mean comparing every pair."""

    def __init__(self, actions: list[dict]):
        self.by_hash: dict[str, list] = defaultdict(list)
        self.uncertain: list = []  # masked or shortened text
        self.powershell: list = []
        for a in actions:
            # The launch wrapper is Claude Code's, so it says nothing about another agent.
            if not a["command"] or not a["ts"] or a["agent"] != "claude-code":
                continue
            entry = (a, *_window(a, START_SLACK))
            if a["tool"] == "PowerShell":
                self.powershell.append(entry)
            elif a["command_hash"] and MASK not in a["command"]:
                self.by_hash[a["command_hash"]].append(entry)
            else:
                self.uncertain.append(entry)
        self.uncertain.sort(key=lambda e: e[1])

    def by_command(self, process: dict, at: float) -> tuple[list[dict], bool]:
        """Actions that this shell could belong to, and whether the full text was compared."""
        exact = _open(self.by_hash.get(process["command_hash"], []), at)
        if exact:
            return exact, MASK not in process["agent_command"]
        return _preferred(
            [a for a in _open(self.uncertain, at) if _same_command(a["command"], process["agent_command"])]
        ), False

    def open_powershell(self, at: float) -> list[dict]:
        return _open(self.powershell, at)


def _open(entries: list, at: float) -> list[dict]:
    return _preferred([a for a, start, end in entries if start <= at <= end])


def _preferred(actions: list[dict]) -> list[dict]:
    """A call that was stopped explains a process only if no other call does."""
    return [a for a in actions if a["status"] != "refused"] or actions


def resolve_names(observations: list[dict]) -> None:
    """Give connections the name their own process looked up, when exactly one lookup returned that address."""
    names: dict[tuple, set[str]] = defaultdict(set)
    for o in observations:
        for ip in json.loads(o["answers"] or "[]"):
            names[(o["process_guid"], ip)].add(o["host"])
    for o in observations:
        found = names.get((o["process_guid"], o["ip"]), ()) if o["process_guid"] and o["ip"] else ()
        if len(found) == 1:
            o["host"], o["host_basis"] = next(iter(found)), "query"


def link_processes(actions: list[dict], processes: list[dict]) -> dict[str, dict]:
    """Map every process guid to the action that started it, where that can be supported."""
    by_guid: dict[str, dict] = {}
    for p in processes:
        by_guid[p["guid"]] = {"guid": p["guid"], "disputed": True} if p["guid"] in by_guid else {**p, "disputed": False}
    recorded = [p for p in by_guid.values() if not p["disputed"]]
    shells = _Shells(actions)
    # The launch wrapper alone is not enough: a program started by one session could use it too. Git Bash
    # also starts itself again with the same arguments; only the outer process is the root.
    wrapped = {p["guid"] for p in recorded if p["launch_kind"] != "unknown" and _could_be_agent(_parent(p, by_guid))}
    wrapped = {g for g in wrapped if not any(a["guid"] in wrapped for a in _ancestors(by_guid[g], by_guid))}
    # What starts such a shell is the agent, also when only its image (node.exe) is known.
    agents = {by_guid[g]["parent_guid"] for g in wrapped} | {p["guid"] for p in recorded if p["is_agent"]}
    roots: dict[str, dict] = {}
    for p in recorded:
        if p["guid"] in wrapped or p["parent_guid"] in agents or _parent(p, by_guid)["is_agent"]:
            roots[p["guid"]] = _match_root(p, shells)
    linked: dict[str, dict] = {}
    for p in by_guid.values():
        if p["disputed"]:
            linked[p["guid"]] = _none("two imported records describe this process differently")
            continue
        line = [p, *_ancestors(p, by_guid)]
        for node in line:
            if node["guid"] in roots:
                linked[p["guid"]] = roots[node["guid"]]
                break
            if node["guid"] in agents:
                linked[p["guid"]] = _none("the agent process itself opened the connection", agent_process=True)
                break
        else:
            linked[p["guid"]] = _unrelated(line, by_guid)
    _one_process_per_action(linked, roots)
    return linked


def _parent(p: dict, by_guid: dict[str, dict]) -> dict:
    """The parent's image and whether it is an agent, from its own record or from the child's."""
    own = by_guid.get(p["parent_guid"])
    if own and not own["disputed"]:
        return own
    return {"image": p["parent_image"], "is_agent": p["parent_is_agent"]}


def _could_be_agent(p: dict) -> bool:
    return AGENT_HOST.search(p["image"] or "") is not None


def _unrelated(line: list[dict], by_guid: dict[str, dict]) -> dict:
    top = line[-1]
    origin = _parent(top, by_guid)
    if by_guid.get(top["parent_guid"], {}).get("disputed"):
        return _none("two imported records describe an ancestor of this process differently")
    if any(node["is_agent"] is None for node in line) or (origin["is_agent"] is None and origin["image"]):
        return _none("an ancestor could be an agent that runs as node; its command line was not recorded")
    if SYSTEM_PARENT.search(origin["image"] or ""):
        return _none("no ancestor of this process is an agent", other_program=True)
    return _none("the start of an ancestor was not recorded, so the lineage is incomplete")


def _ancestors(p: dict, by_guid: dict[str, dict]):
    seen = {p["guid"]}
    while (p := by_guid.get(p["parent_guid"])) and p["guid"] not in seen and not p["disputed"]:
        seen.add(p["guid"])
        yield p


def _match_root(p: dict, shells: _Shells) -> dict:
    at = _seconds(p["ts"])
    if p["agent_command"]:
        candidates, compared = shells.by_command(p, at)
        if len(candidates) == 1:
            text = (
                "the command text on that shell matches this action only"
                if compared
                else "the command texts match as far as they are visible; part of them is masked or shortened"
            )
            return {
                "level": "strong" if compared else "tentative",
                "action_id": candidates[0]["id"],
                "candidates": [candidates[0]["id"]],
                "basis": [
                    "process lineage leads to a shell with the agent's launch wrapper",
                    text,
                    "the shell started while the action was open",
                ],
            }
        if candidates:
            return _none("several open actions ran the same command", candidates)
        return _none("the shell was started by an agent, but its command matches no imported action")
    if p["launch_kind"] == "powershell":
        candidates = shells.open_powershell(at)
        if len(candidates) == 1:
            return {
                "level": "tentative",
                "action_id": candidates[0]["id"],
                "candidates": [candidates[0]["id"]],
                "basis": [
                    "process lineage leads to a PowerShell with the agent's launch wrapper",
                    "only one PowerShell action was open at that time",
                    "Claude Code does not expose the PowerShell command text to process telemetry",
                ],
            }
        if candidates:
            return _none("several PowerShell actions were open and the command text is not visible", candidates)
    return _none("the process was started by an agent, but no imported action accounts for it")


def _one_process_per_action(linked: dict[str, dict], roots: dict[str, dict]) -> None:
    """One tool call starts one shell. If two shells claim the same action, neither claim is safe."""
    claims: dict[str, list[str]] = defaultdict(list)
    for guid, link in roots.items():
        if link["action_id"]:
            claims[link["action_id"]].append(guid)
    for action_id, guids in claims.items():
        if len(guids) > 1:
            weak = _none("more than one agent shell matches this action")
            weak["candidates"] = [action_id]
            bad = [roots[g] for g in guids]
            for guid, link in linked.items():
                if any(link is b for b in bad):
                    linked[guid] = weak


def _same_command(recorded: str, observed: str) -> bool:
    recorded, observed = recorded.strip(), observed.strip()
    # Two redactors may mask slightly different spans of the same secret, so every mask stands for one
    # unknown word. Searching part by part takes linear time, whatever the text contains.
    parts = re.split(f"(?:{re.escape(MASK)})+", recorded)
    if len(parts) == 1:
        return recorded == observed
    if sum(len(x) for x in parts) < 12 or not observed.startswith(parts[0]) or not observed.endswith(parts[-1]):
        return False
    at, last = len(parts[0]), len(observed) - len(parts[-1])
    for part in parts[1:-1]:
        found = observed.find(part, at + 1, last)
        if found < 0 or re.search(r"\s", observed[at:found]):
            return False
        at = found + len(part)
    return at < last and not re.search(r"\s", observed[at:last])


def link_network(
    observations: list[dict], actions: list[dict], processes: dict[str, dict], sessions: list[dict]
) -> dict:
    by_id = {a["id"]: a for a in actions}
    known_sessions = {s["id"] for s in sessions}
    spans = [(s["id"], _seconds(s["start"]) - NEARBY, _seconds(s["end"]) + NEARBY) for s in sessions if s["start"]]
    by_host: dict[str, list] = defaultdict(list)
    for a in actions:
        if a["ts"] and a["status"] != "refused":
            for h in a["hosts"]:
                by_host[h["host"]].append((a, *_window(a, NEARBY)))
    links = {}
    for o in observations:
        at = _seconds(o["ts"])
        nearby = [session for session, start, end in spans if start <= at <= end]
        link = None
        if o["session_id"]:
            link = _none("the source recorded the session id")
            link["level"] = "exact"
            link["session_id"] = o["session_id"]
            if o["session_id"] not in known_sessions:
                link["basis"].append("that session is not among the imported transcripts")
        elif o["process_guid"] and o["process_guid"] in processes:
            link = dict(processes[o["process_guid"]])
        elif o["process_guid"]:
            link = _none("the start of this process was not recorded, so its lineage is unknown")
        elif o["pid"] or o["image"]:
            link = _none("the record names a process, but not in a way that leads to an action")
        else:
            link = _by_host(o, [a for a, start, end in by_host.get(o["host"], []) if start <= at <= end])
        action = by_id.get(link["action_id"])
        if action:
            link["session_id"] = action["session_id"]
        link["sessions_active"] = nearby
        link["host"], link["host_basis"] = o["host"], o["host_basis"]
        links[o["key"]] = link
    return links


def _by_host(o: dict, candidates: list[dict]) -> dict:
    """Without a process id, only an open action that names the same host is a candidate."""
    if not o["host"]:
        return _none("the record has neither a process id nor a host name")
    if len(candidates) == 1:
        return {
            "level": "tentative",
            "action_id": candidates[0]["id"],
            "candidates": [candidates[0]["id"]],
            "basis": [
                "one action names the same host at about the same time",
                "the record has no process id",
            ],
        }
    if candidates:
        return _none("several actions name this host and the record has no process id", candidates)
    return _none("the record has no process or session id and no action names this host")


def _none(reason: str, candidates: list[dict] | None = None, **flags: bool) -> dict:
    return {
        "level": "none",
        "action_id": None,
        "candidates": [c["id"] for c in candidates or []],
        "basis": [reason],
        **flags,
    }

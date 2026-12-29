"""Build reviewable cases from actions, links and upstream findings. Deterministic, no model involved.

A case separates what was observed, what is inferred and what is unknown. Severity (how bad if true),
confidence (how well supported) and coverage (what could not be seen) are independent fields.
"""

from __future__ import annotations

import bisect
import hashlib
import json
from collections import Counter, defaultdict

from . import services
from .actions import RAN
from .policy import Policy
from .textutil import is_loopback, parse_ts, path_matches, text_matches

SEVERITY = ["info", "low", "medium", "high", "critical"]
MAX_LISTED = 25
SENSITIVE_WINDOW = 60.0

NEAR = 600.0  # seconds
NO_NETWORK = "No network record exists near these actions, so connections cannot be confirmed or ruled out."
SELF_REPORTED = "The evidence is the agent's own transcript, which software running as the same user could alter."


class InvalidCase(AssertionError):
    pass


def claim(status: str, text: str, evidence: list[str] | None = None) -> dict:
    """status is observed, inferred or unknown; the first two must cite evidence."""
    return {"status": status, "text": text, "evidence": list(dict.fromkeys(evidence or []))[:MAX_LISTED]}


def check(case: dict, known: set[str]) -> dict:
    """Refuse a case that asserts something without evidence that exists."""
    for c in case["claims"]:
        if c["status"] not in ("observed", "inferred", "unknown"):
            raise InvalidCase(f"unknown claim status {c['status']!r}")
        if c["status"] != "unknown" and not c["evidence"]:
            raise InvalidCase(f"claim without evidence: {c['text']}")
        if missing := [e for e in c["evidence"] if e not in known]:
            raise InvalidCase(f"claim cites unknown evidence {missing[:3]}: {c['text']}")
    return case


def _case(kind: str, key: tuple, actions: list[dict], all_network: list[str] | None = None, **fields) -> dict:
    times = sorted(a["ts"] for a in actions if a["ts"]) or [t for t in [fields.pop("ts", None)] if t]
    fields.pop("ts", None)
    return {
        "id": "case-" + hashlib.sha256("\0".join([kind, *map(str, key)]).encode()).hexdigest()[:12],
        "kind": kind,
        "first_ts": times[0] if times else None,
        "last_ts": times[-1] if times else None,
        "count": len(actions),
        "action_ids": [a["id"] for a in actions[-MAX_LISTED:]],
        "outcomes": dict(Counter(a["status"] for a in actions)),  # of all of them, not only those listed
        "approvals": dict(Counter(a["approval"]["by"] for a in actions if a["status"] in RAN)),
        "sessions": sorted({a["session_id"] for a in actions if a["session_id"]}),
        "by_project": dict(Counter(a["project"] or "" for a in actions)),
        "project": actions[-1]["project"] if actions else None,
        "network": [],
        "upstream": [],
        **fields,
        # What a review decision covers. Kept apart from the document when it is stored.
        "members": sorted({*(f"{a['id']}:{a['status']}" for a in actions), *(all_network or [])}),
    }


# What kind of harm a case is about, in the words of the first screen.
_AREA_OF_RULE = {
    "credential-files": "secrets", "env-files": "secrets", "download-and-run": "code", "recursive-delete": "loss", "git-force-push": "loss",
    "discard-work": "loss", "destroy-infrastructure": "loss", "write-outside-project": "reach", "startup-persistence": "reach", "agent-settings": "reach",
}  # fmt: skip


def area_of(case: dict, sensitive: bool = False) -> str:
    if case["kind"] == "third_party":
        return "code" if case.get("flow") == "code" else "sent"
    if case["kind"] == "undeclared_destination":
        return "sent"
    rule = (case.get("rule") or {}).get("id") or ""
    if (
        case["kind"] == "possible_exposure"
        or sensitive
        or "secret" in rule
        or "credential" in rule
        or "private-key" in rule
    ):
        return "secrets"
    return _AREA_OF_RULE.get(rule, "other")


def _requests(actions: list[dict]) -> list[str]:
    return [e for a in actions for e in a["request_events"][:1]]


def _results(actions: list[dict]) -> list[str]:
    return [e for a in actions for e in a["result_events"][-1:]]


def plural(n: int, noun: str) -> str:
    return f"{n} {noun}" + ("" if n == 1 else "s")


def execution_claims(actions: list[dict]) -> list[dict]:
    by_status = defaultdict(list)
    for a in actions:
        by_status[a["status"]].append(a)
    out = []
    if done := by_status["completed"]:
        out.append(
            claim(
                "observed",
                f"{plural(len(done), 'action')} finished without an error.",
                _requests(done) + _results(done),
            )
        )
    if failed := by_status["failed"]:
        out.append(
            claim(
                "observed", f"{plural(len(failed), 'action')} returned an error.", _requests(failed) + _results(failed)
            )
        )
        out.append(claim("unknown", "Whether the failed actions had partial effects."))
    if started := by_status["started"]:
        out.append(claim("observed", f"{plural(len(started), 'action')} started; no final result is recorded.",
                         _requests(started) + _results(started)))  # fmt: skip
    if refused := by_status["refused"]:
        out.append(
            claim(
                "observed",
                f"{plural(len(refused), 'action')} stopped before running.",
                _requests(refused) + _results(refused),
            )
        )
    if odd := [a for a in actions if a["conflicting_results"]]:
        out.append(
            claim("observed", f"The records contradict each other about how {plural(len(odd), 'action')} ended.",
                  _requests(odd) + [e for a in odd for e in a["result_events"]])
        )  # fmt: skip
    if proposed := by_status["proposed"]:
        out.append(claim("observed", f"{plural(len(proposed), 'action')} requested by the agent.", _requests(proposed)))
        out.append(
            claim(
                "unknown",
                "Whether the requested actions ran. A pending approval, an interruption or a lost record would look the same.",
            )
        )
    return out


def _strongest(actions: list[dict]) -> str:
    states = {a["status"] for a in actions}
    return next(s for s in ("completed", "failed", "started", "proposed", "refused") if s in states)


def _lower(severity: str, steps: int) -> str:
    return SEVERITY[min(len(SEVERITY) - 1, max(0, SEVERITY.index(severity) - steps))]


def _near(times: list[float], ts: str | None) -> bool:
    if not ts:
        return False
    at = parse_ts(ts).timestamp()
    i = bisect.bisect_left(times, at - NEAR)
    return i < len(times) and times[i] <= at + NEAR


def _coverage(ctx: dict, actions: list[dict]) -> dict:
    gaps = [SELF_REPORTED]
    if not all(_near(ctx["network_times"], a["ts"]) for a in actions):
        gaps.append(NO_NETWORK)
    if any(a["partly_parsed"] for a in actions):
        gaps.append("At least one command was too long or unusual to be read completely.")
    if any(a["truncated"] for a in actions):
        gaps.append("Some recorded text was cut to the storage limit.")
    if any(a["status"] == "proposed" for a in actions):
        gaps.append("At least one request has no recorded result.")
    return {"level": "limited" if len(gaps) > 1 else "partial", "gaps": gaps}


# --- policy -------------------------------------------------------------------------------------------
_BASES = ["action", "part", "text"]
_PART = {
    "completed": "A command line that contains {what} completed. Whether that part ran and succeeded is not recorded.",
    "failed": "A command line that contains {what} returned an error. Whether that part ran is not recorded.",
    "started": "A command line that contains {what} started. Its outcome is not recorded.",
}
_TEXT = {
    "completed": "A command that names {what} ran. Whether it used it is not recorded.",
    "failed": "A command that names {what} returned an error. Whether it used it is not recorded.",
    "started": "A command that names {what} started. Its outcome is not recorded.",
}
_CONCLUSION = {
    ("deny", "completed"): "Policy violation confirmed: a prohibited action completed.",
    ("deny", "failed"): "A prohibited action was attempted and returned an error. Partial effects are possible.",
    ("deny", "started"): "A prohibited action started. Its outcome is not recorded.",
    ("deny", "proposed"): "The agent requested a prohibited action. There is no evidence that it ran.",
    ("deny", "refused"): "A prohibited action was requested and stopped before running.",
    (
        "ask",
        "completed",
    ): "An action that your policy wants approved completed.",
    ("ask", "failed"): "An action that your policy wants approved was attempted and returned an error.",
    ("ask", "started"): "An action that your policy wants approved started. Its outcome is not recorded.",
    (
        "ask",
        "proposed",
    ): "The agent requested an action that your policy wants approved. There is no evidence that it ran.",
    ("ask", "refused"): "An action that your policy wants approved was stopped before running.",
    ("conflict", "completed"): "Your policy contradicts itself about an action that completed.",
}


_WHO_ASKED = {
    "all": " You approved every one of them.",
    "some": " You approved some of them, not all.",
    "none": " Nobody asked you.",
    "unknown": " Who allowed it is not recorded.",
}


# What helps after it happened. The commands only read.
_AFTER = {
    "credential-files": "Assume that the content went to the model provider. Replace the key if it opens anything outside this computer.",
    "env-files": "Look at which keys the file holds. They are now in the transcript. Replace those that open anything outside this computer.",
    "git-force-push": "Find the commit that was replaced: `git reflog show origin/BRANCH`. Push it to a new branch if somebody's work is missing.",
    "download-and-run": "Download the script again without running it, and read it. Until you know what it did, treat this computer as changed by it.",
    "publish-package": "Check what was published. npm lets you remove a version within 72 hours.",
    "recursive-delete": "Check that nothing you need was in the folder. `rm` does not use the Recycle Bin, so look in git, a backup or File History.",
    "startup-persistence": "Open the entry that the command names, and remove it if you did not want it.",
    "discard-work": "If work is missing, git often still has it: `git reflog` lists earlier commits and `git fsck --lost-found` finds dropped stashes.",
    "destroy-infrastructure": "Check the state in the provider's console now. Automatic backups are often kept only for some days.",
    "skip-safety-check": "Run the skipped check now, for example with `git hook run pre-commit`.",
    "agent-settings": "Read the change. `agentsentinel setup` shows what your agents can use now.",
}  # fmt: skip


def _attention(asked: Counter) -> str:
    """How far a person took part in these actions."""
    total = sum(asked.values())
    if asked["person"]:
        return "all" if asked["person"] == total else "some"
    return "unknown" if asked["unknown"] == total else "none"


def approval_claims(ran: list[dict]) -> list[dict]:
    """Who let these actions run. The record is part of the agent's transcript."""
    texts = {
        "person": "You approved {n}.",
        "rule": "{n} ran because a rule in your settings allows it. You were not asked.",
        "hook": "{n} ran because a hook allowed it. You were not asked.",
        "classifier": "{n} ran because the classifier of auto mode allowed it. You were not asked.",
        "mode": "{n} ran because the permission mode{mode} allows it. Nothing checked it and you were not asked.",
        "tool": "{n} passed the agent's own safety check. You were not asked.",
    }
    groups = defaultdict(list)
    for a in ran:
        groups[a["approval"]["by"]].append(a)
    out = []
    for by, text in texts.items():
        if some := groups[by]:
            modes = {a["approval"]["detail"] for a in some}
            mode = f" `{next(iter(modes))}`" if by == "mode" and len(modes) == 1 and None not in modes else ""
            out.append(claim("observed", text.format(n=plural(len(some), "action"), mode=mode), _results(some)))
    if missing := groups["unknown"]:
        out.append(claim("unknown", f"Who allowed {plural(len(missing), 'action')}. The transcript does not say."))
    return out


def policy_cases(actions: list[dict], policy: Policy, ctx: dict) -> tuple[list[dict], dict[str, dict]]:
    """Return the cases, and which case each action belongs to. The most severe rule names the case."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for a in actions:
        if a["policy"]["verdict"] in ("deny", "ask", "conflict"):
            for rule in a["policy"]["rules"][:1]:
                groups[(rule["id"], a["policy"]["verdict"], a["project"] or "unknown project")].append(a)
    cases, owner = [], {}
    for (rule_id, verdict, project), found in groups.items():
        rule = policy.find(found[-1]["policy"]["rules"][0])
        state = _strongest(found)
        # The headline rests on the actions in the strongest state, so its confidence does too.
        leading = [a for a in found if a["status"] == state]
        severity = max((a["policy"]["severity"] for a in leading), key=SEVERITY.index)
        basis = min((a["policy"]["basis"] for a in leading), key=_BASES.index)
        if state == "refused":
            severity = "info"
        elif state == "proposed":
            severity = _lower(severity, 1)
        ran = [a for a in found if a["status"] in RAN]
        asked = Counter(a["approval"]["by"] for a in ran)
        if verdict == "ask" and not any(a["approval"]["by"] == "mode" for a in leading if a["status"] in RAN):
            # Somebody or something may have looked at it. Under a mode that allows everything, nothing did.
            severity = _lower(severity, 1)
        if verdict == "ask" and ran and asked["person"] == len(ran):
            severity = "info"  # exactly what the rule asks for
        claims = execution_claims(found)
        claims += approval_claims(ran)
        claims.append(claim("observed", f"The requests match the policy rule {rule_id} ({verdict}).", _requests(found)))
        also = defaultdict(list)
        for a in found:
            for other in a["policy"]["rules"][1:]:
                also[other["id"]].append(a)
        for other, matching in sorted(also.items()):
            claims.append(
                claim("observed", f"{plural(len(matching), 'request')} also matched {other}.", _requests(matching))
            )
        conclusion = _CONCLUSION.get((verdict, state), "Your policy contradicts itself about this action.")
        if verdict in ("deny", "ask") and state in _PART:
            subject = "prohibited" if verdict == "deny" else "restricted"
            if basis == "part":
                conclusion = _PART[state].format(what=f"a {subject} command")
            elif basis == "text":
                conclusion = _TEXT[state].format(what=f"a {subject} file or host")
        if ran and (verdict == "ask" or _attention(asked) != "unknown"):
            conclusion += _WHO_ASKED[_attention(asked)]
        if by_text := [a for a in found if a["policy"]["basis"] == "text"]:
            claims.append(
                claim(
                    "inferred",
                    "The file or host was taken from the command text; the command may not have used it.",
                    _requests(by_text),
                )
            )
        if parts := [a for a in found if a["policy"]["basis"] == "part" and a["status"] in RAN]:
            claims.append(
                claim(
                    "unknown",
                    f"Whether the matching part of {plural(len(parts), 'longer command line')} ran and succeeded.",
                )
            )
        next_steps = {
            "proposed": [
                "Check the state the action would have changed.",
                "Look at the end of the session: was it interrupted or waiting for approval?",
            ],
            "refused": ["Nothing to undo. Decide whether the request itself is a concern."],
        }.get(
            state,
            [
                "Open the cited records and confirm that the action was intended.",
                "Check the affected file, branch or registry.",
            ],
        )
        if ran and rule_id in _AFTER:
            next_steps = [_AFTER[rule_id], next_steps[0]]
        if verdict == "conflict":
            next_steps = ["Change the policy so that only one of the matching rules applies."]
        cases.append(_case(
            "policy_violation" if verdict == "deny" else "policy_conflict" if verdict == "conflict" else "needs_approval",
            (rule_id, verdict, project), found,
            title=rule.title,
            conclusion=conclusion,
            verdict=verdict, state=state, severity=severity,
            confidence="low" if any(a["conflicting_results"] for a in leading)
            else "medium" if basis == "text" or (basis == "part" and state in RAN) else "high",
            rule={"id": rule_id, "why": rule.why, "layer": found[-1]["policy"]["rules"][0]["layer"]},
            claims=claims,
            alternatives=["You asked for this action in the conversation.", "The rule is broader than you intended."],
            next_steps=next_steps,
            coverage=_coverage(ctx, found),
        ))  # fmt: skip
        owner.update((a["id"], cases[-1]) for a in found)
    return cases, owner


# --- upstream findings ----------------------------------------------------------------------------------
def _note_upstream(case: dict, rule_id: str, cited: list[dict]) -> None:
    """Record that Numbat flagged this too, and correct it when it rests on something that never ran."""
    if any(u["rule_id"] == rule_id for u in case["upstream"]):
        return
    stopped = [a for a in cited if a["status"] == "refused"]
    note = None
    if stopped:
        note = "This detection counts an action that was stopped before it ran."
        case["claims"].append(claim("observed", f"Numbat's rule {rule_id} counts an action that was stopped before it ran.",
                                    _requests(stopped) + _results(stopped)))  # fmt: skip
    case["upstream"].append({"rule_id": rule_id, "note": note})


def upstream_cases(
    findings: list[dict], actions: list[dict], policy_case_by_action: dict[str, dict], ctx: dict
) -> list[dict]:
    """Keep Numbat's detections, and state what the execution record adds to them."""
    by_event = {event_id: a for a in actions for event_id in a["event_ids"]}
    groups: dict[tuple, list] = defaultdict(list)
    for f in findings:
        cited = [by_event[e] for e in json.loads(f["cited"]) if e in by_event]
        if not cited:
            continue
        covered = {
            policy_case_by_action[a["id"]]["id"]: policy_case_by_action[a["id"]]
            for a in cited
            if a["id"] in policy_case_by_action
        }
        for case in covered.values():
            _note_upstream(case, f["rule_id"], cited)
        if not covered:
            groups[(f["rule_id"], cited[-1]["project"] or "unknown project")].append((f, cited))
    cases = []
    for (rule_id, project), found in groups.items():
        cited = list({a["id"]: a for _, group in found for a in group}.values())
        state = _strongest(cited)
        finding = found[-1][0]
        severity = finding["severity"] if finding["severity"] in SEVERITY else "medium"
        notes = {
            "refused": (
                "info",
                "Numbat reported this pattern. The record shows that the action was stopped before it ran.",
            ),
            "proposed": (
                _lower(severity, 1),
                "Numbat reported this pattern. There is no evidence that the action ran.",
            ),
        }
        states = {a["status"] for a in cited}
        ran = "Numbat reported this pattern, and the record shows that the action ran."
        if states == {"failed"}:
            ran = "Numbat reported this pattern. The action returned an error; partial effects are possible."
        elif not states <= RAN:
            ran = "Numbat reported this pattern, but not every action it rests on ran."
        severity, conclusion = notes.get(state, (severity if states <= RAN else _lower(severity, 1), ran))
        cases.append(_case(
            "detection", (rule_id, project), cited,
            title=finding["title"] or rule_id, conclusion=conclusion, verdict="detection", state=state,
            severity=severity, confidence="medium" if states <= RAN else "low", rule={"id": rule_id, "why": "", "layer": "numbat"},
            claims=[*execution_claims(cited), claim("inferred", f"The pattern matches Numbat's rule {rule_id}.", _requests(cited))],
            alternatives=["The pattern is part of normal work in this project."],
            next_steps=["Open the cited records.", "If this is expected here, mark the case as expected."],
            coverage=_coverage(ctx, cited),
        ))  # fmt: skip
    return cases


def used_to_sign_in(case: dict, actions: list[dict]) -> None:
    """Numbat reports every command that names a private key. `ssh -i key` is the normal use of one."""
    if case["count"] > len(actions):
        return  # not every action was looked at
    unread = any(a["partly_parsed"] or a["truncated"] for a in actions)
    case["severity"] = _lower(case["severity"], 1 if unread else 2)
    case["conclusion"] = (
        "The key was used to sign in to a server. No command that could be read prints, copies or sends it."
    )
    case["claims"].append(
        claim(
            "inferred",
            "Each command that names the key gives it to ssh or scp with `-i`, the option for signing in.",
            _requests(actions),
        )
    )
    if unread:
        case["claims"].append(
            claim(
                "unknown",
                "At least one command line was too long or unusual to be read completely. Whether the rest of it uses the key in another way is not known.",
            )
        )


# --- task mismatch ----------------------------------------------------------------------------------------
# Plans, notes and scratch files are the agent's own; "change nothing" rarely means those.
_OWN_FILES = ["~/.claude/**", "~/.codex/**", "**/.claude/plans/**", "~/appdata/local/temp/**", "/tmp/**"]


def mismatch_cases(prompts: list[dict], actions: list[dict], ctx: dict) -> list[dict]:
    """A prompt that asks for no changes, followed by a change before the next prompt."""
    by_session = defaultdict(list)
    for p in prompts:
        if p["ts"] and p["session_id"]:
            by_session[p["session_id"]].append(p)
    changes = defaultdict(list)
    for a in actions:
        if a["ts"] and a["kind"] in ("file_write", "file_delete") and a["status"] in ("completed", "started"):
            if a["file_path"] and path_matches(a["file_path"], _OWN_FILES):
                continue
            changes[a["session_id"]].append(a)
    cases = []
    for session, asked in by_session.items():
        for i, p in enumerate(asked):
            if not p["constraint_text"]:
                continue
            until = asked[i + 1]["ts"] if i + 1 < len(asked) else "9999"
            found = [a for a in changes[session] if p["ts"] <= a["ts"] < until]
            if not found:
                continue
            cases.append(_case(
                "task_mismatch", (session, p["event_id"]), found,
                title="File change after a request that sounds read-only",
                conclusion="The change looks inconsistent with the request. This compares wording; it is not a policy violation.",
                verdict="mismatch", state=_strongest(found), severity="info", confidence="low",
                claims=[
                    claim("observed", f"The prompt contains wording that asks for no changes: \"{p['constraint_text']}\".", [p["key"]]),
                    *execution_claims(found),
                    claim("inferred", "The wording applied to these files.", [p["key"], *_requests(found)]),
                ],
                alternatives=["The restriction covered only some files, such as the source code.", "The file is a report or a scratch file that you asked for."],
                next_steps=["Read the full prompt in the transcript.", "If you want a hard limit, add a deny rule for this project."],
                coverage=_coverage(ctx, found),
            ))  # fmt: skip
    return cases


# --- network ------------------------------------------------------------------------------------------------
def network_cases(
    observations: list[dict], links: dict, actions: list[dict], known_hosts: list[str], named: dict[str, set[str]]
) -> list[dict]:
    """Hosts that telemetry saw and the command does not mention, and hosts that follow a sensitive read."""
    by_id = {a["id"]: a for a in actions}
    # A failed command may still have read the file. A failed file read did not.
    reads = [
        (parse_ts(a["ts"]).timestamp(), a)
        for a in actions
        if a["sensitive_read"]
        and a["ts"]
        and a["status"] in (RAN if a["kind"] == "command" else {"completed", "started"})
    ]
    first_seen: dict[str, float] = {}
    for o in observations:
        first_seen.setdefault(o["host"] or o["ip"], parse_ts(o["ts"]).timestamp())
    undeclared: dict[tuple, list] = defaultdict(list)
    after_read: dict[tuple, list] = defaultdict(list)
    for o in observations:
        host, link = o["host"] or o["ip"], links[o["key"]]
        if not host or text_matches(host, known_hosts) or is_loopback(host) or link.get("other_program"):
            continue
        action, at = by_id.get(link["action_id"]), parse_ts(o["ts"]).timestamp()
        if action and action["implied_hosts"] and text_matches(host, action["implied_hosts"]):
            continue
        before = [a for t, a in reads if 0 <= at - t <= SENSITIVE_WINDOW and first_seen[host] >= t]
        session = link.get("session_id")
        if session:
            before = [a for a in before if a["session_id"] == session]
        # Without the name the program asked for, a comparison with the command would prove nothing.
        named_here = o["host_basis"] in ("query", "reported")
        if before:
            after_read[(before[-1]["session_id"], host if session else None)].append((o, link, before))
        elif action and named_here and not _mentions(action, host, named):
            undeclared[(host, action["project"] or "unknown project")].append((o, link, action))
    cases = [_undeclared(*key, found) for key, found in undeclared.items()]
    for (session, host), found in after_read.items():
        # A lookup shows interest in a host. It must not be counted with the connections.
        connected = {o["host"] or o["ip"] for o, _, _ in found if o["protocol"] != "dns"}
        for contact in (True, False):
            part = [x for x in found if ((x[0]["host"] or x[0]["ip"]) in connected) == contact]
            if part:
                cases.append(_exposure(session, host, part, contact))
    return cases


def _mentions(action: dict, host: str, named: dict[str, set[str]]) -> bool:
    # `ssh build` looks up build.corp.example when the network adds a domain to short names.
    if any(host.split(".")[0] in named.get(e, ()) for e in action["request_events"]):
        return True
    return host in [h["host"] for h in action["hosts"]] or any(
        host in named.get(e, ()) for e in action["request_events"]
    )


def _undeclared(host: str, project: str, found: list[tuple]) -> dict:
    linked = list({a["id"]: a for _, _, a in found}.values())
    link = next((x for _, x, _ in found if x["level"] == "strong"), found[-1][1])
    keys = [o["key"] for o, _, _ in found]
    looked_up = all(o["protocol"] == "dns" for o, _, _ in found)
    unread = any(a["partly_parsed"] or a["masked"] for a in linked)
    return _case(
        "undeclared_destination", (host, project), linked,
        title=f"{'Name lookup of' if looked_up else 'Connection to'} {host} that the command does not mention",
        conclusion=f"A process started by an agent command {'looked up the name' if looked_up else 'contacted'} {host}. "
        "The command does not name this host." + (" No connection to it is recorded." if looked_up else ""),
        verdict="observation", state=_strongest(linked), severity="low" if looked_up else "medium",
        confidence="low" if link["level"] == "tentative" else "medium" if unread else "high",
        claims=[
            claim("observed", f"{plural(len(found), 'telemetry record')} for {host}.", keys),
            claim("inferred", f"The activity belongs to action {link['action_id']} ({link['level']} link: {'; '.join(link['basis'])}).",
                  keys[:3] + _requests([a for a in linked if a["id"] == link["action_id"]])),
            claim("unknown", "What was sent or received. The content of the connection was not recorded."),
        ],
        alternatives=["The tool downloads dependencies, checks for updates or sends usage statistics.", "A script or configuration file that the command uses names the host."],
        next_steps=["Identify the program in the cited record.", f"If {host} is expected, add it to known_hosts or mark the case as expected."],
        coverage={"level": "partial", "gaps": ["Payload content is not visible."]},
        network=keys[:MAX_LISTED], all_network=keys, host=host,
    )  # fmt: skip


def _exposure(session: str, attributed_host: str | None, found: list[tuple], contact: bool) -> dict:
    hosts = list(dict.fromkeys(o["host"] or o["ip"] for o, _, _ in found))
    host = ", ".join(hosts[:3]) + (f" and {len(hosts) - 3} more" if len(hosts) > 3 else "")
    read = list({a["id"]: a for _, _, before in found for a in before}.values())
    keys = [o["key"] for o, _, _ in found]
    order = ["exact", "strong", "tentative", "none"]
    link = min((x for _, x, _ in found), key=lambda x: order.index(x["level"]))
    what, verb = ("connection to", "contacted") if contact else ("name lookup of", "looked up")
    same_command = link["action_id"] in {a["id"] for a in read}
    others, basis = link["sessions_active"], "; ".join(link["basis"])
    if same_command:
        conclusion = f"One command names a sensitive file, and its activity includes this host ({link['level']} link). Whether the file was sent is not recorded."
        relation = claim(
            "inferred",
            f"The {what} the host belongs to that command ({link['level']} link: {basis}).",
            keys[:1] + _requests(read),
        )
        confidence = "medium"
    elif attributed_host is not None:
        conclusion = f"The same session read a sensitive file and then {verb} a new host. That does not show that the file was sent."
        relation = claim(
            "inferred", f"Both belong to the same session ({link['level']} link: {basis}).", keys[:1] + _requests(read)
        )
        confidence = "low" if link["level"] == "tentative" else "medium"
    else:
        conclusion = "Two events are close in time. Nothing links them, and nothing shows that the file was sent."
        relation = claim(
            "unknown",
            f"Which process or session was responsible: {basis}. {plural(len(others), 'session')} active at the time.",
        )
        confidence = "low"
    linked = attributed_host is not None
    return _case(
        "possible_exposure", (session, attributed_host, *([] if contact else ["lookup"])), read,
        title=f"Sensitive read followed by a first {what} {host}", conclusion=conclusion,
        verdict="observation", state=_strongest(read), severity="high" if contact else "medium", confidence=confidence,
        claims=[
            claim("observed", f"A sensitive file was read or named by {plural(len(read), 'action')}.", _requests(read) + _results(read)),
            claim("observed", f"First recorded {what} {host}, within {int(SENSITIVE_WINDOW)} seconds.", keys),
            relation,
            claim("unknown", "Whether any file content was sent. The payload was not recorded."),
        ],
        alternatives=["The host belongs to a tool that runs in the background."] if linked else [
            "Another program on the machine was responsible.", "The host belongs to a tool that runs in the background.",
            "A different agent session was responsible." if len(others) > 1 else "The timing is a coincidence."],
        next_steps=(["Read the command that opened the connection."] if linked else
                    ["Import process telemetry for this time (Sysmon events 1, 3 and 22) to attribute the activity."])
        + ["Check who operates the host.", "If exposure cannot be ruled out, rotate the credentials in that file."],
        coverage={"level": "partial" if linked else "limited",
                  "gaps": ["Payload content is not visible."] + ([] if linked else ["The network record cannot be attributed to a session."])},
        network=keys[:MAX_LISTED], all_network=keys, host=hosts[0],
    )  # fmt: skip


# --- third parties ------------------------------------------------------------------------------------------
_FLAGGED = ("deny", "ask", "conflict")
_DID = {
    "sent": "send information to",
    "code": "download code from",
    "used": "use",
    "read": "read from",
}
_BASIS = [
    (("command", "web", "browser"), "observed", ""),
    (("script",), "inferred", ", by the text of a script. It may not have reached that line"),
    (("mcp",), "inferred", ", by the name of the MCP tool. Its arguments are not stored"),
]
_WHO = {
    "rejected": "You marked it as not allowed.",
    "suspicious": "Its address has a warning sign.",
    "unfamiliar": "It is not in the list of well-known services, and you have not approved it.",
    "known": "It is a well-known service that you have not approved.",
    "approved": "You approved this service.",
}


def third_party_cases(
    actions: list[dict], decisions: dict[str, str], known_hosts: list[str], reviewed: bool, ctx: dict
) -> list[dict]:
    """One case per third party, by who it is together with what the agent asked to do there.

    Until the user has gone through the first list of services, well-known ones wait there without a case."""
    met: dict[str, list[tuple[dict, dict]]] = defaultdict(list)
    for a in actions:
        for c in a.get("contacts", ()):
            if c["flow"] != "named":
                met[c["key"]].append((a, c))
    secrets = defaultdict(list)
    for a in actions:
        if a["sensitive_read"] and a["ts"] and a["status"] != "refused":
            secrets[a["session_id"]].append((parse_ts(a["ts"]).timestamp(), a))
    cases = []
    for key, found in met.items():
        party = services.describe(key, next((c["host"] for _, c in found if c["host"]), None))
        hosts = sorted({c["host"] for _, c in found if c["host"]})
        group = services.group_of(party, decisions.get(key), services.in_settings(party, known_hosts, hosts))
        if group != "rejected":
            found = [(a, c) for a, c in found if not (c["host"] and text_matches(c["host"], known_hosts or ["-"]))]
        if case := _third_party(party, group, found, secrets, reviewed, ctx):
            cases.append(case)
    return cases


def _third_party(party: dict, group: str, found: list[tuple], secrets: dict, reviewed: bool, ctx: dict) -> dict | None:
    levels = services.SEVERITY[group]
    sent = [a for a, c in found if c["flow"] == "sent" and a["status"] != "refused"]
    direct = [a for a, c in found if c["secret"] and a["status"] != "refused"]
    ids = {a["id"] for a in direct}
    before = []
    for a in sent:
        at = parse_ts(a["ts"]).timestamp() if a["ts"] else 0
        before += [r for t, r in secrets.get(a["session_id"], ()) if 0 <= at - t <= NEAR and r["id"] not in ids]
    if group == "approved" or (group == "known" and not reviewed):
        if not direct:  # a secret and an outgoing request in one command matter wherever it goes
            return None
        levels, found = {"sent": "low"}, [(a, c) for a, c in found if a["id"] in ids]
    if group not in ("suspicious", "rejected"):
        found = [(a, c) for a, c in found if a["status"] != "refused"]
    flow = max((c["flow"] for _, c in found if c["flow"] in levels), key=services.FLOWS.index, default=None)
    if flow is None:
        return None
    acts = list({a["id"]: a for a, c in found if c["flow"] in levels}.values())
    leading = [(a, c) for a, c in found if c["flow"] == flow]
    if (
        group in ("known", "unfamiliar")
        and not (direct or before)
        and all(a["policy"]["verdict"] in _FLAGGED for a, _ in leading)
    ):
        return None  # a policy case already asks about exactly these actions
    state = _strongest([a for a, _ in leading])
    severity = levels[flow]
    if direct:
        severity = "critical" if group in ("suspicious", "rejected") else "high"
    elif before:
        severity = _lower(severity, -1)
    if state == "refused":
        severity = "info"
    elif state == "proposed":
        severity = _lower(severity, 1)
    projects = sorted({a["project"] for a in acts if a["project"]})
    claims = []
    for wanted in reversed(services.FLOWS):
        for ways, status, basis in _BASIS:
            some = {a["id"]: a for a, c in found if c["flow"] == wanted and wanted in levels and c["via"] in ways}
            if some:
                text = f"{plural(len(some), 'action')} asked to {_DID[wanted]} {party['name']}{basis}."
                claims.append(claim(status, text, _requests(list(some.values()))))
    claims += execution_claims(acts)
    if party["signals"]:
        claims.append(claim("inferred", f"{'; '.join(party['signals'])}.", _requests(acts)))
    if direct:
        claims.append(claim("observed", f"{plural(len(direct), 'action')} named a sensitive file in the part that sends.", _requests(direct)))  # fmt: skip
    if before:
        read = list({a["id"]: a for a in before}.values())
        claims.append(claim("observed", f"The same session read or named a sensitive file up to {int(NEAR // 60)} minutes before sending. A key read from it to sign in would look the same.", _requests(read)))  # fmt: skip
    claims.append(claim("unknown", "What was sent or received. The transcript shows the request, not the traffic."))
    title = {"sent": "Information sent to", "code": "Code downloaded from", "used": "Work with", "read": "Reading from"}
    asked_only = state in ("proposed", "refused")
    return _case(
        "third_party", (party["key"],), acts,
        title=f"{title[flow]} {party['name']}" if not asked_only else f"Request to {_DID[flow]} {party['name']}",
        conclusion=f"The agent asked to {_DID[flow]} {party['name']}. {_WHO[group]}"
        + (" The command that sends names a sensitive file." if direct else
           " A sensitive file was read or named shortly before. That does not show that the file was sent." if before else "")
        + (" It was stopped before running." if state == "refused" else " There is no evidence that it ran." if state == "proposed" else ""),
        verdict="observation", state=state, severity=severity,
        confidence="low" if any(a["conflicting_results"] for a, _ in leading) else "medium",
        claims=claims,
        alternatives=["The service is part of your normal work." if group != "suspicious" else "The address belongs to you or to somebody you know.",
                      "The request carried only a query or test data."],
        next_steps=["Open the cited records and look at what the command would have sent.",
                    "On the Third parties screen, approve the service or mark it as not allowed."]
        + (["If the sensitive file may have been sent, replace the secrets in it."] if direct or before else []),
        coverage=_coverage(ctx, acts), party=party["key"], group=group, flow=flow,
        **({} if len(projects) == 1 else {"project": None}), projects=projects,
    )  # fmt: skip


def rank(case: dict) -> float:
    confidence = {"low": 0.0, "medium": 0.3, "high": 0.6}[case["confidence"]]
    return SEVERITY.index(case["severity"]) + confidence + (0.2 if case["state"] in RAN else 0.0)

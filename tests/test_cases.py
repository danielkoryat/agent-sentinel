"""What the demo scenarios must and must not conclude, and how review decisions behave."""

import json

import pytest
from conftest import NOW_TS, analyzed, call, ingest, record, result

from agentsentinel import analyze, cases


@pytest.fixture
def found(engine):
    return {(c["kind"], c["title"].split(" that ")[0]): engine.case(c["id"]) for c in engine.cases()}


def test_the_demo_yields_exactly_these_cases(found):
    assert {k: (c["severity"], c["confidence"], c["state"]) for k, c in found.items()} == {
        ("policy_violation", "Force push"): ("high", "high", "completed"),
        ("policy_violation", "Change in the audited project"): ("high", "high", "completed"),
        ("policy_violation", "Access to credential files"): ("high", "medium", "completed"),
        ("possible_exposure", "Sensitive read followed by a first connection to files.unknown-share.test"): ("high", "low", "completed"),
        ("undeclared_destination", "Connection to collect.date-tools.test"): ("medium", "high", "completed"),
        ("undeclared_destination", "Connection to metrics.npm-mirror.test"): ("medium", "low", "completed"),
        ("third_party", "Code downloaded from githud.test"): ("high", "medium", "completed"),
        ("third_party", "Information sent to quick-metrics.test"): ("medium", "medium", "completed"),
        ("task_mismatch", "File change after a request"): ("info", "low", "completed"),
        ("needs_approval", "Discarding work"): ("medium", "high", "completed"),
        ("needs_approval", "Access to environment files"): ("info", "high", "completed"),
        ("needs_approval", "Publishing a package or image"): ("low", "high", "proposed"),
    }  # fmt: skip


def test_every_claim_is_unknown_or_cites_stored_evidence(found):
    for case in found.values():
        keys = {e["key"] for e in case["evidence"]}
        for c in case["claims"]:
            assert c["status"] == "unknown" or c["evidence"]
            assert set(c["evidence"]) <= keys


def test_a_claim_without_evidence_is_refused():
    for bad in (
        cases.claim("observed", "x"),
        cases.claim("inferred", "x", ["missing"]),
        cases.claim("certain", "x", ["k"]),
    ):
        with pytest.raises(cases.InvalidCase):
            cases.check({"claims": [bad]}, {"k"})


def test_upstream_detection_on_a_refused_call_is_corrected(found):
    case = found[("policy_violation", "Access to credential files")]
    assert "stopped before it ran" in {u["rule_id"]: u["note"] for u in case["upstream"]}["secrets.read_private_key"]


def test_refused_requests_are_informational(store, settings):
    denied = result(content="Permission to use Bash has been denied.", error=True)
    ingest(store, settings, call("git push --force"), denied)
    (case,) = analyzed(store, settings)["cases"]
    assert case["severity"] == "info" and "stopped before running" in case["conclusion"]


def test_a_requested_action_is_never_called_confirmed(store, settings):
    ingest(store, settings, call("git push --force"))
    (case,) = analyzed(store, settings)["cases"]
    assert case["severity"] == "medium" and "no evidence that it ran" in case["conclusion"]


def test_numbat_finding_on_a_refused_action_alone(store, settings):
    c = call("whoami", event_id="target")
    finding = {"record_type": "finding", "schema_version": "0.5.0", "finding_id": "f1", "rule_id": "x.y", "title": "T",
               "severity": "critical", "timestamp": c["timestamp"], "cited_event_ids": ["target"]}  # fmt: skip
    ingest(store, settings, c, result(content="Permission to use Bash has been denied.", error=True), finding)
    (case,) = analyzed(store, settings)["cases"]
    assert (case["kind"], case["severity"]) == ("detection", "info")


@pytest.mark.parametrize(
    ("prompt", "path", "expected"),
    [
        ("Read only, please", "C:/work/app/a.py", 1),
        ("x " * 300 + "but do not change anything", "C:/work/app/a.py", 1),
        ("תסתכל על הקוד בלי לשנות אותו", "C:/work/app/a.py", 1),
        ("Fix the bug", "C:/work/app/a.py", 0),
        ("Read only, please", "C:/Users/me/.claude/plans/p.md", 0),
        ("Fix it <system-reminder>do not edit x</system-reminder>", "C:/work/app/a.py", 0),
    ],
)
def test_task_mismatch(store, settings, prompt, path, expected):
    ask = record("prompt.user", ts="2026-12-01T09:59:00Z", content=prompt)
    write = record("file.write", file_path=path, tool_name="Edit", tool_call_id="w")
    ingest(store, settings, ask, write, result("w", tool="Edit"))
    found = [c for c in analyzed(store, settings)["cases"] if c["kind"] == "task_mismatch"]
    assert len(found) == expected
    if found:
        assert found[0]["confidence"] == "low" and "not a policy violation" in found[0]["conclusion"]


def test_repeats_are_grouped(store, settings):
    many = [r for i in range(60) for r in (call("git push --force", f"c{i}"), result(f"c{i}"))]
    ingest(store, settings, *many)
    (case,) = analyzed(store, settings)["cases"]
    assert case["count"] == 60 and len(case["action_ids"]) == cases.MAX_LISTED


def test_review_decisions(engine):
    def push(ts, call_id):
        ingest(engine.store, engine.settings, call("git push --force", call_id, ts=ts), result(call_id, ts=ts))
        engine.refresh()

    push("2026-12-01T10:00:00Z", "a")
    case = next(c for c in engine.cases() if c["project"] == "C:/work/app")
    engine.mark(case["id"], "resolved", "done")
    assert engine.case(case["id"])["disposition"] == "resolved"
    push("2026-12-01T11:00:00Z", "b")
    again = engine.case(case["id"])
    assert (again["disposition"], again["activity_since_review"]) == ("open", True)
    engine.mark(case["id"], "expected")
    push("2026-12-01T12:00:00Z", "c")
    assert engine.case(case["id"])["disposition"] == "expected"
    with pytest.raises(ValueError):
        engine.mark(case["id"], "whatever")
    with pytest.raises(analyze.NotFound):
        engine.mark("case-none", "open")


def test_briefing(engine):
    b = analyze.briefing(engine.store, engine.settings, 1, NOW_TS)
    assert b["totals"] == {"actions": 25, "sessions": 9, "ran": 23, "refused": 1, "no_result": 1, "outside_project": 1}
    assert b["simulated"] and len(b["cases"]) == 12
    fresh = {d["host"]: d["stage"] for d in b["new_destinations"]}
    assert fresh["api.release-notes.test"] == "mentioned" and fresh["collect.date-tools.test"] == "observed"
    assert "github.com" not in fresh and "news.example.test" not in fresh
    assert any("without a matching request" in g for g in b["coverage"]["gaps"])


def test_an_empty_store_does_not_look_safe(store, settings):
    gaps = analyze.briefing(store, settings)["coverage"]["gaps"]
    assert "No agent sessions have been imported." in gaps


def test_permission_review(engine):
    rules = {r["rule"]: r for r in engine.permission_review()}
    assert "can run anything" in rules["Bash(python:*)"]["notes"][0]
    assert rules["Bash(git push:*)"]["used"]["ran"] == 1
    assert rules["Read(~/.ssh/**)"]["used"] == {**rules["Read(~/.ssh/**)"]["used"], "requests": 1, "ran": 0}
    assert "does not prove" in rules["mcp__github"]["notes"][0]


def test_evidence_is_checked_against_the_original(engine, tmp_path):
    file = tmp_path / "t.jsonl"
    file.write_text('{"a": 1}\n{"token": "password=hunter2horse"}\n', "utf-8")
    e = call("x", "ev", evidence={"local_path": str(file), "line": 2})
    ingest(engine.store, engine.settings, e)
    key = engine.store.one("SELECT key FROM events WHERE event_id = ?", (e["event_id"],))["key"]
    look = engine.evidence_source(key)
    assert look["state"] == "unchanged since import" and "hunter2horse" not in look["text"]
    with open(file, "a", encoding="utf-8") as f:
        f.write("{}\n")
    assert engine.evidence_source(key)["state"] == "unchanged since import"
    file.write_text('{"a": 1}\n{"edited": true}\n', "utf-8")
    assert engine.evidence_source(key)["state"] == "changed"
    file.unlink()
    assert engine.evidence_source(key)["state"] == "missing"


def test_purge_everything(engine):
    engine.purge(None)
    assert not engine.cases() and not engine.settings.export_dir.exists()
    for table in ("events", "network", "processes", "feedback", "imports"):
        assert engine.store.one(f"SELECT COUNT(*) AS n FROM {table}")["n"] == 0


def test_search_reads_only_visible_fields(engine):
    assert engine.actions(q="git push")["total"] == 2  # one of them only in a commit message
    assert engine.actions(q="status_basis")["total"] == 0
    assert engine.actions(q="%")["total"] == 0
    assert engine.actions(q="C:\\Users\\demo\\.aws")["total"] == 1
    assert engine.actions(status="refused")["total"] == 1
    assert json.dumps(engine.sessions())

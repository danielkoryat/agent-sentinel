"""Keeps docs/comparison.md true about Numbat's recorded output."""

import json

from conftest import FIXTURE

RECORDS = [json.loads(line) for line in FIXTURE.read_text("utf-8").splitlines()]
EVENTS = {r["event_id"]: r for r in RECORDS if r["record_type"] == "event"}


def test_numbat_reports_three_findings_and_two_rest_on_a_refused_read():
    cited = {
        r["rule_id"]: [EVENTS[e].get("file_path") for e in r["cited_event_ids"]]
        for r in RECORDS
        if r["record_type"] == "finding"
    }
    assert set(cited) == {"secrets.agent_read_env", "secrets.read_private_key", "chain.secret_read_then_egress"}
    key = "C:/Users/demo/.ssh/id_ed25519"
    assert key in cited["secrets.read_private_key"] and key in cited["chain.secret_read_then_egress"]
    call = next(e["tool_call_id"] for e in EVENTS.values() if e.get("file_path") == key)
    answer = next(e for e in EVENTS.values() if e.get("tool_call_id") == call and e["event_type"] == "tool.result")
    assert "denied" in answer["tool_result"]


def test_numbat_records_powershell_as_a_generic_call_and_calls_a_damaged_scan_complete():
    shells = [e for e in EVENTS.values() if e.get("tool_name") == "PowerShell" and "tool_input" in e]
    assert shells and {e["event_type"] for e in shells} == {"tool.call"} and not any(e.get("command") for e in shells)
    summary = RECORDS[-1]
    assert summary["status"] == "complete" and summary["diagnostics"] > 0


def test_numbat_does_not_say_who_approved_a_call(engine):
    text = FIXTURE.read_text("utf-8")
    assert "bypassPermissions" not in text and "permissionDecision" not in text
    lost = next(c for c in engine.cases() if (c.get("rule") or {}).get("id") == "discard-work")
    assert "Nobody asked you" in lost["conclusion"] and "reflog" in json.dumps(lost["next_steps"])


def test_the_demo_holds_what_the_table_says(engine):
    engine.scan("setup", "all")
    assert len(engine.secrets()) == 3 and len(engine.setup()["findings"]) == 5
    assert len(engine.setup()["ledger"]["not_in_transcript"]) == 1  # one session, two calls


def test_agentsentinel_says_the_import_was_partial(engine):
    # The recording has no stderr, so the damaged line shows up here as the unmatched result.
    assert any("without a matching request" in g for g in engine.coverage()["gaps"])

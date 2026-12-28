"""Attribution of network records. A wrong link is worse than no link."""

import json

from conftest import analyzed, call, ingest, record, result

from agentsentinel import telemetry
from agentsentinel.demo import BASH, CLAUDE, NODE, Sysmon, bash_launch
from agentsentinel.textutil import parse_ts

AGENT = "{11111111-1111-4111-8111-111111111111}"


def at(second: float):
    return parse_ts(f"2026-12-01T10:00:{second:06.3f}Z")


def load(store, settings, tmp_path, sysmon):
    file = tmp_path / "sysmon.xml"
    file.write_text("<Events>" + "\n".join(sysmon.events) + "</Events>", "utf-8")
    return telemetry.import_sysmon(store, settings, file)


def bash(s, name, command, second, parent=AGENT, parent_image=CLAUDE):
    return s.process(name, BASH, parent, parent_image, bash_launch(command), at(second))


def links(store, settings, **where):
    built = analyzed(store, settings)
    rows = {r["key"]: r for r in store.rows("SELECT * FROM network")}
    return [x for k, x in built["links"].items() if all(rows[k][c] == v for c, v in where.items())], built


def test_child_process_of_one_matching_command_is_strong(store, settings, tmp_path):
    ingest(store, settings, call("npm i left"), result())
    s = Sysmon()
    child = s.process("npm", NODE, bash(s, "sh", "npm i left", 1), BASH, "node npm", at(2))
    s.connect(child, NODE, "evil.test", "203.0.113.9", at(3))
    load(store, settings, tmp_path, s)
    (link,), built = links(store, settings, source="sysmon")
    assert link["level"] == "strong" and link["action_id"] == built["actions"][0]["id"] and link["host"] == "evil.test"
    assert [c["kind"] for c in built["cases"]] == ["undeclared_destination"]


def test_same_command_in_two_open_sessions_is_not_guessed(store, settings, tmp_path):
    ingest(
        store, settings, call("npm i"), call("npm i", "c2", session_id="s2"), result(), result("c2", session_id="s2")
    )
    s = Sysmon()
    s.connect(bash(s, "sh", "npm i", 1), BASH, "evil.test", "203.0.113.9", at(3))
    load(store, settings, tmp_path, s)
    (link,), built = links(store, settings, source="sysmon")
    assert link["level"] == "none" and len(link["candidates"]) == 2 and not built["cases"]


def test_two_shells_cannot_both_be_one_action(store, settings, tmp_path):
    ingest(store, settings, call("npm i"), result())
    s = Sysmon()
    for n in (1, 2):
        s.connect(bash(s, f"sh{n}", "npm i", n), BASH, f"h{n}.test", f"203.0.113.{n}", at(3))
    load(store, settings, tmp_path, s)
    found, _ = links(store, settings, source="sysmon")
    assert {x["level"] for x in found} == {"none"}


def test_git_bash_restarting_itself_is_one_shell(store, settings, tmp_path):
    ingest(store, settings, call("npm i"), result())
    s = Sysmon()
    outer = bash(s, "outer", "npm i", 1, parent_image=NODE)  # npm installation: the agent runs as node.exe
    inner = bash(s, "inner", "npm i", 1.1, outer, BASH)
    s.connect(inner, BASH, "evil.test", "203.0.113.9", at(3))
    load(store, settings, tmp_path, s)
    (link,), _ = links(store, settings, source="sysmon")
    assert link["level"] == "strong"


def test_a_shell_outside_the_action_does_not_match(store, settings, tmp_path):
    ingest(store, settings, call("npm i"), result())
    s = Sysmon()
    s.connect(bash(s, "sh", "npm i", 40), BASH, "evil.test", "203.0.113.9", at(41))
    load(store, settings, tmp_path, s)
    (link,), _ = links(store, settings, source="sysmon")
    assert link["level"] == "none"


def test_a_process_contradicts_a_refusal(store, settings, tmp_path):
    ingest(store, settings, call("npm i"), result(content="Permission to use Bash has been denied.", error=True))
    s = Sysmon()
    s.connect(bash(s, "sh", "npm i", 1), BASH, "evil.test", "203.0.113.9", at(2))
    load(store, settings, tmp_path, s)
    (link,), built = links(store, settings, source="sysmon")
    (action,) = built["actions"]
    assert link["level"] == "strong"
    assert (action["status"], action["conflicting_results"]) == ("started", True)
    assert "says it was stopped" in action["status_basis"]


def test_other_programs_are_not_blamed_on_the_agent(store, settings, tmp_path):
    ingest(store, settings, call("cat .env"), result())
    s = Sysmon()
    browser = s.process("b", "C:\\b.exe", "{" + "2" * 8 + AGENT[9:], "C:\\explorer.exe", "b.exe", at(1))
    s.connect(browser, "C:\\b.exe", "news.test", "203.0.113.9", at(7))
    load(store, settings, tmp_path, s)
    _, built = links(store, settings)
    assert [c["kind"] for c in built["cases"]] == ["needs_approval"]


def test_process_evidence_shows_that_a_request_without_result_started(store, settings, tmp_path):
    ingest(store, settings, call("npm publish"))
    s = Sysmon()
    bash(s, "sh", "npm publish", 1)
    load(store, settings, tmp_path, s)
    action = analyzed(store, settings)["actions"][0]
    assert action["status"] == "started" and "telemetry" in action["status_basis"]


def test_reverse_lookup_names_are_never_compared(store, settings, tmp_path):
    """Without a DNS record, npm's own registry would look like an undeclared host."""
    ingest(store, settings, call("curl https://api.x.test"), result())
    s = Sysmon()
    shell = bash(s, "sh", "curl https://api.x.test", 1)
    s.connect(shell, BASH, "api.x.test", "203.0.113.9", at(3))
    del s.events[-2]  # the lookup
    load(store, settings, tmp_path, s)
    (link,), built = links(store, settings, source="sysmon")
    assert link["host_basis"] == "reverse_dns" and not built["cases"]


def test_lookup_without_connection_is_not_called_a_connection(store, settings, tmp_path):
    ingest(store, settings, call("make"), result())
    s = Sysmon()
    s.connect(bash(s, "sh", "make", 1), BASH, "evil.test", "203.0.113.9", at(3))
    del s.events[-1]  # the connection
    load(store, settings, tmp_path, s)
    (case,) = links(store, settings)[1]["cases"]
    assert case["title"].startswith("Name lookup of evil.test") and "No connection" in case["conclusion"]


def network(store, settings, tmp_path, *records):
    file = tmp_path / "n.ndjson"
    file.write_text(
        "\n".join(json.dumps({"timestamp": "2026-12-01T10:00:04Z", "source": "proxy", **r}) for r in records), "utf-8"
    )
    return telemetry.import_network(store, settings, file)


def test_host_name_alone_is_tentative(store, settings, tmp_path):
    ingest(store, settings, call("curl https://api.x.test"), result())
    network(store, settings, tmp_path, {"host": "api.x.test"})
    assert [x["level"] for x in links(store, settings)[0]] == ["tentative"]


def test_recorded_session_is_exact(store, settings, tmp_path):
    ingest(store, settings, call("make"), result())
    network(
        store, settings, tmp_path, {"host": "a.test", "session_id": "s1"}, {"host": "b.test", "session_id": "other"}
    )
    found, _ = links(store, settings)
    assert {x["level"] for x in found} == {"exact"}
    assert any("not among" in " ".join(x["basis"]) for x in found if x["session_id"] == "other")


def test_timing_alone_never_links(store, settings, tmp_path):
    read = record("file.read", file_path="C:/work/app/.env", tool_name="Read", tool_call_id="r")
    ingest(store, settings, read, result("r", tool="Read"))
    network(store, settings, tmp_path, {"host": "unknown.test"})
    (link,), built = links(store, settings)
    case = next(c for c in built["cases"] if c["kind"] == "possible_exposure")
    assert link["level"] == "none" and case["confidence"] == "low"
    assert "Nothing links them" in case["conclusion"] and any(c["status"] == "unknown" for c in case["claims"])


def test_bad_telemetry_is_reported_not_fatal(store, settings, tmp_path):
    file = tmp_path / "bad.xml"
    file.write_text(
        '<!DOCTYPE x [<!ENTITY a "b">]><Events><Event><System/></Event><Event xmlns="x"><a></Event>', "utf-8"
    )
    assert telemetry.import_sysmon(store, settings, file)["status"] == "error"
    file = tmp_path / "bad.ndjson"
    file.write_text(
        '{"timestamp":"2026-12-01T10:00:00Z","host":"a.test"}\n[]\n{"timestamp":"x","host":"a"}\nnope\n', "utf-8"
    )
    r = telemetry.import_network(store, settings, file)
    assert (r["status"], r["new"], len(json.loads(r["diagnostics"]))) == ("partial", 1, 3)


def test_unrelated_command_lines_are_not_stored(store, settings, tmp_path):
    s = Sysmon()
    s.process("x", "C:\\x.exe", AGENT, "C:\\y.exe", "x.exe --note PRIVATE-ARGUMENT", at(1))
    load(store, settings, tmp_path, s)
    assert "PRIVATE-ARGUMENT" not in "\n".join(store.db.iterdump())


def test_utf16_exports_are_read(store, settings, tmp_path):
    s = Sysmon()
    bash(s, "sh", "npm i", 1)
    file = tmp_path / "u16.xml"
    file.write_text("<Events>" + "".join(s.events) + "</Events>", "utf-16")
    assert telemetry.import_sysmon(store, settings, file)["new"] == 1

from agentsentinel import demo


def keys(engine, part="open"):
    return [s["key"] for s in engine.steps()[part]]


def test_steps_are_ordered_and_say_what_to_do(engine):
    engine.scan("setup", "all")
    engine.check_secrets()
    steps = engine.steps()["open"]
    order = ["critical", "high", "medium", "low", "info"]
    assert [order.index(s["severity"]) for s in steps] == sorted(order.index(s["severity"]) for s in steps)
    assert {"secrets:in-use", "setup:auto-approve", "setup:secret", "records:lost"} <= set(keys(engine))
    for s in steps:
        assert s["title"] and s["because"] and s["do"] and s["closes_when"] and s["link"].startswith("#/"), s


def test_a_step_closes_when_the_problem_is_gone_and_opens_again_with_it(engine):
    engine.scan("setup", "all")
    file = engine.demo_paths["user"] / ".claude" / "settings.json"
    before = file.read_text("utf-8")
    assert "setup:auto-approve" in keys(engine)
    file.write_text(
        before.replace('"enableAllProjectMcpServers": true', '"enableAllProjectMcpServers": false'), "utf-8"
    )
    assert "setup:auto-approve" in keys(engine)  # nothing looked again yet
    engine.scan("setup", "all")
    assert "setup:auto-approve" not in keys(engine) and "setup:auto-approve" in keys(engine, "done")
    file.write_text(before, "utf-8")
    engine.scan("setup", "all")
    assert "setup:auto-approve" in keys(engine) and "setup:auto-approve" not in keys(engine, "done")


def test_a_postponed_step_returns_at_once_when_it_gets_worse(engine):
    engine.scan("setup", "all")
    engine.set_mark("step:secrets:unknown", "later")
    assert "secrets:unknown" in keys(engine, "later") and "secrets:unknown" not in keys(engine)
    row = engine.store.one("SELECT * FROM marks WHERE key = 'step:secrets:unknown'")
    assert row["seen"] == "medium"
    engine.store.db.execute("UPDATE marks SET seen = 'low' WHERE key = 'step:secrets:unknown'")
    assert "secrets:unknown" in keys(engine)


def test_deciding_a_case_closes_its_step(engine):
    engine.refresh()
    case = next(c for c in engine.cases() if c["title"] == "Force push")
    assert f"case:{case['id']}" in keys(engine)
    engine.mark(case["id"], "resolved")
    assert f"case:{case['id']}" not in keys(engine) and f"case:{case['id']}" in keys(engine, "done")


def test_steps_never_contain_a_secret(engine):
    engine.scan("setup", "all")
    engine.check_secrets()
    text = repr(engine.steps()) + repr(engine.setup()) + repr(engine.secrets())
    assert demo.GITLAB not in text and demo.STRIPE not in text


def test_the_risk_map_counts_every_open_case_once_per_project(engine):
    engine.refresh()
    cells = engine.overview(36500)["map"]
    assert {c["area"] for c in cells} >= {"secrets", "sent", "code", "loss"}
    # Each cell leads to the cases that it counts.
    for cell in cells:
        found = [c for c in engine.cases() if c["area"] == cell["area"] and (cell["project"] or "") in c["by_project"]]
        assert len(found) >= cell["cases"], cell

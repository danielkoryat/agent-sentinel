"""Checks that need the real Numbat binary, a real server process or a real browser. Skipped without them."""

import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import click
import pytest
from conftest import FIXTURE, NOW_TS, REAL_ENV, call, ingest, real_numbat, record, result
from typer.testing import CliRunner

from agentsentinel import cli, demo
from agentsentinel.textutil import now_ts
from agentsentinel.web import create_app

NUMBAT = real_numbat()
needs_numbat = pytest.mark.skipif(not NUMBAT, reason="the Numbat binary is not installed")


@needs_numbat
def test_numbat_still_emits_what_was_recorded():
    sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
    from record_fixture import record as record_again

    def stable(text):
        out = []
        for line in text.splitlines():
            r = json.loads(line)
            for key in ("run_id", "detected_at"):
                r.pop(key, None)
            out.append(json.dumps(r, sort_keys=True))
        return sorted(out)

    assert stable(record_again(Path(NUMBAT))) == stable(FIXTURE.read_text("utf-8"))


@pytest.fixture
def demo_home(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSENTINEL_NUMBAT", NUMBAT)
    r = CliRunner().invoke(cli.app, ["demo", "--no-serve", "--folder", str(tmp_path / "demo")])
    assert r.exit_code == 0, r.output
    return str(tmp_path / "demo" / "home")


@needs_numbat
def test_command_line(demo_home, tmp_path):
    def run(*args, code=0):
        r = CliRunner().invoke(cli.app, ["--home", demo_home, *args])
        assert r.exit_code == code, r.output
        return r.output

    assert not (tmp_path / "default-home").exists()  # the demo leaves the user's own directory alone
    assert "SIMULATED" in run("briefing")
    found = json.loads(run("cases", "--json"))
    assert len(found) == 12
    assert found[0]["title"] in run("case", found[0]["id"])
    run("mark", found[0]["id"], "expected", "--note", "x")
    run("mark", found[0]["id"], "nonsense", code=2)
    assert "partial" in run("scan")  # repeats the configured source
    assert len(json.loads(run("cases", "--state", "open", "--json"))) == 11
    assert "githud.test" in run("third-parties") and "githud.test" not in run("third-parties", "--group", "known")
    run("decide", "github", "atlassian", "npm", "--finish")
    assert "approved (4)" not in run("third-parties") and "approved (3)" in run("third-parties")
    run("decide", "never-seen", code=2)
    assert "Valid" in run("policy", "check", str(Path(demo_home) / "policy.toml"))
    assert "Numbat 0.3.0" in run("doctor")
    run("purge", code=2)
    run("purge", "--all", "--yes")
    assert json.loads(run("cases", "--json")) == []


CODEX = "0199a213-81c0-7800-8aa1-bbab2a035a53"


@needs_numbat
def test_a_codex_session_is_read(tmp_path, monkeypatch):
    """One invented session in the format of Codex's own files. Nothing real is read: the home folder is a new one."""
    monkeypatch.setenv("AGENTSENTINEL_NUMBAT", NUMBAT)
    root = tmp_path / "user" / ".codex"
    monkeypatch.setenv("CODEX_HOME", str(root))
    key = "glpat-" + "Zk3nQ8vTr5Lx" + "W2yBm7HcD4"
    at = f"{now_ts()[:10]}T00:00:0"

    def call(n, name, arguments, output):
        return [
            {"type": "function_call", "name": name, "arguments": json.dumps(arguments), "call_id": f"call_{n}"},
            {"type": "function_call_output", "call_id": f"call_{n}", "output": output},
        ]

    items = [
        *call(1, "shell", {"command": ["bash", "-lc", "git push --force origin main"]}, "done"),
        *call(2, "shell", {"command": ["powershell.exe", "-NoProfile", "-Command", "Get-Content $HOME\\.aws\\credentials"]}, "x"),
        *call(3, "shell_command", {"command": "glab auth status --show-token"}, f"Token: {key}"),
    ]  # fmt: skip
    meta = {
        "id": CODEX,
        "timestamp": at + "0Z",
        "cwd": "C:\\work\\shop",
        "originator": "codex_cli_rs",
        "cli_version": "0.50.0",
    }
    lines = [{"timestamp": at + "0Z", "type": "session_meta", "payload": meta}]
    lines += [{"timestamp": f"{at}{n}Z", "type": "response_item", "payload": p} for n, p in enumerate(items, 1)]
    folder = root / "sessions" / "2026" / "12" / "01"
    folder.mkdir(parents=True)
    (folder / f"rollout-2026-12-01T00-00-00-{CODEX}.jsonl").write_text(
        "\n".join(map(json.dumps, lines)) + "\n", "utf-8"
    )

    def run(*args):
        r = CliRunner().invoke(cli.app, ["--home", str(tmp_path / "h"), *args])
        assert r.exit_code == 0, r.output
        return r.output

    run("scan", "--agent", "codex")
    actions = {a["command"] for a in json.loads(run("actions", "--json"))["items"]}
    assert "git push --force origin main" in actions and "Get-Content $HOME\\.aws\\credentials" in actions
    assert {c["rule"]["id"] for c in json.loads(run("cases", "--json")) if c.get("rule")} == {
        "git-force-push",
        "credential-files",
    }
    (found,) = json.loads(run("secrets", "--json"))
    assert found["kind"] == "gitlab" and found["origins"] == ["glab auth status --show-token"]
    assert found["projects"] == ["C:\\work\\shop"] and found["last_ts"]
    assert key not in run("secrets") + run("secrets", "--json")


def test_scan_needs_a_named_source(tmp_path):
    r = CliRunner().invoke(cli.app, ["--home", str(tmp_path / "h"), "scan"])
    assert r.exit_code == 2 and "--claude" in click.unstyle(r.output)


def test_demo_does_not_delete_a_foreign_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSENTINEL_NUMBAT", sys.executable)
    (tmp_path / "mine").mkdir()
    (tmp_path / "mine" / "keep.txt").write_text("x")
    r = CliRunner().invoke(cli.app, ["demo", "--no-serve", "--folder", str(tmp_path / "mine")])
    assert r.exit_code == 2 and (tmp_path / "mine" / "keep.txt").exists()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_serve_listens_on_loopback_and_prints_the_token(tmp_path):
    port = free_port()
    args = [
        sys.executable,
        "-u",
        "-m",
        "agentsentinel.cli",
        "--home",
        str(tmp_path / "h"),
        "serve",
        "--port",
        str(port),
        "--no-open",
    ]
    process = subprocess.Popen(args, stdout=subprocess.PIPE, text=True, env={**os.environ, "PYTHONUTF8": "1"})
    try:
        token = None
        for line in process.stdout:
            if match := re.search(r"#token=(\S+)", line):
                token = match.group(1)
                break
        assert token and len(token) >= 32
        url = f"http://127.0.0.1:{port}/api/v1/status"
        for _ in range(50):
            try:
                urllib.request.urlopen(url, timeout=2)
            except urllib.error.HTTPError as error:
                assert error.code == 401
                break
            except OSError:
                time.sleep(0.1)
        request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        assert json.load(urllib.request.urlopen(request, timeout=5))["simulated"] is False
    finally:
        process.kill()
        process.wait()


HOSTILE = '<img src=x onerror="document.title=`owned`"><script>document.title="owned"</script>'


@pytest.fixture
def page(engine, monkeypatch):
    """The UI in the installed Chrome or Edge, over data that tries to break out."""
    monkeypatch.setattr("agentsentinel.analyze.now_ts", lambda: NOW_TS)
    engine.scan("setup", "all")  # the period of the recorded demo
    sync = pytest.importorskip("playwright.sync_api")
    import uvicorn

    sneaky = record("command.exec", command=f"git push --force {HOSTILE}", tool_call_id="h", tool_name=HOSTILE,
                    project_path=f"C:/{HOSTILE}", session_id="hostile")  # fmt: skip
    ask = record("prompt.user", content=f"read only {HOSTILE}", session_id="hostile", ts="2026-12-01T09:59:00Z",
                 project_path=f"C:/{HOSTILE}")  # fmt: skip
    ingest(
        engine.store,
        engine.settings,
        ask,
        sneaky,
        result("h", session_id="hostile"),
        call(f"echo {HOSTILE}", "h2"),
        f"bad {HOSTILE}",
    )
    engine.refresh()
    server = uvicorn.Server(
        uvicorn.Config(create_app(engine, "tok"), host="127.0.0.1", port=free_port(), log_level="error")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    with sync.sync_playwright() as p:
        browser = None
        for channel in ("chrome", "msedge"):
            try:
                browser = p.chromium.launch(channel=channel, env=REAL_ENV)
                break
            except sync.Error as error:
                if "is not found" not in str(error):
                    raise  # installed but broken must not look like "not installed"
        if browser is None:
            server.should_exit = True
            pytest.skip("neither Chrome nor Edge is installed")
        tab = browser.new_page()
        tab.problems = []
        tab.on("pageerror", lambda e: tab.problems.append(str(e)))
        tab.on("console", lambda m: tab.problems.append(m.text) if m.type == "error" else None)
        tab.root = f"http://127.0.0.1:{server.config.port}/"
        tab.goto(tab.root + "#token=tok")
        yield tab
        browser.close()
    server.should_exit = True
    thread.join(5)


def test_user_interface(page, engine):
    push = next(c["id"] for c in engine.cases() if c["title"] == "Force push" and "img" in (c["project"] or ""))
    page.wait_for_selector("h1")
    assert "token" not in page.url
    assert page.locator("#simulated").is_visible()
    routes = [
        "#/?days=30",
        "#/cases?state=",
        "#/cases?area=loss",
        "#/secrets",
        "#/setup",
        "#/setup?tab=items",
        "#/setup?tab=skills",
        "#/setup?tab=ledger",
        "#/setup?tab=connect",
        f"#/cases/{push}",
        "#/activity",
        "#/sessions/hostile",
        "#/third-parties",
        "#/third-parties?show=suspicious",
        "#/activity?party=github",
        "#/policy",
        "#/coverage",
    ]
    for route in routes:
        page.goto(page.root + route)
        page.wait_for_selector("main:not([aria-busy]) h1")
        page.wait_for_load_state("networkidle")
        assert page.title().endswith("- AgentSentinel"), route
        assert page.locator("main h1").count() == 1, route
        assert page.locator("main img, main script").count() == 0, route
        assert "could not be loaded" not in page.locator("h1").inner_text(), route
        assert page.title() != "owned"
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), route

    # A cell of the risk map leads to the cases that it counts, whatever the project is called.
    page.goto(page.root + "#/?days=30")
    row = page.locator(".matrix tbody tr").filter(has=page.locator('th[title*="<img"]'))
    row.wait_for()
    row.locator("a.cell").first.click()
    page.locator(".cases .case", has_text="Force push").wait_for()
    assert page.locator(".cases .case").count() == 1

    # A step can be put aside and comes back.
    page.goto(page.root + "#/?days=30")
    title = page.locator(".lead h2").inner_text()
    page.locator(".lead").get_by_role("button", name="Remind me in a week").click()
    page.locator("details.fold", has_text="Put aside: 1").wait_for()
    assert page.locator(".lead h2").inner_text() != title
    page.locator("details.fold summary", has_text="Put aside: 1").click()
    page.locator(".fold .step summary", has_text=title).click()
    page.get_by_role("button", name="Put back").click()
    page.locator(".lead h2", has_text=title).wait_for()

    # A secret is marked by the user, and the list never holds a value.
    page.goto(page.root + "#/secrets")
    card = page.locator(".secret", has_text="Stripe live key")
    card.get_by_role("button", name="I replaced it").click()
    page.locator(".secret.closed", has_text="Stripe live key").wait_for()
    assert demo.STRIPE not in page.content()

    page.goto(page.root + "#/activity")
    page.locator(".columns .column").first.wait_for()
    assert page.locator(".columns .column").count() >= 28

    # Search from the keyboard, with text that tries to break out.
    page.keyboard.press("Control+k")
    page.get_by_role("searchbox", name="Search", exact=True).fill("<img")
    page.locator("#found a", has_text="Session hostile").wait_for()
    assert page.locator("#palette img").count() == 0
    page.keyboard.press("Escape")
    assert not page.locator("#palette").is_visible()
    page.keyboard.press("Control+k")
    page.get_by_role("searchbox", name="Search", exact=True).fill("<img")
    page.locator("#found a", has_text="Session hostile").wait_for()
    page.keyboard.press("ArrowDown")
    page.keyboard.press("Enter")
    page.wait_for_function("!document.querySelector('#palette').open")
    assert page.url != page.root + "#/?days=30"

    # The chosen theme outlives a reload.
    page.get_by_role("button", name="Switch between light and dark").click()
    chosen = page.evaluate("document.documentElement.dataset.theme")
    page.reload()
    page.wait_for_selector("main h1")
    assert chosen in ("light", "dark") and page.evaluate("document.documentElement.dataset.theme") == chosen

    # Phone size.
    page.set_viewport_size({"width": 390, "height": 844})
    for route in routes:
        page.goto(page.root + route)
        page.wait_for_load_state("networkidle")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), route
    page.set_viewport_size({"width": 1280, "height": 720})

    # Review a case, using the keyboard for the evidence link.
    page.goto(page.root + f"#/cases/{push}")
    # The page tells the story first: the request, the act in plain words, and one question.
    page.get_by_text("The agent ran a command to force-push a branch.").wait_for()
    assert page.locator(".story .quote").inner_text() == f"read only {HOSTILE}"
    page.locator(".story summary", has_text="Force-push a branch").click()
    assert "git push" in page.locator(".story pre").inner_text()
    page.get_by_role("heading", name="Was this branch only yours?").wait_for()
    page.get_by_text("What is certain, and what is not").click()
    page.get_by_role("button", name="Show evidence 1").first.press("Enter")
    assert page.locator(".evidence .hit").count() == 1
    page.get_by_role("button", name="Check the original record").first.click()
    page.get_by_text("Original record: missing.").wait_for()
    page.get_by_label("Note").fill("looked at it")
    page.get_by_role("button", name="Expected here").click()
    page.get_by_text("Saved: Expected here.").wait_for()
    assert engine.case(push)["disposition"] == "expected" and engine.case(push)["note"] == "looked at it"

    # The first list of third parties: approve one, and the rest open cases.
    page.goto(page.root + "#/third-parties")
    page.locator(".first label", has_text="GitHub").click()
    page.get_by_role("button", name="Approve 1 and finish").click()
    page.get_by_text("Saved. The cases were updated.").wait_for()
    assert page.locator(".first").count() == 0
    parties = {x["key"]: x["group"] for x in engine.third_parties()["items"]}
    assert parties["github"] == "approved" and parties["atlassian"] == "known"
    assert "Information sent to Atlassian" in {c["title"] for c in engine.cases()}
    page.get_by_role("button", name="Not allowed: Atlassian").click()
    page.locator(".party.rejected", has_text="Atlassian").wait_for()

    # Change the policy: an error is shown, saving needs a preview.
    page.goto(page.root + "#/policy")
    editor = page.get_by_label("Policy file")
    save = page.get_by_role("button", name="Save policy")
    good = editor.input_value()
    editor.fill("broken")
    page.get_by_role("button", name="Preview the effect").click()
    page.locator("#notice.error").wait_for()
    assert save.is_disabled()
    editor.fill(good.replace('severity = "high"', 'severity = "low"'))
    page.get_by_role("button", name="Preview the effect").click()
    page.get_by_text("Valid.").wait_for()
    save.click()
    page.get_by_text("Policy saved.").wait_for()
    assert 'severity = "low"' in engine.settings.policy_path.read_text("utf-8")
    expected = [x for x in page.problems if "422" in x]
    assert len(expected) == 1 and page.problems == expected


def test_page_without_a_token_explains_itself(page):
    page.evaluate("sessionStorage.clear()")
    page.goto(page.root + "#/cases")
    page.get_by_text("no valid token").wait_for()

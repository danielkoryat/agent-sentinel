"""Command line."""

from __future__ import annotations

import json
import shutil
import socket
import time
import webbrowser
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import (
    __version__,
    analyze,
    config,
    connect,
    demo,
    exposure,
    inventory,
    numbat,
    policy,
    services,
    skillcheck,
    transcripts,
)
from .engine import Engine
from .textutil import fmt_ts, now_ts, parse_ts

app = typer.Typer(no_args_is_help=True, add_completion=False, pretty_exceptions_enable=False, help=__doc__)
policy_app = typer.Typer(no_args_is_help=True, help="Inspect and check the policy file.")
app.add_typer(policy_app, name="policy")
console = Console()
errors = Console(stderr=True)
_home: dict[str, str | None] = {"path": None}
AsJson = Annotated[bool, typer.Option("--json", help="Print JSON.")]
STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}


@app.callback()
def _options(
    home: Annotated[str | None, typer.Option(help="Data directory. Default: %LOCALAPPDATA%\\AgentSentinel.")] = None,
) -> None:
    _home["path"] = home


def _engine() -> Engine:
    return Engine(_home["path"])


def _say(text: str, style: str = "") -> None:
    """Print one line. Log content must not be read as markup, nor produce a line that looks like ours:
    its line breaks are shown as text and continuation lines are indented. A leading line break is ours."""
    if text.startswith("\n"):
        console.print()
    body = text.removeprefix("\n")
    indent = len(body) - len(body.lstrip()) + 4
    line = Text(body.replace("\r", "\\r").replace("\n", "\\n"), style=style)
    for number, part in enumerate(line.wrap(console, max(console.width - indent, 20))):
        console.print(Text(" " * indent if number else "") + part, soft_wrap=True)


def _print_json(value) -> None:
    typer.echo(json.dumps(value, ensure_ascii=False, indent=2))


def _show_import(r: dict) -> None:
    _say(
        f"{r['adapter']}: {r['status']}. {r['new']} new, {r['duplicate']} already known, {r['changed']} changed, "
        f"{r['expired']} older than the retention period.",
        "green" if r["status"] == "complete" else "yellow",
    )
    for d in r["diagnostics"][:10]:
        _say(f"  {d['level']}: {d['message']}", "yellow")


# --- collecting -------------------------------------------------------------------------------------
@app.command("setup-numbat")
def setup_numbat() -> None:
    """Download the pinned Numbat release from GitHub and verify its checksum."""
    _say(f"Installed {numbat.install(config.load(_home['path']))}", "green")


@app.command()
def scan(
    path: Annotated[
        list[Path] | None, typer.Option(help="Folder that contains a .claude directory. Repeatable.")
    ] = None,
    claude: Annotated[bool, typer.Option("--claude", help="Read this user's own Claude Code transcripts.")] = False,
    agent: Annotated[
        list[str] | None, typer.Option(help="Read another agent's transcripts, for example codex. Repeatable.")
    ] = None,
    setup: Annotated[
        bool, typer.Option("--setup", help="Read the settings of the agents: MCP servers, hooks, plugins, skills.")
    ] = False,
    full: Annotated[bool, typer.Option("--full", help="Read unchanged files again as well.")] = False,
) -> None:
    """Import transcripts through Numbat. Reads only what you name here; later scans repeat it."""
    engine = _engine()
    named = [*(["claude"] if claude else []), *(agent or [])]
    if unknown := [a for a in named if a not in numbat.AGENTS]:
        raise typer.BadParameter(f"unknown agent {unknown[0]}; use one of {', '.join(numbat.AGENTS)}")
    if not path and not named and not setup and not engine.store.one("SELECT 1 AS x FROM sources"):
        raise typer.BadParameter("name a source: --claude for your own transcripts, --setup, or --path FOLDER")
    for p in path or []:
        _show_import(engine.scan("path", str(p), full))
    for name in named:
        _show_import(engine.scan("agent", name, full))
    if setup:
        _show_import(engine.scan("setup", "all"))
    if not path and not named and not setup:
        for r in engine.rescan(full):
            _show_import(r)


@app.command("import-sysmon")
def import_sysmon(file: Path) -> None:
    """Import process, network and DNS events from a Sysmon XML export."""
    _show_import(_engine().import_file("sysmon", file))


@app.command("import-network")
def import_network(file: Path) -> None:
    """Import network records in the NDJSON format described in docs/data-model.md."""
    _show_import(_engine().import_file("network", file))


@app.command("import-permissions")
def import_permissions(file: Path) -> None:
    """Import the permission rules of one Claude Code settings file, for review."""
    result = _engine().import_file("permissions", file)
    _say(f"Imported {result['rules']} permission entries from {result['source']}")


# --- reading ----------------------------------------------------------------------------------------
@app.command()
def briefing(days: float = 1, as_json: AsJson = False) -> None:
    """What happened, and what to review first."""
    b = _engine().briefing(days)
    if as_json:
        return _print_json(b)
    if b["simulated"]:
        _say(demo.NOTICE, "yellow")
    if b["steps"]:
        _say(f"Do next: {b['steps'][0]['title']}. Run `agentsentinel next` for the list.", "bold")
    t = b["totals"]
    _say(f"{b['from']} to {b['to']}", "dim")
    _say(
        f"{t['actions']} actions in {t['sessions']} sessions: {t['ran']} ran, {t['refused']} stopped, {t['no_result']} without a result"
    )
    _case_list(b["cases"])
    if b["new_destinations"]:
        _say("\nNew destinations", "bold")
        for d in b["new_destinations"]:
            _say(f"  {d['host']}  ({d['stage']}, {d['project']})")
    _say("\nWhat could not be seen", "bold")
    for gap in b["coverage"]["gaps"]:
        _say(f"  {gap}", "yellow")


@app.command("next")
def next_command(limit: int = 10, as_json: AsJson = False) -> None:
    """What to do now, most important first."""
    found = _engine().steps()
    if as_json:
        return _print_json(found)
    if found["simulated"]:
        _say(demo.NOTICE, "yellow")
    if not found["open"]:
        _say("Nothing to do. Check the coverage gaps in `agentsentinel briefing` before reading that as safe.", "green")
    for number, s in enumerate(found["open"][:limit], 1):
        line = Text(f"\n{number:>2}. ")
        line.append(f"{s['severity']:<8}", STYLE[s["severity"]])
        line.append(f" {s['title']}", "bold")
        console.print(line)
        _say(f"    {s['because']}")
        for name in s.get("names", [])[:4]:
            _say(f"      {name}", "dim")
        _say(f"    Do: {s['do']}", "cyan")
    if found["done"]:
        _say(f"\nDone lately: {len(found['done'])}", "dim")
        for s in found["done"][:5]:
            _say(f"  {s['closed_at'][:10]}  {s['title']}", "dim")


@app.command()
def secrets(
    check: Annotated[
        bool, typer.Option("--check", help="Compare them with your .env and settings files, on this computer.")
    ] = False,
    replaced: Annotated[str | None, typer.Option(help="Mark this key as replaced.", metavar="KEY")] = None,
    harmless: Annotated[str | None, typer.Option(help="Mark this key as harmless.", metavar="KEY")] = None,
    as_json: AsJson = False,
) -> None:
    """Keys and passwords that appeared in agent sessions. Shows the kind and the last characters, never the value."""
    engine = _engine()
    for key, state in ((replaced, "closed"), (harmless, "ignored")):
        if key:
            engine.set_mark(key, state)
    if check:
        r = engine.check_secrets()
        _say(
            f"Read {r['files']} files. {r['found']} of the exposed keys are still in them.",
            "yellow" if r["found"] else "green",
        )
    found = engine.secrets()
    if as_json:
        return _print_json(found)
    for state, meaning in exposure.STATES.items():
        items = [s for s in found if s["state"] == state]
        if items:
            _say(f"\n{meaning} ({len(items)})", "bold")
        for s in items:
            _say(f"  {s['name']:<22} {s['hint']:<28} {len(s['sessions'])} sessions  {s['key']}")
            for file in s["files"]:
                _say(f"      in {file}", "yellow")


@app.command()
def setup(
    reviewed: Annotated[bool, typer.Option("--reviewed", help="Remember this state. Later changes stand out.")] = False,
    accept: Annotated[str | None, typer.Option(help="Accept this finding.", metavar="KEY")] = None,
    as_json: AsJson = False,
) -> None:
    """What your agents are set up to use, and which settings are risky."""
    engine = _engine()
    if accept:
        engine.set_mark(accept, "accepted")
    found = engine.accept_setup() if reviewed else engine.setup()
    if as_json:
        return _print_json(found)
    if not found["read"]:
        return _say("Not read yet. Run `agentsentinel scan --setup`.")
    for f in found["findings"]:
        line = Text(f"\n{f['severity']:<8}", STYLE[f["severity"]])
        line.append(f" {f['title']}", "bold")
        line.append("" if f["state"] == "open" else "  accepted", "dim")
        console.print(line)
        for text in (f["path"], f["why"], f"Do: {f['fix']}", f"Seen in: {f['source']}", f["key"]):
            _say(f"         {text}", "" if text == f["why"] else "dim")
    _say(f"\n{len(found['items'])} items for {', '.join(inventory.AGENTS[a] for a in found['agents'])}", "bold")
    for i in found["items"]:
        if i["review"] != "reviewed" and i["kind"] in ("mcp", "hook", "plugin"):
            _say(f"  {i['review']:<8} {inventory.KINDS[i['kind']]:<11} {i['label']}  {i['detail'][:100]}")


@app.command("check-skills")
def check_skills(
    again: Annotated[bool, typer.Option("--again", help="Try skills again whose check failed.")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask before the download.")] = False,
    as_json: AsJson = False,
) -> None:
    """Check new and changed skills with NVIDIA's SkillSpector. It reads them and never runs them."""
    engine = _engine()
    found = engine.setup()
    if not found["read"]:
        return _say("The skills are not known yet. Run `agentsentinel scan --setup` first.")
    if not found["skills"]["used"] and not yes:
        typer.confirm(
            f"This downloads SkillSpector {skillcheck.VERSION} and its packages from PyPI. Continue?", abort=True
        )
    progress = engine.check_skills(again)
    while progress["running"]:
        time.sleep(1)
        now = dict(engine.skills.state)
        if now["done"] != progress["done"]:
            console.print(f"{now['done']} of {now['total']}", style="dim")
        progress = now
    if progress["error"]:
        _say(progress["error"], "red")
        raise typer.Exit(1)
    found = engine.setup()["skills"]
    if as_json:
        return _print_json(found)
    for i in found["items"]:
        if i["look"]:
            _say(f"\n{i['name']}  {i['path']}", "bold")
            for f in i["findings"]:
                if f["serious"]:
                    _say(f"  {f['title']}: {f['text']}")
                    _say(f"    {f['file']}, line {f['line']}", "dim")
    _say(
        f"\n{found['look']} worth a look, {found['checked']} fully checked, {found['incomplete']} not fully checked, {found['waiting']} waiting.",
        "bold",
    )
    _say("Read the marked words in their sentence. Most such passages are harmless.", "dim")


@app.command()
def actions(
    text: Annotated[str, typer.Argument(help="Part of a command, file, address or tool name.")] = "",
    allowed_by: Annotated[str | None, typer.Option(help=f"Who approved it: {', '.join(transcripts.APPROVERS)}")] = None,
    limit: int = 25,
    as_json: AsJson = False,
) -> None:
    """Search recorded actions, newest first."""
    found = _engine().actions(q=text, approver=allowed_by, limit=max(1, min(limit, 500)))
    if as_json:
        return _print_json(found)
    for a in found["items"]:
        what = a["command"] or a["file_path"] or a["url"] or a["mcp"] or a["tool"]
        _say(f"{a['ts'][:19]}  {a['status']:<9}  {transcripts.APPROVERS[a['approval']['by']]:<20.20}  {what}")
    _say(f"{min(len(found['items']), limit)} of {found['total']}", "dim")


@app.command()
def check(
    command: Annotated[str | None, typer.Option(help="A command line.")] = None,
    shell: Annotated[str, typer.Option(help="bash or powershell")] = "powershell",
    file: Annotated[str | None, typer.Option(help="A file that would be written.")] = None,
    url: str | None = None,
    project: Annotated[Path | None, typer.Option(help="The project folder. Default: the current folder.")] = None,
    as_json: AsJson = False,
) -> None:
    """What would your policy say about an action? Nothing runs."""
    if not (command or file or url):
        raise typer.BadParameter("give --command, --file or --url")
    tool = "WebFetch" if url else "Write" if file else "PowerShell" if shell == "powershell" else "Bash"
    given = {"url": url} if url else {"file_path": file} if file else {"command": command}
    found = _engine().preflight(tool, given, str(project or Path.cwd()))
    if as_json:
        return _print_json(found)
    _say({"no_rule": "No rule matches. That is no proof that it is safe.", "ask": "Your policy wants you to be asked.",
          "deny": "Your policy forbids this.", "conflict": "Your policy both allows and forbids this."}[found["verdict"]], STYLE.get(found["severity"] or "", ""))  # fmt: skip
    for r in found["rules"]:
        _say(f"  {r['title']}. {r['why'] or ''}")


# --- connecting agents ----------------------------------------------------------------------------------
def _carry_out(changes: list, dry_run: bool, yes: bool) -> bool:
    for c in changes:
        _say(f"  {c.what} {c.path}")
    if dry_run or not changes:
        return False
    if not yes:
        typer.confirm("Do this?", abort=True)
    connect.apply(changes)
    return True


def _agents(names: list[str] | None, every: bool) -> list[str]:
    if every:
        return connect.installed()
    if not names:
        raise typer.BadParameter(f"name an agent ({', '.join(inventory.AGENTS)}) or use --all")
    return names


@app.command("connect")
def connect_command(
    agent: Annotated[list[str] | None, typer.Argument(help="claude, codex, cursor, gemini or copilot")] = None,
    every: Annotated[bool, typer.Option("--all", help="Every agent that is installed here.")] = False,
    ask: Annotated[
        bool, typer.Option("--ask", help="Claude Code only: let it ask you when a rule of high severity matches.")
    ] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Only show what would change.")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask.")] = False,
) -> None:
    """Give a coding agent the AgentSentinel tools and skill. Claude Code also gets the hook that keeps the ledger."""
    engine = _engine()
    for name in _agents(agent, every):
        changes = connect.plan(engine.settings, name, "ask" if ask else "witness")
        _say(f"\n{inventory.AGENTS[name]}: " + (f"{len(changes)} changes" if changes else "already connected"), "bold")
        if _carry_out(changes, dry_run, yes):
            _say("  Connected. It takes effect in new sessions.", "green")
    if ask and not dry_run:
        _say("The hook asks. It never allows or refuses a call by itself.", "dim")


@app.command()
def disconnect(
    agent: Annotated[list[str] | None, typer.Argument(help="claude, codex, cursor, gemini or copilot")] = None,
    every: Annotated[bool, typer.Option("--all", help="Every connected agent.")] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Only show what would change.")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask.")] = False,
) -> None:
    """Take out everything that `connect` added."""
    engine = _engine()
    for name in _agents(agent, every):
        changes = connect.plan_removal(engine.settings, name)
        _say(f"\n{inventory.AGENTS[name]}: " + (f"{len(changes)} changes" if changes else "not connected"), "bold")
        if _carry_out(changes, dry_run, yes):
            _say("  Disconnected.", "green")


@app.command()
def start(
    port: int = 8377,
    open_browser: Annotated[bool, typer.Option("--open/--no-open")] = True,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask.")] = False,
) -> None:
    """The first run in one command: get Numbat, read your agents' records, and open the results."""
    engine = _engine()
    try:
        numbat.find(engine.settings)
    except numbat.NumbatError:
        _say("AgentSentinel reads transcripts with Numbat, an open-source program by Perplexity.")
        if not yes:
            typer.confirm("Download the pinned version from GitHub and check its hash?", abort=True)
        numbat.install(engine.settings)
    if not engine.store.one("SELECT 1 AS x FROM sources"):
        here = [a for a in ("claude", "codex") if a in connect.installed()]
        _say(f"This reads the transcripts of {', '.join(inventory.AGENTS[a] for a in here) or 'no agent'} and the settings of all agents. "
             "It stays on this computer. A first run over several gigabytes takes minutes.")  # fmt: skip
        if not yes:
            typer.confirm("Read them now?", abort=True)
        for name in here:
            _show_import(engine.scan("agent", name))
        _show_import(engine.scan("setup", "all"))
    _serve(engine, port, open_browser)


GROUPS = ["suspicious", "rejected", "unfamiliar", "known", "approved"]
FLOW = {"sent": "sent to", "code": "code from", "used": "used", "read": "read only", "named": "only named"}


@app.command("third-parties")
def third_parties(group: str | None = None, as_json: AsJson = False) -> None:
    """Services and MCP servers that agents dealt with. Groups: suspicious, rejected, unfamiliar, known, approved."""
    if group and group not in GROUPS:
        raise typer.BadParameter(f"group must be one of {', '.join(GROUPS)}")
    found = _engine().third_parties()
    if as_json:
        return _print_json(found)
    for name in [group] if group else GROUPS:
        items = [x for x in found["items"] if x["group"] == name]
        if items:
            _say(f"\n{name} ({len(items)})", "bold")
        for x in items:
            waiting = "  waiting for your decision" if x["waiting"] else ""
            _say(
                f"  {x['key']:<34} {FLOW[x['flow']]:<11} {x['actions']:>5} actions, {len(x['projects'])} projects{waiting}"
            )


@app.command()
def decide(
    party: Annotated[list[str] | None, typer.Argument(help="Keys that `third-parties` prints.")] = None,
    as_: Annotated[str, typer.Option("--as", help="approved, rejected or undecided")] = "approved",
    finish: Annotated[bool, typer.Option("--finish", help="End the first review: open cases for the others.")] = False,
) -> None:
    """Approve third parties, or mark them as not allowed. This changes the cases; it blocks nothing."""
    if as_ not in (*services.DECISIONS, "undecided"):
        raise typer.BadParameter("--as must be approved, rejected or undecided")
    if not party and not finish:
        raise typer.BadParameter("name a third party, or use --finish")
    try:
        _engine().decide(dict.fromkeys(party or [], None if as_ == "undecided" else as_), finish)
    except analyze.NotFound as error:
        raise typer.BadParameter(f"no such third party: {error.args[0]}") from None
    _say(f"{', '.join(party)}: {as_}" if party else "First review finished", "green")


def _case_list(cases: list[dict]) -> None:
    if not cases:
        _say("No cases. Check the coverage gaps before reading that as safe.")
    for c in cases:
        line = Text()
        line.append(f"\n{c['severity']:<8}", STYLE[c["severity"]])
        line.append(f" {c['title']}", "bold")
        console.print(line)
        _say(f"         {c['headline'] or c['conclusion']}")
        _say(f"         {c['id']}  confidence {c['confidence']}  {c['project'] or 'unknown project'}", "dim")


@app.command()
def cases(state: str | None = None, as_json: AsJson = False) -> None:
    """List cases, optionally by review state."""
    found = _engine().cases(state)
    _print_json(found) if as_json else _case_list(found)


@app.command()
def case(case_id: str, as_json: AsJson = False) -> None:
    """Show one case with its claims and evidence."""
    c = _engine().case(case_id)
    if as_json:
        return _print_json(c)
    _say(c["title"], "bold")
    if c["headline"]:
        _say(f"{c['headline']}.")
    _say(c["conclusion"])
    _say(
        f"severity {c['severity']}, confidence {c['confidence']}, coverage {c['coverage']['level']}, review {c['disposition']}",
        "dim",
    )
    if told := c["story"]:
        _say("What happened", "bold")
        for part in told["chapters"]:
            _say(f"  You asked: {part['asked']}" if part["asked"] else "  No request of yours is recorded before this")
            for x in part["items"]:
                times = f", {x['count']} times" if x["count"] > 1 else ""
                _say(f"    {x['text']} ({x['status']}{times})")
        _say("Why it was flagged", "bold")
        _say(f"  {told['why']}")
        _say(told["question"], "bold")
        _say(f"  {told['yes']}: agentsentinel mark {c['id']} expected")
        _say(f"  {told['no']}: agentsentinel mark {c['id']} confirmed")
    _say("What is certain and what is not", "bold")
    for x in c["claims"]:
        _say(f"  [{x['status']}] {x['text']}")
    _say("Actions", "bold")
    for a in c["actions"]:
        _say(f"  {a['ts']}  {a['status']:<9}  {a['command'] or a['file_path'] or a['url'] or a['mcp'] or a['tool']}")
    for title, items in (
        ("Other explanations", c["alternatives"]),
        ("Next steps", c["next_steps"]),
        ("Gaps", c["coverage"]["gaps"]),
    ):
        _say(title, "bold")
        for item in items:
            _say(f"  {item}")
    _say("Evidence", "bold")
    for e in c["evidence"]:
        _say(f"  {e['path']}:{e['line']}", "dim")


@app.command()
def mark(case_id: str, disposition: str, note: str = "") -> None:
    """Record a review decision: open, confirmed, expected, false_positive or resolved."""
    if disposition not in analyze.DISPOSITIONS:
        raise typer.BadParameter(f"use one of: {', '.join(analyze.DISPOSITIONS)}")
    c = _engine().mark(case_id, disposition, note)
    _say(f"{c['id']}: {c['disposition']}", "green")


@app.command("export")
def export_command() -> None:
    """Refresh the copy for AI agents and print where it is."""
    engine = _engine()
    engine.refresh()
    typer.echo(engine.settings.export_dir)


# --- serving ----------------------------------------------------------------------------------------
@app.command()
def serve(port: int = 8377, open_browser: Annotated[bool, typer.Option("--open/--no-open")] = True) -> None:
    """Start the local web UI on 127.0.0.1."""
    _serve(_engine(), port, open_browser)


def _serve(engine: Engine, port: int, open_browser: bool) -> None:
    import uvicorn

    from .web import create_app

    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            raise typer.BadParameter(f"port {port} is in use; choose another with --port")
    web = create_app(engine)
    # The token is in the fragment, which browsers do not send to servers or in referrers.
    url = f"http://127.0.0.1:{port}/#token={web.state.token}"
    typer.echo(f"AgentSentinel is running. Open:\n  {url}\nPress Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    uvicorn.run(web, host="127.0.0.1", port=port, log_level="warning", access_log=False)


@app.command()
def mcp() -> None:
    """Run the read-only MCP server on stdio."""
    from .mcp_server import build

    build(_engine()).run("stdio")


@app.command("demo")
def run_demo(
    folder: Annotated[Path, typer.Option(help="Where to write the simulated data.")] = Path("data/demo"),
    port: int = 8377,
    open_browser: Annotated[bool, typer.Option("--open/--no-open")] = True,
    run_server: Annotated[bool, typer.Option("--serve/--no-serve")] = True,
) -> None:
    """Load simulated sessions into a separate data directory and open the UI."""
    binary = numbat.find(config.load(_home["path"], create=False))
    folder = folder.resolve()
    if folder.exists():
        if not (folder / "NOTICE.txt").is_file():
            raise typer.BadParameter(f"{folder} exists and was not created by the demo")
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    paths = demo.write(folder)
    (folder / "home").mkdir()
    shutil.move(paths["guard"], folder / "home" / "guard")
    # A JSON string is also a valid TOML string, backslashes included.
    (folder / "home" / "config.toml").write_text(
        f"simulated = true\nnumbat_path = {json.dumps(str(binary))}\nuser_home = {json.dumps(str(paths['user']))}\n",
        "utf-8",
    )
    engine = Engine(folder / "home")
    shutil.copyfile(paths["policy"], engine.settings.policy_path)
    _say(demo.NOTICE, "yellow")
    for result in (
        engine.scan("path", str(paths["transcripts"])),
        engine.import_file("sysmon", paths["sysmon"]),
        engine.import_file("network", paths["network"]),
        engine.scan("setup", "all"),
    ):
        _show_import(result)
    engine.import_file("permissions", paths["settings"])
    engine.check_secrets()
    _say(f"Data directory: {engine.settings.home}")
    if run_server:
        _serve(engine, port, open_browser)


# --- maintenance --------------------------------------------------------------------------------------
@app.command()
def purge(
    older_than: Annotated[int | None, typer.Option(help="Delete observations older than this many days.")] = None,
    everything: Annotated[bool, typer.Option("--all", help="Delete all imported data and review decisions.")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask.")] = False,
) -> None:
    """Delete imported data. The policy file is kept."""
    if everything == (older_than is not None):
        raise typer.BadParameter("choose either --all or --older-than DAYS")
    engine = _engine()
    if everything and not yes:
        typer.confirm(f"Delete everything imported into {engine.settings.home}?", abort=True)
    before = None if everything else fmt_ts(parse_ts(now_ts()) - numbat._days(older_than))
    _say(f"Deleted: {engine.purge(before)}")


@app.command()
def doctor() -> None:
    """Check the installation and show what is covered. Reads no transcripts."""
    engine = _engine()
    _say(f"AgentSentinel {__version__}, data in {engine.settings.home}")
    try:
        binary = numbat.find(engine.settings)
        version, schema = numbat.version(binary)
        good = schema == numbat.SCHEMA
        _say(f"Numbat {version}, schema {schema}: {binary}", "green" if good else "red")
    except (numbat.NumbatError, OSError) as error:
        _say(str(error), "red")
    try:
        loaded = policy.load(engine.settings.policy_path)
        _say(f"Policy: {len(loaded.rules)} rules from {' > '.join(loaded.layers)}", "green")
        for w in loaded.warnings:
            _say(f"  {w}", "yellow")
    except policy.PolicyError as error:
        _say(f"Policy: {error}", "red")
    modes = {
        "tools": "tools and skill",
        "witness": "tools, skill and ledger",
        "ask": "tools, skill, ledger and questions",
    }
    found = connect.connected(engine.settings)
    for name in connect.installed():
        _say(
            f"{inventory.AGENTS[name]}: {modes[found[name]] if name in found else 'not connected'}",
            "green" if name in found else "",
        )
    for gap in engine.coverage()["gaps"]:
        _say(f"  {gap}", "yellow")


@policy_app.command("path")
def policy_path() -> None:
    """Print the location of the policy file."""
    typer.echo(_engine().policy()["path"])


@policy_app.command("check")
def policy_check(file: Path) -> None:
    """Validate a policy file and show what it would change."""
    result = _engine().preview_policy(file.read_text("utf-8"))
    _say(f"Valid: {len(result['rules'])} rules from {' > '.join(result['layers'])}", "green")
    for w in result["warnings"]:
        _say(f"  {w}", "yellow")
    _say(f"{result['actions_changed']} imported actions would get a different verdict.")
    for sign, items in (("+", result["cases_added"]), ("-", result["cases_removed"])):
        for c in items:
            _say(f"  {sign} {c['severity']}: {c['title']} ({c['project']})")


@policy_app.command("show")
def policy_show() -> None:
    """List the rules in effect."""
    table = Table("Rule", "Effect", "Severity", "Layer", "Locked", "Title")
    for r in _engine().policy()["rules"]:
        table.add_row(
            r["id"], r["effect"], r["severity"], Text(r["layer"]), "yes" if r.get("locked") else "", Text(r["title"])
        )
    console.print(table)


def main() -> None:
    try:
        app()
    except (numbat.NumbatError, policy.PolicyError, ValueError, OSError, RuntimeError) as error:
        errors.print(Text(f"error: {error}", style="red"))
        raise SystemExit(1) from None
    except analyze.NotFound as error:
        errors.print(Text(f"error: not found: {error.args[0]}", style="red"))
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()

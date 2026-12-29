# AgentSentinel

A local security analyst for AI coding agents on Windows. It reads the records an agent such as Claude
Code already keeps, compares them with your policy and with optional system telemetry, and shows what
happened, what it can prove and what it cannot see.

Everything stays on your computer. AgentSentinel never runs, blocks or repairs anything an agent does.

**Status: early version.** Developed and tested on simulated sessions only. See
[what is not covered](docs/security.md#what-it-cannot-see).

## Try it with simulated data

You need Windows, [uv](https://docs.astral.sh/uv/) and this folder.

```powershell
uv sync --all-extras
uv run agentsentinel setup-numbat   # once: downloads Numbat 0.3.0 and checks its SHA-256
uv run agentsentinel demo           # opens the web UI on invented sessions
```

The demo uses its own data directory, `data/demo`. Every view says that the data is simulated.

![The first screen with the simulated data: cases by severity, and a map from project to finding to outcome](docs/overview.png)

## Use it on your own sessions

```powershell
uv run agentsentinel scan --claude  # reads your Claude Code transcripts
uv run agentsentinel serve          # opens the web UI
```

`scan` reads only the sources you name. Later scans, and the **Scan again** button, repeat those sources.

The first scan of several gigabytes takes minutes and uses up to six Numbat processes. Later scans with
`--claude` read only sessions whose files changed; `scan --full` reads all of them again.
Data goes to `%LOCALAPPDATA%\AgentSentinel` and is deleted after 30 days.

Optional, each from a file that you export yourself:

```powershell
uv run agentsentinel import-permissions $HOME\.claude\settings.json
uv run agentsentinel import-sysmon sysmon.xml
uv run agentsentinel import-network records.ndjson
```

## What it answers

| Question | Where |
|---|---|
| What did my agents do, and what should I look at first? | Briefing |
| Did a prohibited action run, or was it only requested or refused? | Cases, with the evidence for each claim |
| Which outside services did my agents deal with, and did they send anything there? | Third parties |
| What would a stricter policy have flagged? | Policy, **Preview the effect** |
| Which permissions are broad or unused? | Policy, Agent permissions |
| What could not be seen? | Coverage, and at the end of every briefing |

A case keeps three things apart: **severity** (how bad it would be), **confidence** (how well the
evidence supports it) and **coverage** (what was not visible). Each claim is marked *observed*,
*inferred* or *unknown*, and the first two cite the source line.

## Third parties

The **Third parties** screen lists every outside service that an agent named, called or used through MCP, a
script or a browser. A built-in list recognises well-known companies; nothing is looked up online.

| Group | A case opens when |
|---|---|
| Approved | One command names a secret file and sends to the service. Nothing else |
| Known, not approved | Information was sent |
| Unknown | Information was sent, or code was downloaded |
| Suspicious: a bare address, a paste or request-collecting site, a tunnel, a name that imitates another | The agent asked for any contact. Its severity follows the action |
| Not allowed, by your choice | The agent asked for any contact. Nothing is blocked |

On the first visit you go through one list and approve what you use on purpose. Until you finish it, well-known
services open no cases. You can change a decision at any time, on the screen or with
`agentsentinel decide github --as approved`. See [how it decides](docs/data-model.md#third-parties).

## For AI agents

After every change, AgentSentinel writes a copy of the results for agents to `agent-export` in the data
directory. `agent-export/README.md` explains the format. Text copied from logs is always under an
`untrusted` key, because a log can contain instructions aimed at the agent that reads it.

A read-only MCP server gives the same data. It cannot scan, change the policy, approve a service or close a case:

```powershell
claude mcp add agentsentinel -- uv --directory C:\path\to\agent-sentinel run agentsentinel mcp
```

## Documentation

- [Policy](docs/policy.md): rules, layers, and different policies for one person and an organization
- [Security and coverage](docs/security.md): trust boundary, stored data, blind spots
- [Data model](docs/data-model.md): statuses, link levels, import format for network records
- [Comparison](docs/comparison.md): what this adds to Numbat on its own

## Development

```powershell
uv run pytest
uv run ruff check
uv run python scripts/record_fixture.py   # after changing the demo or the Numbat version
```

Tests that need the Numbat binary, Chrome or Edge are skipped when it is missing.

Licensed under Apache-2.0. Numbat is a separate program by Perplexity AI, also Apache-2.0.
The web UI includes the Hanken Grotesk font under the [SIL Open Font License](src/agentsentinel/static/fonts/OFL.txt).

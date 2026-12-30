# AgentSentinel

**Find out what your coding agents really did, and what you should do about it.**

Coding agents such as Claude Code run thousands of commands. Tools that ask or block *before* a command exist in large
numbers. AgentSentinel looks *afterwards*: did a prohibited action run, who approved it, which keys were exposed, and is
the record complete? It gives you a short list of things to do, and each one closes by itself when the problem is gone.

Everything stays on your computer. AgentSentinel runs, blocks and repairs nothing.

![The first screen with simulated data: what to do first, who approved the actions, and a table of projects and kinds of harm](docs/overview.png)

## Start

You need Windows and [uv](https://docs.astral.sh/uv/).

```powershell
uv tool install git+https://github.com/danielkoryat/agent-sentinel
agentsentinel demo      # invented sessions, in a folder of their own
agentsentinel start     # your own sessions
```

`start` downloads [Numbat](https://github.com/perplexityai/numbat), the open-source program that reads the transcripts,
checks its SHA-256, reads the records and settings of your agents, and opens the web UI. It asks before each step.
Several gigabytes of transcripts take a few minutes the first time.

## Let your agent use it

```powershell
agentsentinel connect claude     # or: codex, cursor, gemini, copilot, --all
agentsentinel disconnect claude  # takes everything out again
```

`connect` shows each file before it writes, and keeps a backup of a settings file that it changes. The agent gets:

- **Tools** to answer "what did you change yesterday?", "which keys were exposed?" or "what should I fix first?" from evidence
- **A check** of a command against your policy *before* the agent runs it
- **A skill** that tells it when to use them and how to report

Claude Code also gets a hook that writes a second record of its tool calls, without the commands. With `--ask`, the hook
makes Claude Code ask you before an action of high severity.

An agent can read everything and decide nothing. It cannot close a case, approve a service or change the policy.

## What it answers

| Question | Where |
|---|---|
| What should I do first? | **Overview**, `agentsentinel next` |
| Did a prohibited action run, or was it only requested or refused? What now? | **Cases**, with evidence for each claim and steps to recover |
| Who approved it: I, a saved rule, the classifier, or nobody? | **Overview**, and in each case |
| Which keys appeared in a session, and are they still in my files? | **Secrets** |
| What are my agents set up to use, and what changed since I last looked? | **Setup** |
| Do my skills contain something I should read? | **Setup**, Skill check, with NVIDIA's [SkillSpector](https://github.com/NVIDIA/SkillSpector) |
| Is the record complete? | **Setup**, Ledger |
| Which outside services did my agents deal with, and did they send anything there? | **Third parties** |
| What would a stricter policy have flagged? | **Policy**, Preview the effect |
| What could not be seen? | **Coverage** |

A case keeps three things apart: **severity** (how bad it would be), **confidence** (how well the evidence supports it)
and **coverage** (what was not visible). Each claim is *observed*, *inferred* or *unknown*.

A case reads like a story: what you asked, what the agent did next in plain words, why that was flagged, and one question
that you can answer. The commands themselves are one click away.

![A case with simulated data: the request, what the agent did, why it was flagged, and one question to decide it](docs/case.png)

## Command line

| Command | |
|---|---|
| `start`, `serve`, `demo` | Open the web UI |
| `scan` | Read new records. `--full` reads everything again |
| `next`, `briefing`, `cases`, `case ID` | What to do, what happened, and why |
| `actions TEXT` | Search what agents did. `--allowed-by mode` shows what nobody approved |
| `check --command "..."` | Would my policy allow this? |
| `secrets`, `setup`, `third-parties` | Exposed keys, agent settings, services |
| `check-skills` | Check new and changed skills with SkillSpector. The first run downloads it |
| `connect`, `disconnect` | Agent integration |

Add `--json` for output that programs and agents can read. Optional sources, each from a file that you export yourself:
`import-permissions`, `import-sysmon`, `import-network`.

Data goes to `%LOCALAPPDATA%\AgentSentinel` and is deleted after 30 days.

## Status

Early version. Sessions are tested with Claude Code on Windows. Read [what it cannot see](docs/security.md#what-it-cannot-see)
before you rely on it.

## Documentation

- [Architecture](docs/architecture.md): how it is built, and the price of each decision
- [Research](docs/research.md): what exists already, what was added or removed because of it, and measurements
- [Security and coverage](docs/security.md): trust boundary, stored data, blind spots
- [Policy](docs/policy.md): rules, layers, and different policies for one person and an organization
- [Data model](docs/data-model.md): statuses, link levels, how third parties are judged, import format for network records
- [Comparison](docs/comparison.md): what this adds to Numbat on its own

## Development

```powershell
uv sync
uv run agentsentinel demo
uv run pytest
uv run ruff check
uv run python scripts/record_fixture.py   # after changing the demo or the Numbat version
```

Tests that need the Numbat binary, Chrome or Edge are skipped when it is missing.

Licensed under Apache-2.0. Numbat is a separate program by Perplexity AI, also Apache-2.0.
SkillSpector is a separate program by NVIDIA, also Apache-2.0.
The web UI includes the Hanken Grotesk font under the [SIL Open Font License](src/agentsentinel/static/fonts/OFL.txt).

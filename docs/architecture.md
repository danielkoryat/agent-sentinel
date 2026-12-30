# Architecture

AgentSentinel answers one question about coding agents: **what did they really do, and what should I do about it?**
This page explains how it is built and why. Each decision names what it costs.

```text
 the agent's own record                    a second record                     what agents may use
 transcripts ──► Numbat ──► events         PreToolUse hook ──► ledger          settings of 5 agents
      │                        │                                  │                    │
      └─► second reader ──► approvals, secret fingerprints        │                inventory
                               │                                  │                    │
 Sysmon, network files ────────┤                                  │                    │
                               ▼                                  ▼                    ▼
                    ┌─────────────────────────── SQLite ──────────────────────────────────┐
                    │ observations (kept as they arrived)      your decisions (never rebuilt) │
                    └──────────────┬──────────────────────────────────────────────────────┘
                                   ▼  rebuilt after every import
                 actions ──► links ──► cases ──► steps ("do next")
                                   ▲
                  one policy ──────┤
                                   └──► check of a call that has not run yet
                                   ▼
              web UI  ·  command line  ·  export files  ·  MCP server (read-only)
```

## 1. Two records, compared like double-entry bookkeeping

**Problem.** The transcript is the main evidence, and the agent runs as the same user that owns it. A transcript that
was cut or deleted looks exactly like an agent that did nothing.

**Decision.** A hook writes a second record. It holds one line per tool call with the time, session, call id and tool
name, and the hash of the line before it. `witness.py` compares both records by call id.

| In the transcript | In the ledger | Meaning |
|---|---|---|
| yes | yes | Both agree |
| no | yes | The transcript is incomplete. This is a finding |
| yes | no | The hook did not run: another machine, a failed hook, or a time before it was installed |
| | broken hash | Somebody changed or removed lines of the ledger |

The third row is what guards normally cannot tell you about themselves: a hook that fails to start fails silently.

**Cost.** Both files belong to the same user, so a program that knows about both can rewrite both. The chain has no
secret key and no copy elsewhere. It detects accidents and careless clean-up, not a determined attacker.

## 2. One policy for the past, the present and the future

**Problem.** Teams write rules for a blocker, then other rules for a report, and the two drift apart.

**Decision.** `actions.policy_facts` turns a tool call into facts: simple commands, files, hosts, project. The policy
judges only those facts, so the same rule file answers three questions:

- *What broke my rules last month?* (cases)
- *What would a stricter rule have flagged?* (preview, before you save it)
- *May I run this now?* (`check`, the MCP tool `check_action`, and the hook with `--ask`)

A test feeds every recorded action of the demo through the live path and fails if the two verdicts differ.

**Cost.** The live path has less context. It cannot know the outcome, or what the session read ten minutes earlier.

## 3. A small filter in front of the full engine

**Problem.** A hook runs before every tool call. Loading the parser, the policy engine and their libraries takes most
of a second, and nobody keeps a tool that slows each command.

**Decision.** `guard.py` uses only the standard library. A coarse filter, written ahead of time from the policy, decides
whether a call could match any rule. Only then is the full engine loaded. The filter may be wrong in one direction only:
it can pass a harmless call, but must never stop a call that a rule would flag. The tests check this property for every
rule. [Research](research.md#measurements) has the measurements on real sessions.

**Cost.** Two implementations of matching. The property test is what keeps the simple one honest.

## 4. The hook asks. It never allows and never refuses

Allowing would weaken the agent's own checks. Refusing is a decision that belongs to the user. So the hook has two
modes: `witness` runs in the background and only writes the ledger, and `ask` returns "ask the user" for rules of high
severity. If anything goes wrong it writes to stderr and exits with 1, which Claude Code treats as a failure that does
not block. It cannot lock you out of your own agent.

It asks only for high severity because people stop reading questions that come often. Before you switch it on, the
**Ledger** tab says how often it would have asked you.

**Cost.** A missed question is possible, for example when Python itself does not start. That call is then absent from the
ledger, which is how you find out.

## 5. Secrets are recognised, never kept

**Problem.** To say "this key is still in your `.env`" a tool must compare values. A store of leaked keys would be the
best target on the computer.

**Decision.** Each value becomes an HMAC-SHA-256 fingerprint with a key that is created on this computer. Only the
fingerprint, the kind and the last characters are stored, or the user and host for a database password. Comparing with your files is a separate step that you
start yourself, and it reports only which known values are still there.

**Cost.** Whoever has both the database and the key file can test guesses against a fingerprint. For random API keys
this does not help them. For a short password it could.

## 6. Steps close themselves

**Problem.** A list of alerts grows until it is ignored.

**Decision.** `steps.py` derives a short list from the current state: what to do, why, and when it counts as done. It
stores no alerts. When the key is replaced, the setting removed or the case decided, the step is not derived any more
and moves to *Done*. You can put a step aside for a week. It returns earlier if its severity changes.

There is no overall risk score. A number from 0 to 100 hides which part is a fact and which is a guess.

## 7. Agents can read everything and decide nothing

The MCP server has nine tools, all read-only. An agent can explain a case or check its own next command. It cannot close
a case, approve a service, accept a setting or change the policy, because it would be the judge of its own work.

Text copied from logs is always under a key called `untrusted`. A log can contain instructions for the agent that reads
it, and the skill tells the agent not to follow them.

**Cost.** An agent with a shell can still run the command line program as you.

## 8. Observations stay, conclusions are rebuilt

Imported records are kept as they arrived. Actions, links, cases and steps are derived from them again after each
import. A late, repeated or reordered import therefore gives the same result, and a better rule improves old cases as
well. Your decisions are stored apart and never rebuilt.

**Cost.** A rebuild reads everything in the retention period. This is the slowest part of a scan.

## 9. Every claim has a grade and a source

A case keeps three things apart that most tools mix into one colour: **severity** (how bad it would be), **confidence**
(how well the evidence supports it) and **coverage** (what could not be seen). Each claim is *observed*, *inferred* or
*unknown*, and cites the line it rests on. Missing data stays *unknown*; it never turns into "no problem".

## 10. A case is told in words, and no model writes them

**Problem.** One line of an agent often holds ten commands. The page showed them in a graph, and nobody could tell from it
what had happened.

**Decision.** `explain.py` finds the command on the line that caused the case and turns it into a sentence with fixed
rules: "Copied `files.json` to the server 192.0.2.7 with your SSH key". Above it stands the last message that the user
wrote before the action, without the messages that programs write into a transcript. Below it stands one question for each
kind of case, such as "Was this branch only yours?", and the answer is the decision.

The sentence claims no more than the record. If the result belongs to a longer line, it says "ran a command to
delete", not "deleted". What was stopped is counted apart and never mixed with what ran. A command that no rule knows is named and not described.

The same step corrects a common false alarm. Numbat reports every command that names a private key, also
`ssh -i key host`. If signing in is the only use of the key on every line, the severity drops by two levels, or by one if
a line could not be read completely.

**Cost.** The rules know the usual programs only. A sentence can leave out a part of a long line, so the page always offers
the command and the full record.

## Modules

| Module | Task |
|---|---|
| `numbat.py`, `transcripts.py`, `telemetry.py`, `permissions.py`, `inventory.py` | Read one kind of source each |
| `skillcheck.py` | Run SkillSpector as a separate program and keep the passages it points to |
| `store.py` | SQLite: observations, derived tables, decisions |
| `shell.py`, `redact.py`, `actions.py` | Take commands apart, mask secrets, turn calls into facts |
| `correlate.py` | Link network records and processes to actions |
| `policy.py`, `live.py` | Judge facts, in the past and before a call |
| `services.py`, `exposure.py`, `witness.py` | Third parties, secrets, comparison of the two records |
| `cases.py`, `analyze.py`, `steps.py` | Conclusions, overview, next steps |
| `explain.py` | A case in plain words: the request, the acts, the reason, the question |
| `guard.py` | The hook program. Standard library only |
| `connect.py`, `plugin/` | Install into agents and take everything out again |
| `engine.py` | The one interface behind web, command line, export and MCP |

`engine.py` is the seam. The four ways in contain no logic of their own, so an answer in the browser and an answer to an
agent cannot differ.

## What I would change next

- **Replace Numbat's event reader.** Two programs read the transcripts now: Numbat for events, and a second reader for
  approvals and secrets. Numbat 0.3.0 does not report either.
- **Anchor the ledger** outside the user's account, for example in the Windows event log. That needs administrator
  rights, so it must be a choice.
- **Rebuild only what changed.** The full rebuild is simple and safe, and it is the first thing that stops scaling.

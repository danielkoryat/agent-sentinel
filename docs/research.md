# What to build, and what not to

In December 2026 I compared AgentSentinel with the security tools that exist for coding agents, and with the incidents
that people reported. This page records what I found, what was added or removed because of it, and what is still open.
Star counts are from that month.

## What already exists

| Kind of tool | Examples | What it does well |
|---|---|---|
| Blocks before a command runs | dcg (6.5k stars), cc-safety-net (2.3k), Microsoft's agent governance toolkit (6.9k), Prempti with Falco, Numbat hooks | Stops known bad commands |
| Scans skills and MCP servers | NVIDIA SkillSpector (31.1k), Cisco skill-scanner, Snyk agent-scan | Finds malicious instructions before you install them |
| Looks back at sessions | [AgentDFIR](https://github.com/efij/AgentDFIR), audit-my-agents | Tells the story of one session |

Another blocker or another scanner of my own would add nothing. For skills, AgentSentinel runs SkillSpector instead. These tools share a blind spot: **none of them checks afterwards
whether it worked.**

## Problems that people report

| Problem | Evidence |
|---|---|
| People approve almost everything | Users accept [93 to 97% of prompts](https://claude.com/blog/auto-mode-default-in-claude-code), and [human review caught 13.6% of dangerous commands](https://www.anthropic.com/engineering/claude-code-auto-mode) |
| A hook that fails does so in silence | [claude-code#31250](https://github.com/anthropics/claude-code/issues/31250); on Windows, [Numbat's Codex hooks](https://github.com/perplexityai/numbat/issues/94) |
| Hooks slow every command | About [127 ms for each hook](https://khadim.tech/blog/claude-code-hooks) |
| Keys end up in settings files | [More than 31,000 in public repositories](https://securityboulevard.com/2026/11/claude-code-settings-local-json-secrets-github-docker-hub/) |
| A cleanup step deletes too much | [claude-code#93099](https://github.com/anthropics/claude-code/issues/93099): a home folder with 57,235 files |
| A project runs code when it is opened | [Miasma](https://safedep.io/miasma-worm-ai-coding-agent-config-injection/), [TrustFall](https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/) |
| Large alert graphs do not help analysts | [A study](https://arxiv.org/html/2310.13079v1) calls them "unhelpful in an operational setting" |

## Added

| Feature | The problem it answers | Does another tool do it? |
|---|---|---|
| **Do next**: a ranked list whose items close by themselves | A list of alerts tells nobody where to begin | Not found in this form |
| **Who approved it**: you, a saved rule, the classifier, or nobody | "The user approved it" is often untrue | Partly (vetobench) |
| **Exposed secrets**, followed until the key is replaced | A key in a transcript stays valid after everybody forgets it | Scanners find keys. I found none that follows them to the end |
| **Ledger**: a second record that proves whether the hook and the transcript are complete | Silent hook failure, deleted transcripts | Not found |
| **Setup**: servers, hooks, skills, permissions and instructions of five agents, compared with a state that you accepted | Settings change without anybody noticing | Partly (scanners look once) |
| **Check before a run** with the same policy | Rules for blocking and rules for reporting drift apart | Yes, in blockers, but not with the same rules as the report |
| **What to do after** a force push, a reset or a deletion | A report that only says "bad" is of no use the moment after | Not found |
| **Skill check**: SkillSpector's passages in their sentence, asked once for each version of a skill | A scanner that calls good skills dangerous is soon ignored | SkillSpector finds them. The review is added here |
| **Connect**: one command that installs tools, a skill and a hook into an agent, and one that removes them | A security tool that is hard to install is not installed | Common |

"Not found" means that I did not find it in the projects that I looked at. It is not proof that it does not exist.

## Changed or removed

- **Risk map.** The graph from project to finding to outcome needed an explanation. It is now a table: one row for each
  project, one column for each kind of harm in plain words, and a number that opens the cases behind it.
- **Overview.** The charts that were only nice to look at are gone or moved to Activity. The first screen now
  answers two questions: what to do first, and who approved what your agents did.
- **Case page.** Its graph from session to command to outcome showed raw commands that nobody can read. It is now a story:
  the request, what the agent did in plain words, why it was flagged, and one question to decide it.
- **Destinations.** Third parties replaced this older view. Its screen, its API and its export file are gone.
- **Overall risk score.** Considered and rejected. It would mix facts with guesses.

## Left out on purpose

- **Blocking.** The market is full, a wrong block stops work, and it would need the user's decision for each rule.
- **Uploading anything** for reputation checks. The list of services that you use is itself private.
- **A judgement by a language model.** The input is text that an attacker may control, and the result could not be
  repeated. It may help later to explain a case, with the evidence still computed.
- **Undo.** The tool says how to recover. It does not run the commands.

## Measurements

Measured on 29 December 2026 on one developer's computer with Windows 11, over 30 days of real Claude Code sessions.
Only technical figures are given here, nothing about the work itself.

| Question | Result |
|---|---|
| How much was measured? | 35,139 actions |
| How often would the hook have asked, with the standard policy? | 9 times in 31 days for rules of high severity. For all rules it would have been about 560, which nobody would read |
| Does the coarse filter miss anything? | High severity: 7.4% of the calls reach the full engine; of 20,719 different calls that it stopped, the full engine flagged none. All rules: 18.2%, and none of 16,428 |
| What does the hook cost? | Median of 15 runs: 117 ms to write the ledger, in the background; 110 ms with `--ask` when the filter stops the call; 748 ms when the full engine is loaded. Starting Python alone takes 57 ms |
| How long does a rebuild of all conclusions take? | 39 s, for all 35,000 actions |

This is one person's data. It shows that the tool works at this size, not what is usual for others.

## The skill check

On 30 December 2026 SkillSpector 2.14.0 checked 31 personal skills, without its language model. It called 5 of them "do
not install" and 6 "caution". I read the serious passages and found nothing malicious. Two examples:

- A skill that imports notes was marked for "ignore previous instructions". It tells the model *not* to follow such text.
- A skill was marked for "send the conversation". The sentence is "Never send the conversation".

Over all 127 skills, with those in projects and plugins, most serious passages were folders named `__pycache__`, which
Python makes when it runs a script. They are now minor notes if the script is there. A compiled file without its script
stays serious.

Official guides for AWS were marked because they name AWS credential files. That is why AgentSentinel shows the sentence
and not the score.

## Protection in real time

What can stop an action *before* it happens, for Claude Code on Windows without WSL, by its documentation of December 2026:

| Layer | What it does | Limits |
|---|---|---|
| [Sandbox](https://code.claude.com/docs/en/sandboxing) | Limits files and network of commands | Not on Windows without WSL2 |
| [Auto mode](https://code.claude.com/docs/en/permission-modes) | A classifier judges each action, and a probe looks for injected instructions in results | A model decides, so it can be wrong |
| [Deny and ask rules](https://code.claude.com/docs/en/permissions) | Work in every mode, also in the one that skips permissions | They match text. A script can do the same thing under another name |
| [Hook](https://code.claude.com/docs/en/hooks) that asks, `connect claude --ask` | Uses the same policy as the report | The call proceeds if the hook fails, unless `onFailure` is `block` |
| [Hook after a call](https://code.claude.com/docs/en/hooks) | Can replace a result before the model sees it, for example to mask a key | Not built here. The command has run already |

Other projects:

- **Microsoft's Agent Governance Toolkit** has a hook for Claude Code. Its standard policy asks for every command and every
  edit. Its log holds the tool and the decision, but not the command.
- **OpenShell**, started by NVIDIA, isolates the whole agent. On Windows it needs WSL2, which it calls experimental there.
- **LlamaFirewall** by Meta is a library for people who build agents. It downloads models.

My conclusion: use the layers that Claude Code has, and let AgentSentinel ask about the few actions that they let through
and check afterwards whether they worked. A blocker of its own would still add nothing.

## Open questions

- Does "ask" from a hook show a prompt when all permissions are skipped? The documentation says so for ask *rules*, not
  for hooks. In a run without a screen, a call that needs a prompt is denied.
- Where does Cursor read skills of a user? I could not confirm the folder. The MCP server does not depend on it.
- How do other agents record who approved a call? Only Claude Code's record is read.

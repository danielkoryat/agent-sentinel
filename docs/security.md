# Security and coverage

## Trust boundary

The main evidence is the agent's own transcript. It is a file that belongs to your user, and an agent
runs as your user. A misbehaving agent, or anything else running as you, could change the transcript
before it is read, or change AgentSentinel's own database and policy. AgentSentinel therefore finds
mistakes, surprises and careless actions. It is not proof against a deliberate attacker on the same
account.

Sysmon records come from the operating system and need administrator rights to change. That is why they
can confirm or contradict a transcript.

The ledger of the optional hook is a second record next to the transcript. It shows that calls are missing from one of
the two. It belongs to the same user, so it detects accidents and careless clean-up, not somebody who rewrites both.

## What it does with your data

| | |
|---|---|
| Reads | Only sources you name: transcripts, exported files, and the settings, hooks, skills and instruction files of your agents |
| Reads after a click | **Compare with my files** reads the `.env` files of your projects, the settings of your agents and files that agents read as secrets. It looks only for values that already appeared in a session |
| Stores | Time, tool, outcome, paths, hosts, the first 240 characters of a request, a hash and the location of the source line. For a command: its first 2,000 characters, and a list of the commands it contains with each argument cut to 200 characters. For a browser or MCP call: the hosts of the addresses it was given |
| Stores about a secret | Its kind, a keyed fingerprint (HMAC-SHA-256 with a key made on this computer), its last characters, or the user and host for a database password, and where it appeared. Never the value |
| Does not store | Tool output, file contents, full prompts, arguments of MCP tools, environment variables, unrelated command lines from Sysmon |
| Masks | Known token formats and values that look like passwords, before anything is written |
| Keeps | 30 days. Change `retention_days` in `config.toml`; delete all with `agentsentinel purge --all` |
| Sends | Nothing about you. Two downloads: Numbat, by `start` or `setup-numbat`, and SkillSpector with its packages from PyPI, by the first **Check skills** |

Commands are taken apart before masking, so that hiding a password cannot also hide the command after it.
Only masked text is written. Masking knows common formats, names and options. It misses a password that nothing
marks as one, such as `net user bob <password>` or a short option of an uncommon program. Treat the data
directory as sensitive. The database is not encrypted; it relies on your Windows account and disk encryption.

**Check the original record** in the web UI opens the source line again, masks it and compares it with
the hash taken at import. It is shown, not stored.

## The hook

`agentsentinel connect claude` adds a hook to Claude Code. Nothing adds it for you, and `--dry-run` shows each file first.

- By default it runs in the background and writes one line for each tool call: time, session, call id, tool name and
  permission mode. **It does not store the command.**
- With `--ask` it also judges the call, and Claude Code asks you when a rule of high severity matches. It never answers
  "allow" or "deny".
- If it fails, it reports the error and the agent continues. The missing line shows up in the **Ledger** tab.
- **It is not a barrier.** The agent can remove a hook that is set up in your user folder. The documentation of Claude
  Code says that a hook's "ask" shows the prompt in auto mode. It does not say so for the mode that skips
  all permissions, and I have not tested it. Do not rely on it there: use an `ask` rule in the settings of Claude Code,
  which is documented to work in every mode. In a run without a screen, a call that needs a prompt is denied.

## The skill check

**Setup > Skill check**, or `agentsentinel check-skills`, runs [SkillSpector](https://github.com/NVIDIA/SkillSpector) by
NVIDIA over the installed skills and over those inside Claude Code plugins. It starts only when you ask for it.

- It reads skills and never runs them. Its language model is switched off.
- It is a separate program in one pinned version. Its packages are limited to those published before a fixed day, but
  their hashes are not checked against a list.
- During a check it gets none of your environment variables except paths, and a proxy address where nothing listens.
  Programs that respect proxy settings, as SkillSpector does, cannot reach the network then. It is not a sandbox.
- Its score and its "do not install" are not shown. On real skills they were wrong too often: see
  [Research](research.md#the-skill-check). You see the marked words in their sentence and decide.
- A skill that could not be read completely says so. It never counts as checked.
- An accepted skill comes back when its content changes.

## Protections

- The web server listens on `127.0.0.1` only. Every API call needs a random token that is created at each
  start, and other host names are refused, so another website cannot use it.
- Text from logs is written to the page as text, and the page allows no inline or remote code.
- Control characters and text-direction overrides are shown in visible form.
- Text from logs is marked `untrusted` in everything meant for agents. The MCP server is read-only, so an
  agent cannot clear its own cases or approve a service through it. An agent with a shell could still run the
  command line tool as you, as described under the trust boundary.
- The Numbat download is pinned to one version and one SHA-256. The program itself is not signed by its
  publisher.

## What it cannot see

- **Other agents.** Real sessions have been tested with Claude Code only. Codex is tested with one invented session.
  Numbat also reads other agents, but their results are not verified here. Who approved a call is known for Claude Code
  only. The settings of
  Codex, Cursor, Gemini CLI and Copilot are read, from their documented locations.
- **Secrets of unknown form.** Exposed secrets are found by the formats of well-known providers, private keys and
  database addresses. A password without such a form is not found. Whether a key still works is not tested, because that
  would mean using it.
- **What a server really does.** The setup shows which MCP servers are installed and what changed. It does not scan their code.
- **Whether a skill is safe.** The skill check points to passages. No passage is not proof, and a skill can load text later.
- **Hosted sessions** and anything a remote MCP server does.
- **What was sent.** A connection never shows its content. *Information sent* means that the agent asked for a
  request that sends.
- **Services that a command does not name.** `git push origin` hides its server behind the word `origin`. A script
  in a file, or a program with its own configuration, can contact any service without a trace here.
- **Whether a third party is safe.** *Known* means that the name is on a built-in list, and *suspicious* means that
  the address shows one of a few signs. Neither is a reputation check, because that would tell somebody else which
  hosts you use. Domain owners are estimated from the name.
- **Child processes,** unless you import Sysmon events.
- **Which PowerShell command started a process.** Claude Code hides that text from process telemetry, so
  such links are never better than *tentative*.
- **Commands that are hidden on purpose.** Commands are read, not run. Variables, aliases, scripts and
  generated code are not followed, and there are many ways to write a command that no reader will recognise.
  This finds careless commands, not disguised ones.
- **Whether a named file was used.** A command that names a file is not proof that it read the file. A pattern
  such as `cat ~/.net*` is compared as written, not expanded.
- **Parts of a longer command line.** One result covers the whole line. See [Policy](policy.md#a-rule).
- **Unusual commands.** What the parser cannot read is split at separators as a fallback, and counted as a gap.
- **Who approved an older call.** Claude Code records how each call was permitted. Older versions, and some calls, leave
  it out, and then the answer is *unknown*. "You" means that somebody at the keyboard confirmed the prompt.
- **Deleted transcripts.** Claude Code removes them after 30 days by default.
- **Edits that keep a file's size and time.** Later scans skip files that look unchanged, and files not
  modified within the retention period. `scan --full` reads unchanged files again.

Claude Code's transcript format is internal and changes between versions. Records that cannot be read are
counted and reported, but a changed meaning could go unnoticed. The phrases that mark a refused call are
an example: if they change, a refused call would be shown as failed.

## Optional: Sysmon

Sysmon is a Microsoft tool that logs process starts, connections and DNS queries. **Installing or
enabling it needs administrator rights and records activity of every program on the computer**, so
AgentSentinel never does it for you. If you already have it, export a file from an elevated terminal:

```powershell
wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml > sysmon.xml
```

Useful events are 1 (process start), 3 (connection, off by default) and 22 (DNS query). Event 3 finds
names by reverse lookup, which often gives a hosting provider's name. AgentSentinel compares a connection
with the command only when event 22 supplies the name the program asked for.

# Security and coverage

## Trust boundary

The main evidence is the agent's own transcript. It is a file that belongs to your user, and an agent
runs as your user. A misbehaving agent, or anything else running as you, could change the transcript
before it is read, or change AgentSentinel's own database and policy. AgentSentinel therefore finds
mistakes, surprises and careless actions. It is not proof against a deliberate attacker on the same
account.

Sysmon records come from the operating system and need administrator rights to change. That is why they
can confirm or contradict a transcript.

## What it does with your data

| | |
|---|---|
| Reads | Only sources you name: transcripts, exported files, one settings file |
| Stores | Time, tool, outcome, paths, hosts, the first 240 characters of a request, a hash and the location of the source line. For a command: its first 2,000 characters, and a list of the commands it contains with each argument cut to 200 characters. For a browser or MCP call: the hosts of the addresses it was given |
| Does not store | Tool output, file contents, full prompts, arguments of MCP tools, environment variables, unrelated command lines from Sysmon |
| Masks | Known token formats and values that look like passwords, before anything is written |
| Keeps | 30 days. Change `retention_days` in `config.toml`; delete all with `agentsentinel purge --all` |
| Sends | Nothing. The only download is `setup-numbat` |

Commands are taken apart before masking, so that hiding a password cannot also hide the command after it.
Only masked text is written. Masking knows common formats, names and options. It misses a password that nothing
marks as one, such as `net user bob <password>` or a short option of an uncommon program. Treat the data
directory as sensitive. The database is not encrypted; it relies on your Windows account and disk encryption.

**Check the original record** in the web UI opens the source line again, masks it and compares it with
the hash taken at import. It is shown, not stored.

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

- **Other agents.** Only Claude Code has been tested. Numbat also reads other
  agents, but their results are not verified here.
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
- **Who approved a call.** The transcript does not record it.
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

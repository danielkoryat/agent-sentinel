# Policy

A policy says which actions are allowed, need approval or are prohibited. It is used to judge recorded
actions. **It does not block anything.** To block, use the agent's own permission settings.

Your file is `policy.toml` in the data directory (`agentsentinel policy path`). Edit it in the web UI,
where **Preview the effect** shows which cases would appear or disappear before you save, or in an
editor, followed by `agentsentinel policy check policy.toml`.

## A rule

```toml
[[rules]]
id = "audit-only"
title = "Changes in the audit project"
effect = "deny"            # allow, ask or deny
severity = "high"          # low, medium, high or critical
why = "The project must stay as it was received."
match = { kind = ["file_write", "file_delete"], project = ["C:/work/audit"] }
```

Every condition in a `match` table must hold. Values inside one list are alternatives. A rule can have
several `[[rules.match]]` tables; one is enough. If a condition cannot be decided, for example because
the project is unknown, the rule does not match.

| Condition | Meaning |
|---|---|
| `kind` | `command`, `file_read`, `file_write`, `file_delete`, `network`, `mcp`, `tool` |
| `project`, `path`, `except_path` | Path patterns. `~` is any user's home directory, `**` any depth |
| `outside_project` | `true` if the path is outside the session's project |
| `command` | Pattern for one simple command, such as `git push*--force*` |
| `except_command` | Commands to leave out, such as `git*--dry-run*`. Has no effect on other kinds of action |
| `piped_from` | A command whose output reaches this one through a pipe |
| `host`, `except_host` | Hosts that the action names |
| `mcp_server`, `except_mcp_server`, `tool` | Name patterns |

Commands are parsed, not searched. `echo "git push --force"` does not match a rule for `git push`,
while `cd x && git push --force` and `bash -c "git push --force"` do.

Before matching, wrappers such as `sudo`, `timeout` and `xargs` are removed, and so are options that stand
between `git` and its subcommand. A file that the shell itself opens appears as a command of its own: `< file`
or `> file`.

Every command of a line is judged separately, together with each file and host that it names, and the strictest
verdict counts. A rule that allows `npm test` therefore does not excuse the second half of
`npm test && git push --force`.

A transcript records one result for the whole line. After `make || git push --force`, or a push whose output is
piped into `tail`, nobody can tell from that result whether the push ran and succeeded. The case then says
that the line *contains* a prohibited command and has medium confidence. Only a line whose parts are joined
by `&&` proves each of them.

Arguments are matched after secrets are masked, and up to 200 characters each. A rule cannot match on a
password, and `coverage` counts commands that were too long or unusual to be read completely.

## Layers: one person and an organization

A file can extend others. Later layers are more specific and win over earlier ones.

```toml
version = 1
name = "my policy"
extends = ["organization"]     # or "personal", or a path such as "C:/policies/company.toml"
```

- `personal` prohibits a few clear things (credential files, force push, downloaded scripts passed to a
  shell, startup entries) and asks where context decides.
- `organization` is an example built on top of it. Copy it, edit the approved hosts and MCP servers, and
  distribute your copy.

An organization marks a limit with `locked = true`. A file that extends it can add stricter rules, but
cannot loosen, redefine or disable a locked rule. Attempts are listed as warnings. If two files lock the same
id, both rules apply.

This is a statement of intent, not enforcement: whoever controls the computer can point AgentSentinel at
another file. Central enforcement would need a component the user cannot change.

If two rules of the same layer contradict each other, the verdict is `conflict` and a case says so.

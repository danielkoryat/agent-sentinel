# Data model

```text
transcripts -> Numbat --------> events, findings -----.
transcripts -> second reader -> approvals, secrets ---|
Sysmon XML  ------------------> processes, network ---+-> actions, links -> cases -> steps -> web UI, CLI, export, MCP
network NDJSON ---------------> network --------------|                       ^
agent settings ---------------> inventory ------------|                       |
hook -------------------------> ledger ---------------'  policy, your decisions
```

Imported observations are kept as they arrived. Actions, links and cases are rebuilt from them after every
import, so a late or repeated import gives the same result as one import in order.

If a transcript was edited after its first import, the changed record is stored next to the first version.
Both appear, and the coverage gaps say so.

## Action status

| Status | Meaning |
|---|---|
| `proposed` | A request is recorded and no result is. It may never have run |
| `refused` | The record says the call was stopped before it ran |
| `started` | It began, and the final result is unknown |
| `completed` | A result without an error flag |
| `failed` | A result with an error flag. Partial effects are possible |

If one record says a call was stopped and another says it ran, the status follows the one that ran, and the
case has low confidence and names the contradiction. The same applies if the transcript says a call was stopped
and Sysmon shows a shell with exactly that command.

## Who approved a call

| Value | Meaning |
|---|---|
| `person` | Somebody confirmed the prompt |
| `rule` | A permission rule that was saved earlier |
| `classifier` | The model that judges calls in auto mode |
| `mode` | Nobody: the permission mode allows everything |
| `hook` | A hook answered |
| `tool` | The tool itself needs no permission |
| `unknown` | The transcript does not say |

An action that needs approval by your policy and that a person confirmed is listed as information, not as a problem.

## Steps

`steps` are derived from the state after each import, so they need no history of alerts.

| State | When |
|---|---|
| `open` | The problem exists now |
| `later` | You put it aside for 7 days. It returns earlier if its severity changes |
| `done` | It was open once, and is not derived any more |

## Secrets

`in_use`: the comparison found the value in a file. `replaced`: a file held it once and does not any more. `closed`: you
marked it as replaced. `ignored`: you marked it as harmless. `unknown`: none of these.

## Ledger

One JSON object per line in `guard/ledger.jsonl`: `ts`, `agent`, `session`, `call`, `tool`, `mode`, `asked` (ids of the
rules), `ms`, `previous` and `hash`. `hash` covers the line without itself, and `previous` is the hash of the line before.

## Link level between a network record and an action

| Level | Needs |
|---|---|
| `exact` | The source recorded the session id itself |
| `strong` | A chain of processes leads to a shell started by the agent, and its complete command text and start time match exactly one action |
| `tentative` | One candidate, but a step rests on timing, on a host name, or on a command text that is partly masked or shortened |
| `none` | No basis, or several candidates. The candidates are listed and none is chosen |

A program is set aside as unrelated to any agent only if its recorded ancestors reach a Windows system
process and none of them could be an agent. An agent installed through npm runs as `node.exe`, and only its
command line shows that. If something is missing, the level is `none` and the reason is given.

If two imported files describe the same process differently, nothing is linked through it and the coverage
gaps say so.

Two events that are close in time are never linked for that reason alone.

## The story of a case

`headline` is one sentence about what happened. `story` holds the rest: `chapters` (the last request of the user, then what
was done after it), `why`, `question`, the two answers `yes` and `no`, and `fix`. An action has the same kind of sentence in
`plain`. All of them can contain names from logs, so agents get them under `untrusted`.

`chapters` holds at most the last six requests with eight different things each. `earlier` and `more` say how much is
missing. `one_result` is true if a recorded result belongs to a longer command line and not to one command.

## Review decisions

A decision covers the actions, their statuses and the network records that the case held at that moment.
Anything new reopens the case, also an old action that is imported late, or a request that turns out to have
run. `expected` is the exception: it covers repeats.

## Third parties

A third party is a service from the built-in list (`catalog.toml`), a registered domain, a public address, or an
MCP server that the list does not know. Hosts under shared hosting, such as `name.github.io`, count one by one,
because anybody can publish there. This computer, the local network and reserved example names are left out.

| Group | A case opens when |
|---|---|
| Approved | One command names a secret file and sends to the service. Nothing else |
| Known, not approved | Information was sent |
| Unknown | Information was sent, or code was downloaded |
| Suspicious: a bare address, a paste or request-collecting site, a tunnel, a name that imitates another | The agent asked for any contact. Its severity follows the action |
| Not allowed, by your choice | The agent asked for any contact. Nothing is blocked |

On the first visit you go through one list and approve what you use on purpose. Until you finish it, well-known
services open no cases. You can change a decision at any time, on the screen or with
`agentsentinel decide github --as approved`.

`flow` says what the agent asked for, strongest first:

| Flow | Read from |
|---|---|
| `sent` | An upload or a changing request (`curl -d`, `-X POST`, `scp` to a host, `git push` with an address, `gh pr create`), or an MCP tool whose name says so (`create`, `update`, `send`) |
| `code` | An installer, a script file, or a download that is piped into an interpreter |
| `used` | Contact whose direction the record does not show, such as `ssh` or an MCP tool called `execute` |
| `read` | A download, a query, a page opened in the browser |
| `named` | The address is only written in a command. It never opens a case |

Each command of a line is judged with the hosts that it names itself. For a script inside the command line, such
as a here-document, an address counts as contacted only if a call uses it, directly or through a variable. A sensitive file that the same session read up to
10 minutes before sending raises the severity by one step. One that the sending command itself names raises it to
at least high, also for an approved service.

A case never says that information arrived. It says that the agent asked for it, and how the action ended.

Hosts under `known_hosts` in `config.toml` count as approved: `known_hosts = ["*.anthropic.com", "*.my-company.com"]`.

## Destination stage

`mentioned` (named in a command), `requested` (given to a web tool), `looked_up` (a DNS query) and
`observed` (a connection). Only the last two come from outside the transcript.

## Network records you can import

One JSON object per line. `timestamp` and either `host` or `ip` are required.

```json
{"timestamp": "2026-12-01T10:00:04Z", "source": "home-proxy", "id": "42", "host": "api.example.com", "ip": "203.0.113.7", "port": 443, "protocol": "tcp", "process_guid": null, "pid": null, "image": null, "session_id": null}
```

- `host` must be the name the program asked for, not the result of a reverse lookup.
- `session_id` gives an `exact` link, so set it only if the source really knows the session.
- `process_guid` is Sysmon's process identifier. It connects the record to imported process starts.
- `id` keeps two otherwise identical records apart.

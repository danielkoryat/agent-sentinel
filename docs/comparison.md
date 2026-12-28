# Comparison with Numbat on its own

Question: is AgentSentinel worth having, or is Numbat 0.3.0 enough?

Both read the same simulated transcripts. "Numbat" means `numbat scan --emit events --emit findings` with
its built-in rules. Its recorded output is in `tests/fixtures/numbat-demo.ndjson`, and
`tests/test_comparison.py` checks the statements about it. **I wrote the scenarios while building
AgentSentinel, so they favour it.** They show what differs, not how often it matters in real use.

| Scenario | Numbat alone | AgentSentinel | Adds something? |
|---|---|---|---|
| 1. Normal session | No finding | No case | No |
| 2. Prohibited write and force push that completed | No finding | Two violations, with the result record cited | Yes |
| 3a. `npm publish` requested, no result recorded | No finding | A case that says there is no evidence it ran | Yes |
| 3b. Private key read that was refused | Two high findings, both as if it had been read | Shown as stopped; the two findings are marked as resting on it | Yes |
| 3c. Credential file read through PowerShell | No finding. The call is recorded as a generic tool call | Violation, medium confidence | Yes |
| 4. Two sessions, a sensitive read and an unattributed connection | `.env` finding. This mode takes no network records | Possible exposure, low confidence, nothing linked | Yes, if you have network records |
| 5. Broken line and missing request | A warning on stderr; the summary says `complete` | Import marked partial, gap shown in every briefing | A little |
| 6. The same data scanned twice | Same identifiers both times | Nothing counted twice | No |
| Extra: `npm install` whose child process contacts another host | Not visible | Undeclared destination, strong link | Yes, if you have Sysmon |

## What this does not show

- Numbat accepts custom rules. A rule for force pushes would close part of scenario 2. Splitting refused
  from completed calls would still need its full-content output and extra code.
- Numbat does things AgentSentinel does not: more agents, more built-in detections, and live hooks that
  can block a call.
- Scenario 4 and the extra scenario need telemetry that a normal Windows installation does not record.
- Nothing here measures false positives on real work.

## Conclusion

The part that helps without any extra telemetry is **the outcome of each action, your own policy, and
visible gaps**. Correlation with system telemetry is the larger difference, but only for people who
already collect it.

Three of the gaps belong in Numbat itself: treating Claude Code's PowerShell tool as a command, telling a
refused call from a failed one in its events, and masking a quoted password completely (0.3.0 stops at the
first `;`, so `PASSWORD='ab12;cd34'` keeps `;cd34'`; AgentSentinel masks the rest). If Numbat adds them, AgentSentinel should drop its own
versions. The next decision should come from a few weeks of real use: if the policy cases are mostly
noise, narrow the product to the briefing and the outcome of each action.

`audit-my-agents` was not run for this comparison. Reading its source shows that version 0.1.1 on npm does
not separate calls that ran from calls that were stopped, that the newer code on GitHub does, and that
both skip malformed lines without saying so.

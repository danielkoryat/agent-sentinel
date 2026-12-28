# Build plan

Scope approved: one supported agent surface (Claude Code transcripts through Numbat), SQLite,
configurable policy, basic web UI, agent-readable export. Synthetic data only during development.

- [x] 1. Numbat adapter, normalization, redaction, SQLite store
- [x] 2. Policy layers (personal / organization, locked rules, conflicts)
- [x] 3. Correlation with exact / strong / tentative / none levels
- [x] 4. Case builder with cited claims, briefing, coverage
- [x] 5. Sysmon XML and generic network import (file import only, no collector)
- [x] 6. Permission review from an explicitly supplied settings file
- [x] 7. Web UI and agent-readable export
- [x] 8. Demo scenarios, tests, comparison with Numbat (audit-my-agents: source reading only)
- [x] 9. Two adversarial reviews (28 and 20 findings), fixes, docs

Not in scope without a new decision: installing hooks, enabling Sysmon, reading real personal
transcripts during development, any language model call, blocking or remediation.

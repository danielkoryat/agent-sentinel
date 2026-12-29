# AgentSentinel for coding agents

This plugin connects a coding agent to the AgentSentinel data on the same computer. It brings three parts:

- **An MCP server** with read-only tools: what to do next, cases, actions, exposed secrets, third parties, the setup of
  your agents, and a check of an action against your policy before it runs.
- **A skill** that tells the agent when to use these tools and how to report what they return.
- **A hook** that writes one line to a local ledger for each tool call: time, session, call and tool name. It does not
  store the command, runs in the background, and never allows or refuses anything. The ledger shows later whether the
  transcripts are complete.

It needs the program itself: `uv tool install git+https://github.com/danielkoryat/agent-sentinel`. Then choose one way:

- `agentsentinel connect claude` sets up the same parts without a marketplace. `agentsentinel disconnect claude` removes
  them.
- `/plugin install agentsentinel --marketplace danielkoryat/agent-sentinel` in Claude Code.

Nothing leaves the computer. The agent cannot close a case, approve a service or change the policy.

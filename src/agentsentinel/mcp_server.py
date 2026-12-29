"""Read-only MCP server (stdio), so that an agent can query the results directly.

It cannot scan, change the policy or review cases: an agent must not be able to clear its own cases.
"""

from __future__ import annotations

from mcp.server import MCPServer

from .engine import Engine
from .export import HEADER, README, agent_view, briefing_view


def build(engine: Engine) -> MCPServer:
    def answer(value) -> dict:
        """Every answer says whether it is demo data and how to treat copied text."""
        view = agent_view(value)
        return {
            **HEADER,
            "simulated": engine.settings.simulated,
            **(view if isinstance(view, dict) else {"items": view}),
        }

    server = MCPServer("agentsentinel", instructions=README)

    @server.tool()
    def briefing(days: float = 1) -> dict:
        """Summary of recent agent activity: totals, cases to review, new destinations, coverage gaps."""
        return briefing_view(engine.briefing(max(0.05, min(days, 365))))

    @server.tool()
    def list_cases(state: str = "open") -> dict:
        """Cases by review state: open, confirmed, expected, false_positive, resolved, or all."""
        return answer(engine.cases(None if state == "all" else state))

    @server.tool()
    def get_case(case_id: str) -> dict:
        """One case with its claims, cited evidence and actions."""
        return answer(engine.case(case_id))

    @server.tool()
    def search_actions(text: str = "", status: str = "", kind: str = "", session_id: str = "", limit: int = 50) -> dict:
        """Search recorded actions. status: proposed, refused, started, completed or failed."""
        found = engine.actions(q=text, status=status, kind=kind, session=session_id, limit=max(1, min(limit, 200)))
        return answer(found)

    @server.tool()
    def list_destinations() -> dict:
        """Hosts per project, and whether each was mentioned, requested or observed."""
        return answer(engine.destinations())

    @server.tool()
    def list_third_parties() -> dict:
        """Services and MCP servers that agents dealt with, the direction of each request, and the user's decision."""
        return answer(engine.third_parties())

    return server

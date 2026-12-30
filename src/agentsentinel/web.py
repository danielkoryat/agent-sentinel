"""Local web API and static UI.

Threats considered: another website posting to the local port (every API call needs a token in a
header), DNS rebinding (Host is checked), and log content that tries to run in the page (the UI only
writes text nodes, and the content security policy allows no inline or remote code).
"""

from __future__ import annotations

import secrets
from importlib import resources
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__
from .analyze import NotFound
from .engine import Conflict, Engine
from .numbat import NumbatError
from .policy import PolicyError

HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
        "font-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class Feedback(BaseModel):
    disposition: Literal["open", "confirmed", "expected", "false_positive", "resolved"]
    note: str | None = Field(None, max_length=1000)


class Decisions(BaseModel):
    decisions: dict[str, Literal["approved", "rejected"] | None] = Field(default_factory=dict, max_length=2000)
    finish: bool = False


class Mark(BaseModel):
    key: str = Field(max_length=300)
    state: Literal["closed", "ignored", "accepted", "later", "open"]
    note: str | None = Field(None, max_length=1000)


class Reviewed(BaseModel):
    keys: list[str] | None = Field(None, max_length=5000)


class PolicyText(BaseModel):
    text: str = Field(max_length=256_000)


class PolicyUpdate(PolicyText):
    base_sha256: str


def create_app(engine: Engine, token: str | None = None) -> FastAPI:
    token = token or secrets.token_urlsafe(32)
    app = FastAPI(title="AgentSentinel", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.token = token
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"], www_redirect=False)

    @app.middleware("http")
    async def add_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    def authorized(authorization: Annotated[str, Header()] = "") -> None:
        if not secrets.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            raise HTTPException(401, "missing or wrong token; open the address printed by `agentsentinel serve`")

    @app.exception_handler(NotFound)
    async def not_found(_: Request, error: NotFound):
        return JSONResponse({"detail": f"not found: {error.args[0]}"}, 404)

    @app.exception_handler(PolicyError)
    async def bad_policy(_: Request, error: PolicyError):
        return JSONResponse({"detail": str(error)}, 422)

    @app.exception_handler(Conflict)
    async def conflict(_: Request, error: Conflict):
        return JSONResponse({"detail": str(error)}, 409)

    @app.exception_handler(NumbatError)
    async def numbat_failed(_: Request, error: NumbatError):
        return JSONResponse({"detail": str(error)}, 503)

    # Plain `def` endpoints run in worker threads; the engine serializes them.
    api = APIRouter(prefix="/api/v1", dependencies=[Depends(authorized)])

    @api.get("/status")
    def status():
        return {"version": __version__, "simulated": engine.settings.simulated}

    @api.get("/briefing")
    def briefing(days: Annotated[float, Query(gt=0, le=365)] = 1):
        return engine.briefing(days)

    @api.get("/overview")
    def overview(days: Annotated[float, Query(gt=0, le=365)] = 30):
        return engine.overview(days)

    @api.get("/cases")
    def cases(state: str | None = None):
        return engine.cases(state)

    @api.get("/cases/{case_id}")
    def case(case_id: str):
        return engine.case(case_id)

    @api.post("/cases/{case_id}/feedback")
    def feedback(case_id: str, body: Feedback):
        return engine.mark(case_id, body.disposition, body.note)

    @api.get("/actions")
    def actions(
        q: Annotated[str | None, Query(max_length=200)] = None,
        session: str | None = None,
        project: str | None = None,
        kind: str | None = None,
        status: str | None = None,
        verdict: str | None = None,
        party: Annotated[str | None, Query(max_length=300)] = None,
        approver: Annotated[str | None, Query(max_length=20)] = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
        offset: Annotated[int, Query(ge=0, le=10**9)] = 0,
    ):
        return engine.actions(
            q=q,
            session=session,
            project=project,
            kind=kind,
            status=status,
            verdict=verdict,
            party=party,
            approver=approver,
            limit=limit,
            offset=offset,
        )

    @api.get("/sessions")
    def sessions():
        return engine.sessions()

    @api.get("/sessions/{session_id}/timeline")
    def timeline(session_id: str):
        return engine.timeline(session_id)

    @api.get("/steps")
    def steps():
        return engine.steps()

    @api.get("/secrets")
    def secrets_found():
        return engine.secrets()

    @api.post("/secrets/check")
    def check_secrets():
        return engine.check_secrets()

    @api.get("/setup")
    def setup():
        return engine.setup()

    @api.post("/setup/scan")
    def scan_setup():
        return engine.scan("setup", "all")

    @api.post("/setup/skills")
    def check_skills(again: bool = False):
        return engine.check_skills(again)

    @api.post("/setup/reviewed")
    def reviewed(body: Reviewed):
        return engine.accept_setup(body.keys)

    @api.post("/marks")
    def mark(body: Mark):
        engine.set_mark(body.key, body.state, body.note)
        return {"saved": True}

    @api.get("/third-parties")
    def third_parties(days: Annotated[float | None, Query(gt=0, le=365)] = None):
        return engine.third_parties(days)

    @api.post("/third-parties/decisions")
    def decide(body: Decisions):
        return engine.decide(body.decisions, body.finish)

    @api.get("/coverage")
    def coverage():
        return engine.coverage()

    @api.get("/permissions")
    def permission_review():
        return engine.permission_review()

    # Event keys contain slashes, so the key travels as a query parameter.
    @api.get("/evidence")
    def evidence(key: str):
        return engine.evidence_source(key)

    @api.post("/rescan")
    def rescan():
        return engine.rescan()

    @api.get("/policy")
    def policy():
        return engine.policy()

    @api.post("/policy/preview")
    def preview(body: PolicyText):
        return engine.preview_policy(body.text)

    @api.put("/policy")
    def save(body: PolicyUpdate):
        return engine.save_policy(body.text, body.base_sha256)

    app.include_router(api)
    app.state.api_routes = [(r.path, sorted(r.methods)) for r in api.routes]

    static = resources.files("agentsentinel").joinpath("static")
    app.mount("/static", StaticFiles(directory=str(static)), name="static")

    @app.get("/")
    def index():
        return FileResponse(str(static.joinpath("index.html")))

    return app

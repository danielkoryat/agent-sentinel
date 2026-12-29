"""The local web API: who may call it, and what it refuses."""

import pytest
from conftest import NOW_TS
from fastapi.testclient import TestClient

from agentsentinel import demo
from agentsentinel.web import create_app

TOKEN = "test-token"
READS = [
    "status",
    "briefing",
    "cases",
    "actions",
    "sessions",
    "steps",
    "secrets",
    "setup",
    "third-parties",
    "third-parties?days=7",
    "coverage",
    "permissions",
    "policy",
    "overview",
]


@pytest.fixture
def app(engine):
    return create_app(engine, TOKEN)


@pytest.fixture
def web(app):
    return TestClient(app, base_url="http://127.0.0.1:8377", headers={"Authorization": f"Bearer {TOKEN}"})


@pytest.mark.parametrize("path", READS)
def test_reads(web, path):
    assert web.get(f"/api/v1/{path}").status_code == 200


def test_every_api_route_needs_the_token(app):
    stranger = TestClient(app, base_url="http://127.0.0.1:8377")
    checked = 0
    for path, methods in app.state.api_routes:
        for method in methods:
            url = path.replace("{case_id}", "x").replace("{session_id}", "x")
            for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": f"Basic {TOKEN}"}):
                assert stranger.request(method, url, headers=headers).status_code == 401, (method, path)
            checked += 1
    assert checked >= 16


def test_other_host_names_are_refused(app):
    rebound = TestClient(app, base_url="http://attacker.test", headers={"Authorization": f"Bearer {TOKEN}"})
    assert rebound.get("/api/v1/cases").status_code == 400
    assert rebound.get("/").status_code == 400


def test_page_policy(web):
    for path in ("/", "/static/app.js", "/api/v1/cases", "/api/v1/cases/none"):
        headers = web.get(path).headers
        csp = headers["content-security-policy"]
        assert "default-src 'none'" in csp and "unsafe" not in csp and headers["cache-control"] == "no-store"
        assert "access-control-allow-origin" not in headers
    for path in ("/docs", "/openapi.json", "/static/../web.py", "/static/%2e%2e/web.py"):
        assert web.get(path).status_code == 404


def test_feedback(web):
    case = web.get("/api/v1/cases").json()[0]["id"]
    url = f"/api/v1/cases/{case}/feedback"
    assert web.post(url, json={"disposition": "expected", "note": "ok"}).json()["disposition"] == "expected"
    assert web.post(url, json={"disposition": "gone"}).status_code == 422
    assert web.post("/api/v1/cases/none/feedback", json={"disposition": "open"}).status_code == 404


def test_policy_preview_changes_nothing_and_save_applies(web, engine):
    before = web.get("/api/v1/policy").json()
    text = demo.POLICY.replace('effect = "deny"', 'effect = "allow"')
    preview = web.post("/api/v1/policy/preview", json={"text": text}).json()
    assert [c["title"] for c in preview["cases_removed"]] == ["Change in the audited project"]
    assert web.get("/api/v1/policy").json() == before
    stale = web.put("/api/v1/policy", json={"text": text, "base_sha256": "0"})
    assert stale.status_code == 409
    broken = web.put("/api/v1/policy", json={"text": "x", "base_sha256": before["sha256"]})
    assert broken.status_code == 422 and web.get("/api/v1/policy").json() == before
    assert web.put("/api/v1/policy", json={"text": text, "base_sha256": before["sha256"]}).status_code == 200
    assert "Change in the audited project" not in {c["title"] for c in web.get("/api/v1/cases").json()}
    assert engine.settings.policy_path.with_suffix(".toml.bak").read_text("utf-8") == demo.POLICY


def test_evidence_and_timeline(web):
    case = web.get("/api/v1/cases/" + web.get("/api/v1/cases").json()[0]["id"]).json()
    got = web.get("/api/v1/evidence", params={"key": case["evidence"][0]["key"]}).json()
    assert got["state"] == "missing"  # the recording machine's file is not here
    assert web.get("/api/v1/evidence", params={"key": "C:/Windows/win.ini"}).status_code == 404
    session = next(
        s for s in web.get("/api/v1/sessions").json() if s["actions"] == 2 and s["project"] == "C:/demo/shop"
    )
    kinds = [x["type"] for x in web.get(f"/api/v1/sessions/{session['id']}/timeline").json()]
    assert kinds[0] == "prompt" and "action" in kinds


def test_overview_counts_what_the_other_views_list(web, monkeypatch):
    monkeypatch.setattr("agentsentinel.analyze.now_ts", lambda: NOW_TS)
    found = web.get("/api/v1/overview?days=30").json()
    totals = found["totals"]
    for query, name in (("", "actions"), ("&verdict=flagged", "flagged"), ("&status=refused", "refused")):
        assert web.get(f"/api/v1/actions?limit=1{query}").json()["total"] == totals[name] > 0, name
    for part in ("actions", "flagged", "refused"):
        assert sum(p[part] for p in found["series"]) == totals[part]
    assert sum(k["actions"] for k in found["kinds"]) == totals["actions"]
    assert {c["id"] for c in found["cases"]} == {c["id"] for c in web.get("/api/v1/cases?state=open").json()}
    assert all(sum(c["outcomes"].values()) == c["count"] for c in found["cases"])
    hours = web.get("/api/v1/overview?days=1").json()
    assert hours["hourly"] and all(p["at"].endswith(":00") for p in hours["series"])


def test_an_internal_error_is_not_reported_as_not_found(engine, monkeypatch):
    monkeypatch.setattr(engine, "cases", lambda state: {}["bug"])
    client = TestClient(create_app(engine, TOKEN), base_url="http://127.0.0.1", raise_server_exceptions=False,
                        headers={"Authorization": f"Bearer {TOKEN}"})  # fmt: skip
    assert client.get("/api/v1/cases").status_code == 500

"""Smoke tests against a running `docker compose` stack.

    cp .env.example .env && docker compose up -d --build --wait
    TOOLGUARD_E2E_URL=http://localhost:8301 uv run pytest -m docker
"""

from __future__ import annotations

import os

import httpx
import pytest
from dotenv import dotenv_values
from security.corpus import MCP_HEADERS

from tests.conftest import ROOT

URL = os.environ.get("TOOLGUARD_E2E_URL")
pytestmark = [pytest.mark.docker,
              pytest.mark.skipif(not URL, reason="set TOOLGUARD_E2E_URL to run docker tests")]


@pytest.fixture(scope="module")
def env() -> dict[str, str]:
    path = ROOT / ".env"
    return {k: v or "" for k, v in dotenv_values(path if path.exists() else
                                                 ROOT / ".env.example").items()}


@pytest.fixture(scope="module")
def http() -> httpx.Client:
    with httpx.Client(base_url=URL or "", timeout=10) as client:
        yield client


def _token(http: httpx.Client, client_id: str, secret: str) -> str:
    resp = http.post("/oauth/token", data={"grant_type": "client_credentials"},
                     auth=(client_id, secret))
    resp.raise_for_status()
    return resp.json()["access_token"]


def test_probes(http: httpx.Client) -> None:
    assert http.get("/healthz").json() == {"status": "ok"}
    ready = http.get("/readyz")
    assert ready.status_code == 200 and ready.json()["checks"]["upstream:crm"] == "ok"


def test_mcp_call_through_the_stack(http: httpx.Client, env: dict[str, str]) -> None:
    token = _token(http, "support-agent", env["SUPPORT_AGENT_SECRET"])
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}
    listed = http.post("/mcp", headers=headers,
                       json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json()
    assert "create_refund" in {t["name"] for t in listed["result"]["tools"]}
    called = http.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "get_customer", "arguments": {"customer_id": "cus_1005"}}}).json()
    notes = called["result"]["structuredContent"]["notes"]
    assert "[CARD]" in notes and "4111" not in notes
    assert http.post("/mcp", json={}).status_code == 401


def test_audit_chain_verifies(http: httpx.Client, env: dict[str, str]) -> None:
    token = _token(http, "auditor", env["AUDITOR_SECRET"])
    result = http.get("/audit/verify", headers={"Authorization": f"Bearer {token}"}).json()
    assert result["ok"] is True and result["checked"] >= 1

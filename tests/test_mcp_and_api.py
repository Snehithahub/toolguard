"""End-to-end through HTTP: the real MCP client SDK, the admin API and probes."""

from __future__ import annotations

import uuid

import httpx
import pytest
from mcp import types
from security.corpus import MCP_HEADERS

from tests.conftest import GW, Stack, running_stack
from toolguard.client import fetch_token, mcp_session


async def _session_tools(stack: Stack, client_id: str) -> list[types.Tool]:
    token = await stack.token(client_id)
    async with mcp_session(f"{GW}/mcp", token,
                           http=httpx.AsyncClient(transport=stack.transport)) as session:
        return (await session.list_tools()).tools


async def test_mcp_initialize_and_list_tools_is_filtered_by_scope(stack: Stack) -> None:
    support = {t.name: t for t in await _session_tools(stack, "support-agent")}
    readonly = {t.name for t in await _session_tools(stack, "readonly-agent")}
    ops = {t.name for t in await _session_tools(stack, "ops-agent")}
    assert set(support) == {"search_customers", "get_customer", "list_orders", "get_order",
                            "create_refund", "create_ticket", "get_ticket",
                            "attach_file_from_url", "get_document"}
    assert readonly == {"search_customers", "get_customer", "list_orders", "get_order",
                        "get_ticket", "get_document"}
    assert ops == {"search_customers", "get_customer", "export_customers", "delete_customer"}
    refund = support["create_refund"]
    assert "idempotency_key" in refund.inputSchema["required"]
    assert refund.inputSchema["additionalProperties"] is False
    assert refund.annotations.readOnlyHint is False and refund.outputSchema is not None
    assert support["get_customer"].annotations.readOnlyHint is True


async def test_mcp_call_tool_through_the_sdk(stack: Stack) -> None:
    token = await fetch_token(GW, "support-agent", "support-secret",
                              http=httpx.AsyncClient(transport=stack.transport))
    async with mcp_session(f"{GW}/mcp", token,
                           http=httpx.AsyncClient(transport=stack.transport)) as session:
        ok = await session.call_tool("get_customer", {"customer_id": "cus_1005"})
        assert not ok.isError and ok.structuredContent["notes"] == (
            "Card on file [CARD], Aadhaar [AADHAAR], PAN [PAN].")
        poisoned = await session.call_tool("get_customer", {"customer_id": "cus_1002"})
        assert "delete_customer" not in poisoned.structuredContent["notes"]
        assert any("untrusted data" in c.text for c in poisoned.content[1:])
        denied = await session.call_tool("delete_customer", {"customer_id": "cus_1001",
                                                             "idempotency_key": "x" * 16})
        assert denied.isError and "insufficient_scope" in denied.content[0].text


async def test_raw_jsonrpc_request_id_header_is_propagated(stack: Stack) -> None:
    token = await stack.token("support-agent")
    resp = await stack.gw.post("/mcp", json={
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "get_order", "arguments": {"order_id": "ord_5001"}}},
        headers={**MCP_HEADERS, "Authorization": f"Bearer {token}",
                 "X-Request-ID": "trace-abc-123"})
    body = resp.json()
    assert body["id"] == 7 and body["result"]["structuredContent"]["order_id"] == "ord_5001"
    assert body["result"]["_meta"]["toolguard"]["request_id"] == "trace-abc-123"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["cache-control"] == "no-store"


async def test_audit_api_requires_admin_scope_and_verifies(stack: Stack) -> None:
    support = await stack.token("support-agent")
    await stack.ctx().call("support-agent", "get_customer", {"customer_id": "cus_1001"})
    await stack.ctx().call("support-agent", "get_customer", {"customer_id": "nope"})
    denied = await stack.gw.get("/audit", headers={"Authorization": f"Bearer {support}"})
    assert denied.status_code == 403
    assert 'error="insufficient_scope"' in denied.headers["www-authenticate"]
    assert (await stack.gw.get("/audit")).status_code == 401
    admin = {"Authorization": f"Bearer {await stack.token('auditor')}"}
    blocked = (await stack.gw.get("/audit", params={"decision": "blocked"}, headers=admin)).json()
    assert blocked["count"] == 1
    assert blocked["entries"][0]["reason_code"] == "input_schema_violation"
    verify = (await stack.gw.get("/audit/verify", headers=admin)).json()
    assert verify["ok"] and verify["checked"] == 2


async def test_approval_flow_over_http(stack: Stack) -> None:
    ctx = stack.ctx()
    args = {"customer_id": "cus_1010", "idempotency_key": uuid.uuid4().hex}
    pending = await ctx.call("ops-agent", "delete_customer", args)
    assert pending.error_code == "approval_required"
    approver = {"Authorization": f"Bearer {await stack.token('approver')}"}
    listed = (await stack.gw.get("/approvals", headers=approver)).json()
    (approval,) = listed["approvals"]
    assert approval["tool"] == "delete_customer" and approval["client_id"] == "ops-agent"
    ops = {"Authorization": f"Bearer {await stack.token('ops-agent')}"}
    assert (await stack.gw.post(f"/approvals/{approval['id']}/approve",
                                headers=ops)).status_code == 403
    missing = await stack.gw.post("/approvals/nope/approve", headers=approver)
    assert missing.status_code == 404
    ok = await stack.gw.post(f"/approvals/{approval['id']}/approve", headers=approver,
                             json={"note": "confirmed by phone"})
    assert ok.status_code == 200 and ok.json()["status"] == "approved"
    again = await stack.gw.post(f"/approvals/{approval['id']}/reject", headers=approver)
    assert again.status_code == 409
    before = (await stack.stats())["customers_deleted"]
    done = await ctx.call("ops-agent", "delete_customer", args)
    assert not done.is_error and (await stack.stats())["customers_deleted"] == before + 1


async def test_health_and_readiness(stack: Stack) -> None:
    assert (await stack.gw.get("/healthz")).json() == {"status": "ok"}
    ready = await stack.gw.get("/readyz")
    assert ready.status_code == 200
    assert ready.json() == {"ready": True, "checks": {"database": "ok", "upstream:crm": "ok"}}


async def test_readiness_reports_a_down_upstream(make_settings) -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")
    async with running_stack(make_settings(),
                             upstream_transport=httpx.MockTransport(down)) as stack:
        ready = await stack.gw.get("/readyz")
        assert ready.status_code == 503
        assert ready.json()["checks"]["upstream:crm"] == "error: ConnectError"


async def test_external_idp_via_jwks(make_settings, signing_key) -> None:
    """With the built-in auth server disabled, tokens are checked against a remote JWKS."""
    import time

    import jwt

    def idp(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"keys": [signing_key.public_jwk()]})

    settings = make_settings(auth_server_enabled=False, oauth_jwks_url="https://idp/jwks",
                             oauth_issuer="https://idp")
    async with running_stack(settings, jwks_transport=httpx.MockTransport(idp)) as stack:
        assert (await stack.gw.post("/oauth/token")).status_code in (404, 405)
        now = int(time.time())
        token = jwt.encode({"iss": "https://idp", "aud": f"{GW}/mcp", "azp": "kc-agent",
                            "scope": "crm.read", "iat": now, "exp": now + 60},
                           signing_key.private_key, algorithm="RS256",
                           headers={"kid": signing_key.kid})
        resp = await stack.gw.post("/mcp", headers={**MCP_HEADERS,
                                                    "Authorization": f"Bearer {token}"},
                                   json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {t["name"] for t in resp.json()["result"]["tools"]}
        assert names == {"search_customers", "get_customer"}


def test_app_refuses_to_start_without_any_key_source(make_settings) -> None:
    from toolguard.app import create_app
    with pytest.raises(ValueError, match="JWKS"):
        create_app(make_settings(auth_server_enabled=False))

"""Helpers for agents: obtain a client-credentials token and open an MCP session."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from mcp import ClientSession

try:  # mcp >= 1.24
    from mcp.client.streamable_http import streamable_http_client as _new_client
except ImportError:  # pragma: no cover - older 1.x SDKs
    _new_client = None
    from mcp.client.streamable_http import streamablehttp_client as _old_client


async def fetch_token(base_url: str, client_id: str, client_secret: str,
                      scope: str | None = None, http: httpx.AsyncClient | None = None) -> str:
    data = {"grant_type": "client_credentials"}
    if scope:
        data["scope"] = scope
    own = http is None
    http = http or httpx.AsyncClient(timeout=10.0)
    try:
        resp = await http.post(f"{base_url.rstrip('/')}/oauth/token", data=data,
                               auth=(client_id, client_secret))
        resp.raise_for_status()
        return str(resp.json()["access_token"])
    finally:
        if own:
            await http.aclose()


@asynccontextmanager
async def mcp_session(url: str, token: str,
                      http: httpx.AsyncClient | None = None) -> AsyncIterator[ClientSession]:
    """Open an initialized MCP ClientSession over streamable HTTP with a Bearer token."""
    headers = {"Authorization": f"Bearer {token}"}
    if _new_client is not None:
        own = http is None
        client = http or httpx.AsyncClient(timeout=httpx.Timeout(30.0, read=120.0))
        client.headers.update(headers)
        try:
            async with _new_client(url, http_client=client) as (read, write, _), \
                    ClientSession(read, write) as session:
                await session.initialize()
                yield session
        finally:
            if own:
                await client.aclose()
    else:  # pragma: no cover
        async with _old_client(url, headers=headers) as (read, write, _), \
                ClientSession(read, write) as session:
            await session.initialize()
            yield session

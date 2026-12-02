"""Shared fixtures: the full gateway + demo CRM wired together in-process (no network)."""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from security.corpus import Ctx

from demo_api.app import create_demo_app
from toolguard.app import create_app
from toolguard.auth.keys import SigningKey, load_or_create_key
from toolguard.auth.server import AuthorizationServer
from toolguard.auth.tokens import Principal
from toolguard.config import Settings
from toolguard.registry import Registry, load_registry

ROOT = Path(__file__).resolve().parents[1]
GW = "http://toolguard.test"
CRM = "http://crm.internal"
UPSTREAM_KEY = "test-internal-key"
SECRETS = {
    "support-agent": "support-secret",
    "readonly-agent": "readonly-secret",
    "ops-agent": "ops-secret",
    "auditor": "auditor-secret",
    "approver": "approver-secret",
    "bench-agent": "bench-secret",
}
_SECRET_ENV = {
    "support-agent": "SUPPORT_AGENT_SECRET",
    "readonly-agent": "READONLY_AGENT_SECRET",
    "ops-agent": "OPS_AGENT_SECRET",
    "auditor": "AUDITOR_SECRET",
    "approver": "APPROVER_SECRET",
    "bench-agent": "BENCH_AGENT_SECRET",
}

# Module-level so the registry's ${CRM_BASE_URL} interpolation sees it at import time too.
for _client, _env in _SECRET_ENV.items():
    os.environ[_env] = SECRETS[_client]
os.environ["CRM_BASE_URL"] = CRM
os.environ["DEMO_API_KEY"] = UPSTREAM_KEY


def principal(client_id: str = "support-agent", scopes: set[str] | None = None) -> Principal:
    return Principal(client_id=client_id, subject=client_id,
                     scopes=frozenset(scopes or {"crm.read", "orders.read", "refunds.write",
                                                 "tickets.read", "tickets.write", "docs.read"}),
                     issuer=GW, token_id=None, expires_at=2**31)


@pytest.fixture(scope="session")
def signing_key_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("keys") / "signing_key.pem"
    load_or_create_key(path)  # generate once; RSA keygen is the slow part of app startup
    return path


@pytest.fixture(scope="session")
def signing_key(signing_key_path: Path) -> SigningKey:
    return load_or_create_key(signing_key_path)


@pytest.fixture
def registry() -> Registry:
    return load_registry(ROOT / "config/tools.yaml")


@pytest.fixture
def make_settings(signing_key_path: Path) -> Callable[..., Settings]:
    def make(**overrides: Any) -> Settings:
        values: dict[str, Any] = {
            "database_url": "sqlite://",
            "registry_path": ROOT / "config/tools.yaml",
            "auth_clients_path": ROOT / "config/clients.yaml",
            "auth_signing_key_path": signing_key_path,
            "public_base_url": GW,
            "oauth_issuer": GW,
            "oauth_audience": f"{GW}/mcp",
            "log_level": "WARNING",
            "upstream_backoff_s": 0.0,
        }
        values.update(overrides)
        return Settings(_env_file=None, **values)
    return make


@dataclass
class Stack:
    app: FastAPI
    crm: FastAPI
    gw: httpx.AsyncClient
    up: httpx.AsyncClient
    transport: httpx.ASGITransport

    @property
    def auth_server(self) -> AuthorizationServer:
        return self.app.state.auth_server

    async def token(self, client_id: str, scope: str | None = None) -> str:
        data = {"grant_type": "client_credentials", **({"scope": scope} if scope else {})}
        resp = await self.gw.post("/oauth/token", data=data,
                                  auth=(client_id, SECRETS[client_id]))
        resp.raise_for_status()
        return resp.json()["access_token"]

    async def stats(self) -> dict[str, Any]:
        return (await self.up.get("/_demo/stats", headers={"X-Internal-Key": UPSTREAM_KEY})).json()

    def ctx(self) -> Ctx:
        key = self.auth_server.key
        return Ctx(self.gw, self.up, SECRETS, issuer=GW, audience=f"{GW}/mcp",
                   signing_key=key.private_key, kid=key.kid, upstream_key=UPSTREAM_KEY)


@asynccontextmanager
async def running_stack(settings: Settings, **app_kwargs: Any) -> AsyncIterator[Stack]:
    crm = create_demo_app(UPSTREAM_KEY)
    app_kwargs.setdefault("upstream_transport", httpx.ASGITransport(app=crm))
    app = create_app(settings, **app_kwargs)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app), \
            httpx.AsyncClient(transport=transport, base_url=GW) as gw, \
            httpx.AsyncClient(transport=httpx.ASGITransport(app=crm), base_url=CRM) as up:
        yield Stack(app, crm, gw, up, transport)


@pytest.fixture
async def stack(make_settings: Callable[..., Settings]) -> AsyncIterator[Stack]:
    # The app lifespan opens an anyio task group, which must be entered and exited in the same
    # task; pytest-asyncio may run fixture setup and teardown in different tasks, so the stack
    # lives in its own task for the duration of the test.
    ready, done = asyncio.Event(), asyncio.Event()
    holder: list[Stack] = []

    async def hold() -> None:
        async with running_stack(make_settings()) as s:
            holder.append(s)
            ready.set()
            await done.wait()

    task = asyncio.create_task(hold())
    waiter = asyncio.create_task(ready.wait())
    await asyncio.wait({task, waiter}, return_when=asyncio.FIRST_COMPLETED)
    if not holder:
        waiter.cancel()
        await task  # re-raises the startup error
    yield holder[0]
    done.set()
    await task

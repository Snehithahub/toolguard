"""FastAPI application: MCP endpoint, OAuth2 metadata, built-in auth server, audit and approvals.

No ``from __future__ import annotations`` here: FastAPI must evaluate the endpoint annotations
at definition time because they close over ``settings`` inside ``create_app``.
"""

import contextlib
import time
from collections.abc import AsyncIterator
from typing import Annotated, Any

import anyio
import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from pydantic import BaseModel, Field
from starlette.datastructures import MutableHeaders
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from toolguard.auth.keys import load_or_create_key
from toolguard.auth.server import AuthorizationServer, load_clients
from toolguard.auth.tokens import (
    AuthError,
    JWKSKeySource,
    KeySource,
    Principal,
    StaticKeySource,
    TokenValidator,
    bearer_token,
    www_authenticate,
)
from toolguard.config import Settings, get_settings
from toolguard.gateway import Gateway, GuardError
from toolguard.logging import configure_logging, get_logger
from toolguard.mcp_server import MCPEndpoint, build_mcp_server
from toolguard.registry import Registry, load_registry
from toolguard.safety.injection import InjectionDetector, load_classifier
from toolguard.safety.ratelimit import RateLimiter
from toolguard.safety.sanitize import Resolver, default_resolver
from toolguard.store import Store
from toolguard.upstream import UpstreamClient

log = get_logger("toolguard.app")


class SecurityHeadersMiddleware:
    """Pure ASGI (no response buffering, unlike BaseHTTPMiddleware)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("Cache-Control", "no-store")
            await send(message)

        await self.app(scope, receive, send_with_headers)


class Decision(BaseModel):
    note: str | None = Field(default=None, max_length=500)


def create_app(
    settings: Settings | None = None,
    *,
    registry: Registry | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    jwks_transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver = default_resolver,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    registry = registry or load_registry(settings.registry_path)
    store = Store(settings.database_url)
    limiter = RateLimiter()

    upstream_http = httpx.AsyncClient(
        transport=upstream_transport,
        limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        follow_redirects=False,
    )
    jwks_http = httpx.AsyncClient(transport=jwks_transport)

    auth_server: AuthorizationServer | None = None
    if settings.auth_server_enabled:
        auth_server = AuthorizationServer(
            issuer=settings.oauth_issuer,
            audience=settings.oauth_audience,
            key=load_or_create_key(settings.auth_signing_key_path),
            clients=load_clients(settings.auth_clients_path),
            token_ttl_s=settings.auth_token_ttl_s,
            limiter=limiter,
        )
    keys: KeySource
    if settings.oauth_jwks_url:
        keys = JWKSKeySource(settings.oauth_jwks_url, jwks_http, ttl_s=settings.jwks_cache_ttl_s)
    elif auth_server is not None:
        keys = StaticKeySource({auth_server.key.kid: auth_server.key.public_key})
    else:
        raise ValueError("set TOOLGUARD_OAUTH_JWKS_URL or enable the built-in auth server")
    validator = TokenValidator(keys, settings.oauth_issuer, settings.oauth_audience,
                               settings.oauth_algorithms, settings.oauth_leeway_s)

    gateway = Gateway(
        settings, registry, store,
        UpstreamClient(upstream_http, default_timeout_s=settings.upstream_timeout_s,
                       default_retries=settings.upstream_max_retries,
                       backoff_s=settings.upstream_backoff_s,
                       max_response_bytes=settings.max_upstream_response_bytes),
        detector=InjectionDetector(load_classifier(settings.injection_classifier)),
        limiter=limiter,
        resolver=resolver,
    )
    mcp_server = build_mcp_server(gateway)
    manager = StreamableHTTPSessionManager(
        app=mcp_server, stateless=True, json_response=True,
        max_request_body_size=settings.max_request_body_bytes,
    )
    base = settings.public_base_url.rstrip("/")
    resource_metadata_url = f"{base}/.well-known/oauth-protected-resource/mcp"

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        log.info("toolguard_start", tools=len(registry.tools), db=store.engine.dialect.name,
                 builtin_auth_server=auth_server is not None)
        async with manager.run():
            yield
        await upstream_http.aclose()
        await jwks_http.aclose()
        store.engine.dispose()

    app = FastAPI(title="ToolGuard", version="0.1.0", lifespan=lifespan,
                  description="Secure MCP gateway for enterprise tools")
    app.state.gateway = gateway
    app.state.store = store
    app.state.validator = validator
    app.state.auth_server = auth_server
    app.router.routes.append(
        Route("/mcp", endpoint=MCPEndpoint(manager, validator, resource_metadata_url),
              methods=["GET", "POST", "DELETE"])
    )
    if auth_server is not None:
        app.include_router(auth_server.router())

    app.add_middleware(SecurityHeadersMiddleware)

    # ------------------------------------------------------------- auth deps

    def require(scope: str) -> Any:
        async def dep(authorization: Annotated[str | None, Header()] = None) -> Principal:
            try:
                principal = await validator.validate(bearer_token(authorization))
            except AuthError as err:
                raise HTTPException(401, detail=err.description, headers={
                    "WWW-Authenticate": www_authenticate(resource_metadata_url, err)}) from err
            if not principal.has(scope):
                err = AuthError("insufficient_scope", f"requires scope {scope}", 403)
                raise HTTPException(403, detail=err.description, headers={
                    "WWW-Authenticate": www_authenticate(resource_metadata_url, err, scope)})
            return principal
        return dep

    # ------------------------------------------------------------- endpoints

    def protected_resource() -> dict[str, Any]:
        """RFC 9728 protected resource metadata, as the MCP authorization spec requires."""
        return {
            "resource": f"{base}/mcp",
            "authorization_servers": [settings.oauth_issuer],
            "scopes_supported": sorted({*registry.all_scopes, settings.admin_scope,
                                        settings.approver_scope}),
            "bearer_methods_supported": ["header"],
            "resource_name": "ToolGuard MCP gateway",
        }

    app.get("/.well-known/oauth-protected-resource", tags=["oauth2"])(protected_resource)
    app.get("/.well-known/oauth-protected-resource/mcp", tags=["oauth2"])(protected_resource)

    @app.get("/healthz", tags=["ops"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", tags=["ops"])
    async def readyz() -> JSONResponse:
        checks: dict[str, Any] = {}
        try:
            await anyio.to_thread.run_sync(store.ping)
            checks["database"] = "ok"
        except Exception as exc:  # report, do not crash the probe
            checks["database"] = f"error: {type(exc).__name__}"
        for name, up in registry.upstreams.items():
            if not up.health_path:
                continue
            try:
                resp = await upstream_http.get(up.base_url.rstrip("/") + up.health_path,
                                               headers=up.headers, timeout=2.0)
                status = resp.status_code
                checks[f"upstream:{name}"] = "ok" if status < 400 else f"http {status}"
            except httpx.HTTPError as exc:
                checks[f"upstream:{name}"] = f"error: {type(exc).__name__}"
        ready = all(v == "ok" for v in checks.values())
        return JSONResponse({"ready": ready, "checks": checks}, status_code=200 if ready else 503)

    @app.get("/audit", tags=["audit"])
    async def audit(
        _: Annotated[Principal, Depends(require(settings.admin_scope))],
        client_id: str | None = None,
        tool: str | None = None,
        decision: str | None = None,
        since: str | None = None,
        until: str | None = None,
        after_seq: int | None = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    ) -> dict[str, Any]:
        rows = await anyio.to_thread.run_sync(lambda: store.query_audit(
            client_id=client_id, tool=tool, decision=decision, since=since, until=until,
            after_seq=after_seq, limit=limit))
        return {"count": len(rows), "entries": rows}

    @app.get("/audit/verify", tags=["audit"])
    async def audit_verify(
        _: Annotated[Principal, Depends(require(settings.admin_scope))],
    ) -> dict[str, Any]:
        start = time.perf_counter()
        result = await anyio.to_thread.run_sync(store.verify_chain)
        return {**result, "elapsed_ms": round((time.perf_counter() - start) * 1000, 2)}

    @app.get("/approvals", tags=["approvals"])
    async def list_approvals(
        _: Annotated[Principal, Depends(require(settings.approver_scope))],
        status: str | None = "pending",
    ) -> dict[str, Any]:
        rows = await anyio.to_thread.run_sync(lambda: store.approval_list(status))
        return {"count": len(rows), "approvals": rows}

    async def _decide(approval_id: str, approver: Principal, approve: bool,
                      body: Decision | None) -> JSONResponse:
        try:
            result = await gateway.decide_approval(approver, approval_id, approve,
                                                   body.note if body else None)
        except GuardError as exc:
            status = {"not_found": 404, "separation_of_duties": 403}.get(exc.code, 409)
            return JSONResponse({"error": exc.code, "message": exc.message}, status_code=status)
        return JSONResponse(result)

    @app.post("/approvals/{approval_id}/approve", tags=["approvals"])
    async def approve(approval_id: str,
                      approver: Annotated[Principal, Depends(require(settings.approver_scope))],
                      body: Decision | None = None) -> JSONResponse:
        return await _decide(approval_id, approver, True, body)

    @app.post("/approvals/{approval_id}/reject", tags=["approvals"])
    async def reject(approval_id: str,
                     approver: Annotated[Principal, Depends(require(settings.approver_scope))],
                     body: Decision | None = None) -> JSONResponse:
        return await _decide(approval_id, approver, False, body)

    return app

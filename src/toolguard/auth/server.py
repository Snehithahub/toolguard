"""Small built-in OAuth2 authorization server for the demo (client-credentials grant, RS256).

In production, set ``TOOLGUARD_AUTH_SERVER_ENABLED=false`` and point ``TOOLGUARD_OAUTH_ISSUER``,
``TOOLGUARD_OAUTH_AUDIENCE`` and ``TOOLGUARD_OAUTH_JWKS_URL`` at Keycloak, Auth0 or Entra ID.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import secrets
import time
import uuid
from pathlib import Path
from typing import Annotated, Any

import jwt
import yaml
from fastapi import APIRouter, Form, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

from toolguard.auth.keys import SigningKey
from toolguard.safety.ratelimit import RateLimiter

PBKDF2_ITERATIONS = 200_000


class ClientConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_id: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,64}$")
    description: str = ""
    scopes: list[str]
    secret_hash: str | None = None  # pbkdf2_sha256$iterations$salt_b64$hash_b64
    secret_env: str | None = None  # name of an env var holding the plaintext secret

    @model_validator(mode="after")
    def _one_secret(self) -> ClientConfig:
        if bool(self.secret_hash) == bool(self.secret_env):
            raise ValueError(f"{self.client_id}: set exactly one of secret_hash / secret_env")
        return self

    def verify(self, secret: str) -> bool:
        if self.secret_env:
            expected = os.environ.get(self.secret_env)
            return bool(expected) and hmac.compare_digest(expected.encode(), secret.encode())
        return verify_secret(secret, self.secret_hash or "")


def hash_secret(secret: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, iterations)
    salt_b64, hash_b64 = base64.b64encode(salt).decode(), base64.b64encode(digest).decode()
    return f"pbkdf2_sha256${iterations}${salt_b64}${hash_b64}"


def verify_secret(secret: str, encoded: str) -> bool:
    try:
        algo, iterations, salt_b64, hash_b64 = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", secret.encode(), base64.b64decode(salt_b64), int(iterations)
        )
        return hmac.compare_digest(digest, base64.b64decode(hash_b64))
    except (ValueError, binascii.Error):
        return False


def load_clients(path: Path) -> dict[str, ClientConfig]:
    raw = yaml.safe_load(path.read_text()) or {}
    clients = [ClientConfig.model_validate(c) for c in raw.get("clients", [])]
    return {c.client_id: c for c in clients}


class AuthorizationServer:
    def __init__(self, *, issuer: str, audience: str, key: SigningKey,
                 clients: dict[str, ClientConfig], token_ttl_s: int = 900,
                 limiter: RateLimiter | None = None) -> None:
        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.key = key
        self.clients = clients
        self.ttl = token_ttl_s
        self.limiter = limiter or RateLimiter()

    def issue(self, client: ClientConfig, scopes: list[str], ttl_s: int | None = None) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": client.client_id,
            "aud": self.audience,
            "client_id": client.client_id,
            "scope": " ".join(scopes),
            "iat": now,
            "nbf": now,
            "exp": now + (ttl_s or self.ttl),
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(claims, self.key.private_key, algorithm="RS256",
                          headers={"kid": self.key.kid})

    def metadata(self) -> dict[str, Any]:
        """RFC 8414 authorization server metadata."""
        return {
            "issuer": self.issuer,
            "token_endpoint": f"{self.issuer}/oauth/token",
            "jwks_uri": f"{self.issuer}/.well-known/jwks.json",
            "grant_types_supported": ["client_credentials"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
            "response_types_supported": [],
            "scopes_supported": sorted({s for c in self.clients.values() for s in c.scopes}),
        }

    def router(self) -> APIRouter:
        router = APIRouter(tags=["oauth2"])

        @router.get("/.well-known/oauth-authorization-server")
        async def as_metadata() -> dict[str, Any]:
            return self.metadata()

        @router.get("/.well-known/jwks.json")
        async def jwks() -> dict[str, Any]:
            return {"keys": [self.key.public_jwk()]}

        @router.post("/oauth/token")
        async def token(
            grant_type: Annotated[str, Form()],
            scope: Annotated[str | None, Form()] = None,
            resource: Annotated[str | None, Form()] = None,
            client_id: Annotated[str | None, Form()] = None,
            client_secret: Annotated[str | None, Form()] = None,
            authorization: Annotated[str | None, Header()] = None,
        ) -> JSONResponse:
            return self._token(grant_type, scope, resource, client_id, client_secret,
                               authorization)

        return router

    def _token(self, grant_type: str, scope: str | None, resource: str | None,
               client_id: str | None, client_secret: str | None,
               authorization: str | None) -> JSONResponse:
        no_store = {"Cache-Control": "no-store", "Pragma": "no-cache"}
        if authorization and authorization.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(authorization[6:]).decode()
                client_id, _, client_secret = decoded.partition(":")
            except (ValueError, binascii.Error):
                return _oauth_error("invalid_client", "malformed basic credentials", 401)
        if not client_id or not client_secret:
            return _oauth_error("invalid_client", "client authentication required", 401)
        if self.limiter.check(client_id, "oauth_token", 30, 60.0) > 0:
            return _oauth_error("slow_down", "too many token requests", 429)
        client = self.clients.get(client_id)
        if client is None or not client.verify(client_secret):
            return _oauth_error("invalid_client", "unknown client or bad secret", 401)
        if grant_type != "client_credentials":
            return _oauth_error("unsupported_grant_type", "only client_credentials is supported")
        if resource is not None and resource != self.audience:
            return _oauth_error("invalid_target", "unknown resource")
        requested = scope.split() if scope else list(client.scopes)
        if not set(requested) <= set(client.scopes):
            return _oauth_error("invalid_scope", "requested scope exceeds what the client may use")
        token = self.issue(client, requested)
        body = {"access_token": token, "token_type": "Bearer", "expires_in": self.ttl,
                "scope": " ".join(requested)}
        return JSONResponse(body, headers=no_store)


def _oauth_error(error: str, description: str, status: int = 400) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if status == 401:
        headers["WWW-Authenticate"] = 'Basic realm="toolguard-oauth"'
    return JSONResponse({"error": error, "error_description": description}, status_code=status,
                        headers=headers)

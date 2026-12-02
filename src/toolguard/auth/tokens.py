"""OAuth2 resource-server side: validate Bearer JWTs (JWKS signature, iss, aud, exp, scopes)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Protocol

import anyio
import httpx
import jwt
from jwt import PyJWK
from jwt.exceptions import InvalidTokenError, PyJWKError


class AuthError(Exception):
    """Authentication/authorization failure, mapped to RFC 6750 error codes."""

    def __init__(self, error: str, description: str, status: int = 401) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status = status


@dataclass(frozen=True)
class Principal:
    client_id: str
    subject: str
    scopes: frozenset[str]
    issuer: str
    token_id: str | None
    expires_at: int

    def has(self, *scopes: str) -> bool:
        return set(scopes) <= self.scopes


class KeySource(Protocol):
    async def get_key(self, kid: str | None) -> Any: ...


class StaticKeySource:
    """Keys known in-process (the built-in authorization server)."""

    def __init__(self, keys: dict[str, Any]) -> None:
        self._keys = keys

    async def get_key(self, kid: str | None) -> Any:
        if kid is None and len(self._keys) == 1:
            return next(iter(self._keys.values()))
        if kid in self._keys:
            return self._keys[kid]
        raise AuthError("invalid_token", "unknown signing key")


class JWKSKeySource:
    """Fetches and caches a remote JWKS (Keycloak, Auth0, Entra ID, or the built-in server).

    Unknown ``kid`` values trigger at most one refresh per ``min_refresh_s`` so random kids
    cannot be used to hammer the identity provider."""

    def __init__(self, url: str, client: httpx.AsyncClient, ttl_s: float = 300,
                 min_refresh_s: float = 10) -> None:
        self.url = url
        self._client = client
        self._ttl = ttl_s
        self._min_refresh = min_refresh_s
        self._keys: dict[str, Any] = {}
        self._fetched_at = float("-inf")  # never fetched; monotonic() can be small on a fresh boot
        self._lock = anyio.Lock()

    async def _refresh(self) -> None:
        resp = await self._client.get(self.url, timeout=5.0)
        resp.raise_for_status()
        keys: dict[str, Any] = {}
        for jwk in resp.json().get("keys", []):
            if jwk.get("use", "sig") != "sig":
                continue
            try:
                keys[jwk.get("kid", "")] = PyJWK(jwk).key
            except PyJWKError:
                continue
        self._keys = keys
        self._fetched_at = time.monotonic()

    async def get_key(self, kid: str | None) -> Any:
        async with self._lock:
            age = time.monotonic() - self._fetched_at
            stale = age > self._ttl
            missing = (kid or "") not in self._keys and age > self._min_refresh
            if stale or missing:
                try:
                    await self._refresh()
                except (httpx.HTTPError, ValueError) as exc:
                    if not self._keys:
                        raise AuthError("invalid_token", "signing keys unavailable") from exc
        if kid is None and len(self._keys) == 1:
            return next(iter(self._keys.values()))
        if (kid or "") in self._keys:
            return self._keys[kid or ""]
        raise AuthError("invalid_token", "unknown signing key")


class TokenValidator:
    def __init__(self, keys: KeySource, issuer: str, audience: str,
                 algorithms: list[str], leeway_s: int = 30) -> None:
        unsafe = {a.lower() for a in algorithms} & {"none", "hs256", "hs384", "hs512"}
        if unsafe:
            raise ValueError(f"refusing symmetric/none algorithms for bearer tokens: {unsafe}")
        self.keys = keys
        self.issuer = issuer
        self.audience = audience
        self.algorithms = algorithms
        self.leeway = leeway_s

    async def validate(self, token: str) -> Principal:
        try:
            header = jwt.get_unverified_header(token)
        except InvalidTokenError as exc:
            raise AuthError("invalid_token", "malformed token") from exc
        alg = header.get("alg")
        if alg not in self.algorithms:
            raise AuthError("invalid_token", f"algorithm '{alg}' is not accepted")
        key = await self.keys.get_key(header.get("kid"))
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=[alg],
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway,
                options={"require": ["exp", "iat", "iss", "aud"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthError("invalid_token", "token expired") from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthError("invalid_token", "token audience is not this resource") from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthError("invalid_token", "untrusted token issuer") from exc
        except InvalidTokenError as exc:
            raise AuthError("invalid_token", f"invalid token: {exc}") from exc
        return principal_from_claims(claims)


def principal_from_claims(claims: dict[str, Any]) -> Principal:
    raw = claims.get("scope", claims.get("scp", ""))
    scopes = frozenset(raw.split() if isinstance(raw, str) else [str(s) for s in raw])
    client_id = str(claims.get("client_id") or claims.get("azp") or claims.get("sub") or "")
    if not client_id:
        raise AuthError("invalid_token", "token has no client identity")
    return Principal(
        client_id=client_id,
        subject=str(claims.get("sub", client_id)),
        scopes=scopes,
        issuer=str(claims["iss"]),
        token_id=claims.get("jti"),
        expires_at=int(claims["exp"]),
    )


def bearer_token(authorization: str | None) -> str:
    if not authorization:
        raise AuthError("", "missing bearer token")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise AuthError("invalid_request", "authorization header must be 'Bearer <token>'")
    return token.strip()


def www_authenticate(resource_metadata_url: str, err: AuthError | None = None,
                     scope: str | None = None) -> str:
    """Build a WWW-Authenticate challenge as required by RFC 6750 and RFC 9728."""
    parts = ['Bearer realm="toolguard"', f'resource_metadata="{resource_metadata_url}"']
    if err is not None and err.error:
        parts.append(f'error="{err.error}"')
        parts.append(f'error_description="{err.description.replace(chr(34), "")}"')
    if scope:
        parts.append(f'scope="{scope}"')
    return ", ".join(parts)

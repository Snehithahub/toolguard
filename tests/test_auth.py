from __future__ import annotations

import base64
import os
import stat
import time
from pathlib import Path

import httpx
import jwt
import pytest

from tests.conftest import GW, SECRETS, Stack
from toolguard.auth.keys import generate_key, load_or_create_key
from toolguard.auth.server import ClientConfig, hash_secret, verify_secret
from toolguard.auth.tokens import (
    AuthError,
    JWKSKeySource,
    StaticKeySource,
    TokenValidator,
    bearer_token,
    principal_from_claims,
    www_authenticate,
)

AUD = f"{GW}/mcp"


def test_secret_hashing_roundtrip() -> None:
    encoded = hash_secret("s3cret", iterations=1000)
    assert encoded.startswith("pbkdf2_sha256$1000$")
    assert verify_secret("s3cret", encoded)
    assert not verify_secret("wrong", encoded)
    assert not verify_secret("s3cret", "md5$1$x$y")
    assert not verify_secret("s3cret", "garbage")


def test_client_config_needs_exactly_one_secret_source(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError):
        ClientConfig(client_id="abc", scopes=[])
    with pytest.raises(ValueError):
        ClientConfig(client_id="abc", scopes=[], secret_env="X", secret_hash="y")
    monkeypatch.delenv("UNSET_SECRET", raising=False)
    assert not ClientConfig(client_id="abc", scopes=[], secret_env="UNSET_SECRET").verify("")


def test_signing_key_is_persisted_with_private_permissions(tmp_path: Path) -> None:
    path = tmp_path / "k" / "key.pem"
    first = load_or_create_key(path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert load_or_create_key(path).kid == first.kid
    assert first.public_jwk()["kid"] == first.kid


# ------------------------------------------------------------------ token endpoint


async def test_token_endpoint_basic_and_post_auth(stack: Stack) -> None:
    basic = await stack.gw.post("/oauth/token", data={"grant_type": "client_credentials"},
                                auth=("readonly-agent", SECRETS["readonly-agent"]))
    assert basic.status_code == 200 and basic.headers["cache-control"] == "no-store"
    body = basic.json()
    assert body["token_type"] == "Bearer" and body["scope"].split() == [
        "crm.read", "orders.read", "tickets.read", "docs.read"]
    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert claims["aud"] == AUD and claims["iss"] == GW and claims["client_id"] == "readonly-agent"

    post = await stack.gw.post("/oauth/token", data={
        "grant_type": "client_credentials", "client_id": "readonly-agent",
        "client_secret": SECRETS["readonly-agent"], "scope": "crm.read"})
    assert post.status_code == 200 and post.json()["scope"] == "crm.read"


@pytest.mark.parametrize(("data", "auth", "status", "error"), [
    ({"grant_type": "client_credentials"}, ("support-agent", "nope"), 401, "invalid_client"),
    ({"grant_type": "client_credentials"}, ("ghost", "x"), 401, "invalid_client"),
    ({"grant_type": "client_credentials"}, None, 401, "invalid_client"),
    ({"grant_type": "password"}, ("support-agent", SECRETS["support-agent"]), 400,
     "unsupported_grant_type"),
    ({"grant_type": "client_credentials", "scope": "crm.read crm.admin"},
     ("support-agent", SECRETS["support-agent"]), 400, "invalid_scope"),
    ({"grant_type": "client_credentials", "resource": "https://other"},
     ("support-agent", SECRETS["support-agent"]), 400, "invalid_target"),
])
async def test_token_endpoint_failures(stack: Stack, data, auth, status: int, error: str) -> None:
    resp = await stack.gw.post("/oauth/token", data=data, auth=auth)
    assert resp.status_code == status and resp.json()["error"] == error


async def test_token_endpoint_malformed_basic_header(stack: Stack) -> None:
    resp = await stack.gw.post("/oauth/token", data={"grant_type": "client_credentials"},
                               headers={"Authorization": "Basic %%%"})
    assert resp.status_code == 401


async def test_token_endpoint_is_rate_limited_per_client(stack: Stack) -> None:
    statuses = []
    for _ in range(32):
        resp = await stack.gw.post("/oauth/token", data={"grant_type": "client_credentials"},
                                   auth=("auditor", "wrong"))
        statuses.append(resp.status_code)
    assert statuses[:30] == [401] * 30 and statuses[30:] == [429, 429]


async def test_metadata_documents(stack: Stack) -> None:
    prm = (await stack.gw.get("/.well-known/oauth-protected-resource/mcp")).json()
    assert prm["resource"] == AUD and prm["authorization_servers"] == [GW]
    assert "toolguard.admin" in prm["scopes_supported"]
    asm = (await stack.gw.get("/.well-known/oauth-authorization-server")).json()
    assert asm["token_endpoint"] == f"{GW}/oauth/token"
    assert asm["grant_types_supported"] == ["client_credentials"]
    jwks = (await stack.gw.get("/.well-known/jwks.json")).json()
    assert jwks["keys"][0]["kid"] == stack.auth_server.key.kid and "d" not in jwks["keys"][0]


# ------------------------------------------------------------------ token validation


def _validator(key) -> TokenValidator:
    return TokenValidator(StaticKeySource({key.kid: key.public_key}), GW, AUD, ["RS256"])


def _mint(key, **overrides) -> str:
    now = int(time.time())
    claims = {"iss": GW, "aud": AUD, "sub": "svc", "client_id": "svc", "scope": "a b",
              "iat": now, "exp": now + 60, **overrides}
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key.private_key, algorithm="RS256", headers={"kid": key.kid})


async def test_valid_token_yields_principal() -> None:
    key = generate_key()
    p = await _validator(key).validate(_mint(key))
    assert p.client_id == "svc" and p.scopes == {"a", "b"} and p.has("a") and not p.has("c")


@pytest.mark.parametrize(("overrides", "message"), [
    ({"exp": int(time.time()) - 120}, "expired"),
    ({"aud": "https://elsewhere"}, "audience"),
    ({"iss": "https://evil"}, "issuer"),
    ({"exp": None}, "invalid token"),
    ({"iat": None}, "invalid token"),
])
async def test_token_claim_failures(overrides, message: str) -> None:
    key = generate_key()
    with pytest.raises(AuthError, match=message):
        await _validator(key).validate(_mint(key, **overrides))


async def test_foreign_key_and_unknown_kid_are_rejected() -> None:
    key, attacker = generate_key(), generate_key()
    forged = jwt.encode({"iss": GW, "aud": AUD, "exp": int(time.time()) + 60,
                         "iat": int(time.time()), "client_id": "x"},
                        attacker.private_key, algorithm="RS256", headers={"kid": key.kid})
    with pytest.raises(AuthError, match="invalid token"):
        await _validator(key).validate(forged)
    with pytest.raises(AuthError, match="unknown signing key"):
        await _validator(key).validate(_mint(attacker))


async def test_symmetric_and_none_algorithms_are_refused() -> None:
    with pytest.raises(ValueError):
        TokenValidator(StaticKeySource({}), GW, AUD, ["RS256", "HS256"])
    key = generate_key()
    hs = jwt.encode({"iss": GW, "aud": AUD}, "s" * 32, algorithm="HS256")
    with pytest.raises(AuthError, match="algorithm 'HS256'"):
        await _validator(key).validate(hs)
    with pytest.raises(AuthError, match="malformed"):
        await _validator(key).validate("not-a-jwt")


def test_principal_from_claims_supports_scp_lists_and_azp() -> None:
    p = principal_from_claims({"iss": "i", "exp": 1, "azp": "app", "scp": ["x", "y"]})
    assert p.client_id == "app" and p.scopes == {"x", "y"}
    with pytest.raises(AuthError):
        principal_from_claims({"iss": "i", "exp": 1})


def test_bearer_header_parsing_and_challenge() -> None:
    assert bearer_token("Bearer abc ") == "abc"
    with pytest.raises(AuthError):
        bearer_token("Basic abc")
    with pytest.raises(AuthError):
        bearer_token(None)
    challenge = www_authenticate("https://gw/.well-known/x", AuthError("invalid_token", 'a"b'),
                                 scope="s")
    assert challenge == ('Bearer realm="toolguard", resource_metadata="https://gw/.well-known/x"'
                         ', error="invalid_token", error_description="ab", scope="s"')


async def test_jwks_key_source_caches_and_limits_refreshes() -> None:
    key = generate_key()
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"keys": [key.public_jwk(),
                                                  {"kty": "oct", "use": "enc", "k": "x"}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        source = JWKSKeySource("https://idp/jwks", http, ttl_s=300, min_refresh_s=60)
        validator = TokenValidator(source, GW, AUD, ["RS256"])
        await validator.validate(_mint(key))
        await validator.validate(_mint(key))
        assert calls == 1
        for _ in range(3):  # random kids must not hammer the IdP
            with pytest.raises(AuthError):
                await source.get_key("random-kid")
        assert calls == 1


async def test_jwks_outage_without_cached_keys_fails_closed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        source = JWKSKeySource("https://idp/jwks", http)
        with pytest.raises(AuthError, match="unavailable"):
            await source.get_key("k")


async def test_mcp_endpoint_challenges_unauthenticated_requests(stack: Stack) -> None:
    resp = await stack.gw.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert resp.status_code == 401
    challenge = resp.headers["www-authenticate"]
    assert "resource_metadata=" in challenge and "error=" not in challenge
    resp = await stack.gw.post("/mcp", json={}, headers={"Authorization": "Bearer x.y.z"})
    assert resp.status_code == 401 and 'error="invalid_token"' in resp.headers["www-authenticate"]
    basic = base64.b64encode(b"support-agent:x").decode()
    resp = await stack.gw.post("/mcp", json={}, headers={"Authorization": f"Basic {basic}"})
    assert resp.status_code == 401

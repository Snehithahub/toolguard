"""Typed runtime configuration, loaded from environment variables (prefix TOOLGUARD_)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TOOLGUARD_", env_file=".env", extra="ignore")

    # Service
    log_level: str = "INFO"
    public_base_url: str = "http://localhost:8301"
    registry_path: Path = Path("config/tools.yaml")
    database_url: str = "sqlite:///./data/toolguard.db"

    # OAuth2 resource server
    oauth_issuer: str = "http://localhost:8301"
    oauth_audience: str = "http://localhost:8301/mcp"
    oauth_jwks_url: str | None = None  # empty -> use the built-in authorization server's keys
    oauth_algorithms: list[str] = Field(default_factory=lambda: ["RS256", "ES256"])
    oauth_leeway_s: int = 30
    jwks_cache_ttl_s: int = 300

    # Built-in demo authorization server (disable when a real IdP is used)
    auth_server_enabled: bool = True
    auth_clients_path: Path = Path("config/clients.yaml")
    auth_signing_key_path: Path = Path("data/signing_key.pem")
    auth_token_ttl_s: int = 900

    # Scopes for gateway administration
    admin_scope: str = "toolguard.admin"
    approver_scope: str = "toolguard.approve"

    # Safety limits
    max_request_body_bytes: int = 1_048_576
    max_args_bytes: int = 65_536
    max_string_length: int = 8_192
    max_depth: int = 8
    max_collection_items: int = 500
    max_upstream_response_bytes: int = 2_097_152
    injection_block_threshold: float = 0.7
    injection_flag_threshold: float = 0.4
    injection_classifier: str | None = None  # "module:function" hook
    output_injection_mode: str = "neutralize"  # neutralize | flag
    default_rate_limit_per_minute: int = 120
    client_rate_limits: dict[str, int] = Field(default_factory=dict)  # per-client overrides
    idempotency_ttl_s: int = 86_400
    approval_ttl_s: int = 3_600

    # Upstream defaults
    upstream_timeout_s: float = 5.0
    upstream_max_retries: int = 2
    upstream_backoff_s: float = 0.2


@lru_cache
def get_settings() -> Settings:
    return Settings()

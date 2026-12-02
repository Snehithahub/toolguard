"""Declarative tool registry: maps internal REST endpoints to MCP tools.

The registry is loaded from YAML and validated up front, so a misconfigured tool fails at
startup rather than at call time. Input and output schemas are made strict
(``additionalProperties: false`` on every object) unless they explicitly declare a typed map.
"""

from __future__ import annotations

import copy
import os
import re
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

IDEMPOTENCY_ARG = "idempotency_key"
IDEMPOTENCY_SCHEMA: dict[str, Any] = {
    "type": "string",
    "pattern": "^[A-Za-z0-9_-]{16,128}$",
    "description": "Unique key per logical operation (e.g. a UUID). Reusing a key replays the "
    "original result instead of repeating the side effect.",
}
_PATH_VAR = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")
_ENV_VAR = re.compile(r"\$\{([A-Z0-9_]+)(?::-([^}]*))?\}")


class RegistryError(ValueError):
    """Raised when the tool registry is invalid."""


class SideEffect(StrEnum):
    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RateLimit(_Strict):
    requests: int = Field(gt=0)
    per_seconds: float = Field(default=60.0, gt=0)


class ArgPolicy(_Strict):
    """Extra, type-specific checks for one argument (beyond its JSON Schema)."""

    kind: Literal["text", "identifier", "url", "path"] = "text"
    deny_sql_meta: bool = False
    deny_shell_meta: bool = False
    scan_injection: bool = True
    allowed_schemes: list[str] = Field(default_factory=lambda: ["https"])
    allowed_hosts: list[str] = Field(default_factory=list)  # fnmatch patterns; empty = any public
    resolve_dns: bool = True
    path_prefixes: list[str] = Field(default_factory=list)


class RedactionRules(_Strict):
    fields: dict[str, Literal["mask", "drop", "hash"]] = Field(default_factory=dict)
    detectors: list[str] = Field(default_factory=lambda: ["card", "aadhaar", "pan", "ssn"])


class Upstream(_Strict):
    base_url: str
    timeout_s: float | None = None
    max_retries: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    health_path: str | None = None


class ToolSpec(_Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    description: str = Field(min_length=1, max_length=2000)
    upstream: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: str = Field(pattern=r"^/")
    side_effect: SideEffect
    scopes: list[str] = Field(min_length=1)
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None = None
    query_params: list[str] | None = None
    rate_limit: RateLimit | None = None
    redact: RedactionRules = Field(default_factory=RedactionRules)
    arg_policies: dict[str, ArgPolicy] = Field(default_factory=dict)
    requires_approval: bool | None = None
    on_input_injection: Literal["block", "flag"] = "block"
    timeout_s: float | None = None

    @field_validator("method", mode="before")
    @classmethod
    def _upper(cls, v: Any) -> Any:
        return v.upper() if isinstance(v, str) else v

    @model_validator(mode="after")
    def _check(self) -> ToolSpec:
        if self.input_schema.get("type") != "object":
            raise ValueError(f"{self.name}: input_schema must have type 'object'")
        if self.output_schema is not None and self.output_schema.get("type") != "object":
            raise ValueError(
                f"{self.name}: output_schema must have type 'object' (MCP requirement)")
        props = self.input_schema.get("properties", {})
        if IDEMPOTENCY_ARG in props:
            raise ValueError(f"{self.name}: '{IDEMPOTENCY_ARG}' is reserved for the gateway")
        required = set(self.input_schema.get("required", []))
        for var in self.path_vars:
            if var not in props or var not in required:
                raise ValueError(f"{self.name}: path variable '{var}' must be a required property")
        for arg in [*self.arg_policies, *(self.query_params or [])]:
            if arg not in props:
                raise ValueError(f"{self.name}: '{arg}' is not an input property")
        for schema in (self.input_schema, self.output_schema):
            if schema is not None:
                try:
                    Draft202012Validator.check_schema(schema)
                except SchemaError as exc:
                    raise ValueError(f"{self.name}: invalid JSON Schema: {exc.message}") from exc
        return self

    @property
    def path_vars(self) -> list[str]:
        return _PATH_VAR.findall(self.path)

    @property
    def needs_idempotency_key(self) -> bool:
        return self.side_effect is not SideEffect.READ

    @property
    def approval_required(self) -> bool:
        if self.requires_approval is not None:
            return self.requires_approval
        return self.side_effect is SideEffect.DESTRUCTIVE

    @property
    def retryable(self) -> bool:
        """Only side-effect-free calls are retried automatically."""
        return self.side_effect is SideEffect.READ and self.method == "GET"

    def exposed_input_schema(self) -> dict[str, Any]:
        """The schema shown to agents (and enforced): adds the idempotency key for writes."""
        schema = copy.deepcopy(self.input_schema)
        if self.needs_idempotency_key:
            schema.setdefault("properties", {})[IDEMPOTENCY_ARG] = dict(IDEMPOTENCY_SCHEMA)
            schema["required"] = [*schema.get("required", []), IDEMPOTENCY_ARG]
        return schema

    def split_args(self, args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], Any]:
        """Return (path_args, query_args, json_body) for the upstream request."""
        args = {k: v for k, v in args.items() if k != IDEMPOTENCY_ARG}
        path_args = {k: args.pop(k) for k in self.path_vars}
        if self.query_params is not None:
            query = {k: args.pop(k) for k in self.query_params if k in args}
        elif self.method in ("GET", "DELETE"):
            query, args = args, {}
        else:
            query = {}
        body = args if self.method in ("POST", "PUT", "PATCH") else None
        return path_args, query, body


class Registry(_Strict):
    upstreams: dict[str, Upstream]
    tools: list[ToolSpec]

    @model_validator(mode="after")
    def _check(self) -> Registry:
        seen: set[str] = set()
        for tool in self.tools:
            if tool.name in seen:
                raise ValueError(f"duplicate tool name '{tool.name}'")
            seen.add(tool.name)
            if tool.upstream not in self.upstreams:
                raise ValueError(f"{tool.name}: unknown upstream '{tool.upstream}'")
            tool.input_schema = make_strict(tool.input_schema)
            if tool.output_schema is not None:
                tool.output_schema = make_strict(tool.output_schema)
        return self

    def get(self, name: str) -> ToolSpec | None:
        return next((t for t in self.tools if t.name == name), None)

    def visible_to(self, scopes: set[str]) -> list[ToolSpec]:
        return [t for t in self.tools if set(t.scopes) <= scopes]

    @property
    def all_scopes(self) -> list[str]:
        return sorted({s for t in self.tools for s in t.scopes})


def make_strict(schema: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of ``schema`` where every object schema forbids undeclared properties."""
    schema = copy.deepcopy(schema)
    _strict_inplace(schema, "$")
    return schema


def _strict_inplace(node: Any, where: str) -> None:
    if not isinstance(node, dict):
        return
    if node.get("type") == "object" or "properties" in node:
        extra = node.get("additionalProperties")
        if extra is None:
            node["additionalProperties"] = False
        elif extra is True:
            raise RegistryError(
                f"{where}: additionalProperties: true is not allowed in strict mode")
    for key in ("properties", "patternProperties", "$defs", "definitions"):
        for name, sub in (node.get(key) or {}).items():
            _strict_inplace(sub, f"{where}.{key}.{name}")
    for key in ("items", "additionalProperties", "not", "if", "then", "else", "contains"):
        _strict_inplace(node.get(key), f"{where}.{key}")
    for key in ("allOf", "anyOf", "oneOf", "prefixItems"):
        for i, sub in enumerate(node.get(key) or []):
            _strict_inplace(sub, f"{where}.{key}[{i}]")


def _interpolate_env(value: Any) -> Any:
    if isinstance(value, str):
        def repl(m: re.Match[str]) -> str:
            env = os.environ.get(m.group(1))
            if env is not None:
                return env
            if m.group(2) is not None:
                return m.group(2)
            raise RegistryError(f"environment variable {m.group(1)} is not set")

        return _ENV_VAR.sub(repl, value)
    if isinstance(value, dict):
        return {k: _interpolate_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_interpolate_env(v) for v in value]
    return value


def load_registry(source: Path | str | dict[str, Any]) -> Registry:
    """Load and validate a registry from a YAML path or an already-parsed mapping."""
    if isinstance(source, dict):
        raw = copy.deepcopy(source)
    else:
        raw = yaml.safe_load(Path(source).read_text())
    if not isinstance(raw, dict):
        raise RegistryError("registry must be a mapping with 'upstreams' and 'tools'")
    raw = {k: v for k, v in raw.items() if not k.startswith("_")}  # "_defs" etc. hold YAML anchors
    raw["upstreams"] = _interpolate_env(raw.get("upstreams", {}))
    try:
        return Registry.model_validate(raw)
    except RegistryError:
        raise
    except ValueError as exc:
        raise RegistryError(str(exc)) from exc

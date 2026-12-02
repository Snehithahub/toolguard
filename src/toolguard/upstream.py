"""Calls to internal REST APIs: per-tool timeouts, bounded retries for idempotent calls only."""

from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import anyio
import httpx

from toolguard.registry import ToolSpec, Upstream

RETRY_STATUSES = {502, 503, 504}


class UpstreamError(Exception):
    def __init__(self, code: str, message: str, status: int | None = None,
                 latency_ms: float | None = None, executed: bool | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.latency_ms = latency_ms
        # Whether the upstream may have applied the request (None = unknown, e.g. a timeout).
        self.executed = executed


@dataclass
class UpstreamResponse:
    status: int
    body: Any
    latency_ms: float
    attempts: int


class UpstreamClient:
    def __init__(self, client: httpx.AsyncClient, *, default_timeout_s: float = 5.0,
                 default_retries: int = 2, backoff_s: float = 0.2,
                 max_response_bytes: int = 2_097_152) -> None:
        self.client = client
        self.default_timeout = default_timeout_s
        self.default_retries = default_retries
        self.backoff = backoff_s
        self.max_response_bytes = max_response_bytes

    @staticmethod
    def build_path(tool: ToolSpec, path_args: dict[str, Any]) -> str:
        # Path parameters are always percent-encoded (including "/"), so a value can never add
        # path segments to the upstream URL even if it slipped past validation.
        return tool.path.format(**{k: quote(str(v), safe="") for k, v in path_args.items()})

    async def call(self, tool: ToolSpec, upstream: Upstream, args: dict[str, Any], *,
                   client_id: str, request_id: str,
                   idempotency_key: str | None = None) -> UpstreamResponse:
        path_args, query, body = tool.split_args(args)
        url = upstream.base_url.rstrip("/") + self.build_path(tool, path_args)
        headers = {
            **upstream.headers,
            "X-Request-ID": request_id,
            "X-ToolGuard-Client": client_id,
            "Accept": "application/json",
        }
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        timeout = tool.timeout_s or upstream.timeout_s or self.default_timeout
        retries = upstream.max_retries if upstream.max_retries is not None else self.default_retries
        attempts_allowed = 1 + (retries if tool.retryable else 0)
        params = {k: v if not isinstance(v, bool) else str(v).lower() for k, v in query.items()}

        start = time.perf_counter()
        last_exc: UpstreamError | None = None
        for attempt in range(1, attempts_allowed + 1):
            try:
                resp = await self.client.request(
                    tool.method, url, params=params or None, json=body, headers=headers,
                    timeout=timeout,
                )
            except httpx.TimeoutException:
                last_exc = UpstreamError("upstream_timeout", f"upstream timed out after {timeout}s",
                                         executed=None)
            except httpx.TransportError as exc:
                executed = False if isinstance(exc, httpx.ConnectError) else None
                last_exc = UpstreamError("upstream_unavailable", f"upstream unreachable: "
                                         f"{type(exc).__name__}", executed=executed)
            else:
                if resp.status_code in RETRY_STATUSES and attempt < attempts_allowed:
                    last_exc = UpstreamError("upstream_error", f"upstream returned "
                                             f"{resp.status_code}", status=resp.status_code)
                else:
                    latency = (time.perf_counter() - start) * 1000
                    return UpstreamResponse(resp.status_code, self._parse(resp, latency), latency,
                                            attempt)
            if attempt < attempts_allowed:
                await anyio.sleep(self.backoff * (2 ** (attempt - 1)) * (0.5 + random.random()))  # noqa: S311
        assert last_exc is not None
        last_exc.latency_ms = (time.perf_counter() - start) * 1000
        raise last_exc

    def _parse(self, resp: httpx.Response, latency_ms: float) -> Any:
        if len(resp.content) > self.max_response_bytes:
            raise UpstreamError("upstream_response_too_large", "upstream response exceeds limit",
                                status=resp.status_code, latency_ms=latency_ms, executed=True)
        if resp.status_code == 204 or not resp.content:
            return {}
        try:
            return resp.json()
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise UpstreamError("upstream_invalid_json", "upstream did not return JSON",
                                status=resp.status_code, latency_ms=latency_ms,
                                executed=True) from exc

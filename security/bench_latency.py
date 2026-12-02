"""Measure the latency ToolGuard adds on top of a direct call to the internal API.

    uv run python -m security.bench_latency --n 500

For each iteration it times (a) GET /customers/cus_1001 straight to the demo CRM and (b) the same
lookup as an MCP ``tools/call get_customer`` through the gateway (JWT validation, schema checks,
injection scan, output validation, PII redaction and a durable audit write included). Requests are
sequential over keep-alive connections, after a warm-up. Uses the ``bench-agent`` client, which
has a high rate-limit quota in .env.example.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import time
from pathlib import Path

import httpx
from dotenv import load_dotenv

MCP_HEADERS = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": "2025-06-18"}


def summary(samples: list[float]) -> dict[str, float]:
    qs = statistics.quantiles(samples, n=100)
    return {"p50_ms": round(statistics.median(samples), 2), "p95_ms": round(qs[94], 2),
            "p99_ms": round(qs[98], 2), "mean_ms": round(statistics.fmean(samples), 2)}


async def main() -> int:
    parser = argparse.ArgumentParser(description="ToolGuard latency overhead benchmark")
    parser.add_argument("--gateway", default="http://localhost:8301")
    parser.add_argument("--upstream", default="http://localhost:8302")
    parser.add_argument("--n", type=int, default=500)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    load_dotenv(args.env_file)

    upstream_headers = {"X-Internal-Key": os.environ.get("DEMO_API_KEY", "dev-internal-key")}
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "get_customer",
                                  "arguments": {"customer_id": "cus_1001"}}})
    async with httpx.AsyncClient(base_url=args.gateway, timeout=30) as gw, \
            httpx.AsyncClient(base_url=args.upstream, timeout=30) as up:
        resp = await gw.post("/oauth/token", data={"grant_type": "client_credentials"},
                             auth=("bench-agent", os.environ["BENCH_AGENT_SECRET"]))
        resp.raise_for_status()
        headers = {**MCP_HEADERS, "Authorization": f"Bearer {resp.json()['access_token']}"}

        async def direct() -> None:
            r = await up.get("/customers/cus_1001", headers=upstream_headers)
            r.raise_for_status()

        async def via_gateway() -> None:
            r = await gw.post("/mcp", content=body, headers=headers)
            r.raise_for_status()
            if r.json()["result"].get("isError"):
                raise RuntimeError(r.text)

        for _ in range(args.warmup):
            await direct()
            await via_gateway()
        direct_ms: list[float] = []
        gateway_ms: list[float] = []
        for _ in range(args.n):  # interleaved so drift affects both paths equally
            t = time.perf_counter()
            await direct()
            direct_ms.append((time.perf_counter() - t) * 1000)
            t = time.perf_counter()
            await via_gateway()
            gateway_ms.append((time.perf_counter() - t) * 1000)

    d, g = summary(direct_ms), summary(gateway_ms)
    result = {"n": args.n, "direct": d, "gateway": g,
              "overhead_p50_ms": round(g["p50_ms"] - d["p50_ms"], 2),
              "overhead_p95_ms": round(g["p95_ms"] - d["p95_ms"], 2)}
    print(json.dumps(result, indent=2))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

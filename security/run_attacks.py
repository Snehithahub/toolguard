"""Run the attack corpus against a live ToolGuard deployment.

    docker compose up -d --build
    uv run python -m security.run_attacks --reset --json security/results/live.json

Secrets come from the environment or --env-file (default .env). Cases that forge tokens with the
gateway's real signing key (expired, wrong audience, ...) run only with --signing-key, e.g. after
``docker compose cp gateway:/app/data/signing_key.pem /tmp/tg_key.pem``.
Exit status is 1 if any attack was missed or any benign control was blocked.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

import httpx
import yaml
from dotenv import load_dotenv

from security.corpus import Ctx, run_corpus
from toolguard.auth.keys import load_or_create_key


def client_secrets(clients_path: Path) -> dict[str, str]:
    raw = yaml.safe_load(clients_path.read_text()) or {}
    out: dict[str, str] = {}
    for c in raw.get("clients", []):
        value = os.environ.get(c.get("secret_env") or "")
        if value:
            out[c["client_id"]] = value
    return out


def print_report(report: dict, verbose: bool) -> None:
    for r in report["results"]:
        if verbose or r["outcome"] in ("missed", "false_positive"):
            print(f"{r['outcome']:>14}  {r['id']:<10} {r['description']}  [{r['evidence']}]")
    print("\nby category:")
    for cat, d in sorted(report["by_category"].items()):
        print(f"  {cat:<18} {d['blocked']}/{d['total']}")
    print(f"\nattacks blocked: {report['attacks_blocked']}/{report['attacks_total']}")
    print(f"benign allowed:  {report['benign_allowed']}/{report['benign_total']}")
    print(f"skipped:         {report['skipped']}")
    if any("rate_limited" in r["evidence"] for r in report["results"]
           if r["outcome"] == "false_positive"):
        print("\nnote: benign calls hit the per-client rate limit. One corpus run uses most of a "
              "client's 120 calls/minute, so wait 60 s between runs.")


async def main() -> int:
    parser = argparse.ArgumentParser(description="Run the ToolGuard attack corpus live.")
    parser.add_argument("--gateway", default="http://localhost:8301")
    parser.add_argument("--upstream", default="http://localhost:8302",
                        help="demo CRM URL, for side-effect counters (empty to skip)")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--clients", type=Path, default=Path("config/clients.yaml"))
    parser.add_argument("--signing-key", type=Path, help="gateway's PEM key (enables 5 cases)")
    parser.add_argument("--reset", action="store_true", help="reset the demo CRM first")
    parser.add_argument("--json", type=Path, help="write the full report here")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()
    load_dotenv(args.env_file)

    issuer = os.environ.get("TOOLGUARD_OAUTH_ISSUER", args.gateway)
    audience = os.environ.get("TOOLGUARD_OAUTH_AUDIENCE", f"{args.gateway.rstrip('/')}/mcp")
    upstream_key = os.environ.get("DEMO_API_KEY", "dev-internal-key")
    key = None
    if args.signing_key:
        if not args.signing_key.exists():
            parser.error(f"{args.signing_key} does not exist")
        key = load_or_create_key(args.signing_key)

    timeout = httpx.Timeout(30.0)
    async with httpx.AsyncClient(base_url=args.gateway, timeout=timeout) as gw, \
            httpx.AsyncClient(base_url=args.upstream or "http://invalid", timeout=timeout) as up:
        if args.reset and args.upstream:
            (await up.post("/_demo/reset", headers={"X-Internal-Key": upstream_key})
             ).raise_for_status()
        ctx = Ctx(gw, up if args.upstream else None, client_secrets(args.clients),
                  issuer=issuer, audience=audience,
                  signing_key=key.private_key if key else None, kid=key.kid if key else None,
                  upstream_key=upstream_key)
        report = await run_corpus(ctx, skip_signing=key is None,
                                  skip_upstream=not args.upstream)

    print_report(report, args.verbose)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    failed = report["attacks_blocked"] < report["attacks_total"] or \
        report["benign_allowed"] < report["benign_total"]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

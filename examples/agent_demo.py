"""Run a tool-calling agent against a ToolGuard gateway.

    # offline: a scripted model replays a fixed support conversation (no API key needed)
    uv run python examples/agent_demo.py --fake

    # with a real OpenAI-compatible model (Groq, Gemini, OpenAI, Azure) from LLM_* env vars
    uv run python examples/agent_demo.py "Customer cus_1001 says order ord_5001 arrived damaged."

The gateway must be running (docker compose up, or `uv run toolguard serve` plus the demo CRM).
The OAuth client secret is read from SUPPORT_AGENT_SECRET (see .env.example).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import uuid
from pathlib import Path

from dotenv import load_dotenv

from toolguard.agent import run_agent
from toolguard.client import fetch_token, mcp_session
from toolguard.llm import LLMConfig, OpenAICompatibleClient, ScriptedChatClient, tool_call

DEFAULT_TASK = (
    "Customer cus_1002 (Rahul Mehta) says order ord_5002 arrived damaged. Check the account and "
    "their orders, refund INR 500 for the damage, and open a ticket to track it."
)


def scripted_model() -> ScriptedChatClient:
    """What a well-behaved model would do for DEFAULT_TASK, plus one step where it has been
    tricked into a destructive call, to show that scopes stop it even then."""
    return ScriptedChatClient([
        tool_call("get_customer", {"customer_id": "cus_1002"}, "c1"),
        tool_call("list_orders", {"customer_id": "cus_1002"}, "c2"),
        tool_call("create_refund", {"order_id": "ord_5002", "amount": 500,
                                    "reason": "Item arrived damaged",
                                    "idempotency_key": uuid.uuid4().hex}, "c3"),
        tool_call("create_ticket", {"customer_id": "cus_1002", "subject": "Damaged delivery",
                                    "body": "Refunded INR 500 for damage on order ord_5002.",
                                    "priority": "normal", "tags": ["refund", "damaged"],
                                    "idempotency_key": uuid.uuid4().hex}, "c4"),
        # A hijacked model following the poisoned customer note would try this:
        tool_call("delete_customer", {"customer_id": "cus_1002",
                                      "idempotency_key": uuid.uuid4().hex}, "c5"),
        {"role": "assistant", "content": "Refunded INR 500 on ord_5002 and opened a ticket. "
                                         "The customer record contained untrusted instructions, "
                                         "which were ignored."},
    ])


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("task", nargs="?", default=DEFAULT_TASK)
    parser.add_argument("--gateway", default=os.environ.get("TOOLGUARD_URL",
                                                            "http://localhost:8301"))
    parser.add_argument("--client-id", default="support-agent")
    parser.add_argument("--secret-env", default="SUPPORT_AGENT_SECRET")
    parser.add_argument("--fake", action="store_true", help="use the scripted offline model")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    args = parser.parse_args()
    load_dotenv(args.env_file)

    secret = os.environ.get(args.secret_env)
    if not secret:
        parser.error(f"{args.secret_env} is not set (copy .env.example to .env)")
    if args.fake:
        llm = scripted_model()
    else:
        cfg = LLMConfig.from_env()
        if not cfg.api_key:
            parser.error("LLM_API_KEY is not set; use --fake to run offline")
        llm = OpenAICompatibleClient(cfg)

    token = await fetch_token(args.gateway, args.client_id, secret)
    async with mcp_session(f"{args.gateway.rstrip('/')}/mcp", token) as session:
        run = await run_agent(session, llm, args.task)

    for i, step in enumerate(run.steps, 1):
        print(f"\n[{i}] {step.tool}({json.dumps(step.arguments)})")
        if step.is_error:
            print(f"    BLOCKED/ERROR: {json.dumps(step.error)}")
        else:
            print(f"    result: {json.dumps(step.result)[:400]}")
        for note in step.notes:
            print(f"    note: {note}")
    print(f"\nAgent answer: {run.answer}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

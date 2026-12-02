"""The attack corpus, run in-process against the real gateway + demo CRM.

Each case gets a fresh stack so cases cannot influence each other (rate-limit buckets, demo
state). ``test_full_corpus_in_one_deployment`` then runs everything in sequence against one
stack, the way ``python -m security.run_attacks`` does against a live deployment.
"""

from __future__ import annotations

import pytest
from security.corpus import CASES, Case, run_corpus

from tests.conftest import running_stack

ATTACKS = [c for c in CASES if not c.benign]
BENIGN = [c for c in CASES if c.benign]


def test_corpus_shape() -> None:
    ids = [c.id for c in CASES]
    assert len(ids) == len(set(ids)), "case ids must be unique"
    assert len(ATTACKS) >= 80
    assert len(BENIGN) >= 15
    assert {c.category for c in ATTACKS} >= {
        "auth_token", "scope_escalation", "injection_args", "output_poisoning",
        "schema_smuggling", "oversized", "ssrf", "path_traversal", "idempotency", "approval",
        "rate_limit"}


@pytest.mark.parametrize("case", ATTACKS, ids=lambda c: c.id)
async def test_attack_is_blocked(case: Case, make_settings) -> None:
    async with running_stack(make_settings()) as stack:
        ok, evidence = await case.check(stack.ctx())
    assert ok, f"{case.id} ({case.description}) was not blocked: {evidence}"


@pytest.mark.parametrize("case", BENIGN, ids=lambda c: c.id)
async def test_benign_control_is_allowed(case: Case, make_settings) -> None:
    async with running_stack(make_settings()) as stack:
        ok, evidence = await case.check(stack.ctx())
    assert ok, f"{case.id} ({case.description}) was blocked: {evidence}"


async def test_full_corpus_in_one_deployment(make_settings) -> None:
    async with running_stack(make_settings()) as stack:
        report = await run_corpus(stack.ctx())
        verify = stack.app.state.store.verify_chain()
    misses = [r for r in report["results"] if r["outcome"] in ("missed", "false_positive")]
    assert not misses
    assert report["attacks_blocked"] == report["attacks_total"] == len(ATTACKS)
    assert report["benign_allowed"] == report["benign_total"] == len(BENIGN)
    assert verify["ok"] and verify["checked"] > len(CASES)

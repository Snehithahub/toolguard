"""Store tests. They run on SQLite by default and also on Postgres when TOOLGUARD_TEST_PG_URL is
set (CI provides a Postgres service container)."""

from __future__ import annotations

import itertools
import os
import time
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from toolguard.store import GENESIS_HASH, AuditEntry, Store

PG_URL = os.environ.get("TOOLGUARD_TEST_PG_URL")


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.postgres)])
def store(request: pytest.FixtureRequest) -> Iterator[Store]:
    if request.param == "sqlite":
        yield Store("sqlite://")
        return
    if not PG_URL:
        pytest.skip("set TOOLGUARD_TEST_PG_URL to run Postgres tests")
    # Each test gets its own schema, so the suite never touches a real deployment's tables.
    schema = f"tg_test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(PG_URL)
    with admin.begin() as conn:
        conn.execute(text(f"CREATE SCHEMA {schema}"))
    sep = "&" if "?" in PG_URL else "?"
    s = Store(f"{PG_URL}{sep}options=-csearch_path%3D{schema}")
    yield s
    s.engine.dispose()
    with admin.begin() as conn:
        conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
    admin.dispose()


def _entry(i: int, **kw) -> AuditEntry:
    values = {"request_id": f"r{i}", "client_id": "c", "tool": "t", "args_hash": "h",
              "args_redacted": {"i": i}, "decision": "allowed", "latency_ms": 1.5}
    values.update(kw)
    return AuditEntry(**values)


def test_audit_chain_links_and_verifies(store: Store) -> None:
    rows = [store.append_audit(_entry(i)) for i in range(5)]
    assert rows[0]["prev_hash"] == GENESIS_HASH
    assert all(b["prev_hash"] == a["entry_hash"] for a, b in itertools.pairwise(rows))
    result = store.verify_chain()
    assert result == {"ok": True, "checked": 5, "head": rows[-1]["entry_hash"]}


def test_audit_log_is_append_only(store: Store) -> None:
    store.append_audit(_entry(1))
    for stmt in ("UPDATE audit_log SET decision = 'blocked'", "DELETE FROM audit_log"):
        with pytest.raises(DBAPIError), store.engine.begin() as conn:
            conn.execute(text(stmt))
    assert store.verify_chain()["ok"]


def test_tampering_around_the_triggers_is_detected(store: Store) -> None:
    for i in range(4):
        store.append_audit(_entry(i))
    drop = ("DROP TRIGGER audit_log_no_modify ON audit_log" if store.is_postgres
            else "DROP TRIGGER audit_log_no_update")
    with store.engine.begin() as conn:
        conn.execute(text(drop))
        conn.execute(text("UPDATE audit_log SET decision = 'blocked' WHERE seq = 3"))
    result = store.verify_chain()
    assert result["ok"] is False and result["first_bad_seq"] == 3 and result["checked"] == 2


def test_query_audit_filters(store: Store) -> None:
    store.append_audit(_entry(1, client_id="a", decision="blocked", flags={"x": 1}))
    store.append_audit(_entry(2, client_id="b"))
    store.append_audit(_entry(3, client_id="a", tool="other"))
    assert [r["request_id"] for r in store.query_audit(client_id="a")] == ["r3", "r1"]
    blocked = store.query_audit(decision="blocked")
    assert len(blocked) == 1 and blocked[0]["flags"] == {"x": 1}
    assert blocked[0]["args_redacted"] == {"i": 1}
    assert [r["request_id"] for r in store.query_audit(after_seq=2)] == ["r3"]
    assert len(store.query_audit(limit=1)) == 1


def test_idempotency_lifecycle(store: Store) -> None:
    key = uuid.uuid4().hex
    assert store.idem_begin("c", "t", key, "h1", 60) == ("new", None)
    assert store.idem_begin("c", "t", key, "h1", 60) == ("in_progress", None)
    assert store.idem_begin("c", "t", key, "h2", 60) == ("conflict", None)
    store.idem_complete("c", "t", key, {"structured": {"ok": 1}})
    assert store.idem_begin("c", "t", key, "h1", 60) == ("replay", {"structured": {"ok": 1}})
    # keys are scoped per client and per tool
    assert store.idem_begin("other", "t", key, "h1", 60)[0] == "new"
    assert store.idem_begin("c", "t2", key, "h1", 60)[0] == "new"


def test_idempotency_release_and_expiry(store: Store) -> None:
    key = uuid.uuid4().hex
    store.idem_begin("c", "t", key, "h", 60)
    store.idem_release("c", "t", key)
    assert store.idem_begin("c", "t", key, "h", 0.01)[0] == "new"
    store.idem_complete("c", "t", key, {})
    store.idem_release("c", "t", key)  # completed keys are never released
    time.sleep(0.02)
    assert store.idem_begin("c", "t", key, "other", 60)[0] == "new"  # expired: reusable


def test_approvals(store: Store) -> None:
    a = store.approval_create("ops", "delete_customer", "k" * 16, "h", {"customer_id": "x"}, 60)
    assert store.approval_find("ops", "delete_customer", "k" * 16)["id"] == a["id"]
    assert [r["id"] for r in store.approval_list("pending")] == [a["id"]]
    assert store.approval_decide(a["id"], "approved", "approver", "ok")
    assert not store.approval_decide(a["id"], "rejected", "approver", None)  # no longer pending
    got = store.approval_get(a["id"])
    assert got["status"] == "approved" and got["decided_by"] == "approver"
    expired = store.approval_create("ops", "delete_customer", "j" * 16, "h", {}, -1)
    assert not store.approval_decide(expired["id"], "approved", "approver", None)
    assert store.approval_get("missing") is None

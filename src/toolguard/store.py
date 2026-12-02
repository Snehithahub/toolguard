"""Persistence: hash-chained append-only audit log, idempotency keys and approvals.

Works with SQLite (default) and Postgres through SQLAlchemy Core. The audit table is protected
by database triggers that reject UPDATE/DELETE, and every row carries the hash of the previous
row so any edit made around the triggers is detectable with ``verify_chain``.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import (
    Column,
    Float,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    and_,
    create_engine,
    event,
    insert,
    select,
    text,
    update,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import StaticPool

GENESIS_HASH = "0" * 64

metadata = MetaData()

audit_log = Table(
    "audit_log",
    metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("ts", String(40), nullable=False),
    Column("request_id", String(64), nullable=False),
    Column("client_id", String(255), nullable=False, index=True),
    Column("subject", String(255)),
    Column("tool", String(128), nullable=False, index=True),
    Column("args_hash", String(64), nullable=False),
    Column("args_redacted", Text, nullable=False),
    Column("decision", String(32), nullable=False, index=True),
    Column("reason_code", String(64)),
    Column("reason", Text),
    Column("latency_ms", Float, nullable=False),
    Column("upstream_status", Integer),
    Column("upstream_latency_ms", Float),
    Column("flags", Text, nullable=False),
    Column("prev_hash", String(64), nullable=False),
    Column("entry_hash", String(64), nullable=False, unique=True),
)

idempotency_keys = Table(
    "idempotency_keys",
    metadata,
    Column("client_id", String(255), primary_key=True),
    Column("tool", String(128), primary_key=True),
    Column("key", String(128), primary_key=True),
    Column("args_hash", String(64), nullable=False),
    Column("status", String(16), nullable=False),
    Column("response", Text),
    Column("created_at", Float, nullable=False),
    Column("expires_at", Float, nullable=False),
)

approvals = Table(
    "approvals",
    metadata,
    Column("id", String(32), primary_key=True),
    Column("client_id", String(255), nullable=False, index=True),
    Column("tool", String(128), nullable=False),
    Column("idempotency_key", String(128), nullable=False),
    Column("args_hash", String(64), nullable=False),
    Column("args_redacted", Text, nullable=False),
    Column("status", String(16), nullable=False, index=True),
    Column("created_at", Float, nullable=False),
    Column("expires_at", Float, nullable=False),
    Column("decided_by", String(255)),
    Column("decided_at", Float),
    Column("note", Text),
)

_SQLITE_TRIGGERS = [
    """CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
       BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
       BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END""",
]
_PG_TRIGGERS = [
    """CREATE OR REPLACE FUNCTION toolguard_audit_append_only() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION 'audit_log is append-only'; END; $$ LANGUAGE plpgsql""",
    "DROP TRIGGER IF EXISTS audit_log_no_modify ON audit_log",
    """CREATE TRIGGER audit_log_no_modify BEFORE UPDATE OR DELETE ON audit_log
       FOR EACH ROW EXECUTE FUNCTION toolguard_audit_append_only()""",
    "DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log",
    """CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
       FOR EACH STATEMENT EXECUTE FUNCTION toolguard_audit_append_only()""",
]
_PG_CHAIN_LOCK = 7_301_301  # advisory lock id serializing chain appends across replicas


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


@dataclass
class AuditEntry:
    request_id: str
    client_id: str
    tool: str
    args_hash: str
    args_redacted: Any
    decision: Literal["allowed", "blocked", "pending_approval", "error", "approved", "rejected"]
    latency_ms: float
    subject: str | None = None
    reason_code: str | None = None
    reason: str | None = None
    upstream_status: int | None = None
    upstream_latency_ms: float | None = None
    flags: dict[str, Any] = field(default_factory=dict)
    ts: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def row(self) -> dict[str, Any]:
        data = asdict(self)
        data["args_redacted"] = canonical_json(self.args_redacted)
        data["flags"] = canonical_json(self.flags)
        data["latency_ms"] = round(self.latency_ms, 3)
        if self.upstream_latency_ms is not None:
            data["upstream_latency_ms"] = round(self.upstream_latency_ms, 3)
        return data


_HASHED_FIELDS = (
    "ts", "request_id", "client_id", "subject", "tool", "args_hash", "args_redacted", "decision",
    "reason_code", "reason", "latency_ms", "upstream_status", "upstream_latency_ms", "flags",
)


def entry_hash(prev_hash: str, row: dict[str, Any]) -> str:
    payload = {k: row.get(k) for k in _HASHED_FIELDS}
    return sha256_hex(prev_hash + canonical_json(payload))


IdemOutcome = Literal["new", "replay", "conflict", "in_progress"]


class Store:
    def __init__(self, url: str) -> None:
        self.url = url
        self.engine = self._make_engine(url)
        self.is_postgres = self.engine.dialect.name == "postgresql"
        self._chain_lock = threading.Lock()
        self._init_schema()

    @staticmethod
    def _make_engine(url: str) -> Engine:
        if url.startswith("sqlite"):
            if url in ("sqlite://", "sqlite:///:memory:"):
                engine = create_engine(
                    "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
                )
            else:
                path = url.split("///", 1)[1]
                Path(path).parent.mkdir(parents=True, exist_ok=True)
                engine = create_engine(
                    url, connect_args={"check_same_thread": False, "timeout": 10})

            @event.listens_for(engine, "connect")
            def _pragmas(dbapi_conn: Any, _: Any) -> None:
                cur = dbapi_conn.cursor()
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA synchronous=NORMAL")
                cur.close()

            return engine
        return create_engine(url, pool_pre_ping=True, pool_size=10)

    def _init_schema(self) -> None:
        metadata.create_all(self.engine)
        with self.engine.begin() as conn:
            for stmt in _PG_TRIGGERS if self.is_postgres else _SQLITE_TRIGGERS:
                conn.execute(text(stmt))

    def ping(self) -> bool:
        with self.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True

    # ------------------------------------------------------------------ audit

    def append_audit(self, entry: AuditEntry) -> dict[str, Any]:
        row = entry.row()
        with self._chain_lock, self.engine.begin() as conn:
            if self.is_postgres:
                conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _PG_CHAIN_LOCK})
            last = conn.execute(
                select(audit_log.c.entry_hash).order_by(audit_log.c.seq.desc()).limit(1)
            ).scalar_one_or_none()
            row["prev_hash"] = last or GENESIS_HASH
            row["entry_hash"] = entry_hash(row["prev_hash"], row)
            seq = conn.execute(insert(audit_log).values(**row)).inserted_primary_key[0]
        row["seq"] = seq
        return row

    def query_audit(
        self,
        *,
        client_id: str | None = None,
        tool: str | None = None,
        decision: str | None = None,
        since: str | None = None,
        until: str | None = None,
        after_seq: int | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        conds = []
        if client_id:
            conds.append(audit_log.c.client_id == client_id)
        if tool:
            conds.append(audit_log.c.tool == tool)
        if decision:
            conds.append(audit_log.c.decision == decision)
        if since:
            conds.append(audit_log.c.ts >= since)
        if until:
            conds.append(audit_log.c.ts <= until)
        if after_seq is not None:
            conds.append(audit_log.c.seq > after_seq)
        stmt = select(audit_log).order_by(audit_log.c.seq.desc()).limit(min(limit, 1000))
        if conds:
            stmt = stmt.where(and_(*conds))
        with self.engine.connect() as conn:
            rows = [dict(r._mapping) for r in conn.execute(stmt)]
        for r in rows:
            r["args_redacted"] = json.loads(r["args_redacted"])
            r["flags"] = json.loads(r["flags"])
        return rows

    def verify_chain(self) -> dict[str, Any]:
        prev = GENESIS_HASH
        checked = 0
        with self.engine.connect() as conn:
            for r in conn.execute(select(audit_log).order_by(audit_log.c.seq)):
                row = dict(r._mapping)
                if row["prev_hash"] != prev or entry_hash(prev, row) != row["entry_hash"]:
                    return {"ok": False, "checked": checked, "first_bad_seq": row["seq"]}
                prev = row["entry_hash"]
                checked += 1
        return {"ok": True, "checked": checked, "head": prev}

    # ------------------------------------------------------------ idempotency

    def idem_begin(
        self, client_id: str, tool: str, key: str, args_hash: str, ttl_s: float
    ) -> tuple[IdemOutcome, Any]:
        now = time.time()
        pk = and_(
            idempotency_keys.c.client_id == client_id,
            idempotency_keys.c.tool == tool,
            idempotency_keys.c.key == key,
        )
        values = {
            "client_id": client_id, "tool": tool, "key": key, "args_hash": args_hash,
            "status": "in_progress", "created_at": now, "expires_at": now + ttl_s,
        }
        try:
            with self.engine.begin() as conn:
                existing = conn.execute(select(idempotency_keys).where(pk)).first()
                if existing is not None and existing.expires_at < now:
                    conn.execute(idempotency_keys.delete().where(pk))
                    existing = None
                if existing is None:
                    conn.execute(insert(idempotency_keys).values(**values))
                    return "new", None
        except IntegrityError:  # another worker claimed the key between our read and insert
            with self.engine.connect() as conn:
                existing = conn.execute(select(idempotency_keys).where(pk)).first()
        if existing is None:
            return "in_progress", None
        if existing.args_hash != args_hash:
            return "conflict", None
        if existing.status == "completed":
            return "replay", json.loads(existing.response)
        return "in_progress", None

    def idem_complete(self, client_id: str, tool: str, key: str, response: Any) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                update(idempotency_keys)
                .where(
                    and_(
                        idempotency_keys.c.client_id == client_id,
                        idempotency_keys.c.tool == tool,
                        idempotency_keys.c.key == key,
                    )
                )
                .values(status="completed", response=canonical_json(response))
            )

    def idem_release(self, client_id: str, tool: str, key: str) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                idempotency_keys.delete().where(
                    and_(
                        idempotency_keys.c.client_id == client_id,
                        idempotency_keys.c.tool == tool,
                        idempotency_keys.c.key == key,
                        idempotency_keys.c.status == "in_progress",
                    )
                )
            )

    # -------------------------------------------------------------- approvals

    def approval_find(self, client_id: str, tool: str, key: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(approvals).where(
                    and_(
                        approvals.c.client_id == client_id,
                        approvals.c.tool == tool,
                        approvals.c.idempotency_key == key,
                    )
                )
            ).first()
        return dict(row._mapping) if row else None

    def approval_create(
        self, client_id: str, tool: str, key: str, args_hash: str, args_redacted: Any, ttl_s: float
    ) -> dict[str, Any]:
        now = time.time()
        row = {
            "id": uuid.uuid4().hex, "client_id": client_id, "tool": tool, "idempotency_key": key,
            "args_hash": args_hash, "args_redacted": canonical_json(args_redacted),
            "status": "pending", "created_at": now, "expires_at": now + ttl_s,
        }
        with self.engine.begin() as conn:
            conn.execute(insert(approvals).values(**row))
        return row

    def approval_get(self, approval_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(select(approvals).where(approvals.c.id == approval_id)).first()
        return dict(row._mapping) if row else None

    def approval_decide(
        self, approval_id: str, status: Literal["approved", "rejected"], by: str, note: str | None
    ) -> bool:
        """Move a pending, unexpired approval to ``status``. Returns False if not possible."""
        with self.engine.begin() as conn:
            result = conn.execute(
                update(approvals)
                .where(
                    and_(
                        approvals.c.id == approval_id,
                        approvals.c.status == "pending",
                        approvals.c.expires_at >= time.time(),
                    )
                )
                .values(status=status, decided_by=by, decided_at=time.time(), note=note)
            )
        return result.rowcount == 1

    def approval_list(self, status: str | None = "pending",
                      limit: int = 100) -> list[dict[str, Any]]:
        stmt = select(approvals).order_by(approvals.c.created_at.desc()).limit(limit)
        if status:
            stmt = stmt.where(approvals.c.status == status)
        with self.engine.connect() as conn:
            rows = [dict(r._mapping) for r in conn.execute(stmt)]
        for r in rows:
            r["args_redacted"] = json.loads(r["args_redacted"])
        return rows

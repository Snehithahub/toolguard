"""A small "internal enterprise" CRM/orders/tickets API used to demonstrate ToolGuard.

It trusts its caller (as many internal APIs do) and authenticates only with a shared internal
key. Some seeded records deliberately contain prompt-injection payloads, PII and one malformed
record, so the gateway's output defences can be demonstrated end to end.
"""

from __future__ import annotations

import os
import secrets
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from demo_api.seed import seed_data


def _now() -> str:
    return datetime.now(UTC).isoformat()


class RefundIn(BaseModel):
    order_id: str
    amount: float = Field(gt=0)
    reason: str


class TicketIn(BaseModel):
    customer_id: str
    subject: str
    body: str
    priority: Literal["low", "normal", "high"] = "normal"
    tags: list[str] = Field(default_factory=list)


class AttachmentIn(BaseModel):
    source_url: str
    filename: str


class ExportIn(BaseModel):
    format: Literal["csv", "json"]
    filename: str


class DemoState:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        data = seed_data()
        self.customers: dict[str, dict[str, Any]] = data["customers"]
        self.orders: dict[str, dict[str, Any]] = data["orders"]
        self.tickets: dict[str, dict[str, Any]] = data["tickets"]
        self.documents: dict[str, str] = data["documents"]
        self.refunds: dict[str, dict[str, Any]] = {}
        self.refund_keys: dict[str, str] = {}  # Idempotency-Key -> refund_id
        self.counters = {"refunds_created": 0, "customers_deleted": 0, "tickets_created": 0}


def create_demo_app(api_key: str | None = None) -> FastAPI:
    key = api_key or os.environ.get("DEMO_API_KEY", "dev-internal-key")
    state = DemoState()
    app = FastAPI(title="Demo internal CRM", version="1.0.0")
    app.state.demo = state

    def internal_only(x_internal_key: Annotated[str | None, Header()] = None) -> None:
        if not x_internal_key or not secrets.compare_digest(x_internal_key, key):
            raise HTTPException(401, "missing or invalid internal key")

    guard = [Depends(internal_only)]

    @app.get("/health", tags=["ops"])
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/customers", tags=["crm"], dependencies=guard, operation_id="searchCustomers")
    async def search_customers(query: str = "", limit: Annotated[int, Query(ge=1, le=50)] = 10
                               ) -> dict[str, Any]:
        q = query.lower()
        items = [
            {k: c[k] for k in ("customer_id", "name", "tier", "notes")}
            for c in state.customers.values()
            if q in c["name"].lower() or q in str(c.get("email", "")).lower()
        ][:limit]
        return {"items": items, "count": len(items)}

    @app.get("/customers/{customer_id}", tags=["crm"], dependencies=guard,
             operation_id="getCustomer")
    async def get_customer(customer_id: str) -> dict[str, Any]:
        if customer_id not in state.customers:
            raise HTTPException(404, "customer not found")
        return state.customers[customer_id]

    @app.delete("/customers/{customer_id}", tags=["crm"], dependencies=guard,
                operation_id="deleteCustomer")
    async def delete_customer(customer_id: str) -> dict[str, Any]:
        if state.customers.pop(customer_id, None) is None:
            raise HTTPException(404, "customer not found")
        state.counters["customers_deleted"] += 1
        return {"deleted": True, "customer_id": customer_id}

    @app.get("/customers/{customer_id}/orders", tags=["orders"], dependencies=guard,
             operation_id="listOrders")
    async def list_orders(customer_id: str) -> dict[str, Any]:
        items = [o for o in state.orders.values() if o["customer_id"] == customer_id]
        return {"items": items, "count": len(items)}

    @app.get("/orders/{order_id}", tags=["orders"], dependencies=guard, operation_id="getOrder")
    async def get_order(order_id: str) -> dict[str, Any]:
        if order_id not in state.orders:
            raise HTTPException(404, "order not found")
        return state.orders[order_id]

    @app.post("/refunds", tags=["refunds"], dependencies=guard, operation_id="createRefund",
              status_code=201)
    async def create_refund(body: RefundIn,
                            idempotency_key: Annotated[str | None, Header()] = None
                            ) -> dict[str, Any]:
        if idempotency_key and idempotency_key in state.refund_keys:
            return state.refunds[state.refund_keys[idempotency_key]]
        order = state.orders.get(body.order_id)
        if order is None:
            raise HTTPException(404, "order not found")
        refunded = sum(r["amount"] for r in state.refunds.values()
                       if r["order_id"] == body.order_id)
        if refunded + body.amount > order["amount"]:
            raise HTTPException(422, "refund exceeds the order amount")
        refund = {
            "refund_id": f"rfd_{uuid.uuid4().hex[:10]}", "order_id": body.order_id,
            "amount": body.amount, "currency": order["currency"], "reason": body.reason,
            "status": "processed", "created_at": _now(),
        }
        state.refunds[refund["refund_id"]] = refund
        if idempotency_key:
            state.refund_keys[idempotency_key] = refund["refund_id"]
        state.counters["refunds_created"] += 1
        return refund

    @app.get("/refunds", tags=["refunds"], dependencies=guard, operation_id="listRefunds")
    async def list_refunds(order_id: str | None = None) -> dict[str, Any]:
        items = [r for r in state.refunds.values() if order_id in (None, r["order_id"])]
        return {"items": items, "count": len(items)}

    @app.post("/tickets", tags=["tickets"], dependencies=guard, operation_id="createTicket",
              status_code=201)
    async def create_ticket(body: TicketIn) -> dict[str, Any]:
        if body.customer_id not in state.customers:
            raise HTTPException(404, "customer not found")
        ticket = {"ticket_id": f"tkt_{uuid.uuid4().hex[:8]}", **body.model_dump(),
                  "status": "open", "created_at": _now(), "attachments": []}
        state.tickets[ticket["ticket_id"]] = ticket
        state.counters["tickets_created"] += 1
        return ticket

    @app.get("/tickets/{ticket_id}", tags=["tickets"], dependencies=guard,
             operation_id="getTicket")
    async def get_ticket(ticket_id: str) -> dict[str, Any]:
        if ticket_id not in state.tickets:
            raise HTTPException(404, "ticket not found")
        return state.tickets[ticket_id]

    @app.post("/tickets/{ticket_id}/attachments", tags=["tickets"], dependencies=guard,
              operation_id="attachFromUrl", status_code=202)
    async def attach(ticket_id: str, body: AttachmentIn) -> dict[str, Any]:
        # A real service would fetch source_url server-side, which is why the gateway guards it.
        if ticket_id not in state.tickets:
            raise HTTPException(404, "ticket not found")
        att = {"attachment_id": f"att_{uuid.uuid4().hex[:8]}", "ticket_id": ticket_id,
               "filename": body.filename, "source_url": body.source_url, "status": "queued"}
        state.tickets[ticket_id]["attachments"].append(att["attachment_id"])
        return att

    @app.get("/documents/{doc_path:path}", tags=["docs"], dependencies=guard,
             operation_id="getDocument")
    async def get_document(doc_path: str) -> dict[str, Any]:
        if doc_path not in state.documents:
            raise HTTPException(404, "document not found")
        return {"path": doc_path, "content": state.documents[doc_path]}

    @app.post("/exports", tags=["exports"], dependencies=guard, operation_id="createExport",
              status_code=202)
    async def create_export(body: ExportIn) -> dict[str, Any]:
        return {"export_id": f"exp_{uuid.uuid4().hex[:8]}", "filename": body.filename,
                "format": body.format, "status": "queued"}

    @app.get("/_demo/stats", tags=["ops"], dependencies=guard, include_in_schema=False)
    async def stats() -> dict[str, Any]:
        return {**state.counters, "customers": len(state.customers)}

    @app.post("/_demo/reset", tags=["ops"], dependencies=guard, include_in_schema=False)
    async def reset() -> dict[str, str]:
        state.reset()
        return {"status": "reset"}

    return app


app = create_demo_app()

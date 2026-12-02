from __future__ import annotations

import httpx

from demo_api.app import create_demo_app

KEY = {"X-Internal-Key": "k"}


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=create_demo_app("k")),
                             base_url="http://crm")


async def test_demo_api_requires_internal_key_and_serves_seed_data() -> None:
    async with _client() as c:
        assert (await c.get("/health")).json() == {"status": "ok"}
        assert (await c.get("/customers/cus_1001")).status_code == 401
        assert (await c.get("/customers/cus_1001",
                            headers={"X-Internal-Key": "bad"})).status_code == 401
        assert (await c.get("/customers/cus_1001", headers=KEY)).json()["name"] == "Asha Rao"
        assert (await c.get("/customers", params={"query": "rao"},
                            headers=KEY)).json()["count"] == 1
        assert (await c.get("/orders/ord_9999", headers=KEY)).status_code == 404


async def test_refunds_respect_order_total_and_idempotency_key() -> None:
    async with _client() as c:
        body = {"order_id": "ord_5001", "amount": 100, "reason": "damaged"}
        headers = {**KEY, "Idempotency-Key": "a" * 16}
        first = await c.post("/refunds", json=body, headers=headers)
        again = await c.post("/refunds", json=body, headers=headers)
        assert first.status_code == 201 and again.json() == first.json()
        assert (await c.get("/_demo/stats", headers=KEY)).json()["refunds_created"] == 1
        too_much = await c.post("/refunds", json={**body, "amount": 10_000}, headers=KEY)
        assert too_much.status_code == 422
        await c.post("/_demo/reset", headers=KEY)
        assert (await c.get("/_demo/stats", headers=KEY)).json()["refunds_created"] == 0

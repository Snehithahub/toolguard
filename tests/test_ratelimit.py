from __future__ import annotations

import pytest

from toolguard.safety.ratelimit import RateLimiter


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_token_bucket_allows_capacity_then_refills() -> None:
    clock = Clock()
    rl = RateLimiter(clock=clock)
    assert all(rl.check("a", "t", 3, 60) == 0 for _ in range(3))
    wait = rl.check("a", "t", 3, 60)
    assert wait == pytest.approx(20.0)  # one token every 20 s
    clock.now += 20
    assert rl.check("a", "t", 3, 60) == 0
    assert rl.check("a", "t", 3, 60) > 0


def test_buckets_are_per_client_and_per_bucket() -> None:
    rl = RateLimiter(clock=Clock())
    assert rl.check("a", "t", 1, 60) == 0
    assert rl.check("a", "t", 1, 60) > 0
    assert rl.check("b", "t", 1, 60) == 0
    assert rl.check("a", "other", 1, 60) == 0


def test_key_table_is_bounded() -> None:
    rl = RateLimiter(clock=Clock(), max_keys=10)
    for i in range(25):
        rl.check(f"c{i}", "t", 1, 60)
    assert len(rl._buckets) <= 10

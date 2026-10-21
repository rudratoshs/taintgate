"""Tests for the rolling-window risk engine, auto-block and cooldown.

Time is injected via a mutable fake clock so every scenario is deterministic:
``clock.now`` is advanced explicitly rather than relying on wall time.
"""

from __future__ import annotations

import fakeredis
import pytest

from openfw.govern.risk import InMemoryRiskStore, RedisRiskStore, RiskEngine


class FakeClock:
    """A controllable monotonic clock: call it to read, set ``.now`` to advance."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# Run each backend-agnostic scenario against both stores.
BACKENDS = ["memory", "redis"]


def build(store_label, clock, **kw):
    if store_label == "memory":
        store = InMemoryRiskStore()
    else:
        store = RedisRiskStore(fakeredis.FakeStrictRedis())
    params = dict(threshold=3.0, window_seconds=60.0, cooldown_seconds=300.0)
    params.update(kw)
    return RiskEngine(clock=clock, store=store, **params)


@pytest.mark.parametrize("backend", BACKENDS)
def test_enough_violations_within_window_blocks(backend):
    clock = FakeClock()
    eng = build(backend, clock)

    eng.record("a")
    assert not eng.is_blocked("a")
    eng.record("a")
    assert not eng.is_blocked("a")
    eng.record("a")  # score == 3 == threshold
    assert eng.score("a") == pytest.approx(3.0)
    assert eng.is_blocked("a")
    assert eng.block_until("a") == pytest.approx(clock.now + 300.0)


@pytest.mark.parametrize("backend", BACKENDS)
def test_spread_out_violations_slide_out_of_window(backend):
    clock = FakeClock()
    eng = build(backend, clock)

    # Same number of events as the blocking case, but spaced so that by the
    # time the 3rd lands, the first two have aged past the 60s window.
    eng.record("a")
    clock.advance(40)
    eng.record("a")
    clock.advance(40)  # first event now 80s old -> outside window
    eng.record("a")

    # Only the most recent events remain in the window, below threshold.
    assert eng.score("a") < 3.0
    assert not eng.is_blocked("a")


@pytest.mark.parametrize("backend", BACKENDS)
def test_block_expires_after_cooldown(backend):
    clock = FakeClock()
    eng = build(backend, clock)

    eng.record("a")
    eng.record("a")
    eng.record("a")
    assert eng.is_blocked("a")

    clock.advance(299)
    assert eng.is_blocked("a")  # still inside cooldown

    clock.advance(2)  # total 301s > 300s cooldown
    assert not eng.is_blocked("a")
    assert eng.block_until("a") is None


@pytest.mark.parametrize("backend", BACKENDS)
def test_weight_is_respected(backend):
    clock = FakeClock()
    eng = build(backend, clock)

    eng.record("a", weight=3.0)  # single heavy event meets threshold of 3
    assert eng.score("a") == pytest.approx(3.0)
    assert eng.is_blocked("a")


@pytest.mark.parametrize("backend", BACKENDS)
def test_subjects_are_isolated(backend):
    clock = FakeClock()
    eng = build(backend, clock)

    eng.record("a")
    eng.record("a")
    eng.record("a")  # a gets blocked
    eng.record("b")  # b has a single event

    assert eng.is_blocked("a")
    assert not eng.is_blocked("b")
    assert eng.score("b") == pytest.approx(1.0)


@pytest.mark.parametrize("backend", BACKENDS)
def test_partial_weights_accumulate(backend):
    clock = FakeClock()
    eng = build(backend, clock)

    eng.record("a", weight=1.5)
    assert not eng.is_blocked("a")
    eng.record("a", weight=1.5)  # total 3.0 == threshold
    assert eng.score("a") == pytest.approx(3.0)
    assert eng.is_blocked("a")


def test_redis_matches_memory_on_core_scenario():
    """The two backends agree step-for-step on scores and block state."""
    clock = FakeClock()
    mem = RiskEngine(
        threshold=3.0,
        window_seconds=60.0,
        cooldown_seconds=300.0,
        clock=clock,
        store=InMemoryRiskStore(),
    )
    red = RiskEngine(
        threshold=3.0,
        window_seconds=60.0,
        cooldown_seconds=300.0,
        clock=clock,
        store=RedisRiskStore(fakeredis.FakeStrictRedis()),
    )

    steps = [("record", 0), ("record", 0), ("record", 0), ("advance", 301)]
    for op, arg in steps:
        if op == "record":
            mem.record("a")
            red.record("a")
        else:
            clock.advance(arg)
        assert mem.score("a") == pytest.approx(red.score("a"))
        assert mem.is_blocked("a") == red.is_blocked("a")

    assert mem.block_until("a") == red.block_until("a")


def test_defaults_to_in_memory_store_and_monotonic_clock():
    eng = RiskEngine(threshold=1.0, window_seconds=10.0, cooldown_seconds=1.0)
    assert isinstance(eng._store, InMemoryRiskStore)
    eng.record("x")
    assert eng.is_blocked("x")


def test_invalid_params_rejected():
    with pytest.raises(ValueError):
        RiskEngine(threshold=0, window_seconds=1, cooldown_seconds=1)
    with pytest.raises(ValueError):
        RiskEngine(threshold=1, window_seconds=0, cooldown_seconds=1)
    with pytest.raises(ValueError):
        RiskEngine(threshold=1, window_seconds=1, cooldown_seconds=-1)

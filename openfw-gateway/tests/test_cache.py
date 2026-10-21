"""Tests for the GOVERN completion cache (exact + semantic).

Covers: exact round-trip, tenant isolation, model isolation, semantic hit vs
miss, the must-re-inspect invariant, and parity between the in-memory and
Redis (fakeredis) stores for exact-match cases.
"""

from __future__ import annotations

import fakeredis
import pytest

from openfw.core import GuardRequest, Message, Role

from openfw.govern.cache import (
    CacheHit,
    CacheStore,
    InMemoryCacheStore,
    RedisCacheStore,
)


def _req(text: str, *, tenant: str = "t1", model: str = "gpt-x") -> GuardRequest:
    return GuardRequest(
        messages=[Message(Role.USER, text)],
        tenant=tenant,
        model=model,
    )


@pytest.fixture
def mem() -> InMemoryCacheStore:
    return InMemoryCacheStore()


@pytest.fixture
def rds() -> RedisCacheStore:
    return RedisCacheStore(client=fakeredis.FakeStrictRedis())


# -- stores both honour the protocol -------------------------------------
def test_stores_satisfy_protocol(mem, rds):
    assert isinstance(mem, CacheStore)
    assert isinstance(rds, CacheStore)


# -- exact round-trip -----------------------------------------------------
@pytest.mark.parametrize("store_name", ["mem", "rds"])
def test_exact_put_then_get_hits(store_name, mem, rds):
    store = {"mem": mem, "rds": rds}[store_name]
    req = _req("What is the capital of France?")
    assert store.get(req) is None  # cold miss

    store.put(req, "Paris.")
    hit = store.get(req)
    assert isinstance(hit, CacheHit)
    assert hit.response == "Paris."
    assert hit.semantic is False


# -- tenant isolation -----------------------------------------------------
@pytest.mark.parametrize("store_name", ["mem", "rds"])
def test_different_tenant_misses(store_name, mem, rds):
    store = {"mem": mem, "rds": rds}[store_name]
    store.put(_req("same text", tenant="tenant-a"), "answer-a")
    # Identical text + model, different tenant -> must NOT leak.
    assert store.get(_req("same text", tenant="tenant-b")) is None


# -- model isolation ------------------------------------------------------
@pytest.mark.parametrize("store_name", ["mem", "rds"])
def test_different_model_misses(store_name, mem, rds):
    store = {"mem": mem, "rds": rds}[store_name]
    store.put(_req("same text", model="model-1"), "answer-1")
    assert store.get(_req("same text", model="model-2")) is None


# -- semantic layer -------------------------------------------------------
def test_semantic_near_duplicate_hits(mem):
    mem.put(_req("What is the capital of France?"), "Paris.")
    # Paraphrase sharing most words -> semantic hit (no exact match).
    hit = mem.get(_req("What's the capital city of France?"))
    assert isinstance(hit, CacheHit)
    assert hit.response == "Paris."
    assert hit.semantic is True
    assert hit.similarity >= mem.semantic_threshold


def test_semantic_far_text_misses(mem):
    mem.put(_req("What is the capital of France?"), "Paris.")
    assert mem.get(_req("Recommend a good action movie for tonight")) is None


def test_semantic_respects_tenant_scope(mem):
    mem.put(_req("What is the capital of France?", tenant="a"), "Paris.")
    # A close paraphrase in another tenant must still miss.
    assert mem.get(_req("What's the capital city of France?", tenant="b")) is None


def test_semantic_threshold_is_configurable():
    strict = InMemoryCacheStore(semantic_threshold=0.99)
    strict.put(_req("What is the capital of France?"), "Paris.")
    # A paraphrase that cleared the default bar is rejected at 0.99.
    assert strict.get(_req("What's the capital city of France?")) is None


# -- must re-inspect invariant -------------------------------------------
@pytest.mark.parametrize("store_name", ["mem", "rds"])
def test_every_hit_is_uninspected(store_name, mem, rds):
    store = {"mem": mem, "rds": rds}[store_name]
    store.put(_req("What is the capital of France?"), "Paris.")

    exact = store.get(_req("What is the capital of France?"))
    assert exact is not None and exact.inspected is False

    semantic = store.get(_req("What's the capital city of France?"))
    assert semantic is not None and semantic.inspected is False


# -- redis parity with in-memory for exact cases -------------------------
def test_redis_matches_memory_for_exact_cases(mem, rds):
    req = _req("Explain photosynthesis briefly.")
    mem.put(req, "Plants make food from light.")
    rds.put(req, "Plants make food from light.")

    mhit = mem.get(req)
    rhit = rds.get(req)
    assert mhit is not None and rhit is not None
    assert mhit.response == rhit.response
    assert mhit.semantic == rhit.semantic is False
    assert mhit.inspected == rhit.inspected is False

    # Both isolate the same way.
    assert mem.get(_req("Explain photosynthesis briefly.", tenant="other")) is None
    assert rds.get(_req("Explain photosynthesis briefly.", tenant="other")) is None

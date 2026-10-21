"""Completion cache (exact + semantic) for the GOVERN stage.

Public API:

* :class:`CacheKey`            — tenant/model/identity-scoped key derivation
* :class:`CacheHit`            — a stored response + the must-re-inspect flag
* :class:`CacheStore`          — the store protocol (``get`` / ``put``)
* :class:`InMemoryCacheStore`  — default, dependency-free store
* :class:`RedisCacheStore`     — Redis-backed store (client injected)

Isolation and the must-re-inspect contract are enforced by every store; see
the blueprint §2 ("Exact + semantic caching") and §6.
"""

from openfw.govern.cache.base import CacheHit, CacheStore
from openfw.govern.cache.keys import CacheKey
from openfw.govern.cache.memory import (
    DEFAULT_SEMANTIC_THRESHOLD,
    InMemoryCacheStore,
)
from openfw.govern.cache.redis import RedisCacheStore

__all__ = [
    "CacheKey",
    "CacheHit",
    "CacheStore",
    "InMemoryCacheStore",
    "RedisCacheStore",
    "DEFAULT_SEMANTIC_THRESHOLD",
]

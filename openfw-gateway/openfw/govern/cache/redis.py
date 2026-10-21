"""Redis-backed completion cache with the same isolation + semantic rules.

``redis`` is imported lazily so the package has no hard dependency on it, and
the client is *injected* rather than constructed here — tests pass a
``fakeredis`` client, production passes a real one. Keys are namespaced by
scope so a tenant/model/identity can never read another's entries.
"""

from __future__ import annotations

import json
from typing import Any

from openfw.core import GuardRequest

from openfw.govern.cache.base import CacheHit, CacheStore
from openfw.govern.cache.embedding import Embedding, cosine_similarity, embed
from openfw.govern.cache.keys import CacheKey
from openfw.govern.cache.memory import DEFAULT_SEMANTIC_THRESHOLD

_NAMESPACE = "aifw:cache"


def _decode(value: Any) -> str | None:
    """Normalize a Redis value (``bytes`` or ``str``) to ``str``/``None``."""
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


class RedisCacheStore(CacheStore):
    """A :class:`~openfw.govern.cache.base.CacheStore` backed by Redis.

    Parameters
    ----------
    client:
        A redis-py compatible client (``redis.Redis`` or a ``fakeredis``
        client). Injected so tests need no live server.
    semantic_threshold:
        Minimum cosine similarity for a semantic hit.

    Layout (all scoped so entries never cross tenant/model/identity):

    * ``aifw:cache:{scope}:exact`` — hash of ``exact_hash -> response``
    * ``aifw:cache:{scope}:emb``   — hash of ``exact_hash -> json(embedding)``
    """

    def __init__(
        self,
        client: Any | None = None,
        *,
        semantic_threshold: float = DEFAULT_SEMANTIC_THRESHOLD,
    ) -> None:
        if client is None:
            # Lazy import: only required when no client is injected.
            import redis  # noqa: PLC0415

            client = redis.Redis()
        self.client = client
        self.semantic_threshold = semantic_threshold

    # -- key helpers -----------------------------------------------------
    def _exact_key(self, scope: str) -> str:
        return f"{_NAMESPACE}:{scope}:exact"

    def _emb_key(self, scope: str) -> str:
        return f"{_NAMESPACE}:{scope}:emb"

    # -- store API -------------------------------------------------------
    def get(self, request: GuardRequest) -> CacheHit | None:
        key = CacheKey.derive(request)

        # 1. Exact match within scope.
        stored = _decode(self.client.hget(self._exact_key(key.scope), key.exact))
        if stored is not None:
            return CacheHit(
                response=stored,
                key=key.exact,
                scope=key.scope,
                semantic=False,
                similarity=1.0,
                inspected=False,
            )

        # 2. Semantic nearest-neighbour over the same scope's embeddings.
        raw = self.client.hgetall(self._emb_key(key.scope))
        if not raw:
            return None
        query = embed(request.text())
        best_field: str | None = None
        best_score = 0.0
        for field, payload in raw.items():
            embedding = self._load_embedding(_decode(payload))
            score = cosine_similarity(query, embedding)
            if score > best_score:
                best_field, best_score = _decode(field), score

        if best_field is not None and best_score >= self.semantic_threshold:
            response = _decode(
                self.client.hget(self._exact_key(key.scope), best_field)
            )
            if response is not None:
                return CacheHit(
                    response=response,
                    key=best_field,
                    scope=key.scope,
                    semantic=True,
                    similarity=best_score,
                    inspected=False,
                )
        return None

    def put(self, request: GuardRequest, response: str) -> None:
        key = CacheKey.derive(request)
        embedding = embed(request.text())
        self.client.hset(self._exact_key(key.scope), key.exact, response)
        self.client.hset(
            self._emb_key(key.scope), key.exact, self._dump_embedding(embedding)
        )

    # -- embedding (de)serialization ------------------------------------
    @staticmethod
    def _dump_embedding(embedding: Embedding) -> str:
        # JSON object keys must be strings; bucket indices restored on load.
        return json.dumps({str(k): v for k, v in embedding.items()})

    @staticmethod
    def _load_embedding(payload: str | None) -> Embedding:
        if not payload:
            return {}
        return {int(k): float(v) for k, v in json.loads(payload).items()}

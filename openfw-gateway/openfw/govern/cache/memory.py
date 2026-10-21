"""In-memory completion cache: exact dict + cheap semantic nearest-neighbour."""

from __future__ import annotations

from dataclasses import dataclass, field

from openfw.core import GuardRequest

from openfw.govern.cache.base import CacheHit, CacheStore
from openfw.govern.cache.embedding import Embedding, cosine_similarity, embed
from openfw.govern.cache.keys import CacheKey

# Sensible default: a paraphrase sharing most of its words clears this bar,
# while an unrelated prompt does not.
DEFAULT_SEMANTIC_THRESHOLD = 0.6


@dataclass
class _Entry:
    """One stored completion plus its embedding for semantic matching."""

    exact: str
    response: str
    embedding: Embedding


@dataclass
class InMemoryCacheStore(CacheStore):
    """Default store: exact-match dict with a semantic nearest-neighbour layer.

    Entries are partitioned by scope (``tenant``/``model``/``identity``), so a
    lookup never even considers an entry from another scope — isolation is
    structural, not a post-filter. A miss on the exact key falls back to cosine
    similarity over the *same scope's* entries, using the cheap feature-hashed
    bag-of-words embedding; the nearest neighbour wins only if it clears
    :attr:`semantic_threshold`.

    Every returned :class:`CacheHit` has ``inspected is False``: the store
    never pre-approves a hit.
    """

    semantic_threshold: float = DEFAULT_SEMANTIC_THRESHOLD
    # scope -> {exact_hash -> _Entry}
    _by_scope: dict[str, dict[str, _Entry]] = field(default_factory=dict)

    def get(self, request: GuardRequest) -> CacheHit | None:
        key = CacheKey.derive(request)
        entries = self._by_scope.get(key.scope)
        if not entries:
            return None

        # 1. Exact match within scope.
        exact = entries.get(key.exact)
        if exact is not None:
            return CacheHit(
                response=exact.response,
                key=exact.exact,
                scope=key.scope,
                semantic=False,
                similarity=1.0,
                inspected=False,
            )

        # 2. Semantic nearest-neighbour within the same scope only.
        query = embed(request.text())
        best: _Entry | None = None
        best_score = 0.0
        for entry in entries.values():
            score = cosine_similarity(query, entry.embedding)
            if score > best_score:
                best, best_score = entry, score

        if best is not None and best_score >= self.semantic_threshold:
            return CacheHit(
                response=best.response,
                key=best.exact,
                scope=key.scope,
                semantic=True,
                similarity=best_score,
                inspected=False,
            )
        return None

    def put(self, request: GuardRequest, response: str) -> None:
        key = CacheKey.derive(request)
        bucket = self._by_scope.setdefault(key.scope, {})
        bucket[key.exact] = _Entry(
            exact=key.exact,
            response=response,
            embedding=embed(request.text()),
        )

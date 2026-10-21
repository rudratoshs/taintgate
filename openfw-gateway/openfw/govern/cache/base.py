"""Cache contract: the hit record and the store protocol.

This feature is **not** a :class:`~openfw.core.Guard`; it has its own small API.
The one invariant that matters for safety: a cache hit is *not* an approval.
The store returns stored content only — the surrounding pipeline must still run
outbound inspection on it (blueprint §2, §6). :class:`CacheHit.inspected`
defaults to ``False`` and no store ever sets it to ``True``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from openfw.core import GuardRequest


@dataclass
class CacheHit:
    """A cached completion returned from a store.

    ``response`` is the stored model output. ``inspected`` is always ``False``
    when produced by a store: it exists to make the must-re-inspect contract
    explicit in the type. Only the pipeline that actually runs outbound
    inspection may flip it to ``True``; the cache never pre-approves a hit.
    """

    response: str
    key: str
    scope: str
    semantic: bool = False          # True when matched via similarity, not exact
    similarity: float = 1.0         # cosine score of the match (1.0 for exact)
    inspected: bool = False         # NEVER set True by a store — see docstring


@runtime_checkable
class CacheStore(Protocol):
    """A completion cache scoped per tenant/model/identity.

    Implementations must honour two rules:

    1. **Isolation** — an entry put under one scope is never returned to a
       request with a different scope.
    2. **Must re-inspect** — :meth:`get` returns a :class:`CacheHit` with
       ``inspected is False``; it never marks a hit as pre-approved.
    """

    def get(self, request: GuardRequest) -> CacheHit | None:
        """Return a cached completion for ``request``, or ``None`` on a miss."""
        ...

    def put(self, request: GuardRequest, response: str) -> None:
        """Store ``response`` as the completion for ``request``."""
        ...

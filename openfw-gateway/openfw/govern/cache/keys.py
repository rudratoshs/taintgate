"""Cache key derivation with strict tenant / model / identity isolation.

A cache entry must never be reachable from a different tenant, model or
identity — otherwise the cache becomes a cross-tenant data leak and a
guardrail bypass (blueprint §2, §6). Every key therefore carries a *scope*
built from ``(tenant, model, identity)``; lookups only ever compare entries
that share the exact same scope.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from openfw.core import GuardRequest, Message

# Separator that cannot appear inside the hashed fields, to avoid ambiguity
# between e.g. tenant="a" model="bc" and tenant="ab" model="c".
_SEP = "\x00"


def _normalize_messages(messages: list[Message]) -> str:
    """Produce a stable textual form of a message list for exact hashing.

    Role is included so an identical string in different roles keys apart;
    surrounding whitespace is stripped so trivial padding does not defeat an
    otherwise-exact hit.
    """
    return "\n".join(f"{m.role.value}{_SEP}{m.content.strip()}" for m in messages)


def _digest(*parts: str) -> str:
    """SHA-256 hex digest over ``parts`` joined by the field separator."""
    h = hashlib.sha256()
    h.update(_SEP.join(parts).encode("utf-8"))
    return h.hexdigest()


@dataclass(frozen=True)
class CacheKey:
    """Fully-qualified, isolation-aware key for a cached completion.

    ``scope`` identifies the ``(tenant, model, identity)`` boundary; two
    requests may only share a cache entry when their scopes are identical.
    ``exact`` is the stable hash of the normalized prompt within that scope.
    """

    scope: str
    exact: str

    @classmethod
    def derive(cls, request: GuardRequest) -> "CacheKey":
        """Derive a :class:`CacheKey` from a :class:`GuardRequest`.

        Scope = hash(tenant, model, identity). Exact = hash(scope,
        normalized messages) so an exact key is *already* scoped and can never
        collide across tenants, models or identities.
        """
        scope = _digest(
            request.tenant or "",
            request.model or "",
            request.identity or "",
        )
        exact = _digest(scope, _normalize_messages(request.messages))
        return cls(scope=scope, exact=exact)

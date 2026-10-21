"""Rolling-window risk scoring with auto-block + cooldown.

This subpackage is self-contained and does not depend on the Guard pipeline:
it exposes its own small API (:class:`RiskEngine` plus pluggable stores) that
higher layers (RBAC/govern) can consult to decide whether a subject should be
throttled or denied.

Typical use::

    engine = RiskEngine(threshold=5.0, window_seconds=60.0, cooldown_seconds=300.0)
    engine.record("agent-7")           # on each suspicious event
    if engine.is_blocked("agent-7"):
        ...                            # deny

A "subject" is any opaque identity key: user id, agent id, IP, or tenant.
"""

from __future__ import annotations

from .engine import RiskEngine
from .store import InMemoryRiskStore, RedisRiskStore, RiskStore

__all__ = [
    "RiskEngine",
    "RiskStore",
    "InMemoryRiskStore",
    "RedisRiskStore",
]

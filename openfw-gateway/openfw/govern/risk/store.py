"""Storage backends for the risk engine.

A store is responsible only for *persisting* two things per subject:

* a set of weighted events, each stamped with the time it occurred; and
* a single "blocked until" deadline.

The sliding-window and cooldown *policy* lives in :class:`~.engine.RiskEngine`;
stores just need to prune events that have fallen outside the window and sum
the weights of the ones that remain. Both backends below implement exactly the
same observable behaviour so the engine is backend-agnostic.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class RiskStore(Protocol):
    """Persistence contract used by :class:`~.engine.RiskEngine`.

    All times are floats on the same monotonic scale the engine's ``clock``
    produces; the store never calls the clock itself.
    """

    def add_event(
        self, subject: str, timestamp: float, weight: float, window_seconds: float
    ) -> None:
        """Record a weighted event for ``subject`` at ``timestamp``.

        Implementations should also drop events older than the window
        (``timestamp - window_seconds``) to keep storage bounded.
        """
        ...

    def windowed_score(
        self, subject: str, now: float, window_seconds: float
    ) -> float:
        """Return the summed weight of events within ``(now - window, now]``.

        Events at or before ``now - window_seconds`` are outside the window and
        must not contribute; they should be pruned as a side effect.
        """
        ...

    def set_block(self, subject: str, until: float) -> None:
        """Mark ``subject`` blocked until the ``until`` deadline."""
        ...

    def get_block(self, subject: str) -> float | None:
        """Return the block deadline for ``subject``, or ``None`` if unset."""
        ...


def _keep(timestamp: float, now: float, window_seconds: float) -> bool:
    """True if an event at ``timestamp`` still falls inside the window at ``now``."""
    return timestamp > now - window_seconds


class InMemoryRiskStore:
    """Process-local store backed by plain dicts.

    Subjects are fully isolated: each maps to its own event list and block
    deadline. Suitable for single-process deployments and tests.
    """

    def __init__(self) -> None:
        # subject -> list of (timestamp, weight)
        self._events: dict[str, list[tuple[float, float]]] = {}
        # subject -> block-until deadline
        self._blocks: dict[str, float] = {}

    def add_event(
        self, subject: str, timestamp: float, weight: float, window_seconds: float
    ) -> None:
        events = self._events.setdefault(subject, [])
        events.append((timestamp, weight))
        # Prune anything that has already aged out of the window.
        self._events[subject] = [
            (t, w) for (t, w) in events if _keep(t, timestamp, window_seconds)
        ]

    def windowed_score(
        self, subject: str, now: float, window_seconds: float
    ) -> float:
        events = self._events.get(subject)
        if not events:
            return 0.0
        kept = [(t, w) for (t, w) in events if _keep(t, now, window_seconds)]
        self._events[subject] = kept
        return sum(w for (_t, w) in kept)

    def set_block(self, subject: str, until: float) -> None:
        self._blocks[subject] = until

    def get_block(self, subject: str) -> float | None:
        return self._blocks.get(subject)


class RedisRiskStore:
    """Redis-backed store using one sorted set of events per subject.

    Events live in a ZSET keyed ``{prefix}:ev:{subject}`` whose *score* is the
    event timestamp and whose *member* encodes ``{seq}:{weight}`` (``seq`` is a
    per-subject counter that keeps otherwise-identical events distinct). The
    block deadline is a plain string key ``{prefix}:blk:{subject}``.

    The injected ``redis`` client only needs the standard commands used below
    (``zadd``, ``zremrangebyscore``, ``zrangebyscore``, ``incr``, ``set``,
    ``get``); ``fakeredis`` satisfies this in tests.
    """

    def __init__(self, redis: object, prefix: str = "openfw:risk") -> None:
        self._redis = redis
        self._prefix = prefix

    def _ev_key(self, subject: str) -> str:
        return f"{self._prefix}:ev:{subject}"

    def _blk_key(self, subject: str) -> str:
        return f"{self._prefix}:blk:{subject}"

    def _seq_key(self, subject: str) -> str:
        return f"{self._prefix}:seq:{subject}"

    @staticmethod
    def _as_str(value: object) -> str:
        """Normalise a redis return value (bytes or str) to ``str``."""
        if isinstance(value, bytes):
            return value.decode()
        return str(value)

    def _prune(self, subject: str, now: float, window_seconds: float) -> None:
        # Remove everything at or before the window's lower bound.
        self._redis.zremrangebyscore(  # type: ignore[attr-defined]
            self._ev_key(subject), "-inf", now - window_seconds
        )

    def add_event(
        self, subject: str, timestamp: float, weight: float, window_seconds: float
    ) -> None:
        seq = self._redis.incr(self._seq_key(subject))  # type: ignore[attr-defined]
        member = f"{self._as_str(seq)}:{weight!r}"
        self._redis.zadd(self._ev_key(subject), {member: timestamp})  # type: ignore[attr-defined]
        self._prune(subject, timestamp, window_seconds)

    def windowed_score(
        self, subject: str, now: float, window_seconds: float
    ) -> float:
        self._prune(subject, now, window_seconds)
        # Strictly greater than (now - window): ZRANGEBYSCORE is inclusive, so
        # use the exclusive "(" bound to drop events exactly on the boundary.
        members = self._redis.zrangebyscore(  # type: ignore[attr-defined]
            self._ev_key(subject), f"({now - window_seconds}", "+inf"
        )
        total = 0.0
        for raw in members:
            _seq, _, weight = self._as_str(raw).partition(":")
            total += float(weight)
        return total

    def set_block(self, subject: str, until: float) -> None:
        self._redis.set(self._blk_key(subject), repr(until))  # type: ignore[attr-defined]

    def get_block(self, subject: str) -> float | None:
        raw = self._redis.get(self._blk_key(subject))  # type: ignore[attr-defined]
        if raw is None:
            return None
        return float(self._as_str(raw))

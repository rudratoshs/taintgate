"""The rolling-window risk engine: scoring, auto-block and cooldown."""

from __future__ import annotations

import time
from typing import Callable

from .store import InMemoryRiskStore, RiskStore


class RiskEngine:
    """Score subjects over a sliding time window and auto-block the hot ones.

    Each :meth:`record` call adds a weighted event for a subject at the current
    time. The engine only counts events that fall within the most recent
    ``window_seconds`` (a *sliding* window): as time passes, older events stop
    contributing. When a subject's windowed score reaches ``threshold``, the
    subject is blocked until ``now + cooldown_seconds``; the block is
    independent of further scoring and simply expires once the cooldown passes.

    Subjects are isolated from one another — a key is any opaque identity
    string (user id, agent id, IP, tenant).

    Args:
        threshold: Windowed score (inclusive) at which a subject is blocked.
        window_seconds: Width of the sliding window, in the clock's units.
        cooldown_seconds: How long a block lasts once triggered.
        clock: Zero-arg callable returning the current time. Injectable so
            tests can drive time deterministically. Defaults to
            :func:`time.monotonic`.
        store: Persistence backend. Defaults to a fresh
            :class:`~.store.InMemoryRiskStore`.
    """

    def __init__(
        self,
        threshold: float,
        window_seconds: float,
        cooldown_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        store: RiskStore | None = None,
    ) -> None:
        if threshold <= 0:
            raise ValueError("threshold must be positive")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must not be negative")
        self.threshold = float(threshold)
        self.window_seconds = float(window_seconds)
        self.cooldown_seconds = float(cooldown_seconds)
        self._clock = clock
        self._store: RiskStore = store if store is not None else InMemoryRiskStore()

    def record(self, subject: str, weight: float = 1.0) -> None:
        """Record a weighted risk event for ``subject`` at the current time.

        If, after adding this event, the subject's windowed score is at or
        above ``threshold``, the subject is (re)blocked for ``cooldown_seconds``
        starting now.
        """
        now = self._clock()
        self._store.add_event(subject, now, float(weight), self.window_seconds)
        if self._store.windowed_score(subject, now, self.window_seconds) >= self.threshold:
            self._store.set_block(subject, now + self.cooldown_seconds)

    def score(self, subject: str) -> float:
        """Return the subject's current windowed risk score."""
        return self._store.windowed_score(subject, self._clock(), self.window_seconds)

    def block_until(self, subject: str) -> float | None:
        """Return the block deadline for ``subject``, or ``None``.

        ``None`` is returned both when the subject was never blocked and when an
        earlier block has already expired at the current time.
        """
        until = self._store.get_block(subject)
        if until is None:
            return None
        if self._clock() >= until:
            return None
        return until

    def is_blocked(self, subject: str) -> bool:
        """Return True if ``subject`` is currently within an active block."""
        return self.block_until(subject) is not None

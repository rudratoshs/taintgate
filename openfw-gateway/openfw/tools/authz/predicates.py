"""Deterministic, typed argument predicates for tool-call authorization.

Each predicate answers one yes/no question about a single (canonicalized)
argument value. They are pure and side-effect free: no network, no LLM, no
clock — the same inputs always yield the same answer. A predicate that cannot
meaningfully evaluate a value (wrong type, non-numeric, missing) returns
``False`` so the surrounding policy *fails closed* rather than open.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Sequence


def canonicalize(value: Any) -> Any:
    """Normalize an argument value before comparison.

    Deterministic and conservative: strings are stripped of surrounding
    whitespace (leaving case and content intact, so allowlists stay exact);
    all other values are returned unchanged. Canonicalization never coerces
    types on its own — numeric coercion is done explicitly by the ordering
    predicates where it is meaningful.
    """

    if isinstance(value, str):
        return value.strip()
    return value


def _as_number(value: Any) -> float | None:
    """Best-effort deterministic coercion to ``float`` for ordering checks.

    Accepts ``int``/``float`` (but not ``bool``, which is rejected to avoid
    ``True == 1`` surprises) and numeric strings. Returns ``None`` when the
    value is not a number, signalling the caller to treat it as a violation.
    """

    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


class ArgPredicate(ABC):
    """Base class for a single deterministic constraint on one argument."""

    #: Short predicate kind used in human-readable rule descriptions.
    kind: str = "predicate"

    @abstractmethod
    def check(self, value: Any) -> bool:
        """Return ``True`` iff ``value`` satisfies this constraint."""

    @abstractmethod
    def describe(self) -> str:
        """Return a compact, deterministic description for audit/rule naming."""

    def __str__(self) -> str:  # pragma: no cover - thin delegation
        return self.describe()


@dataclass(frozen=True)
class Eq(ArgPredicate):
    """Value must equal ``expected`` (after canonicalization)."""

    expected: Any
    kind: str = "eq"

    def check(self, value: Any) -> bool:
        return canonicalize(value) == canonicalize(self.expected)

    def describe(self) -> str:
        return f"eq({self.expected!r})"


@dataclass(frozen=True)
class In(ArgPredicate):
    """Value must be a member of an allowlist (membership / allowlist check)."""

    allowed: Sequence[Any]
    kind: str = "in_"

    def check(self, value: Any) -> bool:
        canon = canonicalize(value)
        return any(canon == canonicalize(a) for a in self.allowed)

    def describe(self) -> str:
        return f"in_({list(self.allowed)!r})"


@dataclass(frozen=True)
class Lte(ArgPredicate):
    """Value must be <= ``limit`` (numeric; non-numbers fail closed)."""

    limit: float
    kind: str = "lte"

    def check(self, value: Any) -> bool:
        num = _as_number(value)
        return num is not None and num <= self.limit

    def describe(self) -> str:
        return f"lte({self.limit!r})"


@dataclass(frozen=True)
class Gte(ArgPredicate):
    """Value must be >= ``limit`` (numeric; non-numbers fail closed)."""

    limit: float
    kind: str = "gte"

    def check(self, value: Any) -> bool:
        num = _as_number(value)
        return num is not None and num >= self.limit

    def describe(self) -> str:
        return f"gte({self.limit!r})"


@dataclass(frozen=True)
class Regex(ArgPredicate):
    """Value must be a string fully matching ``pattern`` (``re.fullmatch``)."""

    pattern: str
    kind: str = "regex"

    def check(self, value: Any) -> bool:
        canon = canonicalize(value)
        if not isinstance(canon, str):
            return False
        return re.fullmatch(self.pattern, canon) is not None

    def describe(self) -> str:
        return f"regex({self.pattern!r})"


# Lowercase aliases mirroring the spec's predicate names (eq/in_/lte/gte/regex).
eq = Eq
in_ = In
lte = Lte
gte = Gte
regex = Regex

__all__ = [
    "ArgPredicate",
    "Eq",
    "In",
    "Lte",
    "Gte",
    "Regex",
    "eq",
    "in_",
    "lte",
    "gte",
    "regex",
    "canonicalize",
]

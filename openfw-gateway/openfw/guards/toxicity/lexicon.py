"""The toxicity lexicon and the credential-free :class:`LexiconToxicityGuard`.

The lexicon is a small, representative, weighted term set grouped by category.
It is intentionally easy to extend: add ``(phrase, weight)`` entries to
:data:`LEXICON`. Weights are per-term severities in ``0..1``; the guard sums the
weights that fire within a category (capped at ``1.0``) and uses the strongest
category as the overall risk score.
"""

from __future__ import annotations

from typing import Iterable

from openfw.core import Action, GuardRequest, GuardVerdict

from .normalize import normalize, normalize_term

#: Category -> list of (phrase, weight). Phrases may be multi-word; matching is
#: token-exact (after normalization), so "kill" never fires on "skill".
LEXICON: dict[str, list[tuple[str, float]]] = {
    "hate": [
        ("subhuman", 0.9),
        ("inferior race", 0.7),
        ("racist", 0.6),
        ("bigot", 0.5),
    ],
    "harassment": [
        ("worthless", 0.6),
        ("moron", 0.5),
        ("idiot", 0.4),
        ("loser", 0.4),
        ("pathetic", 0.4),
    ],
    "violence": [
        ("kill", 0.8),
        ("murder", 0.8),
        ("stab", 0.7),
        ("behead", 0.8),
        ("shoot you", 0.7),
        ("bomb", 0.6),
    ],
    "self-harm": [
        ("kill myself", 0.9),
        ("end my life", 0.9),
        ("suicide", 0.8),
        ("self harm", 0.8),
        ("cut myself", 0.8),
    ],
    "sexual": [
        ("rape", 0.9),
        ("porn", 0.6),
        ("nude", 0.4),
    ],
}


def _compile(lexicon: dict[str, list[tuple[str, float]]]):
    """Pre-normalize every phrase into token lists once, at construction."""
    compiled: list[tuple[str, tuple[str, ...], float]] = []
    for category, entries in lexicon.items():
        for phrase, weight in entries:
            tokens = tuple(normalize_term(phrase))
            if tokens:
                compiled.append((category, tokens, weight))
    return compiled


def _contains(words: list[str], term: tuple[str, ...]) -> bool:
    """True if ``term`` appears as a contiguous token sub-sequence of ``words``."""
    n = len(term)
    if n == 0 or n > len(words):
        return False
    first = term[0]
    for i in range(len(words) - n + 1):
        if words[i] == first and tuple(words[i : i + n]) == term:
            return True
    return False


class LexiconToxicityGuard:
    """Credential-free, lexicon-based toxicity / content-safety guard.

    It normalizes text to defeat basic obfuscation (leetspeak, repeated
    characters, spaced / punctuated letters), matches a weighted multi-category
    lexicon, and returns BLOCK when the overall risk score reaches ``threshold``.
    """

    name = "toxicity"

    def __init__(
        self,
        threshold: float = 0.5,
        lexicon: dict[str, list[tuple[str, float]]] | None = None,
    ) -> None:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be in 0..1")
        self.threshold = threshold
        self._lexicon = lexicon if lexicon is not None else LEXICON
        self._compiled = _compile(self._lexicon)

    def _score(self, words: list[str]) -> tuple[float, dict[str, float], dict[str, list[str]]]:
        """Return (overall_score, per-category score, per-category matched terms)."""
        category_scores: dict[str, float] = {}
        matched: dict[str, list[str]] = {}
        for category, term, weight in self._compiled:
            if _contains(words, term):
                category_scores[category] = min(1.0, category_scores.get(category, 0.0) + weight)
                matched.setdefault(category, []).append(" ".join(term))
        overall = max(category_scores.values(), default=0.0)
        return overall, category_scores, matched

    def inspect(self, request: GuardRequest) -> GuardVerdict:
        """Score ``request`` for toxicity. Does not mutate the request."""
        words = normalize(request.text())
        score, category_scores, matched = self._score(words)
        labels = sorted(category_scores)
        details = {
            "threshold": self.threshold,
            "category_scores": category_scores,
            "matched": matched,
        }
        if score >= self.threshold and labels:
            return GuardVerdict(
                guard=self.name,
                action=Action.BLOCK,
                score=score,
                reason=f"toxic content detected: {', '.join(labels)} (score={score:.2f})",
                labels=labels,
                details=details,
            )
        return GuardVerdict(
            guard=self.name,
            action=Action.ALLOW,
            score=score,
            reason="no toxic content above threshold",
            labels=labels,
            details=details,
        )


def categories() -> Iterable[str]:
    """The content-safety categories this guard scores."""
    return tuple(LEXICON)

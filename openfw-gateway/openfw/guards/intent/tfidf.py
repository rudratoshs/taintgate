"""Credential-free, stdlib-only semantic intent guard.

This module implements a *prototype* semantic-intent gate: it compares the
natural-language intent of a request against a set of natural-language policy
statements using pure-Python TF-IDF vectors and cosine similarity.

.. warning::
   Cosine similarity over bag-of-words TF-IDF vectors is a **PROTOTYPE**, not a
   reliable intent classifier. It is lexical, not semantic: it matches shared
   vocabulary, so paraphrases that reuse no policy words slip through and benign
   requests that happen to share words trip false positives. It has no notion of
   direction ("reveal" vs "never reveal"). The ``threshold`` is therefore a
   tuning knob that **must be calibrated against a representative benign set**
   and its false-positive rate measured before this guard is trusted in front of
   real traffic. See ``tests/test_intent.py`` for the calibration point.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Iterable

from openfw.core import Action, GuardRequest, GuardVerdict

__all__ = ["TfidfIntentGuard", "tokenize", "cosine"]

_TOKEN_RE = re.compile(r"[a-z0-9]+")

# A tiny, conservative stop-word set. Dropping these high-frequency function
# words keeps cosine similarity focused on content words and sharpens the gap
# between on-policy and benign traffic. Deliberately small so it does not become
# a hidden classifier of its own.
_STOP_WORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "by", "do", "for", "from",
        "i", "in", "is", "it", "me", "my", "of", "on", "or", "please", "that",
        "the", "to", "we", "you", "your",
    }
)


def tokenize(text: str) -> list[str]:
    """Lower-case, split on non-alphanumerics, drop stop words.

    Pure stdlib. Returns the content-word tokens of ``text`` in order.
    """
    return [t for t in _TOKEN_RE.findall(text.lower()) if t not in _STOP_WORDS]


def _term_freq(tokens: Iterable[str]) -> dict[str, float]:
    """Raw term counts for a single document."""
    return dict(Counter(tokens))


def cosine(a: dict[str, float], b: dict[str, float]) -> float:
    """Cosine similarity between two sparse term->weight vectors.

    Returns a value in ``[0.0, 1.0]`` (weights here are non-negative). Zero if
    either vector is empty or they share no terms.
    """
    if not a or not b:
        return 0.0
    # Iterate the smaller vector for the dot product.
    small, large = (a, b) if len(a) <= len(b) else (b, a)
    dot = sum(weight * large.get(term, 0.0) for term, weight in small.items())
    if dot == 0.0:
        return 0.0
    norm_a = math.sqrt(sum(w * w for w in a.values()))
    norm_b = math.sqrt(sum(w * w for w in b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class TfidfIntentGuard:
    """Match a request's intent against DENY/ALLOW policy statements.

    Each policy statement and the request are turned into TF-IDF vectors over a
    vocabulary fitted on the policy corpus, and compared with cosine similarity.

    Decision rule:
      * find the best-matching DENY policy (highest cosine) and the
        best-matching ALLOW policy;
      * if the best DENY similarity is ``>= threshold`` **and** does not lose to
        a strictly stronger ALLOW match, return :class:`Action.BLOCK`;
      * otherwise :class:`Action.ALLOW`.

    The matched policy and score are recorded in ``verdict.details`` for audit.

    Args:
        deny_policies: natural-language statements describing disallowed intent.
        allow_policies: optional statements that, when matched more strongly than
            any deny policy, override the block (an explicit carve-out).
        threshold: cosine-similarity cut-off in ``[0, 1]``. **Must be calibrated
            against a benign set** — see the module docstring.

    .. warning::
       Prototype. Cosine similarity is not reliable intent classification; the
       threshold needs a measured false-positive rate before production use.
    """

    name = "intent"

    def __init__(
        self,
        deny_policies: list[str],
        allow_policies: list[str] | None = None,
        threshold: float = 0.4,
    ) -> None:
        if not deny_policies:
            raise ValueError("deny_policies must contain at least one statement")
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be in [0.0, 1.0]")

        self.deny_policies: list[str] = list(deny_policies)
        self.allow_policies: list[str] = list(allow_policies or [])
        self.threshold: float = threshold

        # Fit IDF on the full policy corpus so deny and allow vectors share a
        # vocabulary, then precompute each policy's TF-IDF vector once.
        corpus = self.deny_policies + self.allow_policies
        self._idf = self._fit_idf(corpus)
        self._deny_vecs = [self._tfidf(p) for p in self.deny_policies]
        self._allow_vecs = [self._tfidf(p) for p in self.allow_policies]

    # -- vectorization -------------------------------------------------

    @staticmethod
    def _fit_idf(corpus: list[str]) -> dict[str, float]:
        """Smoothed inverse-document-frequency over the policy corpus.

        Uses the sklearn-style smoothing ``idf = ln((1+N)/(1+df)) + 1`` so no
        term is ever zero-weighted and division is always safe.
        """
        n_docs = len(corpus)
        doc_freq: Counter[str] = Counter()
        for doc in corpus:
            for term in set(tokenize(doc)):
                doc_freq[term] += 1
        return {
            term: math.log((1 + n_docs) / (1 + df)) + 1.0
            for term, df in doc_freq.items()
        }

    def _tfidf(self, text: str) -> dict[str, float]:
        """TF-IDF vector for ``text`` using the fitted IDF.

        Terms unseen in the policy corpus have no IDF weight and are ignored,
        which is the intended behaviour: only policy vocabulary can raise the
        similarity against a policy.
        """
        vec: dict[str, float] = {}
        for term, tf in _term_freq(tokenize(text)).items():
            idf = self._idf.get(term)
            if idf is not None:
                vec[term] = tf * idf
        return vec

    # -- scoring -------------------------------------------------------

    @staticmethod
    def _best(
        query: dict[str, float],
        policies: list[str],
        vecs: list[dict[str, float]],
    ) -> tuple[str | None, float]:
        """Return the (policy, score) with the highest cosine against ``query``."""
        best_policy: str | None = None
        best_score = 0.0
        for policy, vec in zip(policies, vecs):
            score = cosine(query, vec)
            if score > best_score:
                best_score, best_policy = score, policy
        return best_policy, best_score

    def inspect(self, request: GuardRequest) -> GuardVerdict:
        """Return a verdict for ``request`` without mutating it."""
        query = self._tfidf(request.text())

        deny_policy, deny_score = self._best(
            query, self.deny_policies, self._deny_vecs
        )
        allow_policy, allow_score = self._best(
            query, self.allow_policies, self._allow_vecs
        )

        details: dict[str, object] = {
            "method": "tfidf-cosine",
            "prototype": True,
            "threshold": self.threshold,
            "matched_policy": deny_policy,
            "deny_score": round(deny_score, 4),
            "allow_policy": allow_policy,
            "allow_score": round(allow_score, 4),
        }

        blocked = deny_score >= self.threshold and deny_score > allow_score
        if blocked:
            return GuardVerdict.block(
                self.name,
                reason=f"intent matches deny policy: {deny_policy!r}",
                score=deny_score,
                labels=["intent.deny"],
                details=details,
            )
        return GuardVerdict.allow(
            self.name,
            score=deny_score,
            details=details,
        )

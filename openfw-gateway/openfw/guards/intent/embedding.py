"""Optional embedding-backed intent guard (real semantic similarity).

This adapter swaps the prototype TF-IDF vectors for sentence-embedding vectors
from ``sentence-transformers`` (default model ``BAAI/bge-small-en-v1.5``). It is
*not* installed by default and the dependency is imported lazily so importing
this module never pulls in torch.

Even with real embeddings this remains a similarity gate, not a trained policy
classifier: the threshold still needs calibrating against a benign set and the
false-positive rate still needs measuring.
"""

from __future__ import annotations

import math
from typing import Any

from openfw.core import GuardRequest, GuardVerdict

__all__ = ["EmbeddingIntentGuard"]


class EmbeddingIntentGuard:
    """Intent guard backed by a sentence-embedding model.

    Mirrors :class:`~openfw.guards.intent.tfidf.TfidfIntentGuard`'s public
    surface and decision rule, but computes cosine similarity over dense
    embeddings instead of TF-IDF vectors.

    The model is loaded lazily on first :meth:`inspect` so construction stays
    cheap and the heavy dependency is only required when the guard is actually
    used. If ``sentence-transformers`` is missing, construction/first-use raises
    a clear :class:`RuntimeError` rather than a bare ``ImportError``.

    Args:
        deny_policies: natural-language statements describing disallowed intent.
        allow_policies: optional carve-out statements.
        threshold: cosine cut-off in ``[0, 1]``; must be calibrated.
        model_name: any ``sentence-transformers`` model id.
    """

    name = "intent"

    def __init__(
        self,
        deny_policies: list[str],
        allow_policies: list[str] | None = None,
        threshold: float = 0.4,
        model_name: str = "BAAI/bge-small-en-v1.5",
    ) -> None:
        if not deny_policies:
            raise ValueError("deny_policies must contain at least one statement")
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be in [0.0, 1.0]")

        self.deny_policies: list[str] = list(deny_policies)
        self.allow_policies: list[str] = list(allow_policies or [])
        self.threshold: float = threshold
        self.model_name: str = model_name

        self._model: Any | None = None
        self._deny_vecs: list[list[float]] | None = None
        self._allow_vecs: list[list[float]] | None = None

    def _ensure_model(self) -> None:
        """Lazily load the embedding model and precompute policy vectors.

        Raises:
            RuntimeError: if ``sentence-transformers`` is not installed.
        """
        if self._model is not None:
            return
        try:
            from sentence_transformers import SentenceTransformer
        except ImportError as exc:  # pragma: no cover - exercised only w/o dep
            raise RuntimeError(
                "EmbeddingIntentGuard requires the optional 'sentence-transformers' "
                "package. Install it, or use TfidfIntentGuard for the "
                "credential-free, dependency-free path."
            ) from exc

        self._model = SentenceTransformer(self.model_name)
        self._deny_vecs = self._encode(self.deny_policies)
        self._allow_vecs = self._encode(self.allow_policies)

    def _encode(self, texts: list[str]) -> list[list[float]]:
        """Encode ``texts`` into plain Python float vectors."""
        if not texts:
            return []
        assert self._model is not None
        embeddings = self._model.encode(texts, normalize_embeddings=False)
        return [[float(x) for x in row] for row in embeddings]

    @staticmethod
    def _cosine(a: list[float], b: list[float]) -> float:
        """Cosine similarity between two dense vectors, clamped to ``[0, 1]``."""
        dot = sum(x * y for x, y in zip(a, b))
        na = math.sqrt(sum(x * x for x in a))
        nb = math.sqrt(sum(y * y for y in b))
        if na == 0.0 or nb == 0.0:
            return 0.0
        return max(0.0, dot / (na * nb))

    def _best(
        self, query: list[float], policies: list[str], vecs: list[list[float]]
    ) -> tuple[str | None, float]:
        best_policy: str | None = None
        best_score = 0.0
        for policy, vec in zip(policies, vecs):
            score = self._cosine(query, vec)
            if score > best_score:
                best_score, best_policy = score, policy
        return best_policy, best_score

    def inspect(self, request: GuardRequest) -> GuardVerdict:
        """Return a verdict for ``request`` without mutating it."""
        self._ensure_model()
        assert self._deny_vecs is not None and self._allow_vecs is not None

        query = self._encode([request.text()])[0]
        deny_policy, deny_score = self._best(
            query, self.deny_policies, self._deny_vecs
        )
        allow_policy, allow_score = self._best(
            query, self.allow_policies, self._allow_vecs
        )

        details: dict[str, object] = {
            "method": f"embedding:{self.model_name}",
            "prototype": True,
            "threshold": self.threshold,
            "matched_policy": deny_policy,
            "deny_score": round(deny_score, 4),
            "allow_policy": allow_policy,
            "allow_score": round(allow_score, 4),
        }

        if deny_score >= self.threshold and deny_score > allow_score:
            return GuardVerdict.block(
                self.name,
                reason=f"intent matches deny policy: {deny_policy!r}",
                score=deny_score,
                labels=["intent.deny"],
                details=details,
            )
        return GuardVerdict.allow(self.name, score=deny_score, details=details)

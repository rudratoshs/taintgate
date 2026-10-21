"""Optional real-model adapter backed by Detoxify (Apache-2.0 / unitary.ai).

This is a thin, lazy wrapper: the heavy ``detoxify`` + ``torch`` stack is only
imported on first :meth:`inspect`. If it is not installed the guard degrades
gracefully with a clear, actionable error instead of failing at import time, so
the credential-free lexicon path stays usable without these dependencies.
"""

from __future__ import annotations

from typing import Any

from openfw.core import Action, GuardRequest, GuardVerdict

#: Detoxify "original" model heads -> our content-safety categories.
_LABEL_MAP: dict[str, str] = {
    "toxicity": "harassment",
    "severe_toxicity": "harassment",
    "obscene": "harassment",
    "threat": "violence",
    "insult": "harassment",
    "identity_attack": "hate",
    "sexual_explicit": "sexual",
}


class DetoxifyToxicityGuard:
    """Toxicity guard backed by the Detoxify multilingual/original models.

    Not installed by default. Construct cheaply; the model loads lazily on the
    first :meth:`inspect` call (per the guard contract).
    """

    name = "toxicity"

    def __init__(self, threshold: float = 0.5, variant: str = "original") -> None:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be in 0..1")
        self.threshold = threshold
        self.variant = variant
        self._model: Any | None = None

    def _ensure_model(self) -> Any:
        if self._model is None:
            try:
                from detoxify import Detoxify  # type: ignore import-not-found
            except ImportError as exc:  # degrade gracefully
                raise ImportError(
                    "DetoxifyToxicityGuard requires the optional 'detoxify' package "
                    "(and torch). Install it with `pip install detoxify`, or use the "
                    "credential-free LexiconToxicityGuard instead."
                ) from exc
            self._model = Detoxify(self.variant)
        return self._model

    def inspect(self, request: GuardRequest) -> GuardVerdict:
        """Score ``request`` with Detoxify. Does not mutate the request."""
        model = self._ensure_model()
        raw: dict[str, float] = {k: float(v) for k, v in model.predict(request.text()).items()}

        category_scores: dict[str, float] = {}
        for head, value in raw.items():
            category = _LABEL_MAP.get(head)
            if category is not None and value >= self.threshold:
                category_scores[category] = max(category_scores.get(category, 0.0), value)

        score = max(raw.values(), default=0.0)
        labels = sorted(category_scores)
        details = {"threshold": self.threshold, "scores": raw}

        if labels:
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

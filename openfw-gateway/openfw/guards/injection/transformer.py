"""Optional ML adapter for prompt-injection detection.

:class:`TransformerInjectionGuard` wraps the ungated, Apache-2.0 model
``protectai/deberta-v3-base-prompt-injection-v2`` via Hugging Face
``transformers``. The dependency is imported lazily on first ``inspect`` so the
package stays importable (and the heuristic guard usable) when ``transformers``
is not installed.
"""

from __future__ import annotations

from typing import Any

from openfw.core import Action, GuardRequest, GuardVerdict

#: Ungated, Apache-2.0 classifier — no Hugging Face access gate, no API key.
DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"

#: Label the model emits for an injection-positive prediction.
_INJECTION_LABEL = "INJECTION"


class TransformerInjectionGuard:
    """Prompt-injection detection backed by a HF ``transformers`` classifier.

    The model and pipeline are constructed lazily on the first :meth:`inspect`
    call, so importing this module and constructing the guard are both cheap and
    dependency-free. If ``transformers`` (or the model) cannot be loaded, the
    first ``inspect`` raises :class:`RuntimeError`; the surrounding pipeline is
    expected to fail closed (treat as BLOCK).

    :param threshold: injection probability in ``[0, 1]`` at or above which the
        request is blocked.
    :param model: Hugging Face model id to load (defaults to the ungated
        ProtectAI DeBERTa v2 classifier).
    """

    name = "injection"

    def __init__(
        self, threshold: float = 0.5, model: str = DEFAULT_MODEL
    ) -> None:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError(f"threshold must be in [0, 1], got {threshold!r}")
        self.threshold = threshold
        self.model = model
        self._pipe: Any | None = None

    def _ensure_pipeline(self) -> Any:
        """Lazily build and cache the text-classification pipeline."""
        if self._pipe is not None:
            return self._pipe
        try:  # pragma: no cover - exercised only when transformers is installed
            from transformers import (  # type: ignore[import-not-found]
                AutoModelForSequenceClassification,
                AutoTokenizer,
                pipeline,
            )
        except ImportError as exc:  # pragma: no cover - dependency-free path
            raise RuntimeError(
                "TransformerInjectionGuard requires the 'transformers' package; "
                "install it or use HeuristicInjectionGuard instead."
            ) from exc

        tokenizer = AutoTokenizer.from_pretrained(self.model)
        model = AutoModelForSequenceClassification.from_pretrained(self.model)
        self._pipe = pipeline(
            "text-classification",
            model=model,
            tokenizer=tokenizer,
            truncation=True,
            max_length=512,
        )
        return self._pipe

    def _injection_probability(self, text: str) -> float:
        """Return the model's injection probability for ``text`` in ``[0, 1]``."""
        pipe = self._ensure_pipeline()
        result = pipe(text)
        # transformers pipelines return a list of {label, score} dicts.
        if isinstance(result, list):
            result = result[0]
        label = str(result.get("label", "")).upper()
        score = float(result.get("score", 0.0))
        if label == _INJECTION_LABEL or label in {"LABEL_1", "INJECTION"}:
            return score
        # Score is the confidence of the predicted (benign) label.
        return 1.0 - score

    def inspect(self, request: GuardRequest) -> GuardVerdict:
        """Return a verdict for ``request`` without mutating it."""
        score = self._injection_probability(request.text())
        details = {
            "model": self.model,
            "threshold": self.threshold,
            "direction": request.direction.value,
        }
        if score >= self.threshold:
            return GuardVerdict(
                guard=self.name,
                action=Action.BLOCK,
                score=score,
                reason=f"model flagged prompt injection (p={score:.3f})",
                labels=["model_injection"],
                details=details,
            )
        return GuardVerdict(
            guard=self.name,
            action=Action.ALLOW,
            score=score,
            reason=f"model injection probability below threshold (p={score:.3f})",
            labels=[],
            details=details,
        )

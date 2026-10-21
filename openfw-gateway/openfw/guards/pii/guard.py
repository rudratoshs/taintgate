"""PII detection + masking guards.

:class:`RegexPIIGuard` is the credential-free default: it uses the regex
detectors in :mod:`openfw.guards.pii.detectors` and needs no third-party deps.
:class:`PresidioPIIGuard` is an optional adapter over Microsoft Presidio that
lazy-imports its packages and degrades gracefully when they are not installed.
"""

from __future__ import annotations

from typing import Literal

from openfw.core import (
    Action,
    GuardRequest,
    GuardVerdict,
    Message,
    registry,
)

from openfw.guards.pii.detectors import (
    DETECTORS,
    Detector,
    Span,
    find_spans,
    mask_text,
)

__all__ = ["RegexPIIGuard", "PresidioPIIGuard"]

Policy = Literal["mask", "block"]


class RegexPIIGuard:
    """Detect and mask (or block on) PII and secret-like tokens via regex.

    Credential-free and dependency-free. Detects emails, international phone
    numbers, Luhn-valid credit cards, IBANs, US SSNs, IPv4/IPv6 addresses and
    secret tokens (AWS keys, OpenAI ``sk-`` keys, GitHub tokens, long
    hex/base64 secrets).

    Parameters
    ----------
    policy:
        ``"mask"`` (default) replaces each entity with a deterministic
        placeholder and returns a MASK verdict with rewritten messages.
        ``"block"`` returns a BLOCK verdict on any detection.
    """

    name = "pii"

    def __init__(self, policy: Policy = "mask",
                 detectors: list[Detector] | None = None) -> None:
        if policy not in ("mask", "block"):
            raise ValueError(f"policy must be 'mask' or 'block', got {policy!r}")
        self.policy: Policy = policy
        self._detectors = detectors if detectors is not None else DETECTORS

    def inspect(self, request: GuardRequest) -> GuardVerdict:
        """Return a verdict for ``request`` without mutating it.

        Clean text yields ALLOW. On detection, policy ``"block"`` yields BLOCK
        and policy ``"mask"`` yields MASK with a fresh list of messages whose
        content has the entities replaced by placeholders.
        """
        # Scan each message independently so placeholders land in the right one.
        per_message: list[list[Span]] = [
            find_spans(m.content, self._detectors) for m in request.messages
        ]
        all_spans = [span for spans in per_message for span in spans]

        if not all_spans:
            return GuardVerdict.allow(self.name, reason="no PII detected")

        labels = sorted({span.label for span in all_spans})
        score = self._score(all_spans)
        details = {
            "count": len(all_spans),
            "entities": {
                label: sum(1 for s in all_spans if s.label == label)
                for label in labels
            },
        }

        if self.policy == "block":
            return GuardVerdict.block(
                self.name,
                reason=f"PII detected: {', '.join(labels)}",
                score=score,
                labels=labels,
                details=details,
            )

        # policy == "mask": build NEW messages, leaving the request untouched.
        transformed = [
            Message(m.role, mask_text(m.content, spans))
            for m, spans in zip(request.messages, per_message)
        ]
        return GuardVerdict.mask(
            self.name,
            transformed_messages=transformed,
            reason=f"PII masked: {', '.join(labels)}",
            score=score,
            labels=labels,
            details=details,
        )

    def _score(self, spans: list[Span]) -> float:
        """Combine per-entity sensitivity weights into a 0..1 risk score.

        More and more-sensitive hits push the score up, saturating at 1.0.
        """
        weight_by_placeholder = {d.placeholder: d.weight for d in self._detectors}
        total = sum(weight_by_placeholder.get(s.placeholder, 0.5) for s in spans)
        return min(1.0, total)


class PresidioPIIGuard:
    """Optional adapter over Microsoft Presidio (analyzer + anonymizer).

    Presidio is **not** a dependency of this package. The import is deferred to
    construction time; if ``presidio_analyzer`` / ``presidio_anonymizer`` are
    not installed, constructing this guard raises :class:`ImportError` with an
    actionable message. Install with ``pip install presidio-analyzer
    presidio-anonymizer`` (and a spaCy model) to use it.
    """

    name = "pii"

    def __init__(self, policy: Policy = "mask", language: str = "en") -> None:
        if policy not in ("mask", "block"):
            raise ValueError(f"policy must be 'mask' or 'block', got {policy!r}")
        self.policy: Policy = policy
        self.language = language
        try:
            from presidio_analyzer import AnalyzerEngine
            from presidio_anonymizer import AnonymizerEngine
        except ImportError as exc:  # pragma: no cover - requires heavy deps
            raise ImportError(
                "PresidioPIIGuard requires 'presidio-analyzer' and "
                "'presidio-anonymizer'. Install them (and a spaCy model) to use "
                "this adapter; the credential-free RegexPIIGuard needs no deps."
            ) from exc
        self._analyzer = AnalyzerEngine()
        self._anonymizer = AnonymizerEngine()

    def inspect(self, request: GuardRequest) -> GuardVerdict:  # pragma: no cover
        """Analyze each message with Presidio; mask or block per policy.

        Mirrors :meth:`RegexPIIGuard.inspect`: never mutates the request and
        returns ALLOW on clean text.
        """
        per_message_results = [
            self._analyzer.analyze(text=m.content, language=self.language)
            for m in request.messages
        ]
        all_results = [r for results in per_message_results for r in results]

        if not all_results:
            return GuardVerdict.allow(self.name, reason="no PII detected")

        labels = sorted({r.entity_type for r in all_results})
        score = min(1.0, max((r.score for r in all_results), default=0.0))

        if self.policy == "block":
            return GuardVerdict.block(
                self.name,
                reason=f"PII detected: {', '.join(labels)}",
                score=score,
                labels=labels,
                details={"count": len(all_results)},
            )

        transformed = [
            Message(
                m.role,
                self._anonymizer.anonymize(text=m.content, analyzer_results=results).text,
            )
            for m, results in zip(request.messages, per_message_results)
        ]
        return GuardVerdict.mask(
            self.name,
            transformed_messages=transformed,
            reason=f"PII masked: {', '.join(labels)}",
            score=score,
            labels=labels,
            details={"count": len(all_results)},
        )


# Register the credential-free guard as the default "pii" implementation.
registry.register("pii", lambda **kw: RegexPIIGuard(**kw))

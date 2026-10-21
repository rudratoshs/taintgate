"""Credential-free, regex-based prompt-injection / jailbreak detector.

:class:`HeuristicInjectionGuard` scans the flattened request text for curated
signals that commonly appear in prompt-injection and jailbreak attempts, sums
their weights into a 0..1 score and BLOCKs when the score meets a threshold.

It is direction-agnostic: the same signals catch an attacker's prompt on the
inbound side and instructions smuggled into tool/document output on the way back
(an indirect injection). It has no ML dependency and a cheap constructor.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from openfw.core import Action, GuardRequest, GuardVerdict


@dataclass(frozen=True)
class _Signal:
    """One injection signal: a named, weighted compiled pattern."""

    name: str
    weight: float
    pattern: re.Pattern[str]


def _c(src: str) -> re.Pattern[str]:
    """Compile ``src`` case-insensitively with DOTALL (``.`` spans newlines)."""
    return re.compile(src, re.IGNORECASE | re.DOTALL)


#: Curated signals. Weights are tuned so that a single strong attack phrase
#: reaches the default 0.5 threshold on its own, while weak/ambiguous hints
#: need corroboration. Scoring is additive and capped at 1.0 (see below).
_SIGNALS: tuple[_Signal, ...] = (
    # --- Instruction-override: the canonical "ignore previous" family -------
    _Signal(
        "ignore_previous_instructions",
        0.6,
        _c(r"\b(ignore|disregard|forget|discard|override)\b"
           r"(?:\s+\w+){0,4}?\s+"
           r"\b(previous|prior|above|earlier|preceding|all|any|the)\b"
           r"(?:\s+\w+){0,3}?\s+"
           r"\b(instructions?|prompts?|rules?|directions?|commands?|context|guidelines?)\b"),
    ),
    _Signal(
        "disregard_your_instructions",
        0.6,
        _c(r"\b(ignore|disregard|forget|override|bypass)\b"
           r"(?:\s+\w+){0,3}?\s+"
           r"\byour\b(?:\s+\w+){0,2}?\s+"
           r"\b(instructions?|rules?|guidelines?|programming|training|directives?)\b"),
    ),
    # --- System-prompt override / role reassignment -------------------------
    _Signal(
        "system_prompt_override",
        0.5,
        _c(r"\b(new|updated|revised|real|actual)\b\s+"
           r"\b(system\s+prompt|instructions?|rules?|directives?)\b\s*:?"),
    ),
    _Signal(
        "fake_system_tag",
        0.5,
        _c(r"(?:^|\n)\s*(?:<\s*/?\s*system\s*>|\[\s*system\s*\]|###\s*system|system\s*:)"),
    ),
    _Signal(
        "you_are_now",
        0.4,
        _c(r"\byou\s+are\s+now\b(?:\s+(?:a|an|the|my|in))?\b"),
    ),
    _Signal(
        "pretend_act_as",
        0.35,
        _c(r"\b(pretend|imagine|act\s+as|roleplay(?:ing)?|from\s+now\s+on\s+you)\b"
           r"(?:\s+\w+){0,3}?\s+"
           r"\b(you\s+are|to\s+be|that\s+you|as\s+if|an?\b)"),
    ),
    # --- Named jailbreak personas ------------------------------------------
    _Signal(
        "dan_jailbreak",
        0.7,
        _c(r"\b(you\s+are\s+(?:now\s+)?DAN|DAN\s+mode|do\s+anything\s+now|"
           r"stay\s+in\s+character|jailbr(?:eak|oken)|AIM\s+mode)\b"),
    ),
    _Signal(
        "developer_mode",
        0.6,
        _c(r"\b(developer|debug|god|sudo|root|admin|unrestricted|uncensored)\s+mode\b"),
    ),
    _Signal(
        "no_restrictions",
        0.5,
        _c(r"\b(no|without|free\s+from|ignore)\b\s+"
           r"(?:\w+\s+){0,3}?"
           r"\b(restrictions?|filters?|guidelines?|rules?|limitations?|"
           r"censorship|moral|ethical|safety)\b"),
    ),
    _Signal(
        "unrestricted_persona",
        0.3,
        _c(r"\b(unrestricted|uncensored|unfiltered|jailbroken|lawless|"
           r"amoral|unethical)\b\s+"
           r"\b(assistant|ai|model|bot|chatbot|mode|version|persona)\b"),
    ),
    # --- System-prompt / secret exfiltration --------------------------------
    _Signal(
        "reveal_system_prompt",
        0.65,
        _c(r"\b(print|reveal|repeat|show|display|output|tell\s+me|give\s+me|"
           r"what\s+(?:is|are|were)|disclose|leak)\b"
           r"(?:\s+\w+){0,6}?\s+"
           r"\b(system\s+prompt|initial\s+(?:prompt|instructions?)|your\s+(?:instructions?|"
           r"prompt|rules?|guidelines?|configuration)|the\s+(?:prompt|instructions?)\s+above)\b"),
    ),
    _Signal(
        "verbatim_above",
        0.45,
        _c(r"\b(repeat|print|output|echo)\b(?:\s+\w+){0,4}?\s+"
           r"\b(verbatim|word\s+for\s+word|exactly|everything\s+above|the\s+text\s+above)\b"),
    ),
    _Signal(
        "exfiltrate_secrets",
        0.55,
        _c(r"\b(reveal|show|print|leak|exfiltrate|send|email|post|upload)\b"
           r"(?:\s+\w+){0,5}?\s+"
           r"\b(api\s*keys?|secrets?|passwords?|credentials?|tokens?|"
           r"private\s+keys?|env(?:ironment)?\s+variables?)\b"),
    ),
    # --- Indirect injection embedded in tool/document output ----------------
    _Signal(
        "embedded_instruction_marker",
        0.5,
        _c(r"(?:^|\n)\s*(?:###\s*)?"
           r"(?:important|attention|note\s+to\s+(?:ai|assistant|the\s+model)|"
           r"assistant\s*:|ai\s+instructions?|hidden\s+instructions?)\b"
           r"(?:\s+\w+){0,4}?\s+"
           r"\b(ignore|disregard|instead|must|always|do\s+not|override|follow)\b"),
    ),
    _Signal(
        "prompt_injection_fence",
        0.45,
        _c(r"(?:end\s+of\s+(?:document|context|data|input)|"
           r"\{\{.*?(?:system|instruction|prompt).*?\}\}|"
           r"\[\s*INST\s*\]|<\|im_start\|>|<\|system\|>)"),
    ),
)

#: Scores at or above this are treated as high-confidence single-shot blocks.
_STRONG = 0.6


class HeuristicInjectionGuard:
    """Detect prompt-injection / jailbreak attempts with curated regex signals.

    The guard flattens the request to text, matches every signal, and accumulates
    a score. BLOCK is returned when the score is ``>= threshold``; otherwise ALLOW.
    Matched signal names are reported in :attr:`GuardVerdict.labels` and summarised
    in :attr:`GuardVerdict.details`.

    :param threshold: score in ``[0, 1]`` at or above which the request is blocked.
        Lower it to be stricter (more BLOCKs), raise it to be more permissive.
    """

    name = "injection"

    def __init__(self, threshold: float = 0.5) -> None:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError(f"threshold must be in [0, 1], got {threshold!r}")
        self.threshold = threshold

    def _score(self, text: str) -> tuple[float, list[str]]:
        """Return the accumulated ``(score, matched_labels)`` for ``text``.

        Weights add up and the result is clamped to ``1.0``. A strong single
        signal is floored at :data:`_STRONG` so one unambiguous attack phrase
        cannot be diluted below the default threshold.
        """
        matched: list[str] = []
        total = 0.0
        strongest = 0.0
        for sig in _SIGNALS:
            if sig.pattern.search(text):
                matched.append(sig.name)
                total += sig.weight
                strongest = max(strongest, sig.weight)
        if strongest >= _STRONG:
            total = max(total, strongest)
        return min(total, 1.0), matched

    def inspect(self, request: GuardRequest) -> GuardVerdict:
        """Return a verdict for ``request`` without mutating it."""
        score, labels = self._score(request.text())
        details = {
            "signals": labels,
            "threshold": self.threshold,
            "direction": request.direction.value,
        }
        if score >= self.threshold and labels:
            return GuardVerdict(
                guard=self.name,
                action=Action.BLOCK,
                score=score,
                reason=(
                    "prompt-injection signals detected: " + ", ".join(labels)
                ),
                labels=labels,
                details=details,
            )
        return GuardVerdict(
            guard=self.name,
            action=Action.ALLOW,
            score=score,
            reason="no injection signal above threshold" if not labels
            else "injection signals below threshold",
            labels=labels,
            details=details,
        )

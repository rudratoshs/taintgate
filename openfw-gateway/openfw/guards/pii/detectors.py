"""Credential-free PII / secret detectors.

Each detector is a compiled regex plus a validator and a placeholder. Detection
is pure: it returns spans over a text, never mutating anything. The regex path
needs no third-party dependencies and no credentials — it is the default engine
for :class:`openfw.guards.pii.guard.RegexPIIGuard`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Pattern

__all__ = [
    "Span",
    "Detector",
    "DETECTORS",
    "luhn_valid",
    "find_spans",
    "mask_text",
]


@dataclass(frozen=True)
class Span:
    """A detected entity occurrence in some text.

    ``start``/``end`` are half-open indices into the text, ``label`` is the
    entity type (e.g. ``"EMAIL"``) and ``placeholder`` is the deterministic
    token that replaces the matched substring when masking.
    """

    start: int
    end: int
    label: str
    placeholder: str


@dataclass(frozen=True)
class Detector:
    """One named entity recognizer: a regex, a placeholder and a validator.

    ``validator`` receives the matched substring and returns True to keep the
    match. It lets us reject structurally-valid-looking but invalid values
    (e.g. a credit-card number that fails the Luhn checksum).
    """

    label: str
    placeholder: str
    pattern: Pattern[str]
    #: sensitivity weight, used to scale the verdict score (0..1 per hit)
    weight: float = 0.5
    validator: Callable[[str], bool] = field(default=lambda _s: True)

    def finditer(self, text: str):
        """Yield ``(start, end, matched_text)`` for validated matches."""
        for m in self.pattern.finditer(text):
            matched = m.group(0)
            if self.validator(matched):
                yield m.start(), m.end(), matched


def luhn_valid(number: str) -> bool:
    """Return True if ``number`` passes the Luhn checksum.

    Non-digit characters (spaces, dashes) are ignored. Rejects sequences that
    are too short to be a real card so obviously fake numbers do not match.
    """
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    # double every second digit from the right
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


# --- regex building blocks ---------------------------------------------------

_EMAIL = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)

# E.164-ish international numbers. To avoid swallowing bare digit runs (e.g. a
# card number), a match must either start with ``+`` or contain at least one
# separator. Anchored on word boundaries so it does not eat card digits.
_PHONE = re.compile(
    r"(?<![\w.])"
    r"(?:"
    r"\+\d{1,3}[\s.\-]?\(?\d{1,4}\)?(?:[\s.\-]?\d{2,4}){1,4}"      # +CC ...
    r"|\d{1,4}[\s.\-]\(?\d{1,4}\)?(?:[\s.\-]?\d{2,4}){1,4}"        # grouped
    r")"
    r"(?![\w.])"
)

# Candidate card numbers: 13-19 digits, optionally grouped by spaces/dashes.
# Luhn validation is applied by the detector's validator.
_CREDIT_CARD = re.compile(
    r"(?<![\w.])(?:\d[ \-]?){13,19}(?![\w.])"
)

# IBAN: 2 letters, 2 check digits, up to 30 alphanumerics.
_IBAN = re.compile(
    r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"
)

# US SSN: AAA-GG-SSSS, not all zeros in any group.
_SSN = re.compile(
    r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)"
)

_IPV4 = re.compile(
    r"(?<![\w.])"
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?![\w.])"
)

# IPv6: full and compressed (:: ) forms. Pragmatic, not exhaustive.
_IPV6 = re.compile(
    r"(?<![\w:])"
    r"(?:"
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"           # full
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"                        # trailing ::
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|:(?::[0-9A-Fa-f]{1,4}){1,7}"                        # leading ::
    r"|::"                                                 # bare ::
    r")"
    r"(?![\w:])"
)

# Secret-like tokens. Order matters: specific vendor shapes first.
_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b")
_OPENAI_KEY = re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")
_GITHUB_TOKEN = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")
# Generic long hex / base64 secret (e.g. 40+ hex chars, 32+ b64 chars).
_HEX_SECRET = re.compile(r"\b[0-9a-fA-F]{40,}\b")
_B64_SECRET = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")


def _secret_label(_s: str) -> str:
    return "SECRET"


#: ordered list of detectors; earlier wins on overlap (see :func:`find_spans`).
DETECTORS: list[Detector] = [
    Detector("EMAIL", "<EMAIL>", _EMAIL, weight=0.4),
    Detector("CREDIT_CARD", "<CREDIT_CARD>", _CREDIT_CARD, weight=0.9,
             validator=luhn_valid),
    Detector("IBAN", "<IBAN>", _IBAN, weight=0.8),
    Detector("SSN", "<SSN>", _SSN, weight=0.9),
    Detector("SECRET", "<SECRET>", _AWS_KEY, weight=1.0),
    Detector("SECRET", "<SECRET>", _OPENAI_KEY, weight=1.0),
    Detector("SECRET", "<SECRET>", _GITHUB_TOKEN, weight=1.0),
    Detector("SECRET", "<SECRET>", _HEX_SECRET, weight=0.7),
    Detector("SECRET", "<SECRET>", _B64_SECRET, weight=0.7),
    Detector("IP", "<IP>", _IPV4, weight=0.3),
    Detector("IP", "<IP>", _IPV6, weight=0.3),
    Detector("PHONE", "<PHONE>", _PHONE, weight=0.4),
]


def find_spans(text: str, detectors: list[Detector] | None = None) -> list[Span]:
    """Return non-overlapping, position-sorted spans found in ``text``.

    Detectors are applied in order; when matches overlap, the earlier detector
    in the list wins (vendor-specific and high-sensitivity shapes are listed
    first). This keeps, for example, a credit-card number from also being
    reported as a phone number.
    """
    dets = detectors if detectors is not None else DETECTORS
    claimed: list[tuple[int, int]] = []
    spans: list[Span] = []

    def overlaps(start: int, end: int) -> bool:
        return any(start < c_end and end > c_start for c_start, c_end in claimed)

    for det in dets:
        for start, end, _matched in det.finditer(text):
            if overlaps(start, end):
                continue
            claimed.append((start, end))
            spans.append(Span(start, end, det.label, det.placeholder))

    spans.sort(key=lambda s: s.start)
    return spans


def mask_text(text: str, spans: list[Span]) -> str:
    """Return ``text`` with each span replaced by its placeholder.

    ``spans`` need not be sorted; replacement proceeds right-to-left so earlier
    indices stay valid.
    """
    out = text
    for span in sorted(spans, key=lambda s: s.start, reverse=True):
        out = out[: span.start] + span.placeholder + out[span.end:]
    return out

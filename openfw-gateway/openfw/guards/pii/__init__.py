"""PII detection + masking guard feature.

Importing this subpackage registers the credential-free :class:`RegexPIIGuard`
in :data:`openfw.core.registry.registry` under the name ``"pii"``.
"""

from openfw.guards.pii.guard import PresidioPIIGuard, RegexPIIGuard
from openfw.guards.pii.detectors import (
    Detector,
    Span,
    find_spans,
    luhn_valid,
    mask_text,
)

__all__ = [
    "RegexPIIGuard",
    "PresidioPIIGuard",
    "Detector",
    "Span",
    "find_spans",
    "luhn_valid",
    "mask_text",
]

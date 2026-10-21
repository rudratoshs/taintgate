"""Toxicity / content-safety guard (name ``"toxicity"``).

The default, credential-free implementation is :class:`LexiconToxicityGuard`.
An optional real-model adapter, :class:`DetoxifyToxicityGuard`, is available for
installations that ship the ``detoxify`` dependency. Importing this subpackage
registers the lexicon guard into :data:`openfw.core.registry` under ``"toxicity"``.
"""

from __future__ import annotations

from openfw.core import registry

from .detoxify_adapter import DetoxifyToxicityGuard
from .lexicon import LEXICON, LexiconToxicityGuard, categories

__all__ = [
    "LexiconToxicityGuard",
    "DetoxifyToxicityGuard",
    "LEXICON",
    "categories",
]

# Self-register the credential-free guard (idempotent across re-imports).
if "toxicity" not in registry.names():
    registry.register("toxicity", lambda **kw: LexiconToxicityGuard(**kw))

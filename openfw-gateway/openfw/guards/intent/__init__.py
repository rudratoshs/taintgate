"""Semantic intent-vs-policy guard (``name = "intent"``).

Compares the natural-language intent of a request against DENY/ALLOW policy
statements. Two backends share one public surface and decision rule:

* :class:`TfidfIntentGuard` — the credential-free, stdlib-only default. Pure
  Python TF-IDF + cosine similarity. A **prototype**, not a reliable classifier.
* :class:`EmbeddingIntentGuard` — optional adapter over ``sentence-transformers``
  for real semantic embeddings; lazy-imported and degrades gracefully if the
  dependency is absent.

The credential-free ``TfidfIntentGuard`` self-registers in
:data:`openfw.core.registry` under ``"intent"``.
"""

from __future__ import annotations

from openfw.core import registry

from openfw.guards.intent.embedding import EmbeddingIntentGuard
from openfw.guards.intent.tfidf import TfidfIntentGuard, cosine, tokenize

__all__ = [
    "TfidfIntentGuard",
    "EmbeddingIntentGuard",
    "tokenize",
    "cosine",
]


def _factory(
    deny_policies: list[str],
    allow_policies: list[str] | None = None,
    threshold: float = 0.4,
) -> TfidfIntentGuard:
    """Build the default, credential-free intent guard.

    The registry factory deliberately exposes only the dependency-free backend;
    callers that want embeddings construct :class:`EmbeddingIntentGuard` directly.
    """
    return TfidfIntentGuard(
        deny_policies=deny_policies,
        allow_policies=allow_policies,
        threshold=threshold,
    )


registry.register("intent", _factory)

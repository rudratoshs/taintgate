"""Prompt-injection / jailbreak detection guards.

Exposes :class:`HeuristicInjectionGuard` (credential-free, the default) and the
optional :class:`TransformerInjectionGuard` (lazy HF ``transformers`` adapter).
The heuristic guard self-registers under the name ``"injection"`` in the
process-wide :data:`openfw.core.registry`.
"""

from __future__ import annotations

from openfw.core import registry

from openfw.guards.injection.heuristic import HeuristicInjectionGuard
from openfw.guards.injection.transformer import (
    DEFAULT_MODEL,
    TransformerInjectionGuard,
)

__all__ = [
    "HeuristicInjectionGuard",
    "TransformerInjectionGuard",
    "DEFAULT_MODEL",
]

#: Credential-free default: construct with an optional ``threshold`` kwarg.
registry.register("injection", lambda **kw: HeuristicInjectionGuard(**kw))

"""Shared contract for Open AI-Firewall.

This is the ONLY module every feature is allowed to import. It defines the data
shapes (:mod:`openfw.core.types`), the guard interface (:mod:`openfw.core.guard`)
and a small registry (:mod:`openfw.core.registry`). Keep it stable — features
build against it.
"""

from openfw.core.types import (
    Action,
    Direction,
    GuardRequest,
    GuardVerdict,
    Message,
    Role,
)
from openfw.core.guard import Guard
from openfw.core.registry import Registry, registry

__all__ = [
    "Action",
    "Direction",
    "GuardRequest",
    "GuardVerdict",
    "Message",
    "Role",
    "Guard",
    "Registry",
    "registry",
]

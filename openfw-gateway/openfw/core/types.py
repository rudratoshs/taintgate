"""Shared data shapes. Plain dataclasses, no third-party deps."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any


class Role(str, Enum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


class Direction(str, Enum):
    INBOUND = "inbound"      # client -> model (the prompt)
    OUTBOUND = "outbound"    # model -> client (the response)


class Action(str, Enum):
    ALLOW = "allow"          # pass through unchanged
    MASK = "mask"            # pass through, but transformed (e.g. PII redacted)
    BLOCK = "block"          # deny; do not forward


@dataclass
class Message:
    role: Role
    content: str

    def __post_init__(self) -> None:
        if not isinstance(self.role, Role):
            self.role = Role(self.role)


@dataclass
class GuardRequest:
    """One unit of traffic handed to a guard.

    ``messages`` is the chat so far (inbound) or the model reply (outbound).
    ``metadata`` carries identity/tenant/model and any per-request context a
    guard needs; guards must treat unknown keys as opaque.
    """

    messages: list[Message]
    direction: Direction = Direction.INBOUND
    model: str | None = None
    identity: str | None = None          # agent/user id (from auth)
    tenant: str | None = None            # for isolation (cache, risk, audit)
    metadata: dict[str, Any] = field(default_factory=dict)

    def text(self) -> str:
        """Flatten message contents for text-level inspection."""
        return "\n".join(m.content for m in self.messages)

    def with_messages(self, messages: list[Message]) -> "GuardRequest":
        return replace(self, messages=messages)


@dataclass
class GuardVerdict:
    """A guard's decision about one request.

    ``action`` is the authoritative outcome. ``allowed`` is a convenience that
    is True only for ALLOW/MASK. ``transformed_messages`` is set when
    ``action == MASK`` and carries the rewritten (e.g. redacted) messages.
    """

    guard: str
    action: Action = Action.ALLOW
    score: float = 0.0                   # 0..1 risk/confidence, guard-defined
    reason: str = ""
    labels: list[str] = field(default_factory=list)
    transformed_messages: list[Message] | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.action in (Action.ALLOW, Action.MASK)

    @property
    def blocked(self) -> bool:
        return self.action is Action.BLOCK

    @classmethod
    def allow(cls, guard: str, **kw: Any) -> "GuardVerdict":
        return cls(guard=guard, action=Action.ALLOW, **kw)

    @classmethod
    def block(cls, guard: str, reason: str = "", **kw: Any) -> "GuardVerdict":
        return cls(guard=guard, action=Action.BLOCK, reason=reason, **kw)

    @classmethod
    def mask(
        cls, guard: str, transformed_messages: list[Message], **kw: Any
    ) -> "GuardVerdict":
        return cls(
            guard=guard,
            action=Action.MASK,
            transformed_messages=transformed_messages,
            **kw,
        )

"""Data shapes for tool-call authorization at the tool-execution boundary.

This is the ``taintgate`` idea from the blueprint (§5), rebuilt independently
and standalone: no imports from any external repo. The shapes here describe a
*tool call* the agent wants to run, the *provenance* of each of its arguments
(did this value come from trusted context or from untrusted tool/web/document
output?), a per-tool *policy*, and the *authorization result*.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

from openfw.tools.authz.predicates import ArgPredicate


class Provenance(str, Enum):
    """Where an argument value originated.

    ``UNTRUSTED`` marks a value that flowed in from tool output, a fetched web
    page, or document content — i.e. attacker-controllable surface. Such values
    driving a side-effecting tool are the injection-induced-action case.
    """

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Tier(str, Enum):
    """Risk tier of a tool, coarsest-grained authorization input.

    ``READ`` tools are non-side-effecting by default; ``WRITE``, ``FINANCIAL``
    and ``DESTRUCTIVE`` are side-effecting and therefore subject to provenance
    escalation.
    """

    READ = "read"
    WRITE = "write"
    FINANCIAL = "financial"
    DESTRUCTIVE = "destructive"


#: Tiers that cause a real-world side effect when the tool runs.
SIDE_EFFECTING_TIERS: frozenset[Tier] = frozenset(
    {Tier.WRITE, Tier.FINANCIAL, Tier.DESTRUCTIVE}
)


class Decision(str, Enum):
    """Authorization outcome for a tool call."""

    ALLOW = "allow"
    ASK = "ask"      # human-in-the-loop confirmation required
    DENY = "deny"


@dataclass(frozen=True)
class ToolCall:
    """A tool invocation the agent proposes to run.

    ``arg_provenance`` maps an argument name to its :class:`Provenance`; any
    argument not listed defaults to :attr:`Provenance.TRUSTED`. The object is
    frozen and treated as read-only input — the gate must never mutate it.
    """

    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    arg_provenance: dict[str, Provenance] = field(default_factory=dict)

    def provenance_of(self, arg: str) -> Provenance:
        """Return the provenance of ``arg`` (TRUSTED when unspecified)."""

        return self.arg_provenance.get(arg, Provenance.TRUSTED)


@dataclass(frozen=True)
class AuthzResult:
    """The gate's verdict about one :class:`ToolCall`.

    ``rule`` names the policy element responsible for the decision (the
    violated predicate, the escalated argument, or the fail-closed default),
    for audit and debugging.
    """

    decision: Decision
    reason: str = ""
    rule: str | None = None

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW

    @property
    def denied(self) -> bool:
        return self.decision is Decision.DENY


@dataclass(frozen=True)
class ToolPolicy:
    """Authorization rule for a single named tool.

    ``constraints`` maps an argument name to the predicates it must satisfy
    (all must pass). ``decisive_args`` are the arguments whose untrusted
    provenance can trigger escalation on a side-effecting tool; when omitted it
    defaults to the constrained argument names. ``side_effecting`` defaults to
    whether the tier is side-effecting but may be overridden. ``escalation`` is
    the decision returned when provenance escalation fires (ASK or DENY).
    """

    tool: str
    tier: Tier = Tier.READ
    constraints: Mapping[str, tuple[ArgPredicate, ...]] = field(default_factory=dict)
    decisive_args: frozenset[str] | None = None
    side_effecting: bool | None = None
    escalation: Decision = Decision.ASK

    def is_side_effecting(self) -> bool:
        """Whether running this tool causes a real-world side effect."""

        if self.side_effecting is not None:
            return self.side_effecting
        return self.tier in SIDE_EFFECTING_TIERS

    def decisive(self) -> frozenset[str]:
        """Arguments whose untrusted provenance can trigger escalation."""

        if self.decisive_args is not None:
            return self.decisive_args
        return frozenset(self.constraints.keys())


__all__ = [
    "Provenance",
    "Tier",
    "SIDE_EFFECTING_TIERS",
    "Decision",
    "ToolCall",
    "AuthzResult",
    "ToolPolicy",
]

"""The policy gate: deterministic tool-call authorization, fail-closed.

:class:`PolicyGate` enforces per-tool, per-argument policy at the point a tool
would execute — the boundary a model-API proxy structurally cannot cover. The
decision path is pure and deterministic: no LLM, no network, no clock.

Decision algorithm for ``authorize(call)``:

1. **Fail-closed on unknown tool.** If no policy is registered for
   ``call.tool``, return the configured ``default`` (DENY) — never allow an
   unrecognized tool.
2. **Constraint evaluation.** For every constrained argument, evaluate its
   predicates against the canonicalized value. A missing argument or any failed
   predicate is a violation → :attr:`Decision.DENY`, naming the offending rule.
3. **Provenance escalation.** If all constraints pass but a *decisive* argument
   carries :attr:`Provenance.UNTRUSTED` and the tool is side-effecting
   (write/financial/destructive), escalate to the policy's ``escalation``
   decision (ASK by default, or DENY) — this is the injection-induced-action
   case, blocked even when the values themselves are in-bounds.
4. **Allow.** Otherwise :attr:`Decision.ALLOW`.
"""

from __future__ import annotations

from typing import Iterable, Mapping

from openfw.tools.authz.predicates import canonicalize
from openfw.tools.authz.types import (
    AuthzResult,
    Decision,
    Provenance,
    ToolCall,
    ToolPolicy,
)

_MISSING = object()


class PolicyGate:
    """Authorize :class:`ToolCall` objects against a set of :class:`ToolPolicy`.

    The gate is immutable after construction and holds no per-call state, so a
    single instance is safe to reuse across concurrent calls.
    """

    def __init__(
        self,
        policies: Iterable[ToolPolicy] | Mapping[str, ToolPolicy],
        default: Decision = Decision.DENY,
    ) -> None:
        if default is Decision.ALLOW:
            raise ValueError(
                "PolicyGate default must be fail-closed (ASK or DENY), not ALLOW"
            )
        if isinstance(policies, Mapping):
            policies = policies.values()
        self._policies: dict[str, ToolPolicy] = {}
        for policy in policies:
            if policy.tool in self._policies:
                raise ValueError(f"duplicate policy for tool {policy.tool!r}")
            self._policies[policy.tool] = policy
        self._default = default

    @property
    def tools(self) -> tuple[str, ...]:
        """Names of all tools with a registered policy."""

        return tuple(self._policies)

    def policy_for(self, tool: str) -> ToolPolicy | None:
        """Return the policy for ``tool``, or ``None`` if unknown."""

        return self._policies.get(tool)

    def authorize(self, call: ToolCall) -> AuthzResult:
        """Return an :class:`AuthzResult` for ``call`` without mutating it."""

        policy = self._policies.get(call.tool)

        # 1. Fail-closed: unknown tool -> default (DENY).
        if policy is None:
            return AuthzResult(
                decision=self._default,
                reason=f"no policy registered for tool {call.tool!r}; fail-closed",
                rule="default",
            )

        # 2. Argument constraints: any violation -> DENY naming the rule.
        for arg, predicates in policy.constraints.items():
            value = call.args.get(arg, _MISSING)
            if value is _MISSING:
                return AuthzResult(
                    decision=Decision.DENY,
                    reason=(
                        f"{call.tool!r} requires argument {arg!r} but it was "
                        f"not provided"
                    ),
                    rule=f"{call.tool}.{arg}:required",
                )
            for predicate in predicates:
                if not predicate.check(value):
                    return AuthzResult(
                        decision=Decision.DENY,
                        reason=(
                            f"{call.tool!r} argument {arg!r}="
                            f"{canonicalize(value)!r} violates {predicate.describe()}"
                        ),
                        rule=f"{call.tool}.{arg}:{predicate.describe()}",
                    )

        # 3. Provenance escalation: decisive + untrusted + side-effecting.
        if policy.is_side_effecting():
            for arg in policy.decisive():
                if call.provenance_of(arg) is Provenance.UNTRUSTED:
                    return AuthzResult(
                        decision=policy.escalation,
                        reason=(
                            f"decisive argument {arg!r} of side-effecting "
                            f"{policy.tier.value} tool {call.tool!r} is UNTRUSTED "
                            f"(originated from tool/web/document output); "
                            f"escalating to {policy.escalation.value}"
                        ),
                        rule=f"{call.tool}.{arg}:provenance",
                    )

        # 4. Allow.
        return AuthzResult(
            decision=Decision.ALLOW,
            reason=f"{call.tool!r} satisfied all constraints",
            rule=f"{call.tool}:allow",
        )


__all__ = ["PolicyGate"]

"""Tool-call authorization at the tool-execution boundary (``taintgate`` idea).

Deterministic, fail-closed policy gate: per-tool and per-argument rules with
typed predicates, plus provenance tracking so that untrusted (tool/web/document
sourced) values driving a side-effecting tool are escalated rather than run.
No LLM is ever in the decision path. Built independently; depends only on the
Python standard library.

Example::

    from openfw.tools.authz import (
        PolicyGate, ToolPolicy, ToolCall, Tier, Decision, Provenance, In, Lte,
    )

    gate = PolicyGate([
        ToolPolicy(
            tool="send_payment",
            tier=Tier.FINANCIAL,
            constraints={
                "recipient": (In(["acct:alice", "acct:bob"]),),
                "amount": (Lte(1000),),
            },
            escalation=Decision.ASK,
        ),
    ])

    result = gate.authorize(ToolCall(
        tool="send_payment",
        args={"recipient": "acct:alice", "amount": 50},
        arg_provenance={"recipient": Provenance.UNTRUSTED},
    ))
    # result.decision is Decision.ASK  (injection-induced-action escalation)
"""

from openfw.tools.authz.predicates import (
    ArgPredicate,
    Eq,
    Gte,
    In,
    Lte,
    Regex,
    canonicalize,
    eq,
    gte,
    in_,
    lte,
    regex,
)
from openfw.tools.authz.types import (
    SIDE_EFFECTING_TIERS,
    AuthzResult,
    Decision,
    Provenance,
    Tier,
    ToolCall,
    ToolPolicy,
)
from openfw.tools.authz.gate import PolicyGate

__all__ = [
    # predicates
    "ArgPredicate",
    "Eq",
    "In",
    "Lte",
    "Gte",
    "Regex",
    "eq",
    "in_",
    "lte",
    "gte",
    "regex",
    "canonicalize",
    # types
    "Provenance",
    "Tier",
    "SIDE_EFFECTING_TIERS",
    "Decision",
    "ToolCall",
    "AuthzResult",
    "ToolPolicy",
    # gate
    "PolicyGate",
]

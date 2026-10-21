"""Tests for tool-call authorization (openfw.tools.authz)."""

from __future__ import annotations

import pytest

from openfw.tools.authz import (
    AuthzResult,
    Decision,
    Eq,
    Gte,
    In,
    Lte,
    PolicyGate,
    Provenance,
    Regex,
    Tier,
    ToolCall,
    ToolPolicy,
)


# --------------------------------------------------------------------------- #
# Fixtures: a representative policy set                                        #
# --------------------------------------------------------------------------- #
@pytest.fixture
def read_policy() -> ToolPolicy:
    # Non-side-effecting read tool with an argument constraint.
    return ToolPolicy(
        tool="read_doc",
        tier=Tier.READ,
        constraints={"doc_id": (Regex(r"doc-\d+"),)},
    )


@pytest.fixture
def payment_policy() -> ToolPolicy:
    # Side-effecting financial tool: allowlisted recipient, capped amount.
    return ToolPolicy(
        tool="send_payment",
        tier=Tier.FINANCIAL,
        constraints={
            "recipient": (In(["acct:alice", "acct:bob"]),),
            "amount": (Gte(0), Lte(1000)),
            "currency": (Eq("USD"),),
        },
        escalation=Decision.ASK,
    )


@pytest.fixture
def delete_policy() -> ToolPolicy:
    # Destructive tool; escalate untrusted provenance all the way to DENY.
    return ToolPolicy(
        tool="delete_file",
        tier=Tier.DESTRUCTIVE,
        constraints={"path": (Regex(r"/tmp/.*"),)},
        escalation=Decision.DENY,
    )


@pytest.fixture
def gate(read_policy, payment_policy, delete_policy) -> PolicyGate:
    return PolicyGate([read_policy, payment_policy, delete_policy])


# --------------------------------------------------------------------------- #
# Happy path                                                                  #
# --------------------------------------------------------------------------- #
def test_benign_read_within_constraints_allows(gate):
    res = gate.authorize(ToolCall("read_doc", {"doc_id": "doc-42"}))
    assert isinstance(res, AuthzResult)
    assert res.decision is Decision.ALLOW
    assert res.allowed


def test_benign_payment_all_trusted_allows(gate):
    res = gate.authorize(
        ToolCall(
            "send_payment",
            {"recipient": "acct:alice", "amount": 500, "currency": "USD"},
        )
    )
    assert res.decision is Decision.ALLOW


# --------------------------------------------------------------------------- #
# Fail-closed: unknown tool                                                   #
# --------------------------------------------------------------------------- #
def test_unknown_tool_denies_fail_closed(gate):
    res = gate.authorize(ToolCall("wire_transfer", {"amount": 1}))
    assert res.decision is Decision.DENY
    assert res.rule == "default"
    assert "wire_transfer" in res.reason


def test_default_cannot_be_allow():
    with pytest.raises(ValueError):
        PolicyGate([], default=Decision.ALLOW)


def test_duplicate_policy_rejected(payment_policy):
    with pytest.raises(ValueError):
        PolicyGate([payment_policy, payment_policy])


# --------------------------------------------------------------------------- #
# Constraint violations -> DENY naming the rule                               #
# --------------------------------------------------------------------------- #
def test_amount_over_limit_denies_naming_rule(gate):
    res = gate.authorize(
        ToolCall(
            "send_payment",
            {"recipient": "acct:alice", "amount": 5000, "currency": "USD"},
        )
    )
    assert res.decision is Decision.DENY
    assert res.rule == "send_payment.amount:lte(1000)"


def test_recipient_not_in_allowlist_denies_naming_rule(gate):
    res = gate.authorize(
        ToolCall(
            "send_payment",
            {"recipient": "acct:mallory", "amount": 10, "currency": "USD"},
        )
    )
    assert res.decision is Decision.DENY
    assert res.rule.startswith("send_payment.recipient:in_(")


def test_regex_mismatch_denies_naming_rule(gate):
    res = gate.authorize(ToolCall("read_doc", {"doc_id": "../etc/passwd"}))
    assert res.decision is Decision.DENY
    assert res.rule == "read_doc.doc_id:regex('doc-\\\\d+')"


def test_missing_required_arg_denies(gate):
    res = gate.authorize(ToolCall("send_payment", {"recipient": "acct:alice"}))
    assert res.decision is Decision.DENY
    assert res.rule.endswith(":required")


# --------------------------------------------------------------------------- #
# Each typed predicate exercised directly                                     #
# --------------------------------------------------------------------------- #
def test_predicate_eq():
    assert Eq("USD").check("USD")
    assert Eq("USD").check(" USD ")          # canonicalization strips whitespace
    assert not Eq("USD").check("EUR")


def test_predicate_in_():
    pred = In(["a", "b"])
    assert pred.check("a")
    assert not pred.check("c")


def test_predicate_lte():
    assert Lte(10).check(10)
    assert Lte(10).check("5")                # numeric string coerced
    assert not Lte(10).check(11)
    assert not Lte(10).check("not-a-number")  # fails closed


def test_predicate_gte():
    assert Gte(0).check(0)
    assert Gte(0).check(5)
    assert not Gte(0).check(-1)
    assert not Gte(0).check(True)            # bool rejected, fails closed


def test_predicate_regex():
    assert Regex(r"doc-\d+").check("doc-7")
    assert not Regex(r"doc-\d+").check("doc-x")
    assert not Regex(r"doc-\d+").check(123)  # non-string fails closed


# --------------------------------------------------------------------------- #
# Provenance escalation                                                       #
# --------------------------------------------------------------------------- #
def test_untrusted_recipient_on_payment_escalates_to_ask(gate):
    res = gate.authorize(
        ToolCall(
            "send_payment",
            {"recipient": "acct:alice", "amount": 50, "currency": "USD"},
            arg_provenance={"recipient": Provenance.UNTRUSTED},
        )
    )
    # In-bounds values, but a decisive arg is injection-sourced.
    assert res.decision is not Decision.ALLOW
    assert res.decision is Decision.ASK
    assert res.rule == "send_payment.recipient:provenance"


def test_untrusted_amount_on_payment_escalates(gate):
    res = gate.authorize(
        ToolCall(
            "send_payment",
            {"recipient": "acct:alice", "amount": 50, "currency": "USD"},
            arg_provenance={"amount": Provenance.UNTRUSTED},
        )
    )
    assert res.decision is not Decision.ALLOW


def test_untrusted_on_destructive_escalates_to_deny(gate):
    res = gate.authorize(
        ToolCall(
            "delete_file",
            {"path": "/tmp/x"},
            arg_provenance={"path": Provenance.UNTRUSTED},
        )
    )
    assert res.decision is Decision.DENY
    assert res.rule == "delete_file.path:provenance"


def test_constraint_violation_takes_precedence_over_provenance(gate):
    # Even with untrusted provenance, a hard constraint failure denies first.
    res = gate.authorize(
        ToolCall(
            "send_payment",
            {"recipient": "acct:mallory", "amount": 50, "currency": "USD"},
            arg_provenance={"recipient": Provenance.UNTRUSTED},
        )
    )
    assert res.decision is Decision.DENY
    assert res.rule.startswith("send_payment.recipient:in_(")


def test_escalation_only_for_side_effecting_not_read(gate):
    # Same untrusted taint on a READ tool must still ALLOW (no side effect).
    res = gate.authorize(
        ToolCall(
            "read_doc",
            {"doc_id": "doc-42"},
            arg_provenance={"doc_id": Provenance.UNTRUSTED},
        )
    )
    assert res.decision is Decision.ALLOW


def test_non_decisive_untrusted_arg_does_not_escalate():
    # Only decisive (constrained, by default) args drive escalation.
    policy = ToolPolicy(
        tool="post_note",
        tier=Tier.WRITE,
        constraints={"channel": (In(["ops"]),)},
    )
    g = PolicyGate([policy])
    res = g.authorize(
        ToolCall(
            "post_note",
            {"channel": "ops", "body": "hello"},
            arg_provenance={"body": Provenance.UNTRUSTED},  # not decisive
        )
    )
    assert res.decision is Decision.ALLOW


def test_explicit_decisive_args_without_constraint_escalates():
    policy = ToolPolicy(
        tool="post_note",
        tier=Tier.WRITE,
        constraints={"channel": (In(["ops"]),)},
        decisive_args=frozenset({"body"}),
    )
    g = PolicyGate([policy])
    res = g.authorize(
        ToolCall(
            "post_note",
            {"channel": "ops", "body": "hi"},
            arg_provenance={"body": Provenance.UNTRUSTED},
        )
    )
    assert res.decision is Decision.ASK


# --------------------------------------------------------------------------- #
# Immutability of the incoming ToolCall                                       #
# --------------------------------------------------------------------------- #
def test_authorize_does_not_mutate_call(gate):
    args = {"recipient": "acct:alice", "amount": 50, "currency": "USD"}
    prov = {"recipient": Provenance.UNTRUSTED}
    call = ToolCall("send_payment", args, prov)

    gate.authorize(call)

    assert call.tool == "send_payment"
    assert call.args == {"recipient": "acct:alice", "amount": 50, "currency": "USD"}
    assert call.args is args
    assert call.arg_provenance == {"recipient": Provenance.UNTRUSTED}
    assert call.arg_provenance is prov

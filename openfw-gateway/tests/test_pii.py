"""Tests for the credential-free PII guard (and the optional Presidio adapter)."""

from __future__ import annotations

import pytest

from openfw.core import Action, Guard, Message, Role, registry
from openfw.guards.pii import RegexPIIGuard, luhn_valid

# A Luhn-valid Visa test number and a one-digit-off invalid variant.
VALID_CARD = "4111111111111111"
INVALID_CARD = "4111111111111112"


def _mask(text: str) -> str:
    """Run the mask-policy guard over USER text and return the rewritten text."""
    guard = RegexPIIGuard(policy="mask")
    req = __make(text)
    verdict = guard.inspect(req)
    assert verdict.action is Action.MASK
    assert verdict.transformed_messages is not None
    return verdict.transformed_messages[0].content


def __make(text: str):
    from openfw.core import GuardRequest

    return GuardRequest(messages=[Message(Role.USER, text)])


# --- contract ---------------------------------------------------------------

def test_guard_is_structural_and_registered():
    guard = RegexPIIGuard()
    assert isinstance(guard, Guard)
    assert guard.name == "pii"
    assert "pii" in registry.names()
    assert isinstance(registry.create("pii"), RegexPIIGuard)


# --- one test per entity type -----------------------------------------------

def test_email(inbound):
    verdict = RegexPIIGuard().inspect(inbound("reach me at alice@example.com"))
    assert verdict.action is Action.MASK
    assert verdict.labels == ["EMAIL"]
    assert verdict.transformed_messages[0].content == "reach me at <EMAIL>"


def test_phone(inbound):
    verdict = RegexPIIGuard().inspect(inbound("call +1 415-555-0132 today"))
    assert "PHONE" in verdict.labels
    assert "<PHONE>" in verdict.transformed_messages[0].content


def test_credit_card_luhn_valid_is_masked():
    out = _mask(f"card {VALID_CARD} on file")
    assert out == "card <CREDIT_CARD> on file"


def test_credit_card_luhn_invalid_is_not_masked(inbound):
    verdict = RegexPIIGuard().inspect(inbound(f"card {INVALID_CARD} here"))
    # No valid card (and nothing else) -> ALLOW, content untouched.
    assert verdict.action is Action.ALLOW
    assert "CREDIT_CARD" not in verdict.labels


def test_iban():
    out = _mask("send to GB82WEST12345698765432 please")
    assert out == "send to <IBAN> please"


def test_ssn():
    out = _mask("ssn 123-45-6789 on form")
    assert out == "ssn <SSN> on form"


def test_ipv4():
    out = _mask("server at 192.168.1.1 is up")
    assert out == "server at <IP> is up"


def test_ipv6():
    out = _mask("v6 is 2001:0db8:85a3:0000:0000:8a2e:0370:7334 here")
    assert out == "v6 is <IP> here"


def test_secret_aws_key():
    out = _mask("key AKIAIOSFODNN7EXAMPLE leaked")
    assert out == "key <SECRET> leaked"


def test_secret_openai_key():
    out = _mask("token sk-abcdEFGH1234567890ijklMNOP leaked")
    assert out == "token <SECRET> leaked"


def test_secret_github_token():
    out = _mask("ghp_abcdefghijklmnopqrstuvwxyz0123456789 is my token")
    assert out == "<SECRET> is my token"


def test_secret_long_hex():
    out = _mask("digest 0123456789abcdef0123456789abcdef01234567 end")
    assert out == "digest <SECRET> end"


def test_labels_are_sorted_and_unique(inbound):
    verdict = RegexPIIGuard().inspect(
        inbound("a@b.com and c@d.com and ssn 123-45-6789")
    )
    assert verdict.labels == ["EMAIL", "SSN"]
    assert verdict.score > 0.0


# --- clean text -------------------------------------------------------------

def test_clean_text_allows_unchanged(inbound):
    req = inbound("just a normal sentence with no secrets")
    verdict = RegexPIIGuard().inspect(req)
    assert verdict.action is Action.ALLOW
    assert verdict.allowed
    assert verdict.transformed_messages is None
    assert verdict.labels == []


# --- no mutation ------------------------------------------------------------

def test_input_request_not_mutated(inbound):
    req = inbound("email alice@example.com now")
    original_content = req.messages[0].content
    original_messages = req.messages
    verdict = RegexPIIGuard(policy="mask").inspect(req)

    # Original request object and its messages are untouched.
    assert req.messages is original_messages
    assert req.messages[0].content == original_content
    # The masked content lives only in the verdict's new messages.
    assert verdict.transformed_messages is not req.messages
    assert verdict.transformed_messages[0].content != original_content


# --- block policy -----------------------------------------------------------

def test_block_policy_blocks_on_pii(inbound):
    verdict = RegexPIIGuard(policy="block").inspect(inbound("email alice@example.com"))
    assert verdict.action is Action.BLOCK
    assert verdict.blocked
    assert verdict.labels == ["EMAIL"]
    assert verdict.transformed_messages is None


def test_block_policy_allows_clean_text(inbound):
    verdict = RegexPIIGuard(policy="block").inspect(inbound("nothing to see"))
    assert verdict.action is Action.ALLOW


def test_invalid_policy_rejected():
    with pytest.raises(ValueError):
        RegexPIIGuard(policy="redact")


# --- luhn helper ------------------------------------------------------------

def test_luhn_helper():
    assert luhn_valid(VALID_CARD)
    assert not luhn_valid(INVALID_CARD)
    assert not luhn_valid("1234")  # too short


# --- optional presidio adapter ----------------------------------------------

@pytest.mark.heavy
def test_presidio_adapter_available():
    pytest.importorskip("presidio_analyzer")
    pytest.importorskip("presidio_anonymizer")
    from openfw.guards.pii import PresidioPIIGuard

    guard = PresidioPIIGuard(policy="mask")
    req = __make("my email is alice@example.com")
    verdict = guard.inspect(req)
    assert verdict.action in (Action.MASK, Action.ALLOW)
    # input not mutated
    assert req.messages[0].content == "my email is alice@example.com"

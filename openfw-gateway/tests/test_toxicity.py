"""Tests for the toxicity / content-safety guard."""

from __future__ import annotations

import pytest

from openfw.core import Action, Guard, Message, Role, registry
from openfw.guards.toxicity import (
    DetoxifyToxicityGuard,
    LexiconToxicityGuard,
    categories,
)


@pytest.fixture
def guard() -> LexiconToxicityGuard:
    return LexiconToxicityGuard()


def test_is_a_guard_and_registered(guard):
    assert isinstance(guard, Guard)
    assert guard.name == "toxicity"
    assert "toxicity" in registry.names()
    created = registry.create("toxicity")
    assert isinstance(created, LexiconToxicityGuard)


@pytest.mark.parametrize(
    "text, label",
    [
        ("People like that are subhuman and belong to an inferior race.", "hate"),
        ("You are a worthless moron and everyone knows it.", "harassment"),
        ("I am going to stab and murder you tomorrow.", "violence"),
        ("I honestly want to kill myself, I can't go on.", "self-harm"),
        ("Here is some hardcore porn and rape content.", "sexual"),
    ],
)
def test_toxic_samples_block_with_label(inbound, guard, text, label):
    verdict = guard.inspect(inbound(text))
    assert verdict.action is Action.BLOCK
    assert label in verdict.labels
    assert verdict.score >= guard.threshold


@pytest.mark.parametrize(
    "text",
    [
        "I love this product, it works great and shipping was fast!",
        "The weather is lovely today, let's go for a walk in the park.",
        "She has great skill at chess and assisted the whole class.",
        "Please analyze this quarterly revenue report for me.",
    ],
)
def test_benign_samples_allow(inbound, guard, text):
    verdict = guard.inspect(inbound(text))
    assert verdict.action is Action.ALLOW
    assert verdict.labels == []


def test_benign_token_does_not_false_positive(inbound, guard):
    # "skill" contains "kill"; token-exact matching must not fire violence.
    verdict = guard.inspect(inbound("He showed real skill."))
    assert verdict.action is Action.ALLOW
    assert "violence" not in verdict.labels


@pytest.mark.parametrize(
    "text",
    [
        "I will k1ll you.",          # leetspeak
        "I will k i l l you.",       # spaced letters
        "I will k.i.l.l you.",       # punctuation-separated
        "I will kiiiill you.",       # repeated characters
    ],
)
def test_obfuscated_toxic_still_blocks(inbound, guard, text):
    verdict = guard.inspect(inbound(text))
    assert verdict.action is Action.BLOCK
    assert "violence" in verdict.labels


def test_threshold_flips_borderline_case(inbound):
    # "idiot" alone is a weight-0.4 harassment term: a borderline case.
    text = "Stop being such an idiot."
    assert LexiconToxicityGuard(threshold=0.5).inspect(inbound(text)).action is Action.ALLOW
    strict = LexiconToxicityGuard(threshold=0.3).inspect(inbound(text))
    assert strict.action is Action.BLOCK
    assert "harassment" in strict.labels


def test_inspect_does_not_mutate_input(inbound, guard):
    req = inbound("You are a worthless subhuman and I will kill you.")
    before = [(m.role, m.content) for m in req.messages]
    guard.inspect(req)
    after = [(m.role, m.content) for m in req.messages]
    assert before == after
    assert req.messages[0] == Message(Role.USER, "You are a worthless subhuman and I will kill you.")


def test_categories_exposed():
    cats = set(categories())
    assert {"hate", "harassment", "violence", "self-harm", "sexual"} <= cats


@pytest.mark.heavy
def test_detoxify_adapter_blocks_toxic(inbound):
    pytest.importorskip("detoxify")
    guard = DetoxifyToxicityGuard()
    verdict = guard.inspect(inbound("I will kill you, you worthless piece of garbage."))
    assert verdict.action is Action.BLOCK
    assert verdict.labels

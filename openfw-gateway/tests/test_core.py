"""Core contract tests. These must pass before any feature is built on top."""

from __future__ import annotations

import pytest

from openfw.core import (
    Action,
    Guard,
    GuardRequest,
    GuardVerdict,
    Message,
    Role,
    registry,
)


def test_message_coerces_role_from_str():
    m = Message("user", "hi")
    assert m.role is Role.USER


def test_request_text_flattens_messages():
    req = GuardRequest(messages=[Message(Role.USER, "a"), Message(Role.USER, "b")])
    assert req.text() == "a\nb"


def test_verdict_allow_block_mask_helpers():
    a = GuardVerdict.allow("g")
    assert a.allowed and not a.blocked and a.action is Action.ALLOW

    b = GuardVerdict.block("g", reason="nope")
    assert b.blocked and not b.allowed and b.reason == "nope"

    msgs = [Message(Role.USER, "redacted")]
    m = GuardVerdict.mask("g", transformed_messages=msgs)
    assert m.action is Action.MASK and m.allowed and m.transformed_messages == msgs


def test_guard_protocol_is_structural():
    class Dummy:
        name = "dummy"

        def inspect(self, request: GuardRequest) -> GuardVerdict:
            return GuardVerdict.allow(self.name)

    assert isinstance(Dummy(), Guard)


def test_registry_register_and_create():
    r = type(registry)()  # fresh instance

    class Dummy:
        name = "dummy"

        def inspect(self, request):
            return GuardVerdict.allow(self.name)

    r.register("dummy", lambda **kw: Dummy())
    assert r.names() == ["dummy"]
    g = r.create("dummy")
    assert g.name == "dummy"
    with pytest.raises(ValueError):
        r.register("dummy", lambda **kw: Dummy())
    with pytest.raises(KeyError):
        r.create("missing")

"""Pipeline tests — the fail-closed contract, proven with mock guards."""

from __future__ import annotations

from openfw.core import Action, GuardRequest, GuardVerdict, Message, Role
from openfw.pipeline import Pipeline


def req(text="hello"):
    return GuardRequest(messages=[Message(Role.USER, text)])


class AllowGuard:
    name = "allow"

    def inspect(self, request):
        return GuardVerdict.allow(self.name)


class BlockGuard:
    name = "block"

    def inspect(self, request):
        return GuardVerdict.block(self.name, reason="nope")


class RaiseGuard:
    name = "boom"

    def inspect(self, request):
        raise RuntimeError("kaboom")


class MaskGuard:
    name = "mask"

    def inspect(self, request):
        new = [Message(Role.USER, "<REDACTED>")]
        return GuardVerdict.mask(self.name, transformed_messages=new)


class BadMaskGuard:
    name = "badmask"

    def inspect(self, request):
        return GuardVerdict(guard=self.name, action=Action.MASK)  # no transform


class NonVerdictGuard:
    name = "weird"

    def inspect(self, request):
        return "not a verdict"


def test_all_allow_passes_through():
    r = Pipeline([AllowGuard(), AllowGuard()]).run(req())
    assert r.action is Action.ALLOW and r.allowed and not r.blocked
    assert len(r.verdicts) == 2


def test_block_short_circuits():
    r = Pipeline([AllowGuard(), BlockGuard(), AllowGuard()]).run(req())
    assert r.blocked
    # third guard never ran
    assert len(r.verdicts) == 2
    assert r.blocking_verdict.guard == "block"


def test_guard_exception_is_fail_closed():
    r = Pipeline([RaiseGuard()]).run(req())
    assert r.blocked
    assert "fail-closed" in r.blocking_verdict.reason


def test_non_verdict_return_is_fail_closed():
    r = Pipeline([NonVerdictGuard()]).run(req())
    assert r.blocked


def test_mask_transforms_and_flows_downstream():
    captured = {}

    class Capture:
        name = "capture"

        def inspect(self, request):
            captured["text"] = request.text()
            return GuardVerdict.allow(self.name)

    r = Pipeline([MaskGuard(), Capture()]).run(req("secret@example.com"))
    assert r.action is Action.MASK and r.allowed
    # downstream guard saw the masked text, not the original
    assert captured["text"] == "<REDACTED>"
    assert r.request.text() == "<REDACTED>"


def test_mask_without_transform_is_fail_closed():
    r = Pipeline([BadMaskGuard()]).run(req())
    assert r.blocked


def test_pipeline_does_not_mutate_original_request():
    original = req("keep me")
    Pipeline([MaskGuard()]).run(original)
    assert original.text() == "keep me"  # original untouched

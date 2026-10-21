"""Shared test fixtures. Features add their own tests under tests/ but may reuse these."""

from __future__ import annotations

import pytest

from openfw.core import Direction, GuardRequest, Message, Role


@pytest.fixture
def inbound():
    def _make(text: str, **kw) -> GuardRequest:
        return GuardRequest(
            messages=[Message(Role.USER, text)],
            direction=Direction.INBOUND,
            **kw,
        )

    return _make


@pytest.fixture
def outbound():
    def _make(text: str, **kw) -> GuardRequest:
        return GuardRequest(
            messages=[Message(Role.ASSISTANT, text)],
            direction=Direction.OUTBOUND,
            **kw,
        )

    return _make

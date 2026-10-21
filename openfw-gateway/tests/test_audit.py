"""Tests for the append-only, metadata-only audit log."""

from __future__ import annotations

import time

import pytest

from openfw.audit import AuditLog
from openfw.core import Action, Direction


def _record_sample(log: AuditLog, **overrides) -> int:
    kw = dict(
        identity="agent-1",
        tenant="acme",
        model="gpt-4o",
        direction=Direction.INBOUND,
        guard="injection",
        action=Action.BLOCK,
        score=0.92,
        reason="prompt injection detected",
        labels=["injection", "jailbreak"],
        latency_ms=12.5,
        prompt_tokens=128,
        completion_tokens=0,
    )
    kw.update(overrides)
    return log.record_decision(**kw)


def test_decision_persisted_and_queried():
    log = AuditLog()
    before = time.time()
    _record_sample(log)

    rows = log.query()
    assert len(rows) == 1
    row = rows[0]
    assert row["identity"] == "agent-1"
    assert row["tenant"] == "acme"
    assert row["model"] == "gpt-4o"
    assert row["direction"] == Direction.INBOUND.value
    assert row["guard"] == "injection"
    assert row["action"] == Action.BLOCK.value
    assert row["score"] == pytest.approx(0.92)
    assert row["reason"] == "prompt injection detected"
    assert row["labels"] == ["injection", "jailbreak"]
    assert row["latency_ms"] == pytest.approx(12.5)
    assert row["prompt_tokens"] == 128
    assert row["completion_tokens"] == 0
    # timestamp is recorded and sane
    assert row["ts"] >= before
    assert row["ts"] <= time.time()


def test_query_filters_by_tenant():
    log = AuditLog()
    _record_sample(log, tenant="acme", identity="a")
    _record_sample(log, tenant="globex", identity="b")

    acme = log.query(tenant="acme")
    assert len(acme) == 1
    assert acme[0]["tenant"] == "acme"

    globex = log.query(tenant="globex")
    assert len(globex) == 1
    assert globex[0]["tenant"] == "globex"

    assert len(log.query()) == 2


def test_query_filters_by_identity_action_and_since():
    log = AuditLog()
    _record_sample(log, identity="a", action=Action.ALLOW)
    _record_sample(log, identity="b", action=Action.BLOCK)

    assert len(log.query(identity="a")) == 1
    assert len(log.query(action=Action.BLOCK)) == 1
    assert len(log.query(action="allow")) == 1
    # since in the future returns nothing
    assert log.query(since=time.time() + 60) == []


@pytest.mark.parametrize("bad_kwarg", ["prompt", "response", "content", "body", "text", "messages"])
def test_body_kwargs_raise_valueerror(bad_kwarg):
    log = AuditLog()
    with pytest.raises(ValueError):
        log.record_decision(tenant="acme", **{bad_kwarg: "the secret user message"})
    # nothing was persisted
    assert log.query() == []


def test_no_body_text_ever_in_db():
    log = AuditLog()
    secret = "SUPER-SECRET-PROMPT-BODY-TEXT"

    # Body-like kwargs are rejected...
    with pytest.raises(ValueError):
        log.record_decision(tenant="acme", prompt=secret)

    # ...and a normal metadata record never carries body text either.
    _record_sample(log, reason="clean")

    # 1. No column is named like a body column.
    cols = {
        r[1]
        for r in log._conn.execute("PRAGMA table_info(decisions)").fetchall()
    }
    forbidden_cols = {"prompt", "response", "content", "body", "message", "messages"}
    assert cols & forbidden_cols == set()

    # 2. The secret text appears in no stored value of any column, any row.
    all_rows = log._conn.execute("SELECT * FROM decisions").fetchall()
    for row in all_rows:
        for value in tuple(row):
            assert secret not in str(value)


def test_config_change_recorded():
    log = AuditLog()
    rowid = log.record_config_change(
        "admin@acme.com",
        {"action": "update_policy", "guard": "pii", "enabled": True},
    )
    assert rowid > 0

    changes = log.query_config_changes()
    assert len(changes) == 1
    assert changes[0]["actor"] == "admin@acme.com"
    assert changes[0]["change"]["action"] == "update_policy"
    assert changes[0]["change"]["guard"] == "pii"
    assert changes[0]["ts"] > 0


def test_config_change_redacts_secrets():
    log = AuditLog()
    log.record_config_change(
        "admin",
        {"api_key": "sk-live-123", "model_secret": "shhh", "enabled": True},
    )
    change = log.query_config_changes()[0]["change"]
    # keys preserved, secret values masked, non-secret values intact
    assert "api_key" in change
    assert change["api_key"] != "sk-live-123"
    assert change["model_secret"] != "shhh"
    assert change["enabled"] is True
    # the secret value must not survive anywhere in the stored row
    raw = log._conn.execute("SELECT change FROM config_changes").fetchone()[0]
    assert "sk-live-123" not in raw
    assert "shhh" not in raw


def test_append_only_no_update_or_delete_api():
    for attr in ("update", "delete", "update_decision", "delete_decision", "remove"):
        assert not hasattr(AuditLog, attr), f"append-only log must not expose {attr!r}"


def test_file_backed_persists(tmp_path):
    db = tmp_path / "audit.db"
    log = AuditLog(str(db))
    _record_sample(log)
    log.close()

    reopened = AuditLog(str(db))
    rows = reopened.query()
    assert len(rows) == 1
    assert rows[0]["tenant"] == "acme"

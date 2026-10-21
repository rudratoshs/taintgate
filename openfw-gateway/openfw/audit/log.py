"""SQLite-backed, append-only audit log — metadata only, zero body retention.

The :class:`AuditLog` writes exactly two kinds of rows:

* **decisions** — one per guard verdict on a request. Stores identity, tenant,
  model, direction, guard, action, score, reason, labels, latency and token
  counts. It stores *no* prompt or response text. This is enforced, not merely
  documented: :meth:`AuditLog.record_decision` takes no body parameter, and any
  attempt to smuggle one through a ``prompt`` / ``response`` / ``content`` /
  ``body`` keyword raises :class:`ValueError`.
* **config_changes** — one per configuration change, with the acting actor and
  a serialized, secret-redacted summary of the change.

The class is append-only by construction: it exposes no update or delete method.
"""

from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

from openfw.core import Action, Direction

# Keyword names that would carry message bodies. If a caller passes any of
# these to record_decision (e.g. trying to log the prompt text "for context"),
# we refuse rather than silently persist it.
_BODY_KWARGS: frozenset[str] = frozenset(
    {
        "prompt",
        "response",
        "content",
        "body",
        "text",
        "message",
        "messages",
        "completion",
        "input",
        "output",
    }
)

# Substrings that mark a config value as a secret; such values are not echoed
# verbatim — only the key and a redaction marker are stored.
_SECRET_HINTS: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "key",
    "credential",
    "private",
    "authorization",
)

_REDACTED = "***redacted***"


def _coerce_enum_value(value: Any) -> Any:
    """Return the ``.value`` of an :class:`~enum.Enum`, else the value itself."""
    if isinstance(value, (Action, Direction)):
        return value.value
    return value


def _looks_secret(key: str) -> bool:
    """True if a config key name suggests it holds a secret."""
    lowered = key.lower()
    return any(hint in lowered for hint in _SECRET_HINTS)


def _redact_change(change: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of ``change`` with secret-looking values masked.

    Keys are always preserved so the audit trail shows *what* changed; values
    whose key looks like a secret are replaced with a redaction marker.
    """
    redacted: dict[str, Any] = {}
    for key, value in change.items():
        if _looks_secret(str(key)):
            redacted[key] = _REDACTED
        else:
            redacted[key] = value
    return redacted


class AuditLog:
    """Append-only, metadata-only audit log backed by SQLite.

    Parameters
    ----------
    db_path:
        Path to the SQLite database file. Defaults to ``":memory:"`` for an
        ephemeral in-process log. Tables are created on construction.
    """

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        # check_same_thread=False keeps a single shared connection usable from
        # the gateway's worker threads; the audit log only ever appends.
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._create_tables()

    # -- schema ---------------------------------------------------------------

    def _create_tables(self) -> None:
        """Create the ``decisions`` and ``config_changes`` tables if absent."""
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS decisions (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                ts                REAL    NOT NULL,
                identity          TEXT,
                tenant            TEXT,
                model             TEXT,
                direction         TEXT,
                guard             TEXT,
                action            TEXT,
                score             REAL,
                reason            TEXT,
                labels            TEXT,
                latency_ms        REAL,
                prompt_tokens     INTEGER,
                completion_tokens INTEGER
            );

            CREATE TABLE IF NOT EXISTS config_changes (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                ts      REAL NOT NULL,
                actor   TEXT,
                change  TEXT
            );
            """
        )
        self._conn.commit()

    # -- writes (append-only) -------------------------------------------------

    def record_decision(
        self,
        *,
        identity: str | None = None,
        tenant: str | None = None,
        model: str | None = None,
        direction: Direction | str | None = None,
        guard: str | None = None,
        action: Action | str | None = None,
        score: float | None = None,
        reason: str | None = None,
        labels: list[str] | None = None,
        latency_ms: float | None = None,
        prompt_tokens: int | None = None,
        completion_tokens: int | None = None,
        **forbidden: Any,
    ) -> int:
        """Append one decision row (metadata only) and return its row id.

        Every parameter is metadata about a verdict; none is message content.
        ``direction`` and ``action`` accept either the enum or its string value.
        ``labels`` is stored as a JSON array.

        Raises
        ------
        ValueError
            If any body-like keyword (``prompt``, ``response``, ``content``,
            ``body``, ``text``, ``message(s)``, ``completion``, ``input``,
            ``output``) is passed. Bodies must never reach the audit log.
        """
        if forbidden:
            smuggled = sorted(set(forbidden) & _BODY_KWARGS)
            unexpected = sorted(set(forbidden) - _BODY_KWARGS)
            if smuggled:
                raise ValueError(
                    "record_decision stores metadata only; refusing body-like "
                    f"argument(s): {', '.join(smuggled)}. "
                    "Prompt/response text must never be audited (zero-retention)."
                )
            raise ValueError(
                f"record_decision got unexpected keyword(s): {', '.join(unexpected)}"
            )

        labels_json = json.dumps(list(labels)) if labels is not None else None
        cur = self._conn.execute(
            """
            INSERT INTO decisions (
                ts, identity, tenant, model, direction, guard, action,
                score, reason, labels, latency_ms, prompt_tokens, completion_tokens
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                time.time(),
                identity,
                tenant,
                model,
                _coerce_enum_value(direction),
                guard,
                _coerce_enum_value(action),
                score,
                reason,
                labels_json,
                latency_ms,
                prompt_tokens,
                completion_tokens,
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def record_config_change(self, actor: str, change: dict[str, Any]) -> int:
        """Append one config-change row and return its row id.

        ``change`` is serialized as JSON with secret-looking values redacted
        (keys are always preserved so the trail shows what changed). Pass at
        least the changed keys / action.
        """
        safe = _redact_change(dict(change))
        cur = self._conn.execute(
            "INSERT INTO config_changes (ts, actor, change) VALUES (?, ?, ?)",
            (time.time(), actor, json.dumps(safe, default=str)),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    # -- reads ----------------------------------------------------------------

    def query(
        self,
        *,
        tenant: str | None = None,
        identity: str | None = None,
        action: Action | str | None = None,
        since: float | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return matching decision rows, newest first, for the dashboard.

        Filters are ANDed. ``since`` is an inclusive lower bound on the row
        timestamp (epoch seconds). ``labels`` are decoded back into a list.
        """
        clauses: list[str] = []
        params: list[Any] = []
        if tenant is not None:
            clauses.append("tenant = ?")
            params.append(tenant)
        if identity is not None:
            clauses.append("identity = ?")
            params.append(identity)
        if action is not None:
            clauses.append("action = ?")
            params.append(_coerce_enum_value(action))
        if since is not None:
            clauses.append("ts >= ?")
            params.append(since)

        sql = "SELECT * FROM decisions"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)

        rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def query_config_changes(
        self,
        *,
        actor: str | None = None,
        since: float | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return matching config-change rows, newest first.

        ``change`` is decoded back from JSON into a dict.
        """
        clauses: list[str] = []
        params: list[Any] = []
        if actor is not None:
            clauses.append("actor = ?")
            params.append(actor)
        if since is not None:
            clauses.append("ts >= ?")
            params.append(since)

        sql = "SELECT * FROM config_changes"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)

        out: list[dict[str, Any]] = []
        for r in self._conn.execute(sql, params).fetchall():
            row = dict(r)
            row["change"] = json.loads(row["change"]) if row["change"] else {}
            out.append(row)
        return out

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        """Convert a decision row to a dict, decoding the JSON labels field."""
        data = dict(row)
        data["labels"] = json.loads(data["labels"]) if data["labels"] else []
        return data

    # -- lifecycle ------------------------------------------------------------

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

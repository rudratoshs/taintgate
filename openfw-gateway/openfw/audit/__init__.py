"""Append-only, metadata-only audit log for Open AI-Firewall.

This feature records *what was decided*, never *what was said*. One row per
request decision, one row per config change. No prompt or response bodies are
ever stored (zero-retention, see blueprint §2). The log exposes no update or
delete method: it is append-only by construction.
"""

from openfw.audit.log import AuditLog

__all__ = ["AuditLog"]

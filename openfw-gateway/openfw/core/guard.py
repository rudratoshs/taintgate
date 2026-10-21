"""The guard interface every inspection feature implements.

A Guard inspects a :class:`GuardRequest` and returns a :class:`GuardVerdict`.
It must be:
  * pure w.r.t. its input (no mutation of the request),
  * fail-closed: if ``inspect`` raises, the pipeline treats it as BLOCK
    (enforced by the pipeline, not the guard — see openfw.pipeline),
  * cheap to construct; load models lazily on first ``inspect``.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from openfw.core.types import GuardRequest, GuardVerdict


@runtime_checkable
class Guard(Protocol):
    #: stable, unique identifier used in verdicts, config and audit
    name: str

    def inspect(self, request: GuardRequest) -> GuardVerdict:
        """Return a verdict for ``request``. Must not mutate it."""
        ...

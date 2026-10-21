"""The gateway — the composition layer that wires every feature into one
request/response path:

    auth -> risk gate -> INBOUND guards -> cache -> route(backend)
         -> OUTBOUND guards -> audit

It is deliberately thin: each stage is a feature built and tested on its own
(guards, cache, risk, audit, pipeline). The gateway only orders them and keeps
the fail-closed contract end-to-end. The model backend is injected, so the
whole path is testable with no provider key (pass a MockBackend); LiteLLM drops
in later as a real backend.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Protocol, runtime_checkable

from openfw.audit import AuditLog
from openfw.core import Action, Direction, Guard, GuardRequest, GuardVerdict
from openfw.pipeline import Pipeline, PipelineResult


@runtime_checkable
class Backend(Protocol):
    """A model provider. Injected so the gateway needs no key to be tested."""

    def complete(self, request: GuardRequest) -> str: ...


class MockBackend:
    """Deterministic backend for tests/demos. Echoes, or returns a canned reply."""

    def __init__(self, reply: str | Callable[[GuardRequest], str] = "ok") -> None:
        self._reply = reply

    def complete(self, request: GuardRequest) -> str:
        if callable(self._reply):
            return self._reply(request)
        return self._reply


@dataclass
class GatewayResult:
    action: Action                       # ALLOW / MASK / BLOCK
    response: str | None                 # model text, or None if blocked
    reason: str = ""
    stage: str = ""                      # where the outcome was decided
    from_cache: bool = False
    inbound: PipelineResult | None = None
    outbound: PipelineResult | None = None
    verdicts: list[GuardVerdict] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action in (Action.ALLOW, Action.MASK)

    @property
    def blocked(self) -> bool:
        return self.action is Action.BLOCK


def _subject(request: GuardRequest) -> str:
    return request.identity or request.tenant or "anonymous"


class FirewallGateway:
    """Compose the features. Everything except ``backend`` is optional; omit a
    stage and it is simply skipped."""

    def __init__(
        self,
        backend: Backend,
        *,
        inbound_guards: list[Guard] | None = None,
        outbound_guards: list[Guard] | None = None,
        cache=None,          # openfw.govern.cache.CacheStore
        risk=None,           # openfw.govern.risk.RiskEngine
        audit: AuditLog | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.backend = backend
        self.inbound = Pipeline(inbound_guards or [])
        self.outbound = Pipeline(outbound_guards or [])
        self.cache = cache
        self.risk = risk
        self.audit = audit
        self.clock = clock

    # -- audit helper ---------------------------------------------------------
    def _audit(
        self,
        request: GuardRequest,
        direction: Direction,
        verdict: GuardVerdict | None,
        latency_ms: float,
    ) -> None:
        if self.audit is None:
            return
        v = verdict
        self.audit.record_decision(
            identity=request.identity,
            tenant=request.tenant,
            model=request.model,
            direction=direction,
            guard=(v.guard if v else "pipeline"),
            action=(v.action.value if v else Action.ALLOW.value),
            score=(v.score if v else 0.0),
            reason=(v.reason if v else ""),
            labels=(list(v.labels) if v else []),
            latency_ms=round(latency_ms, 3),
            prompt_tokens=0,
            completion_tokens=0,
        )

    # -- main path ------------------------------------------------------------
    def handle(self, request: GuardRequest) -> GatewayResult:
        start = self.clock()
        subject = _subject(request)

        # 1. risk gate — an already-blocked subject never reaches the model
        if self.risk is not None and self.risk.is_blocked(subject):
            res = GatewayResult(
                Action.BLOCK, None, reason="subject is risk-blocked", stage="risk"
            )
            self._audit(
                request,
                Direction.INBOUND,
                GuardVerdict.block("risk", reason=res.reason),
                (self.clock() - start) * 1000,
            )
            return res

        # 2. inbound inspection (fail-closed inside Pipeline)
        inbound = self.inbound.run(request)
        if inbound.blocked:
            if self.risk is not None:
                self.risk.record(subject)        # feed the risk engine
            v = inbound.blocking_verdict
            self._audit(request, Direction.INBOUND, v, (self.clock() - start) * 1000)
            return GatewayResult(
                Action.BLOCK, None,
                reason=(v.reason if v else "blocked inbound"),
                stage="inbound",
                inbound=inbound,
                verdicts=inbound.verdicts,
            )
        routed = inbound.request                 # possibly mask-transformed

        # 3. cache — a HIT still goes through outbound inspection (never
        #    pre-approved: CacheHit.inspected is False by contract)
        from_cache = False
        response: str | None = None
        if self.cache is not None:
            hit = self.cache.get(routed)
            if hit is not None and not hit.inspected:
                response = hit.response
                from_cache = True

        # 4. route to the model backend if not served from cache
        if response is None:
            response = self.backend.complete(routed)

        # 5. outbound inspection on the response
        reply_req = GuardRequest(
            messages=[_assistant(response)],
            direction=Direction.OUTBOUND,
            model=request.model,
            identity=request.identity,
            tenant=request.tenant,
            metadata=request.metadata,
        )
        outbound = self.outbound.run(reply_req)
        if outbound.blocked:
            if self.risk is not None:
                self.risk.record(subject)
            v = outbound.blocking_verdict
            self._audit(request, Direction.OUTBOUND, v, (self.clock() - start) * 1000)
            return GatewayResult(
                Action.BLOCK, None,
                reason=(v.reason if v else "blocked outbound"),
                stage="outbound",
                inbound=inbound,
                outbound=outbound,
                verdicts=inbound.verdicts + outbound.verdicts,
            )

        # outbound may have masked the response (e.g. PII in the reply)
        final = outbound.request.text()

        # 6. populate cache only with an inspected, non-cached response
        if self.cache is not None and not from_cache:
            self.cache.put(routed, final)

        action = Action.MASK if (inbound.action is Action.MASK or
                                 outbound.action is Action.MASK) else Action.ALLOW
        self._audit(request, Direction.OUTBOUND, None, (self.clock() - start) * 1000)
        return GatewayResult(
            action, final,
            stage="served",
            from_cache=from_cache,
            inbound=inbound,
            outbound=outbound,
            verdicts=inbound.verdicts + outbound.verdicts,
        )


def _assistant(text: str):
    from openfw.core import Message, Role

    return Message(Role.ASSISTANT, text)

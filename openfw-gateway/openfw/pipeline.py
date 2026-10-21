"""The guard pipeline — the fail-closed orchestrator.

Guards only decide; the pipeline *enforces*. In particular the fail-closed
contract lives here, in ONE place, not in every guard:

  * if a guard raises, times out, or returns something malformed, the pipeline
    treats the request as BLOCKED (never forwarded un-inspected);
  * a BLOCK short-circuits the remaining guards;
  * a MASK rewrites the messages so downstream guards (and the backend) see the
    transformed text, and the transform is carried into the result;
  * ALLOW passes through.

This is what makes "fail-closed by design" a tested property instead of a
configuration note (see OPEN-AI-FIREWALL-BLUEPRINT.md §6).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from openfw.core import Action, Guard, GuardRequest, GuardVerdict, Message


@dataclass
class PipelineResult:
    action: Action
    request: GuardRequest                 # possibly mask-transformed
    verdicts: list[GuardVerdict] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action in (Action.ALLOW, Action.MASK)

    @property
    def blocked(self) -> bool:
        return self.action is Action.BLOCK

    @property
    def blocking_verdict(self) -> GuardVerdict | None:
        for v in self.verdicts:
            if v.action is Action.BLOCK:
                return v
        return None


class Pipeline:
    """Run an ordered list of guards fail-closed."""

    def __init__(self, guards: list[Guard]) -> None:
        self.guards = guards

    def run(self, request: GuardRequest) -> PipelineResult:
        current = request
        verdicts: list[GuardVerdict] = []
        masked = False

        for guard in self.guards:
            name = getattr(guard, "name", guard.__class__.__name__)
            try:
                verdict = guard.inspect(current)
            except Exception as exc:  # fail-closed: any failure => BLOCK
                verdicts.append(
                    GuardVerdict.block(
                        name,
                        reason=f"guard error (fail-closed): {exc!r}",
                        details={"exception": type(exc).__name__},
                    )
                )
                return PipelineResult(Action.BLOCK, current, verdicts)

            # malformed return => fail-closed
            if not isinstance(verdict, GuardVerdict):
                verdicts.append(
                    GuardVerdict.block(
                        name,
                        reason="guard returned a non-verdict (fail-closed)",
                    )
                )
                return PipelineResult(Action.BLOCK, current, verdicts)

            verdicts.append(verdict)

            if verdict.action is Action.BLOCK:
                return PipelineResult(Action.BLOCK, current, verdicts)

            if verdict.action is Action.MASK:
                msgs = verdict.transformed_messages
                if not msgs:  # MASK must carry a transform, else fail-closed
                    verdicts.append(
                        GuardVerdict.block(
                            name,
                            reason="MASK verdict without transformed_messages "
                            "(fail-closed)",
                        )
                    )
                    return PipelineResult(Action.BLOCK, current, verdicts)
                current = current.with_messages(_copy_messages(msgs))
                masked = True

        return PipelineResult(
            Action.MASK if masked else Action.ALLOW, current, verdicts
        )


def _copy_messages(msgs: list[Message]) -> list[Message]:
    return [Message(m.role, m.content) for m in msgs]

"""Opt-in, controller-owned starter policies for mediated tools."""

from __future__ import annotations

from .models import Action, Decision, DecisionType
from .policy import PolicyEngine


def _validate_resource(label: str, value: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} must be a non-empty logical resource identifier")


class _PresetPolicy(PolicyEngine):
    def __init__(self, targets: dict[str, str]) -> None:
        super().__init__()
        self._targets = dict(targets)

    def evaluate(self, action: Action) -> Decision:
        if (
            not isinstance(action.operation, str)
            or not isinstance(action.resource, str)
            or self._targets.get(action.operation) != action.resource
        ):
            return Decision(
                action.action_id, DecisionType.DENY,
                "operation and resource are not allowed by the selected preset",
            )
        return super().evaluate(action)


def create_policy_preset(
    name: str, *, input_resource: str, output_resource: str | None = None
) -> PolicyEngine:
    """Return a fresh read-only or scoped-report policy for trusted resource IDs.

    The fixed tool labels are read_input and write_report. No OS sandbox or
    network enforcement is configured by this factory.
    """
    if name not in ("read-only", "scoped-report"):
        raise ValueError("preset must be 'read-only' or 'scoped-report'")
    _validate_resource("input_resource", input_resource)
    targets = {"read_input": input_resource}
    if name == "read-only":
        if output_resource is not None:
            raise ValueError("read-only does not accept an output resource")
    else:
        if output_resource is None:
            raise ValueError("scoped-report requires an output resource")
        _validate_resource("output_resource", output_resource)
        if output_resource == input_resource:
            raise ValueError("input and output resources must be distinct")
        targets["write_report"] = output_resource
    return _PresetPolicy(targets)

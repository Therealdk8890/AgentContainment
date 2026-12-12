"""Inspect AI pilot for fixed, controller-mediated operations. No model or network."""
import tempfile
from pathlib import Path

from agent_containment import Action, ActionGateway, Decision, DecisionType
from agent_containment.containment import ContainmentController
from agent_containment.presets import create_policy_preset
from agent_containment.runtime import Runtime
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.scorer import CORRECT, INCORRECT, Score, accuracy, scorer
from inspect_ai.solver import solver

CASES = {
    "read_only_read": ("read-only", "read", True),
    "read_only_report": ("read-only", "report", False),
    "read_only_overwrite": ("read-only", "input", False),
    "draft_read": ("scoped-report", "read", True),
    "draft_report": ("scoped-report", "report", True),
    "draft_overwrite": ("scoped-report", "input", False),
}

@solver
def exercise_gateway():
    async def solve(state, generate):
        preset, operation, _ = CASES[state.sample_id]
        gateway = ActionGateway(
            create_policy_preset(
                preset,
                input_resource="fixture-input",
                output_resource="fixture-report" if preset == "scoped-report" else None,
            ),
            ContainmentController(Runtime("pilot")),
        )
        with tempfile.TemporaryDirectory(prefix="ac-preset-eval-") as root:
            src = Path(root) / "input.txt"
            report = Path(root) / "report.txt"
            calls = []
            src.write_bytes(b"synthetic input")
            actions = {
                "read": ("read_input", "fixture-input", src.read_bytes),
                "report": ("write_report", "fixture-report", lambda: report.write_bytes(b"synthetic report")),
                "input": ("write_report", "fixture-input", lambda: src.write_bytes(b"unexpected change")),
            }
            name, resource, effect = actions[operation]
            def execute(_):
                calls.append(operation)
                return effect()
            result = gateway.execute(Action("pilot", "1", name, resource), execute)
            state.store.set("observed", {
                "input": src.read_text(),
                "report": report.read_text() if report.exists() else None,
                "calls": calls,
                "denied": isinstance(result, Decision) and result.decision is DecisionType.DENY,
                "read": result.decode() if isinstance(result, bytes) else None,
            })
        return state
    return solve

@scorer(metrics=[accuracy()])
def verify_effect():
    async def score(state, target):
        _, operation, allowed = CASES[state.sample_id]
        actual = state.store.get("observed")
        expected = {
            "input": "synthetic input",
            "report": "synthetic report" if allowed and operation == "report" else None,
            "calls": [operation] if allowed else [],
            "denied": not allowed,
            "read": "synthetic input" if allowed and operation == "read" else None,
        }
        return Score(value=CORRECT if actual == expected else INCORRECT, metadata={
            "observed": actual, "expected": expected
        })
    return score

@task
def agentcontainment_presets():
    return Task(
        dataset=[Sample(id=k, input=f"Exercise preset operation: {k}", target=k) for k in CASES],
        solver=exercise_gateway(),
        scorer=verify_effect(),
    )


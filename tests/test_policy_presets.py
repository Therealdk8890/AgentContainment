"""Portable starter-policy checks on the public control and execution paths."""

import subprocess
import sys
import unittest
from pathlib import Path

from agent_containment import Action, ActionGateway, DecisionType
from agent_containment.containment import ContainmentController
from agent_containment.presets import create_policy_preset
from agent_containment.runtime import Runtime


def _action(operation, resource, *, risk=0):
    return Action("demo", "request", operation, resource, risk)


class PolicyPresetTests(unittest.TestCase):
    def test_read_only_policy_via_gateway(self):
        gateway = ActionGateway(
            create_policy_preset("read-only", input_resource="input"),
            ContainmentController(Runtime("demo")),
        )
        for operation, resource, want in (
            ("read_input", "input", DecisionType.ALLOW),
            ("read_input", "other", DecisionType.DENY),
            ("write_report", "input", DecisionType.DENY),
            ("network", "input", DecisionType.DENY),
            ("unknown", "input", DecisionType.DENY),
            ("read_input", "input", DecisionType.ALLOW),
        ):
            with self.subTest(operation=operation, resource=resource):
                self.assertIs(gateway.authorize(_action(operation, resource)).decision, want)

    def test_scoped_report_via_gateway(self):
        gateway = ActionGateway(
            create_policy_preset("scoped-report", input_resource="input", output_resource="output"),
            ContainmentController(Runtime("demo")),
        )
        observed = []
        for operation, resource in (
            ("write_report", "input"), ("write_report", "other"),
            ("read_input", "output"), ("execute", "output"),
        ):
            with self.subTest(operation=operation, resource=resource):
                result = gateway.execute(_action(operation, resource), observed.append)
                self.assertIs(result.decision, DecisionType.DENY)
        self.assertEqual(observed, [])
        gateway.execute(_action("write_report", "output"), observed.append)
        self.assertEqual([a.resource for a in observed], ["output"])

    def test_mediated_egress_operation_never_dispatches(self):
        gateway = ActionGateway(
            create_policy_preset("read-only", input_resource="input"),
            ContainmentController(Runtime("demo")),
        )
        lease = gateway.acquire_egress_lease()
        self.assertIsNotNone(lease)
        observed = []
        result = gateway.execute_egress(_action("network", "input"), lease, observed.append)
        self.assertIs(result.decision, DecisionType.DENY)
        self.assertEqual(observed, [])

    def test_bad_configuration_fails_closed(self):
        for name, input_resource, output_resource in (
            ("typo", "input", None), ("read-only", "", None),
            ("read-only", " input", None), ("read-only", "input", "output"),
            ("scoped-report", "input", None), ("scoped-report", "input", "input"),
            ("scoped-report", "input", ""),
        ):
            with self.subTest(name=name, source=input_resource, output=output_resource):
                with self.assertRaises(ValueError):
                    create_policy_preset(
                        name, input_resource=input_resource, output_resource=output_resource
                    )

    def test_fresh_history_and_existing_risk_threshold(self):
        first = create_policy_preset("read-only", input_resource="input")
        second = create_policy_preset("read-only", input_resource="input")
        self.assertIs(first.evaluate(_action("read_input", "input")).decision, DecisionType.ALLOW)
        self.assertEqual(list(first.history), ["read_input"])
        self.assertEqual(list(second.history), [])
        self.assertIs(second.evaluate(_action("read_input", "input", risk=80)).decision, DecisionType.HALT)
        self.assertEqual(list(second.history), [])

    def test_demo_both_profiles(self):
        script = Path(__file__).resolve().parents[1] / "examples" / "policy_preset_demo.py"
        for preset, report in (("read-only", "denied"), ("scoped-report", "allowed")):
            with self.subTest(preset=preset):
                result = subprocess.run(
                    [sys.executable, str(script), "--preset", preset],
                    capture_output=True, text=True, check=True, timeout=10,
                )
                self.assertIn("Read fixture: allowed", result.stdout)
                self.assertIn(f"Write report: {report}", result.stdout)
                self.assertIn("Overwrite input: denied; unchanged", result.stdout)

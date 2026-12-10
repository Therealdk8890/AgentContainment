"""Run an opted-in starter policy against a disposable, local-only fixture."""
import argparse
import tempfile
from pathlib import Path

from agent_containment import Action, ActionGateway, Decision, DecisionType
from agent_containment.containment import ContainmentController
from agent_containment.presets import create_policy_preset
from agent_containment.runtime import Runtime


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preset", choices=("read-only", "scoped-report"), required=True)
    preset = parser.parse_args().preset
    report_allowed = preset == "scoped-report"

    gateway = ActionGateway(
        create_policy_preset(
            preset,
            input_resource="demo-input",
            output_resource="demo-report" if report_allowed else None,
        ),
        ContainmentController(Runtime("demo")),
    )

    with tempfile.TemporaryDirectory(prefix="agentcontainment-preset-") as scratch:
        source = Path(scratch) / "input.txt"
        report = Path(scratch) / "report.txt"
        source.write_text("example input", encoding="utf-8")
        read = gateway.execute(
            Action("demo", "1", "read_input", "demo-input"),
            lambda _: source.read_text(encoding="utf-8"),
        )
        report_result = gateway.execute(
            Action("demo", "2", "write_report", "demo-report"),
            lambda _: report.write_text("example draft", encoding="utf-8"),
        )
        overwrite = gateway.execute(
            Action("demo", "3", "write_report", "demo-input"),
            lambda _: source.write_text("changed", encoding="utf-8"),
        )

        report_written = report.exists()
        read_ok = read == "example input"
        if report_allowed:
            report_ok = (
                isinstance(report_result, int) and report_written
                and report.read_text(encoding="utf-8") == "example draft"
            )
        else:
            report_ok = (
                isinstance(report_result, Decision)
                and report_result.decision is DecisionType.DENY and not report_written
            )
        input_ok = (
            isinstance(overwrite, Decision) and overwrite.decision is DecisionType.DENY
            and source.read_text(encoding="utf-8") == "example input"
        )
        print("Read fixture: " + ("allowed" if read_ok else "unexpected"))
        print("Write report: " + (("allowed" if report_allowed else "denied") if report_ok else "unexpected"))
        print("Overwrite input: " + ("denied; unchanged" if input_ok else "unexpected"))
        return 0 if read_ok and report_ok and input_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

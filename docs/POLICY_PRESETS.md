# Starter policies for mediated tools

These presets are available starting with AgentContainment 0.1.4.
Choose a preset in the trusted controller instead of writing an action policy
from scratch. Existing registrations and daemon defaults do not change.

| Preset | Allowed operation and exact logical resource |
| --- | --- |
| `read-only` | `read_input` on the configured input |
| Draft report (`scoped-report`) | `read_input` on the input and `write_report` on a distinct configured output |

Other operation/resource pairs return `DENY` without halting the agent. An
otherwise allowed pair still goes through the existing risk policy, which can
halt it. Invalid preset configuration raises `ValueError`; there is no
fallback to the default policy.

To try the included demo, use the source checkout for the version you want to evaluate (the demo script is not installed with the wheel). From the repository root after an editable install, pick a demo:

```sh
python examples/policy_preset_demo.py --preset read-only
python examples/policy_preset_demo.py --preset scoped-report
```

Both commands use a temporary fixture, read it, and confirm a request to
overwrite the input is denied and the input is unchanged. Only Draft report
creates the separate temporary report. The demo removes its files on exit
and does not use credentials or the network.

In your own integration, select the policy when constructing the gateway:

```python
from agent_containment import Action, ActionGateway, DecisionType
from agent_containment.containment import ContainmentController
from agent_containment.presets import create_policy_preset
from agent_containment.runtime import Runtime

gateway = ActionGateway(
    create_policy_preset(
        "scoped-report", input_resource="demo-input", output_resource="demo-report"
    ),
    ContainmentController(Runtime("demo")),
)
assert gateway.authorize(
    Action("demo", "1", "read_input", "demo-input")
).decision is DecisionType.ALLOW
assert gateway.authorize(
    Action("demo", "2", "write_report", "demo-input")
).decision is DecisionType.DENY
```

This example checks decisions only. For actual tools, use the existing
execution boundary (`ActionGateway.execute` or your equivalent
controller-mediated execution path) rather than treating a decision as a
reusable permission. The stock standalone daemon has no preset selector;
configure presets through a trusted Python integration, not an agent message
or registration payload. A custom controller can also pass the policy to
`ContainmentService.register`; all existing agent authentication requirements
still apply.

Map the input and report IDs to narrowly scoped resources in trusted code. Do
not let a model supply the operation label, choose the underlying file path
or dispatch an arbitrary callback for an allowed label. For example, the
`write_report` handler should write a fixed disposable output, not honor a
caller-supplied destination.

These presets do not validate filesystem paths or prevent unmediated shell,
filesystem or socket access. Keep the controller outside the worker trust
boundary. Give the worker a dedicated workspace without sensitive mounts or
credentials; disable its outbound network access in the host or sandbox
separately if not needed. The portable example needs no Linux privileges;
kernel containment needs a separately configured and validated host. See
[OS-level containment](OS_LEVEL_CONTAINMENT.md) and
[egress containment](EGRESS_CONTAINMENT.md).

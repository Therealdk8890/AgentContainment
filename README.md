# AgentContainment

[![tests](https://github.com/Therealdk8890/AgentContainment/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Therealdk8890/AgentContainment/actions/workflows/tests.yml)
[![hermetic-security](https://github.com/Therealdk8890/AgentContainment/actions/workflows/hermetic-security.yml/badge.svg?branch=main)](https://github.com/Therealdk8890/AgentContainment/actions/workflows/hermetic-security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/agentcontainment?label=PyPI)](https://pypi.org/project/agentcontainment/)
[![Python](https://img.shields.io/pypi/pyversions/agentcontainment?label=Python)](https://pypi.org/project/agentcontainment/)

**Let an agent read a file and write a report while protecting the original.**

The controller checks each action routed through the gateway against a policy.
It owns the execution lease and can revoke it.

## Try two policies locally

Use Python 3.11+ in a fresh environment. The [demo](examples/policy_preset_demo.py)
uses temporary files and needs no privileged host setup.

```bash
git clone https://github.com/Therealdk8890/AgentContainment.git
cd AgentContainment
python -m pip install .
python examples/policy_preset_demo.py --preset read-only
python examples/policy_preset_demo.py --preset scoped-report
```

| Action | `read-only` | `scoped-report` |
| --- | --- | --- |
| Read the fixture | Allowed | Allowed |
| Write a separate report | Denied | Allowed |
| Overwrite the fixture | Denied | Denied |

## What this proves

The demo checks requests routed through the action gateway. It leaves the
original file unchanged. An agent with direct filesystem access can bypass
the gateway. Use the separate [Linux host proof](docs/OPERATIONS.md#reproduce-the-host-boundary-proof)
to evaluate process containment on an isolated host.

## Install the library

```bash
python -m pip install agentcontainment
python -c "from agent_containment import ActionGateway"
```

Use [WarrantKit](https://github.com/Therealdk8890/WarrantKit) for signed
permissions tied to a runtime epoch.

- [Choose a policy](docs/POLICY_PRESETS.md) · [Controller and enforcement](docs/CONTROLLER_GUIDE.md)
- [Install, test and verify](docs/OPERATIONS.md) · [Security contract](docs/SECURITY_CONTRACT.md)
- [Commercial scope](docs/NOBODYSYSTEMS.md) · [Contribute](CONTRIBUTING.md) · [Apache-2.0](LICENSE)

Copyright 2026 Daniel Paul Kissel

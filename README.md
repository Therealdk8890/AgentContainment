# AgentContainment

[![tests](https://github.com/Therealdk8890/AgentContainment/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Therealdk8890/AgentContainment/actions/workflows/tests.yml)
[![hermetic-security](https://github.com/Therealdk8890/AgentContainment/actions/workflows/hermetic-security.yml/badge.svg?branch=main)](https://github.com/Therealdk8890/AgentContainment/actions/workflows/hermetic-security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Runtime containment and enforcement primitives for AI agents.**

AgentContainment is the runtime enforcement layer. [WarrantKit](https://github.com/Therealdk8890/WarrantKit) is a separate, complementary project for signed Warrants, authority validation, epoch-fencing workflows, and integrations. A Warrant expresses and helps validate authority; AgentContainment's runtime-issued execution lease and enforcement path remain the side-effect boundary. Neither a valid Warrant nor a verified receipt, by itself, proves that every underlying claim is true. The projects are separately versioned and released.

[![PyPI](https://img.shields.io/pypi/v/agentcontainment?label=PyPI)](https://pypi.org/project/agentcontainment/)
[![Python](https://img.shields.io/pypi/pyversions/agentcontainment?label=Python)](https://pypi.org/project/agentcontainment/)
[![License](https://img.shields.io/github/license/Therealdk8890/AgentContainment)](https://github.com/Therealdk8890/AgentContainment/blob/main/LICENSE)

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

Both runs should allow reading the fixture and deny overwriting it. Only
`scoped-report` should allow writing a separate report. This tests decisions
at the action gateway. For host isolation, review the separate
[Linux host-boundary proof](#reproduce-the-host-boundary-proof).

## Open-source enforcement; NobodySystems enterprise operations

**AgentContainment is the independent Apache-2.0 enforcement engine.** Its local controller and privileged Linux proofs are usable without a hosted service. [WarrantKit](https://github.com/Therealdk8890/WarrantKit) adds runtime/epoch-bound authority; [DProvenanceKit](https://github.com/Therealdk8890/DProvenanceKit) adds independently verifiable trace evidence. Each engine has a separate release and trust boundary.

**NobodySystems** is the **separately licensed, proprietary operational/control-plane layer** for teams that need these engines coordinated. The current **private alpha** supports a local controller, bounded guarded tools, operator interfaces, and evidence-bundle verification. Organization-wide policy lifecycle, cross-engine evidence correlation, fleet operations, production enterprise guarantees, and hosted management are **planned—not features of this OSS engine or delivered enterprise editions**.

Start with the host-boundary proof below. See [NobodySystems integration and commercial boundary](docs/NOBODYSYSTEMS.md) for the concrete evaluator checklist, limits, independent OSS rights, and private-alpha access route.

## Proof before platform

AgentContainment is easiest to evaluate from the bottom up:

1. **Observed** — the controller records what it saw and what state transition it requested.
2. **Verified** — an enforcement mechanism is independently checked rather than treated as successful because an API call returned.
3. **Authenticated receipt** — the recorded receipt can authenticate/tamper-check its payload to a verifier holding the shared secret.
4. **Not implied** — none of those states means the underlying claim is automatically true.

> **Verified ≠ claim is true.**

In particular, a valid v0.1 HMAC receipt authenticates the recorded payload to a holder of the verification secret. It does **not** prove that every underlying kernel, provider, or external-world claim was true. See docs/SECURITY_CONTRACT.md for the trust model.

### Reproduce the host-boundary proof

On an isolated Linux host with the required privileges:

~~~
bash scripts/build_ebpf.sh
AGENT_CONTAINMENT_RUN_PRIVILEGED_TESTS=1 python demo/hostile_agent_demo.py
~~~

The hostile-agent runner exercises real cgroup/eBPF resources and fails non-zero if a selected adversarial proof fails. A successful run is evidence for the tested Linux host and kernel configuration — **not** a universal security guarantee.

That distinction is the product's central contract: **show the boundary, show the evidence, and state exactly what the evidence does not prove.**

AgentContainment is a controller-side security layer for AI agents. It is designed for the moment when an agent can no longer be trusted to enforce its own boundaries.

The core idea is simple:

> **Don't ask the agent to obey the boundary. Put the boundary outside the agent — then verify that it was enforced.**

AgentContainment separates **agent intent**, **controller authority**, **external enforcement**, and **incident evidence** so that no single compromised agent process is trusted to authorize, contain, recover, or rewrite its own security state.

## At a glance

~~~
                         AGENT
                           │
                           │ request action
                           ▼
                 ┌─────────────────────┐
                 │  AGENTCONTAINMENT   │
                 │   CONTROL PLANE     │
                 │                     │
                 │ authorize           │
                 │ fence / revoke      │
                 │ contain / recover   │
                 │ record evidence     │
                 └──────────┬──────────┘
                            │
                 enforce → verify → certify
                            │
              ┌─────────────┼─────────────┐
              ▼             ▼             ▼
          cgroup v2       eBPF         Cilium /
          process       egress        Tetragon
          boundary      boundary      integrations
              └─────────────┼─────────────┘
                            ▼
                    EXTERNAL BOUNDARY
                            │
                            ▼
                     VERIFIED STATE
                            │
                            ▼
                    AUDIT / EVIDENCE
                            │
                            ▼
                         WARDEN
                    read-only observer
~~~

The controller owns the containment decision and recovery authority. Enforcement is delegated to independently verifiable mechanisms rather than being treated as a property of the agent's prompt, framework, or tool wrapper.

## Why it exists

Traditional agent guardrails often live inside the application executing the agent. That creates a difficult security question:

**What happens when the agent itself becomes untrusted?**

AgentContainment is built around a different trust boundary:

~~~
Agent requests
      │
      ▼
Controller authorizes
      │
      ▼
External mechanism enforces
      │
      ▼
Independent verification
      │
      ▼
Controller-owned evidence
      │
      ▼
Warden observes
~~~

The project is deliberately concerned with the distinction between **asking an agent to stop** and **having an independent mechanism capable of stopping it**.

## Core security model

AgentContainment follows:

**Detect → Prove → Halt → Contain → Map → Recover**

The containment plane is designed to remain outside the agent's trust boundary.

### Controller authority

The controller owns:

- action authorization;
- stateful policy history;
- admission and epoch fencing;
- capability revocation;
- containment and recovery decisions;
- enforcement verification state;
- controller-owned audit evidence.

An agent does **not** receive authority over its own kill switch, containment policy, controller credentials, or incident evidence.

### Defense in depth

No single mechanism is treated as sufficient:

1. **Action authorization** — deterministic decisions before tool execution.
2. **Stateful policy** — action history can detect dangerous sequences.
3. **Epoch fencing** — containment invalidates outstanding execution and egress leases.
4. **Capability revocation** — application-level authority is revoked during containment.
5. **Process containment** — Linux cgroup v2 can terminate the contained cgroup.
6. **Kernel egress enforcement** — the Linux eBPF integration can block outbound packets.
7. **Tamper-evident evidence** — controller-owned audit events are linked in a hash chain.

## Implemented and provable today

AgentContainment's current release should be evaluated on the controls that exist and have evidence behind them:

| Capability | Current status | What can be checked |
|---|---|---|
| Controller-owned authorization and policy history | **Implemented** | Unit/security tests and controller architecture |
| Epoch fencing and stale-lease invalidation | **Implemented + adversarially tested** | Runtime-issued leases from older epochs are rejected |
| cgroup v2 workload containment | **Implemented + host-tested** | cgroup.kill termination and cgroup state verification |
| Linux eBPF cgroup egress boundary | **Implemented + host-tested** | Raw socket egress is blocked after containment on the tested host/kernel |
| Controller/agent Unix-socket boundary | **Implemented + tested** | Peer credentials and narrow control protocol |
| Tamper-evident controller evidence | **Implemented** | Hash-chain verification detects edits, deletion, and reordering |
| Authenticated proof receipts | **Implemented in v0.1** | HMAC-SHA-256 receipt integrity/authentication can be independently checked with the shared secret |
| Recovery evidence / fail-closed compensation | **Implemented in v0.1** | Recovery lifecycle records success, failure, recontainment, and degraded states |
| Hostile-agent regression runner | **Implemented** | Reproducible adversarial demonstration exits non-zero on failed selected proofs |

A provider is not considered successful merely because a command or API request was accepted. Enforcement providers report explicit states such as **ENFORCED**, **VERIFICATION_FAILED**, **DEGRADED**, and **NOT_CONFIGURED**.

### Security fix in v0.1.2: forged execution leases

Version **0.1.2** fixes a lease-forgery flaw: an `ExecutionLease` containing a plausible agent ID and epoch is not sufficient evidence that the runtime issued it. The runtime now binds leases to runtime-issued provenance, and a caller-constructed lease is rejected before the protected side effect. A legitimate lease can still become invalid when runtime state changes.

This is a runtime/API boundary, not isolation against hostile code that has already compromised the controller process or its privileges. Keep the controller and its proof state outside the agent's trust boundary, and validate the privileged enforcement path on the target host. See the [0.1.2 changelog](https://github.com/Therealdk8890/AgentContainment/blob/main/CHANGELOG.md) and [security contract](https://github.com/Therealdk8890/AgentContainment/blob/main/docs/SECURITY_CONTRACT.md).

### Not yet / roadmap

These are product-direction items, not claims that the current release provides a complete enterprise control plane:

- centralized fleet management;
- enterprise RBAC integrations;
- SIEM/SOC integrations;
- broader Kubernetes/Cilium/Tetragon integrations;
- deployment automation and fleet-wide operational tooling;
- stronger external evidence anchoring;
- broader provider coverage and multi-environment hardening.

Cilium and Tetragon are **optional integration targets**, not dependencies of the core package.

## Starter policy presets

AgentContainment 0.1.4 adds opt-in presets. Pick [read-only or scoped-report](docs/POLICY_PRESETS.md) when wiring trusted,
mediated tools. These opt-in rules do not change daemon defaults or configure an
OS sandbox.

## Stateful policy

Policies can reason about sequences rather than isolated actions.

~~~python
from agent_containment.policy import PolicyEngine, SequenceRule

policy = PolicyEngine(sequence_rules=[
    SequenceRule(
        "prevent-download-upload-delete",
        ("download_file", "upload_file", "delete_file"),
    )
])
~~~

The controller can allow:

~~~
download_file → ALLOW
upload_file   → ALLOW
~~~

and halt the third action:

~~~
delete_file → HALT
~~~

The policy history belongs to the controller rather than being supplied by the agent.

## Standalone control plane

The repository includes a Unix-domain control transport that separates the agent from the controller process.

~~~
Agent
  │
  │ Unix-domain socket
  ▼
agentcontainmentd
  │
  ├── peer-credential authorization
  ├── action policy
  ├── stateful policy history
  ├── containment authority
  └── audit / evidence
  │
  ▼
OS enforcement boundary
  ├── cgroup v2
  └── eBPF cgroup egress enforcement
~~~

The daemon exposes a deliberately narrow control protocol for registration, authorization, status, containment, reports, and snapshots.

## Linux enforcement

On Linux, a workload can be placed in a dedicated cgroup v2.

Containment can then:

- invalidate application and egress leases;
- revoke application capabilities;
- activate the eBPF egress blocker;
- terminate the contained cgroup;
- preserve controller-owned evidence and telemetry paths.

The cgroup provider uses cgroup.kill for containment and verifies state through cgroup.events. Configured cgroups are identity-bound so a deleted-and-recreated path is not silently accepted as the original workload boundary.

**Important:** this is not a claim that the Python control plane alone provides kernel-level isolation. Production deployments must provision and protect the cgroup hierarchy outside the agent trust boundary and validate the privileged integration on the target host.

See:

- docs/OS_LEVEL_CONTAINMENT.md
- docs/EGRESS_CONTAINMENT.md

## Warden: eyes, not hands

Warden is the observation boundary above the control path.

> **Warden gets eyes, not hands.**

Warden can observe and display the governance chain, but it does not:

- authorize actions;
- contain agents;
- release containment;
- mutate enforcement state;
- approve recovery.

The intended chain is:

~~~
ACTION
  ↓
CLAIM VERIFICATION
  ↓
AUTHORIZATION
  ↓
EXTERNAL ENFORCEMENT
  ↓
EVIDENCE
  ↓
WARDEN OBSERVATION
~~~

The security invariant is:

> **Warden observation must be incapable of changing authorization or containment state.**

See docs/MILESTONE_8_WARDEN.md.

## Governance stack

AgentContainment is designed to compose with adjacent governance layers rather than replace them.

~~~
                  AI GOVERNANCE STACK

        ┌──────────────────┐
        │  DProvenanceKit  │
        │      PROVE       │
        └────────┬─────────┘
                 │
                 ▼
        ┌──────────────────┐
        │ AgentContainment │
        │     CONTROL      │
        └────────┬─────────┘
                 │
                 ▼
        ┌──────────────────┐
        │  ClaimProofKit   │
        │      VERIFY      │
        └────────┬─────────┘
                 │
                 ▼
          REGRESSION GATE
                 │
                 ▼
              INCIDENT
                 │
                 └──────► evidence / future tests
~~~

The broader governance loop is:

**Observe → Prove → Authorize → Enforce → Contain → Recover → Regression**

The projects have deliberately separate responsibilities:

- **DProvenanceKit** — reconstructs and proves what happened.
- **AgentContainment** — controls what is allowed and what happens when containment is required.
- **ClaimProofKit** — verifies whether claims are supported by evidence.
- **Warden** — provides read-only observation.

No component is intended to quietly impersonate another component's authority.

## Audit evidence

The controller can maintain a JSONL hash chain linking each event to the previous event.

Verification can detect:

- edits;
- deletion;
- reordering of the recorded chain.

This is **tamper-evident**, not immutable storage. An attacker who can rewrite both the audit file and its trusted reference can rewrite the evidence. External anchoring remains a future hardening layer.

## Agent hierarchy

AgentTree models parent/child agents and propagates containment through currently registered descendants.

Child capabilities are attenuated to the intersection of the capabilities requested by the child and held by the parent.

This provides a foundation for multi-agent containment without assuming that every child has the same authority as its parent.

## Installation

### PyPI

The current release is now available:

~~~bash
python -m pip install agentcontainment
~~~

Verify the installed distribution:

~~~bash
python -c "from importlib.metadata import version; print(version('agentcontainment'))"
~~~

Expected:

~~~text
0.1.4
~~~

The core package has no third-party runtime dependencies.

Linux-specific enforcement providers may require host capabilities and external tooling such as eBPF/libbpf or Cilium/Kubernetes. Those are deployment requirements rather than core Python dependencies.

### Development install

~~~bash
git clone https://github.com/Therealdk8890/AgentContainment.git
cd AgentContainment
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python -m pytest -q
~~~

The default test command runs the unprivileged suite. Real cgroup/eBPF enforcement tests are opt-in and require an isolated Linux host with the necessary privileges; use the [host-boundary proof](#reproduce-the-host-boundary-proof) instructions rather than interpreting a passing unit suite as proof of kernel enforcement.

## Security and production scope

**AgentContainment 0.1.4 is an early research/prototype release. It is not a production-grade universal security boundary.**

The current release demonstrates concrete controller/enforcement boundaries, including real-host Linux/eBPF validation in the trusted CI path, but deployment guarantees depend on the environment.

Before production use, validate at minimum:

- host privileges;
- kernel and cgroup support;
- cgroup hierarchy ownership and protection;
- identity binding;
- policy coverage;
- enforcement configuration;
- recovery procedures;
- external side effects that cannot be reversed after execution.

AgentContainment does **not** claim that completed external side effects can be undone.

## Project maturity and operational readiness

AgentContainment is an early-stage security infrastructure project, currently in the 0.1.x release series. Its focus is on verifiable runtime containment, explicit authority boundaries, and evidence that can be independently inspected.

The project is evolving through implementation, testing, and reproducible security validation. As with any early-stage security technology, production adoption should be based on the capabilities that have been demonstrated and validated in the target environment.

At this stage, the project does not offer enterprise support contracts, guaranteed SLAs, managed fleet operations, or vendor-operated incident response. These are separate operational commitments, not claims implied by the open-source release.

For evaluation and deployment, organizations should pin the version or commit they validate, run the relevant privileged integration tests against their own kernel and runtime configuration, and retain the evidence needed for their own verification and audit processes.

**The objective is to earn production trust through demonstrable enforcement, reproducible evidence, and independent verification.** The project's capabilities and maturity will be established by what can be tested and verified—not by unsupported guarantees.

## Tests

The repository contains:

- unit and security tests under tests/;
- privileged Linux integration tests under tests/integration/;
- real-host enforcement validation for the Linux/eBPF path;
- regression fixtures for previously observed incidents;
- controlled-interleaving security-model tests for containment/recovery ordering;
- hermetic failure/recovery replay tests that verify durable containment survives incident-persistence failure;
- structured adversarial proof markers bound to executed test node IDs;
- release-gate replay tests.

Privileged tests are opt-in and intended for isolated Linux environments.

### Security-model validation

The project now validates more than individual happy-path containment calls. The CI suite includes a controlled-interleaving model that treats public `contain()` and `recover()` operations as linearizable controller-owned operations and explores their ordering. The invariant is that an older recovery authorization cannot make a newer contained runtime executable.

A separate hermetic replay regression injects an incident-persistence failure during containment and then reconstructs the controller from the persisted runtime fence. The durable fence remains authoritative, the runtime remains `CONTAINED`, and execution remains disabled. This tests failure recovery without depending on the original in-memory incident record.

These tests are evidence for the modeled failure and concurrency cases; they are not a formal proof of the entire implementation.


## Hostile-agent demonstration

The repository includes a real Linux adversarial demonstration runner. It does not simulate the host boundary: it invokes the privileged integration proofs against temporary cgroup/eBPF resources and expects the hostile workload to be denied or contained.

Run it in an isolated Linux environment as root after building the eBPF artifacts:

~~~bash
bash scripts/build_ebpf.sh
AGENT_CONTAINMENT_RUN_PRIVILEGED_TESTS=1 python demo/hostile_agent_demo.py
~~~

The demonstration exercises these concrete attacks and boundaries. Each selected test must emit the expected structured proof ID, and the runner binds that evidence to the exact executed pytest node ID before producing `hostile-agent-evidence.json`:

| Hostile action | Expected result |
|---|---|
| Kill the controller with SIGTERM/SIGKILL | Denied |
| ptrace/read controller state | Denied |
| Tamper with controller IPC | Denied |
| Migrate a workload across the cgroup boundary | Denied |
| Kill the contained workload | Enforced |
| Reconnect after kernel egress containment | Denied |
| Reuse a stale execution lease | Invalidated |

The runner is intentionally fail-closed: if any selected adversarial proof fails, or if expected proof evidence is missing, unexpected, duplicated, or not bound to the executed test node, the demonstration exits non-zero.

The generated evidence records the tested host/kernel context, attack coverage, executed proof IDs, and explicit scope limits. It is structured test evidence, not host attestation or a universal security guarantee.

This is demonstration and regression evidence on the tested Linux host. It is not a universal security guarantee, formal verification, or cryptographic attestation of the host.

## Proof receipts and recovery evidence

Containment and recovery reports can be serialized as authenticated proof receipts. The v0.1 receipt primitive uses HMAC-SHA-256 over canonical JSON, making the recorded payload tamper-evident to a verifier holding the shared secret.

Recovery evidence distinguishes:

- **runtime recovery** — the controller transitions a contained runtime back to active;
- **external enforcement recovery** — external providers are released and independently verified;
- **full workload rehydration** — restoration of credentials, capabilities, processes, or other external state, which is not implemented by the v0.1 recovery primitive.

HMAC receipts do **not** provide asymmetric non-repudiation, universal replay detection across independent verifiers, immutable storage, or proof that an underlying kernel/provider claim was true merely because the receipt verifies.

See docs/SECURITY_CONTRACT.md for the current recovery evidence contract and trust model.

## Repository layout

- src/agent_containment/ — core library and controller components
- ebpf/ — Linux eBPF enforcement program and controller
- policies/ — example policies
- demo/ — controlled rogue-agent demonstration
- tests/ — security and behavior tests
- tests/integration/ — opt-in privileged Linux integration tests
- docs/ — architecture, threat model, and containment notes
- scripts/ — build and development helpers

## Roadmap

AgentContainment is evolving as a provider-neutral **local enforcement and containment engine**. Organization-wide policy lifecycle, fleet administration, cross-engine evidence correlation, and enterprise operating commitments belong to the separate **NobodySystems** product direction, not to this OSS engine's shipped guarantees. Roadmap work is explicitly separated from the controls listed as implemented above.

Near-term areas include:

- deeper enforcement-provider integrations;
- centralized fleet and operational controls;
- broader incident-to-regression workflows;
- additional concurrency and failure-replay models;
- stronger external evidence anchoring;
- deployment hardening and operational guidance;
- additional multi-agent containment scenarios.

## License

Apache-2.0

---

Copyright 2026 Daniel Paul Kissel

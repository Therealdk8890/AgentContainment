# Controller and enforcement guide

See [operations](OPERATIONS.md) for installation, tests and host requirements.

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

This is a runtime/API boundary, not isolation against hostile code that has already compromised the controller process or its privileges. Keep the controller and its proof state outside the agent's trust boundary, and validate the privileged enforcement path on the target host. See the [0.1.2 changelog](https://github.com/Therealdk8890/AgentContainment/blob/main/CHANGELOG.md) and [security contract](https://github.com/Therealdk8890/AgentContainment/blob/main/[Security Contract](SECURITY_CONTRACT.md)).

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

AgentContainment 0.1.4 adds opt-in presets. Pick [read-only or scoped-report](POLICY_PRESETS.md) when wiring trusted,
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

- [Os Level Containment](OS_LEVEL_CONTAINMENT.md)
- [Egress Containment](EGRESS_CONTAINMENT.md)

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

See [Milestone 8 Warden](MILESTONE_8_WARDEN.md).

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

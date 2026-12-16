# Installation and verification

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
python -m pip install -e . pytest
python -m pytest -q
~~~

The default test command runs the unprivileged suite. Real cgroup/eBPF enforcement tests are opt-in and require an isolated Linux host with the necessary privileges; use the [host-boundary proof](#reproduce-the-host-boundary-proof) instructions rather than interpreting a passing unit suite as proof of kernel enforcement.

## Interpreting the evidence

AgentContainment is easiest to evaluate from the bottom up:

1. **Observed** — the controller records what it saw and what state transition it requested.
2. **Verified** — an enforcement mechanism is independently checked rather than treated as successful because an API call returned.
3. **Authenticated receipt** — the recorded receipt can authenticate/tamper-check its payload to a verifier holding the shared secret.
4. **Not implied** — none of those states means the underlying claim is automatically true.

> **Verified ≠ claim is true.**

In particular, a valid v0.1 HMAC receipt authenticates the recorded payload to a holder of the verification secret. It does **not** prove that every underlying kernel, provider, or external-world claim was true. See [Security Contract](SECURITY_CONTRACT.md) for the trust model.

### Reproduce the host-boundary proof

On an isolated Linux host with the required privileges:

~~~
bash scripts/build_ebpf.sh
AGENT_CONTAINMENT_RUN_PRIVILEGED_TESTS=1 python demo/hostile_agent_demo.py
~~~

The hostile-agent runner exercises real cgroup/eBPF resources and fails non-zero if a selected adversarial proof fails. A successful run is evidence for the tested Linux host and kernel configuration — **not** a universal security guarantee.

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

See [Security Contract](SECURITY_CONTRACT.md) for the current recovery evidence contract and trust model.

## Repository layout

- src/agent_containment/ — core library and controller components
- ebpf/ — Linux eBPF enforcement program and controller
- policies/ — example policies
- demo/ — controlled rogue-agent demonstration
- tests/ — security and behavior tests
- tests/integration/ — opt-in privileged Linux integration tests
- docs/ — architecture, threat model, and containment notes
- scripts/ — build and development helpers

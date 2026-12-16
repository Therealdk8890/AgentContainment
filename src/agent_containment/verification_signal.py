"""Inbound, provider-neutral claim verification signals.

ClaimProofKit (or another verifier) may produce a signal, but the controller
retains authority over the resulting policy decision and containment action.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from .models import Action, Decision, DecisionType


@dataclass(frozen=True)
class VerificationSignal:
    """Minimal normalized verification result consumed by policy code."""

    disposition: str
    report_fingerprint: str
    policy_fingerprint: str
    blocking_claim_ids: tuple[str, ...] = ()
    review_claim_ids: tuple[str, ...] = ()
    supported_claim_count: int = 0
    total_claim_count: int = 0
    trace_id: str | None = None
    run_id: str | None = None
    action_id: str | None = None
    version: int = 1

    def __post_init__(self) -> None:
        if self.disposition not in {"allow", "requireReview", "block"}:
            raise ValueError("unsupported verification disposition")
        if not self.report_fingerprint or not self.policy_fingerprint:
            raise ValueError("verification fingerprints must be non-empty")
        if self.supported_claim_count < 0 or self.total_claim_count < 0:
            raise ValueError("claim counts must be non-negative")
        if self.supported_claim_count > self.total_claim_count:
            raise ValueError("supported claim count cannot exceed total claim count")
        for name, value in (("trace_id", self.trace_id), ("run_id", self.run_id), ("action_id", self.action_id)):
            if value is not None and (not isinstance(value, str) or not value):
                raise ValueError(f"{name} must be non-empty when provided")

    def event_attributes(self) -> dict[str, object]:
        """Return a fresh copy for the controller's verification event."""
        return {
            "disposition": self.disposition,
            "report_fingerprint": self.report_fingerprint,
            "policy_fingerprint": self.policy_fingerprint,
            "blocking_claim_ids": list(self.blocking_claim_ids),
            "review_claim_ids": list(self.review_claim_ids),
            "supported_claim_count": self.supported_claim_count,
            "total_claim_count": self.total_claim_count,
            "signal_version": self.version,
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> "VerificationSignal":
        if not isinstance(value, Mapping):
            raise ValueError("verification signal must be a mapping")

        def required_string(key: str) -> str:
            raw = value.get(key, "")
            if not isinstance(raw, str) or not raw:
                raise ValueError(f"{key} must be a non-empty string")
            return raw

        def non_negative_int(key: str, default: int = 0) -> int:
            raw = value.get(key, default)
            if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
                raise ValueError(f"{key} must be a non-negative integer")
            return raw

        def strings(key: str) -> tuple[str, ...]:
            raw = value.get(key, ())
            if not isinstance(raw, (list, tuple)):
                raise ValueError(f"{key} must be a list")
            if any(not isinstance(item, str) or not item for item in raw):
                raise ValueError(f"{key} entries must be non-empty strings")
            return tuple(raw)

        return cls(
            version=non_negative_int("version", 1),
            disposition=required_string("disposition"),
            report_fingerprint=required_string("reportFingerprint"),
            policy_fingerprint=required_string("policyFingerprint"),
            blocking_claim_ids=strings("blockingClaimIDs"),
            review_claim_ids=strings("reviewClaimIDs"),
            supported_claim_count=non_negative_int("supportedClaimCount"),
            total_claim_count=non_negative_int("totalClaimCount"),
            trace_id=value.get("traceID"),
            run_id=value.get("runID"),
            action_id=value.get("actionID"),
        )


def decision_from_verification(action: Action, signal: VerificationSignal) -> Decision:
    """Convert a verifier signal into a controller-owned policy decision."""
    if signal.action_id is not None and signal.action_id != action.action_id:
        return Decision(
            action.action_id,
            DecisionType.DENY,
            "verification signal is bound to another action",
        )
    if signal.disposition == "block":
        return Decision(
            action.action_id,
            DecisionType.HALT,
            "claim verification blocked publication or execution",
        )
    if signal.disposition == "requireReview":
        return Decision(
            action.action_id,
            DecisionType.PAUSE,
            "claim verification requires human review",
        )
    return Decision(action.action_id, DecisionType.ALLOW, "claim verification allows action")

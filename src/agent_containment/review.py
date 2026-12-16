"""Controller-owned human review lifecycle for paused actions.

A verifier can require review, but review never grants runtime authority by
itself. The controller owns approval, expiry, and escalation semantics.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, replace
from enum import Enum
from time import time


class ReviewState(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    EXPIRED = "expired"
    ESCALATED = "escalated"


@dataclass(frozen=True)
class ReviewRequest:
    review_id: str
    agent_id: str
    action_id: str
    requested_at: float
    deadline: float
    state: ReviewState = ReviewState.PENDING

    @property
    def expired(self) -> bool:
        return time() >= self.deadline

    def current_state(self, now: float | None = None) -> ReviewState:
        if self.state is not ReviewState.PENDING:
            return self.state
        if (time() if now is None else now) >= self.deadline:
            return ReviewState.EXPIRED
        return ReviewState.PENDING

    @classmethod
    def pending(cls, agent_id: str, action_id: str, timeout: float) -> ReviewRequest:
        now = time()
        return cls(
            review_id=f"{agent_id}:review:{secrets.token_hex(8)}",
            agent_id=agent_id,
            action_id=action_id,
            requested_at=now,
            deadline=now + timeout,
        )

    def refreshed(self) -> ReviewRequest:
        state = self.current_state()
        return self if state is self.state else replace(self, state=state)

    def approved(self) -> ReviewRequest:
        if self.current_state() is ReviewState.EXPIRED:
            raise RuntimeError("review has expired; request a new review")
        if self.state is not ReviewState.PENDING:
            raise RuntimeError(f"review is not pending: {self.state.value}")
        return replace(self, state=ReviewState.APPROVED)

    def escalated(self) -> ReviewRequest:
        if self.state is ReviewState.APPROVED:
            raise RuntimeError("approved review cannot be escalated")
        return replace(self, state=ReviewState.ESCALATED)

"""Controller review transitions with a deterministic deadline."""

import pytest

from agent_containment import review
from agent_containment.control import ContainmentService
from agent_containment.review import ReviewRequest, ReviewState


def test_expiry_at_deadline_cannot_grant_approval(monkeypatch):
    monkeypatch.setattr(review, "time", lambda: 100.0)
    pending = ReviewRequest.pending("agent", "action", 5)
    assert pending.deadline == 105.0
    assert pending.refreshed() is pending
    monkeypatch.setattr(review, "time", lambda: 105.0)
    assert pending.refreshed().state is ReviewState.EXPIRED
    with pytest.raises(RuntimeError, match="expired"):
        pending.approved()
    assert pending.refreshed().escalated().state is ReviewState.ESCALATED


def test_approved_request_cannot_be_reused_or_escalated():
    service = ContainmentService()
    request = ReviewRequest.pending("agent", "action", 60)
    service._reviews[request.review_id] = request
    service.approve_review(request.review_id)
    with pytest.raises(RuntimeError, match="not pending"):
        service.approve_review(request.review_id)
    with pytest.raises(RuntimeError, match="cannot be escalated"):
        service.escalate_review(request.review_id)
    assert service.review(request.review_id).state is ReviewState.APPROVED

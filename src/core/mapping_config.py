"""The status-mapping table as a customer-reviewable config object (brief §5).

Each Semgrep transition kind maps to a desired Sentinel incident outcome. This is intentionally
data, not code branches, so a customer's SOC can review/override it (e.g. treat "acceptable risk"
as Undetermined instead of BenignPositive) without touching the planner. The planner reconciles
these *desired* outcomes against the incident's *actual* state for idempotency.

Sentinel incident classification/status values are the Microsoft.SecurityInsights enum strings.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from .transition_mapper import TransitionKind


class IncidentStatus(StrEnum):
    NEW = "New"
    ACTIVE = "Active"
    CLOSED = "Closed"


class IncidentClassification(StrEnum):
    TRUE_POSITIVE = "TruePositive"
    BENIGN_POSITIVE = "BenignPositive"
    FALSE_POSITIVE = "FalsePositive"
    UNDETERMINED = "Undetermined"


# Sentinel classificationReason strings (paired with a closing classification).
REASON_SUSPICIOUS = "SuspiciousActivity"
REASON_BENIGN = "SuspiciousButExpected"
REASON_INACCURATE = "InaccurateData"
REASON_LOGIC = "IncorrectAlertLogic"


@dataclass(frozen=True)
class IncidentOutcome:
    """Desired Sentinel outcome for a transition kind.

    target_status: the status to drive the incident to; None means "leave status unchanged".
    close/reopen: whether this outcome closes or reopens (drives the planner's action choice).
    comment_template: may reference {ignore_source}, {actor}, {reason}, {state}, {note}.
    """

    target_status: IncidentStatus | None
    classification: IncidentClassification | None
    classification_reason: str | None
    close: bool
    reopen: bool
    comment_template: str


# brief §5 status mapping table, made explicit and overridable.
DEFAULT_MAPPING: dict[TransitionKind, IncidentOutcome] = {
    # New OPEN finding: Sentinel analytic rules create the incident, not this integration.
    TransitionKind.NEW_OPEN: IncidentOutcome(
        None,
        None,
        None,
        close=False,
        reopen=False,
        comment_template="New open finding; incident creation owned by the Sentinel analytic rule.",
    ),
    TransitionKind.REGRESSION_OPEN: IncidentOutcome(
        IncidentStatus.ACTIVE,
        None,
        None,
        close=False,
        reopen=True,
        comment_template="Semgrep finding reopened (regression) by {actor}. {note}",
    ),
    TransitionKind.RESOLVED_FIXED: IncidentOutcome(
        IncidentStatus.CLOSED,
        IncidentClassification.TRUE_POSITIVE,
        REASON_SUSPICIOUS,
        close=True,
        reopen=False,
        comment_template="Semgrep finding remediated (fixed). Closing as resolved / true positive.",
    ),
    TransitionKind.IGNORED_FALSE_POSITIVE: IncidentOutcome(
        IncidentStatus.CLOSED,
        IncidentClassification.FALSE_POSITIVE,
        REASON_INACCURATE,
        close=True,
        reopen=False,
        comment_template="Semgrep finding triaged as false positive ({ignore_source}) "
        "by {actor}. {note}",
    ),
    TransitionKind.IGNORED_ACCEPTABLE_RISK: IncidentOutcome(
        IncidentStatus.CLOSED,
        IncidentClassification.BENIGN_POSITIVE,
        REASON_BENIGN,
        close=True,
        reopen=False,
        comment_template="Semgrep finding accepted (acceptable risk / won't fix, {ignore_source}) "
        "by {actor}. {note}",
    ),
    TransitionKind.IGNORED_OTHER: IncidentOutcome(
        IncidentStatus.CLOSED,
        IncidentClassification.BENIGN_POSITIVE,
        REASON_BENIGN,
        close=True,
        reopen=False,
        comment_template="Semgrep finding ignored ({ignore_source}) by {actor}. {note}",
    ),
    TransitionKind.INTERMEDIATE_REVIEWING: IncidentOutcome(
        IncidentStatus.ACTIVE,
        None,
        None,
        close=False,
        reopen=False,
        comment_template="Semgrep finding moved to REVIEWING. Keeping incident active.",
    ),
    TransitionKind.INTERMEDIATE_FIXING: IncidentOutcome(
        IncidentStatus.ACTIVE,
        None,
        None,
        close=False,
        reopen=False,
        comment_template="Semgrep finding moved to FIXING. Keeping incident active.",
    ),
    TransitionKind.REMOVED: IncidentOutcome(
        IncidentStatus.CLOSED,
        IncidentClassification.UNDETERMINED,
        REASON_BENIGN,
        close=True,
        reopen=False,
        comment_template="Semgrep finding no longer detected (removed). Closing as undetermined.",
    ),
    # Provisional: generally no incident; if one exists, comment but DON'T close hard (§5).
    TransitionKind.PROVISIONALLY_IGNORED: IncidentOutcome(
        None,
        None,
        None,
        close=False,
        reopen=False,
        comment_template="Semgrep finding provisionally ignored (pending approval). "
        "Leaving incident open.",
    ),
    TransitionKind.UNKNOWN: IncidentOutcome(
        None,
        None,
        None,
        close=False,
        reopen=False,
        comment_template="Semgrep finding in an unmapped state ({state}); "
        "no status change applied.",
    ),
}

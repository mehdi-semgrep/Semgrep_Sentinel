"""Plan the Sentinel side of a transition (brief §5): one append-only history row + at most one
incident action, reconciled against the incident's actual state for idempotency.

Guarantees that make at-least-once delivery safe (brief §5):
  - Every transition carries event_id = hash(matchBasedId, to_state, event_time). The history table
    dedups on it; the function layer must not re-post a comment for an event_id already applied.
  - Re-closing an already-closed incident, or re-opening an already-active one, is a NONE.
  - NEW_OPEN is never created by this integration — a Sentinel analytic rule owns creation.
  - A transition whose incident does not exist yet (a finding fixed before its incident was created
    — the async-creation race) is queued for retry rather than dropped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .idempotency import make_event_id
from .mapping_config import DEFAULT_MAPPING, IncidentClassification, IncidentOutcome, IncidentStatus
from .transition_mapper import Transition, TransitionKind


class ActionType(StrEnum):
    NONE = "NONE"  # nothing to do (idempotent no-op, or creation owned by the analytic rule)
    CLOSE = "CLOSE"
    REOPEN = "REOPEN"
    COMMENT = "COMMENT"
    QUEUE_RETRY = "QUEUE_RETRY"  # incident not created yet; drain on a later cycle


@dataclass
class IncidentAction:
    action: ActionType
    correlation_key: str | None  # matchBasedId — the alert custom-detail lookup key
    event_id: str
    reason: str
    incident_id: str | None = None
    target_status: IncidentStatus | None = None
    classification: IncidentClassification | None = None
    classification_reason: str | None = None
    comment: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "correlationKey": self.correlation_key,
            "eventId": self.event_id,
            "incidentId": self.incident_id,
            "targetStatus": self.target_status.value if self.target_status else None,
            "classification": self.classification.value if self.classification else None,
            "classificationReason": self.classification_reason,
            "comment": self.comment,
            "reason": self.reason,
        }


@dataclass
class HistoryRow:
    """One append-only row for SemgrepFindings_CL (never claims to be 'current state')."""

    event_id: str
    time_generated: str | None
    transition_kind: str
    match_based_id: str | None
    issue_id: str | None
    rule_id: str | None
    repository: str | None
    file_path: str | None
    line: int | None
    severity: str | None
    confidence: str | None
    issue_type: str | None
    aggregate_state: str | None
    triage_state: str | None
    triage_reason: str | None
    ignore_source: str | None
    actor: str | None
    note: str | None
    line_of_code_url: str | None
    rule_url: str | None

    @classmethod
    def from_transition(cls, t: Transition, event_id: str) -> HistoryRow:
        iss = t.issue
        return cls(
            event_id=event_id,
            time_generated=t.event_time,
            transition_kind=t.kind.value,
            match_based_id=iss.match_based_id,
            issue_id=iss.id,
            rule_id=iss.rule_id,
            repository=iss.repository,
            file_path=iss.file_path,
            line=iss.line,
            severity=iss.severity,
            confidence=iss.confidence,
            issue_type=iss.issue_type,
            aggregate_state=t.to_state,
            triage_state=t.triage_state,
            triage_reason=t.triage_reason,
            ignore_source=t.ignore_source,
            actor=t.actor,
            note=t.note,
            line_of_code_url=iss.line_of_code_url,
            rule_url=iss.rule_url,
        )

    def to_log_dict(self) -> dict[str, Any]:
        """Column names for the SemgrepFindings_CL custom table / DCR transform."""
        return {
            "TimeGenerated": self.time_generated,
            "EventId": self.event_id,
            "TransitionKind": self.transition_kind,
            "MatchBasedId": self.match_based_id,
            "IssueId": self.issue_id,
            "RuleId": self.rule_id,
            "Repository": self.repository,
            "FilePath": self.file_path,
            "Line": self.line,
            "Severity": self.severity,
            "Confidence": self.confidence,
            "IssueType": self.issue_type,
            "AggregateState": self.aggregate_state,
            "TriageState": self.triage_state,
            "TriageReason": self.triage_reason,
            "IgnoreSource": self.ignore_source,
            "Actor": self.actor,
            "Note": self.note,
            "LineOfCodeUrl": self.line_of_code_url,
            "RuleUrl": self.rule_url,
        }


@dataclass
class IncidentContext:
    """What the planner knows about the live incident, from the correlation map + a lookup."""

    correlation_key: str | None
    incident_id: str | None = None  # None => no incident exists yet for this finding
    current_status: IncidentStatus | None = None


@dataclass
class PlanResult:
    history_row: HistoryRow
    incident_action: IncidentAction
    transition_kind: TransitionKind = field(default=TransitionKind.UNKNOWN)


def plan(
    transition: Transition,
    incident: IncidentContext,
    mapping: dict[TransitionKind, IncidentOutcome] | None = None,
) -> PlanResult:
    mapping = mapping or DEFAULT_MAPPING
    outcome = mapping.get(transition.kind, mapping[TransitionKind.UNKNOWN])
    event_id = make_event_id(
        transition.issue.match_based_id, transition.to_state, transition.event_time
    )
    row = HistoryRow.from_transition(transition, event_id)
    comment = _render(outcome.comment_template, transition)
    action = _decide_action(transition, outcome, incident, event_id, comment)
    return PlanResult(history_row=row, incident_action=action, transition_kind=transition.kind)


def _decide_action(
    transition: Transition,
    outcome: IncidentOutcome,
    incident: IncidentContext,
    event_id: str,
    comment: str,
) -> IncidentAction:
    def build(
        action: ActionType, reason: str, *, with_classification: bool = False
    ) -> IncidentAction:
        return IncidentAction(
            action=action,
            correlation_key=incident.correlation_key,
            event_id=event_id,
            reason=reason,
            incident_id=incident.incident_id,
            target_status=outcome.target_status,
            classification=outcome.classification if with_classification else None,
            classification_reason=outcome.classification_reason if with_classification else None,
            comment=comment if action != ActionType.NONE else None,
        )

    # Creation is owned by the Sentinel analytic rule — never created here.
    if transition.kind == TransitionKind.NEW_OPEN:
        return build(ActionType.NONE, "new open finding; creation owned by the analytic rule")

    # Async-creation race: the finding changed before its incident exists. Queue close/reopen.
    if incident.incident_id is None:
        if outcome.close or outcome.reopen:
            return build(
                ActionType.QUEUE_RETRY,
                "no incident exists yet for this finding (async-creation race); will retry",
            )
        return build(ActionType.NONE, "no incident exists yet; nothing to comment on")

    # Incident exists — reconcile against its actual status for idempotency.
    if outcome.close:
        if incident.current_status == IncidentStatus.CLOSED:
            return build(ActionType.NONE, "incident already closed (idempotent)")
        return build(ActionType.CLOSE, "closing per Semgrep transition", with_classification=True)

    if outcome.reopen:
        if incident.current_status in (IncidentStatus.ACTIVE, IncidentStatus.NEW):
            return build(ActionType.NONE, "incident already active (idempotent)")
        return build(ActionType.REOPEN, "reopening per Semgrep regression")

    # Intermediate / provisional / unknown: comment, no status change.
    if outcome.comment_template:
        return build(ActionType.COMMENT, "commenting; no status change")
    return build(ActionType.NONE, "no action mapped")


_WS = re.compile(r"\s+")


def _render(template: str, t: Transition) -> str:
    values = {
        "actor": t.actor or "a Semgrep user",
        "ignore_source": t.ignore_source or "unspecified source",
        "note": (t.note or "").strip(),
        "state": t.to_state or "UNKNOWN",
        "reason": t.triage_reason or "",
    }
    try:
        text = template.format_map(values)
    except (KeyError, IndexError):
        text = template
    return _WS.sub(" ", text).strip()

"""Classify a Semgrep issue's current state into a transition *kind* (brief §5, step 2).

Input: an Issue carrying the live `aggregateState` plus its `activityHistory` (which must be
fetched with includeActivityHistory=true — verified §6.1 #5: list responses otherwise have 0
events). Output: a Transition describing what happened, plus the actor/reason/time/note pulled from
the latest STATUS/TRIAGE event. The Transition kind is what the mapping table keys off; it does NOT
itself decide the Sentinel action (that's the planner, which also knows the incident's state).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from .enums import AggregateState, TriageReason, TriageState
from .models import Issue


class TransitionKind(StrEnum):
    NEW_OPEN = "NEW_OPEN"  # OPEN, not previously triaged/reopened -> analytic rule owns creation
    REGRESSION_OPEN = "REGRESSION_OPEN"  # OPEN again after being closed/ignored/fixed -> reopen
    RESOLVED_FIXED = "RESOLVED_FIXED"
    IGNORED_FALSE_POSITIVE = "IGNORED_FALSE_POSITIVE"
    IGNORED_ACCEPTABLE_RISK = "IGNORED_ACCEPTABLE_RISK"  # acceptable risk / no time (won't fix)
    IGNORED_OTHER = "IGNORED_OTHER"  # ignored with no/unknown/duplicate reason
    INTERMEDIATE_REVIEWING = "INTERMEDIATE_REVIEWING"
    INTERMEDIATE_FIXING = "INTERMEDIATE_FIXING"
    REMOVED = "REMOVED"
    PROVISIONALLY_IGNORED = "PROVISIONALLY_IGNORED"
    UNKNOWN = "UNKNOWN"


@dataclass
class Transition:
    kind: TransitionKind
    to_state: str | None
    triage_reason: str | None
    triage_state: str | None
    ignore_source: str | None  # "app" (UI triage) | "code" (// nosemgrep) | None — SOC cares (§5)
    actor: str | None
    event_time: str | None
    note: str | None
    issue: Issue


def classify(issue: Issue) -> Transition:
    state = issue.aggregate_state
    latest = issue.latest_transition_event()
    event_time = (latest.date if latest else None) or issue.relevant_since or issue.created_at
    return Transition(
        kind=_classify_kind(state, issue.triage_state, issue.triage_reason),
        to_state=state,
        triage_reason=issue.triage_reason,
        triage_state=issue.triage_state,
        ignore_source=_ignore_source(state),
        actor=latest.actor if latest else None,
        event_time=event_time,
        note=(latest.note if latest else None) or issue.note,
        issue=issue,
    )


def _classify_kind(
    state: str | None, triage_state: str | None, reason: str | None
) -> TransitionKind:
    if state == AggregateState.OPEN:
        if triage_state == TriageState.REOPENED:
            return TransitionKind.REGRESSION_OPEN
        return TransitionKind.NEW_OPEN
    if state == AggregateState.FIXED:
        return TransitionKind.RESOLVED_FIXED
    if state in (AggregateState.IGNORED_APP, AggregateState.IGNORED_CODE):
        if reason == TriageReason.FALSE_POSITIVE:
            return TransitionKind.IGNORED_FALSE_POSITIVE
        if reason in (TriageReason.ACCEPTABLE_RISK, TriageReason.NO_TIME):
            return TransitionKind.IGNORED_ACCEPTABLE_RISK
        return TransitionKind.IGNORED_OTHER
    if state == AggregateState.REVIEWING:
        return TransitionKind.INTERMEDIATE_REVIEWING
    if state == AggregateState.FIXING:
        return TransitionKind.INTERMEDIATE_FIXING
    if state == AggregateState.REMOVED:
        return TransitionKind.REMOVED
    if state == AggregateState.PROVISIONALLY_IGNORED_APP:
        return TransitionKind.PROVISIONALLY_IGNORED
    return TransitionKind.UNKNOWN


def _ignore_source(state: str | None) -> str | None:
    if state in (AggregateState.IGNORED_APP, AggregateState.PROVISIONALLY_IGNORED_APP):
        return "app"  # triaged in the Semgrep UI
    if state == AggregateState.IGNORED_CODE:
        return "code"  # inline // nosemgrep
    return None

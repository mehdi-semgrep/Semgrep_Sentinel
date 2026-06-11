"""Typed views over the documented Issue / ActivityHistoryEvent fields (brief §4).

`from_api` reads only documented fields and ignores everything else, so an Experimental schema that
grows new fields does not break parsing (graceful degradation). The raw dict is retained for the
history-table row, which forwards context fields verbatim.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .enums import TRANSITION_HISTORY_TYPES


@dataclass
class ActivityHistoryEvent:
    date: str | None
    title: str | None
    history_type: str | None
    actor: str | None
    triage_reason: str | None
    note: str | None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, d: dict[str, Any]) -> ActivityHistoryEvent:
        return cls(
            date=d.get("date"),
            title=d.get("title"),
            history_type=d.get("historyType"),
            actor=d.get("actor"),
            triage_reason=d.get("triageReason"),
            note=d.get("note"),
            raw=d,
        )

    @property
    def is_transition(self) -> bool:
        return self.history_type in TRANSITION_HISTORY_TYPES


@dataclass
class Issue:
    id: str | None
    match_based_id: str | None
    syntactic_id: str | None
    rule_id: str | None
    ref: str | None
    aggregate_state: str | None
    status: str | None
    triage_state: str | None
    triage_reason: str | None
    note: str | None
    is_blocking: bool | None
    created_at: str | None
    relevant_since: str | None
    repository: str | None
    file_path: str | None
    line: int | None
    severity: str | None
    confidence: str | None
    message: str | None
    rule_path: str | None
    rule_url: str | None
    line_of_code_url: str | None
    issue_type: str | None
    activity_history: list[ActivityHistoryEvent] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, d: dict[str, Any]) -> Issue:
        repo = d.get("repository")
        repo_name = repo.get("name") if isinstance(repo, dict) else repo
        return cls(
            id=d.get("id"),
            match_based_id=d.get("matchBasedId"),
            syntactic_id=d.get("syntacticId"),
            rule_id=d.get("ruleId"),
            ref=d.get("ref"),
            aggregate_state=d.get("aggregateState"),
            status=d.get("status"),
            triage_state=d.get("triageState"),
            triage_reason=d.get("triageReason"),
            note=d.get("note"),
            is_blocking=d.get("isBlocking"),
            created_at=d.get("createdAt"),
            relevant_since=d.get("relevantSince"),
            repository=repo_name,
            file_path=d.get("filePath"),
            line=d.get("line"),
            severity=d.get("severity"),
            confidence=d.get("confidence"),
            message=d.get("message"),
            rule_path=d.get("rulePath"),
            rule_url=d.get("ruleUrl"),
            line_of_code_url=d.get("lineOfCodeUrl"),
            issue_type=d.get("issueType"),
            activity_history=[
                ActivityHistoryEvent.from_api(e) for e in (d.get("activityHistory") or [])
            ],
            raw=d,
        )

    @classmethod
    def from_summary(cls, summary: dict[str, Any]) -> Issue:
        """ListIssues returns IssueSummary wrappers: {issue: Issue, reviewCount, ...}."""
        return cls.from_api(summary.get("issue") or {})

    def latest_transition_event(self) -> ActivityHistoryEvent | None:
        """The most recent STATUS/TRIAGE event — the transition's timing/actor/reason (brief §5).

        activityHistory is documented as chronologically ordered; we defend against either order by
        picking the max by date among transition events, falling back to the last in list order.
        """
        events = [e for e in self.activity_history if e.is_transition]
        if not events:
            return None
        dated = [e for e in events if e.date]
        if dated:
            return max(dated, key=lambda e: e.date or "")
        return events[-1]


def parse_list_issues(body: dict[str, Any]) -> tuple[list[Issue], str | None]:
    """Parse a ListIssuesResponse body -> (issues, cursor)."""
    issues = [Issue.from_summary(s) for s in (body.get("issues") or [])]
    return issues, body.get("cursor")

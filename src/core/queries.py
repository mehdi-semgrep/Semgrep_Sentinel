"""Query builders: delta + reconcile, plus the named priority-query presets (brief §5, §7).

Every builder bakes in what §6.1 verification proved is mandatory:
  - issueTypes is REQUIRED (no type -> HTTP 400 "Unknown issue type").
  - a branch filter is REQUIRED for per-type queries -> onPrimaryBranch=true
    (no branch -> HTTP 400 "requires a branch filter"). Production findings live on the primary
    branch, which is what we want to project into Sentinel.
  - includeActivityHistory=true on delta queries (list responses otherwise carry 0 events).

Builders return kwargs dicts to splat into SemgrepClient.list_issues / iter_issue_pages.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .enums import (
    AggregateState,
    AiVerdict,
    Confidence,
    IssueType,
    Reachability,
    Severity,
    SortBy,
    SortDirection,
    TimeFilter,
    ValidationState,
)

PRIMARY_BRANCH_FILTER: dict[str, Any] = {"onPrimaryBranch": True}

# TODO(verify): the exact SAST `categories` value for "security" — GetIssueFilters (which enumerates
# valid values) returned 403 with the demo token, so this is the documented label, unconfirmed.
SECURITY_CATEGORY = "security"

# Every aggregate state, so a reconcile sweep can see REMOVED/FIXED/etc (not just open-ish).
ALL_AGGREGATE_STATES = [s.value for s in AggregateState if s != AggregateState.UNKNOWN]


@dataclass(frozen=True)
class Preset:
    """A named priority-query preset (brief §5): the product + its priority filter."""

    name: str
    issue_type: IssueType
    priority_filter: dict[str, Any] = field(default_factory=dict)


# brief §5 priority definitions, baked as reviewable presets.
CODE = Preset(
    "code",
    IssueType.SAST,
    {
        "severities": [Severity.CRITICAL.value, Severity.HIGH.value],
        "confidences": [Confidence.HIGH.value],
        # include NO_VERDICT — most findings are untriaged by AI (brief §4).
        "aiVerdicts": [AiVerdict.TRUE_POSITIVE.value, AiVerdict.NO_VERDICT.value],
        "categories": [SECURITY_CATEGORY],
    },
)
SECRETS = Preset(
    "secrets",
    IssueType.SECRETS,
    {
        "severities": [Severity.CRITICAL.value, Severity.HIGH.value],
        "validationStates": [ValidationState.CONFIRMED_VALID.value],
    },
)
SCA = Preset(
    "sca",
    IssueType.SCA,
    {
        "severities": [Severity.CRITICAL.value, Severity.HIGH.value],
        "reachabilities": [Reachability.REACHABLE.value],
    },
)
PRESETS: dict[str, Preset] = {p.name: p for p in (CODE, SECRETS, SCA)}


def _merge(*filters: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for f in filters:
        out.update(f)
    return out


def delta_query(
    preset: Preset,
    since: str,
    *,
    time_filter: TimeFilter = TimeFilter.TRIAGED_AT,
    priority: bool = True,
) -> dict[str, Any]:
    """A steady-state delta: issues whose `time_filter` timestamp is >= `since` (brief §5).

    Verified (§6.1 #2): `since` is interpreted per `time_filter` (transition vs relevance vs fix
    time) — the counts differ — so TRIAGED_AT catches triage transitions and FIXED_AT catches
    remediations. Run both (see delta_queries).
    """
    extra = preset.priority_filter if priority else {}
    return {
        "issue_types": [preset.issue_type.value],
        "include_activity_history": True,
        "filter": _merge(
            PRIMARY_BRANCH_FILTER, extra, {"timeFilter": time_filter.value, "since": since}
        ),
        "sort_by": SortBy.RELEVANT_SINCE.value,
        "sort_direction": SortDirection.DESC.value,
    }


def delta_queries(preset: Preset, since: str, *, priority: bool = True) -> list[dict[str, Any]]:
    """The pair of delta queries the steady-state cycle runs: TRIAGED_AT (triage changes) and
    FIXED_AT (remediations). Whether one combined call suffices is unresolved (brief §5); two
    queries is the safe, verified-correct default."""
    return [
        delta_query(preset, since, time_filter=TimeFilter.TRIAGED_AT, priority=priority),
        delta_query(preset, since, time_filter=TimeFilter.FIXED_AT, priority=priority),
    ]


def reconcile_query(
    preset: Preset,
    *,
    priority: bool = True,
    use_aggregate_states: bool = True,
) -> dict[str, Any]:
    """The daily full reconcile (brief §5): sweep every state to detect REMOVED findings a delta
    query misses and repair drift. use_aggregate_states=True relies on the Duplo path (verified
    honored on sandgrep, §6.1 #6); set False to fall back to status/tab where it is not."""
    extra = preset.priority_filter if priority else {}
    f = _merge(PRIMARY_BRANCH_FILTER, extra)
    if use_aggregate_states:
        f["aggregateIssueStates"] = list(ALL_AGGREGATE_STATES)
    return {
        "issue_types": [preset.issue_type.value],
        "include_activity_history": True,
        "filter": f,
        "sort_by": SortBy.RELEVANT_SINCE.value,
        "sort_direction": SortDirection.DESC.value,
    }

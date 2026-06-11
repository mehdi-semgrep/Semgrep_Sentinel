"""Response-side filter assertions — NON-NEGOTIABLE (brief §6.1 #1, verified §6).

Verification proved the API silently drops both unknown filter KEYS and unknown ENUM VALUES: a
typo'd filter returns *everything*, not an error (e.g. `severities:[SEVERITY_BOGUS]` returned all
9994 SAST findings). So the integration must never trust that a returned issue satisfies the filter
it asked for — it must check, and fail loudly if not. This guards against silently syncing the
wrong (or the entire) finding set into a customer's Sentinel.

Only fields directly present on the Issue are assertable here. onPrimaryBranch has no corresponding
Issue field, so it cannot be asserted response-side (documented limitation); validation/reachability
live in product sub-attributes not modeled yet (TODO).
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import Issue

# filter key (camelCase, as sent) -> Issue attribute holding the scalar to check membership against.
_ASSERTABLE = {
    "severities": "severity",
    "confidences": "confidence",
    "aggregateIssueStates": "aggregate_state",
    "status": "status",
    "ruleIds": "rule_id",
    "ids": "id",
    "repositoryNames": "repository",
}


@dataclass
class Violation:
    issue_id: str | None
    field: str
    expected: list[str]
    actual: str | None

    def __str__(self) -> str:
        return (
            f"issue {self.issue_id}: {self.field}={self.actual!r} not in requested "
            f"{self.expected!r}"
        )


class FilterAssertionError(AssertionError):
    """Returned issues do not satisfy the requested filter — a filter was silently ignored."""

    def __init__(self, violations: list[Violation]) -> None:
        self.violations = violations
        sample = "; ".join(str(v) for v in violations[:5])
        more = "" if len(violations) <= 5 else f" (+{len(violations) - 5} more)"
        super().__init__(
            f"{len(violations)} issue(s) violate the requested filter — the API likely dropped a "
            f"filter key/enum silently: {sample}{more}"
        )


def find_violations(
    filter_: dict | None,
    issues: list[Issue],
    *,
    issue_types: list[str] | None = None,
) -> list[Violation]:
    """Return every issue/field that does not match the requested filter (empty list == clean)."""
    violations: list[Violation] = []
    constraints: list[tuple[str, str, set[str]]] = []
    for key, attr in _ASSERTABLE.items():
        wanted = (filter_ or {}).get(key)
        if wanted:
            constraints.append((key, attr, {str(v) for v in wanted}))
    if issue_types:
        constraints.append(("issueTypes", "issue_type", {str(v) for v in issue_types}))

    for issue in issues:
        for key, attr, wanted in constraints:
            actual = getattr(issue, attr, None)
            if actual is not None and str(actual) not in wanted:
                violations.append(Violation(issue.id, key, sorted(wanted), actual))
    return violations


def assert_satisfied(
    filter_: dict | None,
    issues: list[Issue],
    *,
    issue_types: list[str] | None = None,
) -> None:
    """Raise FilterAssertionError if any returned issue violates the requested filter."""
    violations = find_violations(filter_, issues, issue_types=issue_types)
    if violations:
        raise FilterAssertionError(violations)

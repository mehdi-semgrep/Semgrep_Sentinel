import pytest

from core.filter_assert import FilterAssertionError, assert_satisfied, find_violations
from core.models import Issue


def test_clean_when_issue_satisfies_filter():
    issues = [Issue.from_api({"id": "1", "severity": "SEVERITY_CRITICAL"})]
    assert find_violations({"severities": ["SEVERITY_CRITICAL"]}, issues) == []


def test_detects_severity_violation_silent_drop():
    # Verified failure mode: filter asked CRITICAL, API returned a HIGH (filter silently dropped).
    issues = [Issue.from_api({"id": "1", "severity": "SEVERITY_HIGH"})]
    violations = find_violations({"severities": ["SEVERITY_CRITICAL"]}, issues)
    assert len(violations) == 1
    assert violations[0].field == "severities"
    assert violations[0].actual == "SEVERITY_HIGH"


def test_assert_satisfied_raises_loudly():
    issues = [Issue.from_api({"id": "1", "severity": "SEVERITY_LOW"})]
    with pytest.raises(FilterAssertionError):
        assert_satisfied({"severities": ["SEVERITY_CRITICAL"]}, issues)


def test_issue_type_violation():
    issues = [Issue.from_api({"id": "1", "issueType": "ISSUE_TYPE_SCA"})]
    violations = find_violations({}, issues, issue_types=["ISSUE_TYPE_SAST"])
    assert violations and violations[0].field == "issueTypes"


def test_aggregate_state_violation():
    issues = [Issue.from_api({"id": "1", "aggregateState": "AGGREGATE_ISSUE_STATE_OPEN"})]
    violations = find_violations({"aggregateIssueStates": ["AGGREGATE_ISSUE_STATE_FIXED"]}, issues)
    assert violations and violations[0].field == "aggregateIssueStates"


def test_missing_field_is_not_a_false_violation():
    # An issue without the field present shouldn't be flagged (can't assert what isn't there).
    issues = [Issue.from_api({"id": "1"})]
    assert find_violations({"severities": ["SEVERITY_CRITICAL"]}, issues) == []


def test_multiple_issues_reported():
    issues = [
        Issue.from_api({"id": "1", "severity": "SEVERITY_HIGH"}),
        Issue.from_api({"id": "2", "severity": "SEVERITY_CRITICAL"}),
        Issue.from_api({"id": "3", "severity": "SEVERITY_LOW"}),
    ]
    violations = find_violations({"severities": ["SEVERITY_CRITICAL"]}, issues)
    assert {v.issue_id for v in violations} == {"1", "3"}

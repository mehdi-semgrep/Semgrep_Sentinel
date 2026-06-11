"""End-to-end-ish: parse REAL recorded sandgrep responses and run them through the pipeline.

Proves the models/mapper/planner handle live-shaped data (not just hand-built dicts). Fixtures are
written by `scripts/verify_api.py --full`; skip cleanly if a fresh checkout hasn't run it yet.
"""

import json
from pathlib import Path

import pytest

from core.incident_planner import IncidentContext, plan
from core.models import Issue, parse_list_issues
from core.transition_mapper import classify

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _load(name):
    path = FIXTURES / name
    if not path.exists():
        pytest.skip(f"fixture {name} not recorded; run scripts/verify_api.py --full")
    return json.loads(path.read_text())["response"]


def test_parse_recorded_list_page():
    issues, cursor = parse_list_issues(_load("list_issues_sast_primary_page0.json"))
    assert issues, "expected SAST issues in the recorded page"
    assert all(i.match_based_id for i in issues), "every issue must carry matchBasedId (corr key)"
    assert cursor, "page 0 had a next cursor"


def test_pipeline_runs_on_every_recorded_issue():
    issues, _ = parse_list_issues(_load("list_issues_sast_primary_page0.json"))
    for issue in issues:
        result = plan(classify(issue), IncidentContext(issue.match_based_id, incident_id="INC1"))
        assert result.history_row.event_id
        assert result.history_row.to_log_dict()["MatchBasedId"] == issue.match_based_id


def test_get_issue_fixture_parses_with_activity_history():
    issue = Issue.from_api(_load("get_issue_single.json"))
    assert issue.match_based_id
    # GetIssue always includes activityHistory; classify must not raise regardless of contents.
    transition = classify(issue)
    assert transition.to_state == issue.aggregate_state

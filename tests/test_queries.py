from core.queries import (
    CODE,
    SCA,
    SECRETS,
    delta_queries,
    delta_query,
    reconcile_query,
)


def test_code_preset_priority_filter():
    f = CODE.priority_filter
    assert "SEVERITY_CRITICAL" in f["severities"] and "SEVERITY_HIGH" in f["severities"]
    assert f["confidences"] == ["CONFIDENCE_HIGH"]
    assert "VERDICT_TRUE_POSITIVE" in f["aiVerdicts"] and "VERDICT_NO_VERDICT" in f["aiVerdicts"]


def test_secrets_preset_requires_confirmed_valid():
    assert SECRETS.priority_filter["validationStates"] == ["VALIDATION_STATE_CONFIRMED_VALID"]


def test_sca_preset_requires_reachable():
    assert SCA.priority_filter["reachabilities"] == ["REACHABILITY_REACHABLE"]


def test_delta_query_bakes_in_type_branch_and_activity_history():
    q = delta_query(CODE, "2026-01-01T00:00:00Z")
    assert q["issue_types"] == ["ISSUE_TYPE_SAST"]
    assert q["filter"]["onPrimaryBranch"] is True
    assert q["include_activity_history"] is True
    assert q["filter"]["timeFilter"] == "TIME_FILTER_TRIAGED_AT"
    assert q["filter"]["since"] == "2026-01-01T00:00:00Z"


def test_delta_queries_pair_covers_triaged_and_fixed():
    qs = delta_queries(SECRETS, "2026-01-01T00:00:00Z")
    time_filters = {q["filter"]["timeFilter"] for q in qs}
    assert time_filters == {"TIME_FILTER_TRIAGED_AT", "TIME_FILTER_FIXED_AT"}


def test_delta_query_without_priority_drops_priority_filter_but_keeps_branch():
    q = delta_query(CODE, "2026-01-01T00:00:00Z", priority=False)
    assert "severities" not in q["filter"]
    assert q["filter"]["onPrimaryBranch"] is True


def test_reconcile_sweeps_all_states_including_removed():
    q = reconcile_query(SCA)
    assert "AGGREGATE_ISSUE_STATE_REMOVED" in q["filter"]["aggregateIssueStates"]
    assert q["filter"]["onPrimaryBranch"] is True
    assert q["include_activity_history"] is True


def test_reconcile_fallback_omits_aggregate_states():
    q = reconcile_query(SCA, use_aggregate_states=False)
    assert "aggregateIssueStates" not in q["filter"]

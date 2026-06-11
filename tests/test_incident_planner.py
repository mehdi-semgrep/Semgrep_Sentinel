from core.enums import AggregateState, TriageReason, TriageState
from core.incident_planner import ActionType, IncidentContext, plan
from core.mapping_config import IncidentClassification, IncidentStatus
from core.models import Issue
from core.transition_mapper import classify


def tr(state, **kw):
    d = {"aggregateState": state, "matchBasedId": "m", "relevantSince": "2026-01-01T00:00:00Z"}
    d.update(kw)
    return classify(Issue.from_api(d))


def ctx(incident_id="INC1", status=IncidentStatus.ACTIVE):
    return IncidentContext(correlation_key="m", incident_id=incident_id, current_status=status)


def test_fixed_with_active_incident_closes_true_positive():
    a = plan(tr(AggregateState.FIXED), ctx()).incident_action
    assert a.action is ActionType.CLOSE
    assert a.classification is IncidentClassification.TRUE_POSITIVE
    assert a.target_status is IncidentStatus.CLOSED
    assert a.comment


def test_fixed_already_closed_is_idempotent_noop():
    a = plan(tr(AggregateState.FIXED), ctx(status=IncidentStatus.CLOSED)).incident_action
    assert a.action is ActionType.NONE


def test_false_positive_closes_false_positive():
    a = plan(
        tr(AggregateState.IGNORED_APP, triageReason=TriageReason.FALSE_POSITIVE), ctx()
    ).incident_action
    assert a.action is ActionType.CLOSE
    assert a.classification is IncidentClassification.FALSE_POSITIVE


def test_regression_reopens_when_closed():
    a = plan(
        tr(AggregateState.OPEN, triageState=TriageState.REOPENED),
        ctx(status=IncidentStatus.CLOSED),
    ).incident_action
    assert a.action is ActionType.REOPEN


def test_regression_noop_when_already_active():
    a = plan(
        tr(AggregateState.OPEN, triageState=TriageState.REOPENED),
        ctx(status=IncidentStatus.ACTIVE),
    ).incident_action
    assert a.action is ActionType.NONE


def test_new_open_is_none_creation_owned_by_analytic_rule():
    a = plan(tr(AggregateState.OPEN), ctx()).incident_action
    assert a.action is ActionType.NONE
    assert "analytic rule" in a.reason


def test_async_creation_race_queues_close_when_no_incident():
    a = plan(tr(AggregateState.FIXED), IncidentContext("m", None, None)).incident_action
    assert a.action is ActionType.QUEUE_RETRY


def test_reviewing_comments_on_existing_incident():
    a = plan(tr(AggregateState.REVIEWING), ctx()).incident_action
    assert a.action is ActionType.COMMENT
    assert a.target_status is IncidentStatus.ACTIVE


def test_provisional_comments_not_closes():
    a = plan(tr(AggregateState.PROVISIONALLY_IGNORED_APP), ctx()).incident_action
    assert a.action is ActionType.COMMENT


def test_provisional_with_no_incident_is_none():
    result = plan(tr(AggregateState.PROVISIONALLY_IGNORED_APP), IncidentContext("m", None, None))
    assert result.incident_action.action is ActionType.NONE


def test_history_row_always_emitted_and_shares_event_id():
    result = plan(tr(AggregateState.FIXED), ctx())
    assert result.history_row.event_id == result.incident_action.event_id
    row = result.history_row.to_log_dict()
    assert row["AggregateState"] == AggregateState.FIXED
    assert row["EventId"] and row["TimeGenerated"] == "2026-01-01T00:00:00Z"
    assert row["MatchBasedId"] == "m"


def test_comment_renders_actor_and_ignore_source():
    issue = Issue.from_api(
        {
            "aggregateState": AggregateState.IGNORED_CODE,
            "triageReason": TriageReason.FALSE_POSITIVE,
            "matchBasedId": "m",
            "activityHistory": [
                {
                    "historyType": "HISTORY_TYPE_TRIAGE",
                    "date": "2026-02-01T00:00:00Z",
                    "actor": "alice",
                }
            ],
        }
    )
    a = plan(classify(issue), ctx()).incident_action
    assert "alice" in a.comment
    assert "code" in a.comment  # IGNORED_CODE -> inline // nosemgrep


def test_event_id_stable_across_two_plans_same_transition():
    a1 = plan(tr(AggregateState.FIXED), ctx()).incident_action
    a2 = plan(tr(AggregateState.FIXED), ctx()).incident_action
    assert a1.event_id == a2.event_id

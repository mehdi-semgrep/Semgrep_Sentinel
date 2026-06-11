from core.enums import AggregateState, TriageReason, TriageState
from core.models import Issue
from core.transition_mapper import TransitionKind, classify


def mk(state, *, triage_state=None, reason=None, ah=None, **kw):
    d = {
        "aggregateState": state,
        "triageState": triage_state,
        "triageReason": reason,
        "matchBasedId": "m",
        "activityHistory": ah or [],
    }
    d.update(kw)
    return Issue.from_api(d)


def test_new_open():
    assert classify(mk(AggregateState.OPEN)).kind is TransitionKind.NEW_OPEN


def test_regression_open_when_reopened():
    t = classify(mk(AggregateState.OPEN, triage_state=TriageState.REOPENED))
    assert t.kind is TransitionKind.REGRESSION_OPEN


def test_fixed():
    assert classify(mk(AggregateState.FIXED)).kind is TransitionKind.RESOLVED_FIXED


def test_ignored_app_false_positive_records_app_source():
    t = classify(mk(AggregateState.IGNORED_APP, reason=TriageReason.FALSE_POSITIVE))
    assert t.kind is TransitionKind.IGNORED_FALSE_POSITIVE
    assert t.ignore_source == "app"


def test_ignored_code_false_positive_records_code_source():
    t = classify(mk(AggregateState.IGNORED_CODE, reason=TriageReason.FALSE_POSITIVE))
    assert t.kind is TransitionKind.IGNORED_FALSE_POSITIVE
    assert t.ignore_source == "code"


def test_acceptable_risk_and_no_time_are_acceptable_risk():
    assert (
        classify(mk(AggregateState.IGNORED_APP, reason=TriageReason.ACCEPTABLE_RISK)).kind
        is TransitionKind.IGNORED_ACCEPTABLE_RISK
    )
    assert (
        classify(mk(AggregateState.IGNORED_APP, reason=TriageReason.NO_TIME)).kind
        is TransitionKind.IGNORED_ACCEPTABLE_RISK
    )


def test_ignored_duplicate_is_other():
    t = classify(mk(AggregateState.IGNORED_APP, reason=TriageReason.DUPLICATE))
    assert t.kind is TransitionKind.IGNORED_OTHER


def test_reviewing_and_fixing():
    assert classify(mk(AggregateState.REVIEWING)).kind is TransitionKind.INTERMEDIATE_REVIEWING
    assert classify(mk(AggregateState.FIXING)).kind is TransitionKind.INTERMEDIATE_FIXING


def test_removed():
    assert classify(mk(AggregateState.REMOVED)).kind is TransitionKind.REMOVED


def test_provisionally_ignored():
    t = classify(mk(AggregateState.PROVISIONALLY_IGNORED_APP))
    assert t.kind is TransitionKind.PROVISIONALLY_IGNORED
    assert t.ignore_source == "app"


def test_unknown_state():
    assert classify(mk(AggregateState.UNKNOWN)).kind is TransitionKind.UNKNOWN


def test_latest_transition_event_picks_most_recent_status_or_triage():
    ah = [
        {"historyType": "HISTORY_TYPE_STATUS", "date": "2026-01-01T00:00:00Z", "actor": "old"},
        {"historyType": "HISTORY_TYPE_AI_TAG", "date": "2026-03-01T00:00:00Z", "actor": "ai"},
        {
            "historyType": "HISTORY_TYPE_TRIAGE",
            "date": "2026-02-01T00:00:00Z",
            "actor": "alice",
            "note": "fp",
        },
    ]
    t = classify(mk(AggregateState.IGNORED_APP, reason=TriageReason.FALSE_POSITIVE, ah=ah))
    # AI_TAG is newer but not a transition event; newest transition is the 2026-02 TRIAGE.
    assert t.actor == "alice"
    assert t.event_time == "2026-02-01T00:00:00Z"
    assert t.note == "fp"


def test_event_time_falls_back_to_relevant_since_when_no_events():
    t = classify(mk(AggregateState.FIXED, relevantSince="2026-05-01T00:00:00Z"))
    assert t.event_time == "2026-05-01T00:00:00Z"

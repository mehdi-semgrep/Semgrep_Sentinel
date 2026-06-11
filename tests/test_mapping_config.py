from core.mapping_config import DEFAULT_MAPPING, IncidentClassification, IncidentStatus
from core.transition_mapper import TransitionKind


def test_every_transition_kind_has_an_outcome():
    for kind in TransitionKind:
        assert kind in DEFAULT_MAPPING, f"missing mapping for {kind}"


def test_fixed_closes_true_positive():
    o = DEFAULT_MAPPING[TransitionKind.RESOLVED_FIXED]
    assert o.close and o.target_status is IncidentStatus.CLOSED
    assert o.classification is IncidentClassification.TRUE_POSITIVE


def test_false_positive_closes_false_positive():
    o = DEFAULT_MAPPING[TransitionKind.IGNORED_FALSE_POSITIVE]
    assert o.close and o.classification is IncidentClassification.FALSE_POSITIVE


def test_acceptable_risk_closes_benign():
    o = DEFAULT_MAPPING[TransitionKind.IGNORED_ACCEPTABLE_RISK]
    assert o.close and o.classification is IncidentClassification.BENIGN_POSITIVE


def test_removed_closes_undetermined():
    o = DEFAULT_MAPPING[TransitionKind.REMOVED]
    assert o.close and o.classification is IncidentClassification.UNDETERMINED


def test_regression_reopens_not_closes():
    o = DEFAULT_MAPPING[TransitionKind.REGRESSION_OPEN]
    assert o.reopen and not o.close


def test_intermediate_states_keep_active_no_close():
    for kind in (TransitionKind.INTERMEDIATE_REVIEWING, TransitionKind.INTERMEDIATE_FIXING):
        o = DEFAULT_MAPPING[kind]
        assert not o.close and not o.reopen and o.target_status is IncidentStatus.ACTIVE


def test_provisional_does_not_close_hard():
    o = DEFAULT_MAPPING[TransitionKind.PROVISIONALLY_IGNORED]
    assert not o.close and not o.reopen


def test_new_open_no_status_change():
    o = DEFAULT_MAPPING[TransitionKind.NEW_OPEN]
    assert not o.close and not o.reopen and o.target_status is None

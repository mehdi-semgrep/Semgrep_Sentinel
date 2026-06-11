from core.idempotency import make_event_id


def test_deterministic():
    assert make_event_id("m", "OPEN", "t") == make_event_id("m", "OPEN", "t")


def test_changes_with_state():
    assert make_event_id("m", "OPEN", "t") != make_event_id("m", "FIXED", "t")


def test_changes_with_time():
    assert make_event_id("m", "OPEN", "t1") != make_event_id("m", "OPEN", "t2")


def test_changes_with_match_id():
    assert make_event_id("m1", "OPEN", "t") != make_event_id("m2", "OPEN", "t")


def test_nul_delimited_avoids_concatenation_collision():
    # "a"+"bc" and "ab"+"c" must not collide thanks to the NUL delimiter.
    assert make_event_id("a", "bc", "") != make_event_id("ab", "c", "")


def test_handles_none_inputs():
    assert isinstance(make_event_id(None, None, None), str)
    assert len(make_event_id(None, None, None)) == 64  # sha256 hex

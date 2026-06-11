"""Idempotency key for every emitted transition (brief §5).

    event_id = hash(matchBasedId, to_state, event_time)

Because the key is derived purely from (correlation id, target state, transition time), re-ingesting
a known event is a no-op (the history table dedups on event_id) and re-applying a known incident
action is a no-op — so at-least-once delivery is harmless by construction. The same transition seen
on two cycles produces the same event_id; a genuinely new transition (new state or new time) does
not.
"""

from __future__ import annotations

import hashlib


def make_event_id(match_based_id: str | None, to_state: str | None, event_time: str | None) -> str:
    """Stable SHA-256 hex digest of the transition's identity. Order-fixed, NUL-delimited so the
    parts can't collide (e.g. "a","bc" vs "ab","c")."""
    parts = [match_based_id or "", to_state or "", event_time or ""]
    return hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()

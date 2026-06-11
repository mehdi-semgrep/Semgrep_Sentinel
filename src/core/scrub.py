"""Scrub recorded fixtures of secrets and PII before they are written to disk (brief §8).

Rules:
  - Redact any value whose KEY looks secret-bearing (token / secret / authorization / password /
    jwt / credential / apikey). This catches e.g. the export job's `taskTokenJwt`.
  - Truncate code-snippet-like fields (codeSnippet / snippet / content) to a short prefix, so a
    finding's matched source never lands in a committed fixture.
  - Strip the signing query of any presigned URL (the ExportIssues CSV link is a capability cred).
  - Redact email addresses anywhere — actor/author fields carry real people's emails (including
    external addresses), which must not land in a committed (and possibly public) fixture.

Hashes such as matchBasedId / syntacticId are NOT secrets and are preserved — the integration uses
matchBasedId as the Sentinel incident correlation key, so fixtures must keep it intact.
"""

from __future__ import annotations

import re
from typing import Any

_SECRET_KEY_SUBSTRINGS = (
    "token",
    "secret",
    "authorization",
    "password",
    "apikey",
    "api_key",
    "jwt",
    "credential",
)
_SNIPPET_KEYS = ("codesnippet", "code_snippet", "snippet", "content")
# A presigned URL (e.g. the ExportIssues CSV link) is a time-limited capability credential — the
# signing query params grant download access, so they must never land in a committed fixture.
_PRESIGNED_QUERY_HINTS = ("x-amz-signature", "x-amz-credential", "signature=", "sig=", "token=")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
REDACTED = "<redacted>"
REDACTED_EMAIL = "<redacted-email>"


def scrub(obj: Any, *, max_snippet: int = 80) -> Any:
    """Return a deep copy of obj with secret-keyed values redacted, snippets truncated, and the
    signing query of any presigned URL stripped."""
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for key, value in obj.items():
            lkey = str(key).lower()
            if any(sub in lkey for sub in _SECRET_KEY_SUBSTRINGS):
                out[key] = REDACTED
            elif lkey in _SNIPPET_KEYS and isinstance(value, str):
                out[key] = _truncate(value, max_snippet)
            else:
                out[key] = scrub(value, max_snippet=max_snippet)
        return out
    if isinstance(obj, list):
        return [scrub(item, max_snippet=max_snippet) for item in obj]
    if isinstance(obj, str):
        return _redact_text(obj)
    return obj


def _redact_text(text: str) -> str:
    return _EMAIL.sub(REDACTED_EMAIL, _redact_presigned_url(text))


def _redact_presigned_url(text: str) -> str:
    if "://" not in text or "?" not in text:
        return text
    base, query = text.split("?", 1)
    if any(hint in query.lower() for hint in _PRESIGNED_QUERY_HINTS):
        return base + "?<redacted-presigned-query>"
    return text


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"…<truncated {len(text) - limit} chars>"

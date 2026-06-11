from core.scrub import REDACTED, scrub


def test_redacts_secret_keyed_values():
    out = scrub({"taskTokenJwt": "ey.secret.value", "apiToken": "abc", "Authorization": "Bearer x"})
    assert out["taskTokenJwt"] == REDACTED
    assert out["apiToken"] == REDACTED
    assert out["Authorization"] == REDACTED


def test_truncates_code_snippets():
    long = "x" * 200
    out = scrub({"codeSnippet": long, "content": long})
    assert out["codeSnippet"].startswith("x" * 80)
    assert "truncated" in out["codeSnippet"]
    assert "truncated" in out["content"]


def test_preserves_correlation_hashes_and_normal_fields():
    issue = {
        "matchBasedId": "abc123",
        "syntacticId": "def456",
        "aggregateState": "OPEN",
        "line": 12,
    }
    out = scrub(issue)
    assert out == issue  # nothing here is a secret


def test_recurses_into_nested_structures():
    out = scrub({"issues": [{"issue": {"matchBasedId": "h", "secretValue": "leak"}}]})
    assert out["issues"][0]["issue"]["matchBasedId"] == "h"
    assert out["issues"][0]["issue"]["secretValue"] == REDACTED


def test_short_snippet_left_intact():
    out = scrub({"snippet": "short"})
    assert out["snippet"] == "short"


def test_redacts_presigned_url_query_keeps_path():
    url = "https://csv-export-output-prod.s3.amazonaws.com/csv_exports/abc.csv?X-Amz-Signature=deadbeef&X-Amz-Credential=AKIA"
    out = scrub({"resultString": url})
    assert out["resultString"] == (
        "https://csv-export-output-prod.s3.amazonaws.com/csv_exports/abc.csv?<redacted-presigned-query>"
    )


def test_plain_url_without_signing_params_kept():
    out = scrub({"ruleUrl": "https://semgrep.dev/r/python.lang.security.foo"})
    assert out["ruleUrl"] == "https://semgrep.dev/r/python.lang.security.foo"


def test_redacts_emails_in_actor_fields():
    out = scrub(
        {
            "activityHistory": [
                {"actor": "ben@semgrep.com"},
                {"actor": "4586894+mischnic@users.noreply.github.com"},
                {"note": "reported by sabihb@umich.edu, please review"},
            ]
        }
    )
    events = out["activityHistory"]
    assert events[0]["actor"] == "<redacted-email>"
    assert events[1]["actor"] == "<redacted-email>"
    assert "umich.edu" not in events[2]["note"]
    assert "<redacted-email>" in events[2]["note"]

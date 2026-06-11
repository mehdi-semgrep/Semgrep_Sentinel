"""Smoke test for the --dry-run CLI in offline (fixture) mode: no network, valid JSON, no token."""

import importlib.util
import json
from pathlib import Path

import pytest

CLI_PATH = Path(__file__).resolve().parent.parent / "cli.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _load_cli():
    spec = importlib.util.spec_from_file_location("dryrun_cli", CLI_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_dry_run_from_fixtures(capsys, monkeypatch):
    if not (FIXTURES / "list_issues_sast_primary_page0.json").exists():
        pytest.skip("fixtures not recorded; run scripts/verify_api.py --full")
    # token must be present for load_config, but fixtures mode makes no network call.
    monkeypatch.setenv("SEMGREP_APP_TOKEN", "dummy-token-not-used")
    cli = _load_cli()

    rc = cli.main(["--dry-run", "--from-fixtures"])
    assert rc == 0

    out = capsys.readouterr().out
    assert "dummy-token-not-used" not in out  # never leak the token
    payload = json.loads(out)
    assert payload["dry_run"] is True
    assert payload["azure_calls_made"] == 0
    assert payload["summary"]["issues_processed"] > 0
    # every emitted history row carries an EventId and a MatchBasedId (the correlation key)
    for row in payload["history_batch_SemgrepFindings_CL"]:
        assert row["EventId"]
        assert "MatchBasedId" in row


def test_requires_dry_run_flag(capsys, monkeypatch):
    monkeypatch.setenv("SEMGREP_APP_TOKEN", "dummy")
    cli = _load_cli()
    rc = cli.main([])  # prints help, no work
    assert rc == 0

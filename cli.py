#!/usr/bin/env python3
"""--dry-run entrypoint (brief §7 deliverable 4).

Runs the full pipeline — Semgrep query -> ListIssues -> response-side filter assertion -> transition
mapper -> incident planner — and PRINTS the would-be Sentinel Logs-Ingestion batch and Incidents-API
actions as JSON, instead of calling Azure. This is how the integration is verified locally with zero
Azure dependency (brief §2).

Sources:
  --from-fixtures   read recorded sandgrep responses (offline, deterministic, no network)
  (default)         query the live demo org (preflight first; token stays env-only)

Since dry-run has no Sentinel, it cannot know each incident's real state, so it assumes a live
incident exists in --assume-incident-status (default Active) to illustrate the would-be actions.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from core.config import load_config  # noqa: E402
from core.errors import ConfigurationError  # noqa: E402
from core.filter_assert import find_violations  # noqa: E402
from core.incident_planner import ActionType, IncidentContext, plan  # noqa: E402
from core.mapping_config import IncidentStatus  # noqa: E402
from core.models import Issue, parse_list_issues  # noqa: E402
from core.preflight import preflight  # noqa: E402
from core.queries import PRESETS, delta_query, reconcile_query  # noqa: E402
from core.semgrep_client import SemgrepClient  # noqa: E402
from core.transition_mapper import classify  # noqa: E402

FIXTURES_DIR = Path(__file__).resolve().parent / "tests" / "fixtures"


def _gather_from_fixtures() -> tuple[list[Issue], list[dict]]:
    issues: list[Issue] = []
    used = []
    for name in ("list_issues_sast_primary_page0.json", "list_issues_aggregate_states_fixed.json"):
        path = FIXTURES_DIR / name
        if not path.exists():
            continue
        body = json.loads(path.read_text()).get("response") or {}
        page, _ = parse_list_issues(body)
        issues.extend(page)
        used.append(name)
    return issues, used


def _gather_live(
    client: SemgrepClient,
    deployment_id: str,
    product: str,
    mode: str,
    since: str,
    max_issues: int,
) -> tuple[list[Issue], dict, list]:
    preset = PRESETS[product]
    query = (
        delta_query(preset, since)
        if mode == "delta"
        else reconcile_query(preset, use_aggregate_states=True)
    )
    issues: list[Issue] = []
    for resp in client.iter_issue_pages(deployment_id, page_size=100, max_pages=10, **query):
        if resp.status_code != 200:
            print(f"[dry-run] query page failed: HTTP {resp.status_code} {resp.body}")
            break
        page, _ = parse_list_issues(resp.body or {})
        issues.extend(page)
        if len(issues) >= max_issues:
            issues = issues[:max_issues]
            break
    return issues, query, [preset.issue_type.value]


def _build_plan(issues: list[Issue], filter_: dict | None, assume_status: IncidentStatus) -> dict:
    rows = []
    actions = []
    by_action: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for issue in issues:
        transition = classify(issue)
        # No Sentinel here: assume an incident exists (so closes/reopens render). NEW_OPEN still
        # resolves to NONE because creation is owned by the analytic rule.
        incident = IncidentContext(
            correlation_key=issue.match_based_id,
            incident_id=f"<lookup:{issue.match_based_id}>",
            current_status=assume_status,
        )
        result = plan(transition, incident)
        rows.append(result.history_row.to_log_dict())
        by_kind[result.transition_kind.value] = by_kind.get(result.transition_kind.value, 0) + 1
        act = result.incident_action
        by_action[act.action.value] = by_action.get(act.action.value, 0) + 1
        if act.action is not ActionType.NONE:
            actions.append(act.to_dict())
    return {"rows": rows, "actions": actions, "by_action": by_action, "by_kind": by_kind}


def run_dry_run(args) -> int:
    try:
        config = load_config()
    except ConfigurationError as exc:
        print(f"CONFIG ERROR: {exc}")
        return 2

    issue_types: list | None = None
    query_for_assert: dict | None = None
    if args.from_fixtures:
        issues, used = _gather_from_fixtures()
        source = f"fixtures ({', '.join(used) or 'none found'})"
        deployment_id = config.deployment_id or "(fixtures)"
        queries_used: list = ["recorded fixtures"]
    else:
        client = SemgrepClient(config.token, base_url=config.base_url)
        pf = preflight(config, client)
        print(f"[preflight] {'OK' if pf.ok else pf.status.value}: {pf.message}")
        if not pf.ok:
            return 1
        deployment_id = pf.deployment_id
        since = (datetime.now(UTC) - timedelta(days=args.relative_days)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        issues, query, issue_types = _gather_live(
            client, deployment_id, args.product, args.mode, since, args.max_issues
        )
        query_for_assert = query.get("filter")
        queries_used = [query]
        source = f"live:{pf.deployment_slug or deployment_id} ({args.product}/{args.mode})"

    # Response-side filter assertion (brief §6.1 #1) — surface silent-drop violations loudly.
    violations = find_violations(query_for_assert, issues, issue_types=issue_types)

    planned = _build_plan(issues, query_for_assert, IncidentStatus(args.assume_incident_status))
    output = {
        "dry_run": True,
        "azure_calls_made": 0,
        "source": source,
        "deployment_id": deployment_id,
        "queries": queries_used,
        "summary": {
            "issues_processed": len(issues),
            "by_transition_kind": planned["by_kind"],
            "by_incident_action": planned["by_action"],
            "filter_violations": len(violations),
            "assumed_incident_status": args.assume_incident_status,
        },
        "filter_violations_sample": [str(v) for v in violations[:5]],
        "history_batch_SemgrepFindings_CL": planned["rows"][: args.max_print],
        "incident_actions": planned["actions"][: args.max_print],
    }
    if violations:
        print(
            f"[dry-run] WARNING: {len(violations)} returned issue(s) violate the requested filter "
            "— the API may have silently dropped a filter (see filter_violations_sample)."
        )
    print(json.dumps(output, indent=2, default=str))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Semgrep -> Sentinel sync, dry-run (no Azure).")
    parser.add_argument("--dry-run", action="store_true", help="Required; this CLI only dry-runs.")
    parser.add_argument(
        "--from-fixtures", action="store_true", help="Use recorded fixtures (offline)."
    )
    parser.add_argument("--product", choices=sorted(PRESETS), default="code")
    parser.add_argument("--mode", choices=("delta", "reconcile"), default="reconcile")
    parser.add_argument("--relative-days", type=int, default=30, help="delta lookback window")
    parser.add_argument("--max-issues", type=int, default=50, help="cap issues processed (live)")
    parser.add_argument("--max-print", type=int, default=25, help="cap rows/actions printed")
    parser.add_argument(
        "--assume-incident-status",
        choices=[s.value for s in IncidentStatus],
        default=IncidentStatus.ACTIVE.value,
        help="assumed live incident status (dry-run has no Sentinel to query)",
    )
    args = parser.parse_args(argv)
    if not args.dry_run:
        parser.print_help()
        return 0
    return run_dry_run(args)


if __name__ == "__main__":
    raise SystemExit(main())

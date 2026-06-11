# Semgrep → Microsoft Sentinel sync

A customer-deployable integration that projects **Semgrep AppSec Platform finding-state changes
into Microsoft Sentinel**: when a finding's state changes in Semgrep (open → fixed, open → ignored,
ignored → reopened, removed, …), the matching Sentinel **incident** is closed / reopened / commented,
and one row per transition is appended to an audit table (`SemgrepFindings_CL`).

- **System of record is Semgrep.** Sync is **one-directional** (Semgrep → Sentinel) and never writes
  back to Semgrep. This integration calls **only read endpoints** — never `BulkUpdateIssues` or any
  mutating endpoint.
- Built to be **verifiable locally with zero Azure dependency**: the core is pure Python; a
  `--dry-run` CLI prints the would-be Sentinel batch + incident actions as JSON; the Azure Functions
  binding layer is a thin wrapper (see *Status*).

## Repo map

```
docs/
  v2.yaml                     # Semgrep API v2 OpenAPI spec — the source of truth
  api_verification_report.md  # what the experimental endpoints ACTUALLY do (generated)
  CUSTOMER_RUNBOOK.md         # deploy + tenant-side validation + token scope + gotchas
src/core/                     # pure, importable integration core (zero Azure imports)
  config.py                   # env-only config (SEMGREP_APP_TOKEN never logged)
  preflight.py                # §6.0 token/scope/deployment preflight
  semgrep_client.py           # read-only API client: cursor pagination + 429/backoff
  enums.py                    # exact API enum constants (single source)
  models.py                   # Issue / ActivityHistoryEvent views (documented fields only)
  queries.py                  # delta + reconcile builders; Code/Secrets/SCA priority presets
  filter_assert.py            # MANDATORY response-side filter assertions (silent-drop guard)
  transition_mapper.py        # aggregateState + activityHistory → transition kind
  mapping_config.py           # the customer-reviewable status-mapping table
  incident_planner.py         # transition → Sentinel action (close/reopen/comment) + history row
  idempotency.py              # event_id = hash(matchBasedId, to_state, event_time)
  scrub.py                    # fixture scrubber (tokens, snippets, presigned URLs)
scripts/verify_api.py         # endpoint-verification harness (§6) + --check-auth
cli.py                        # --dry-run entrypoint (no Azure)
tests/                        # pytest suite + recorded, scrubbed fixtures
```

## Quickstart (local, no Azure)

```bash
uv sync                                  # create venv, install deps (uses a 1-week supply-chain cooldown)

# Provision a token with the "Web API" permission at https://semgrep.dev/orgs/-/settings/tokens
export SEMGREP_APP_TOKEN=...             # env only — never committed, never logged
# optional: export SEMGREP_DEPLOYMENT_ID=2   # if set, preflight asserts the token resolves to it

uv run python scripts/verify_api.py --check-auth      # validate token/scope/deployment (§6.0)
uv run python scripts/verify_api.py --full            # exercise endpoints, record fixtures, write the report
uv run python cli.py --dry-run --from-fixtures        # offline pipeline demo (deterministic, no network)
uv run python cli.py --dry-run --product code --mode reconcile   # live against the configured org

uv run pytest -q                         # 89 tests
uv run ruff check . && uv run ruff format --check .
```

`--dry-run` makes **zero Azure calls**; it prints the would-be `SemgrepFindings_CL` batch and the
would-be Incidents-API actions as JSON. Because it has no Sentinel to query, it assumes a live
incident exists (`--assume-incident-status`, default `Active`) so closes/reopens render.

## How the sync works

- **Steady-state (frequent, cheap):** delta queries (`timeFilter=TRIAGED_AT` for triage changes,
  `FIXED_AT` for remediations) since the last watermark, with `includeActivityHistory=true`.
- **Daily reconcile (complete):** sweep every `aggregateIssueState` to catch `REMOVED` findings a
  delta misses and repair drift — the self-healing backstop.
- **Map:** `transition_mapper` classifies each issue's `aggregateState` (+ triage reason/state +
  latest activity event) into a transition kind; `mapping_config` maps that to a Sentinel outcome;
  `incident_planner` reconciles against the incident's actual state (idempotent) and emits an
  append-only history row plus at most one incident action.
- **Correlate:** `matchBasedId` is the incident correlation key (placed in the analytic rule's alert
  custom details). Idempotency via `event_id = hash(matchBasedId, to_state, event_time)`.

## Verified API behavior (the experimental v2 surface)

Full detail in [`docs/api_verification_report.md`](docs/api_verification_report.md). The decisions
baked into the code, with the reasons:

- **`ListIssues` requires `issueTypes`** (no type → HTTP 400) **and a branch filter** for per-type
  queries (no branch → HTTP 400). All queries send `onPrimaryBranch: true`.
- **Filters fail silently.** An unknown filter *key* — and an unknown *enum value* in a known key —
  is dropped without error, returning *everything*. `filter_assert` therefore checks every returned
  issue against the requested filter and fails loudly. **Non-negotiable.**
- **`aggregateIssueStates` works on the demo org** (it's on the "Duplo" code path). Customers not on
  that path silently get it ignored → fall back to `status`/`tab` (`use_aggregate_states=False`).
  **Re-run the harness against the customer deployment to find out** (see the runbook).
- **`ExportIssues`** returns `task_token_jwt` (snake_case, contradicting the spec), polled via
  `GET /api/tasks/v2/{jwt}`; output is a **CSV on a presigned S3 URL**.
- The token used must carry the **"Web API"** permission; `GetIssueFilters` needs broader scope than
  `ListIssues`/`GetIssueCounts` (returned 403 with a narrower token). The sync does not require it.

## Status

| Deliverable | State |
|---|---|
| Token preflight (§6.0) | ✅ built, live-verified |
| Endpoint-verification harness (§6) | ✅ built, re-runnable |
| Pure core: client, queries, mapper, planner, idempotency (§7.1) | ✅ built, unit-tested |
| `--dry-run` CLI (§7.4) | ✅ built |
| Azure Functions wrapper (§7.3) | ⏳ deferred (kept shallow) |
| ARM template (§7.5), analytic rules + workbook (§7.6) | ⏳ deferred (kept shallow) |
| Customer runbook (§7.7) | ✅ see `docs/CUSTOMER_RUNBOOK.md` |

## Secrets & data handling

- `SEMGREP_APP_TOKEN` is read from the **environment only** — never a file/arg/default, never logged
  (not even a prefix), never committed. `.env` is gitignored.
- Recorded fixtures come from the **demo org only** and are scrubbed: secret-keyed values redacted,
  code snippets truncated, presigned-URL signatures stripped.

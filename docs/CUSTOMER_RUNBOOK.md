# Customer runbook — Semgrep → Microsoft Sentinel sync

Audience: the engineer deploying this integration **inside your own Azure/Sentinel tenant**.

This integration projects Semgrep finding-state changes into Sentinel incidents + an audit table.
It is **one-directional** (Semgrep → Sentinel) and calls only **read** Semgrep endpoints.

> **Honest-gap notice.** The pure pipeline (token validation, querying, transition mapping, incident
> planning) is verified locally and offline. Everything that can only be confirmed inside your tenant
> — DCR ingestion, KQL transforms, incident automation, the Managed Identity role — is marked
> **`TODO(verify in tenant)`** below. The Azure Functions app and ARM template are intentionally
> shallow at this stage; the steps that depend on them are flagged. Do not assume a flagged step
> works until you have confirmed it with the stated expected outcome.

---

## 0. Prerequisites

- A Semgrep API token with the **"Web API"** permission (see §1).
- Azure: a Log Analytics workspace with **Microsoft Sentinel** enabled; rights to create a Data
  Collection Endpoint (DCE), Data Collection Rule (DCR), a custom table, and a Function App.
- Python 3.11+ and [`uv`](https://docs.astral.sh/uv/) to run the local tools.

---

## 1. Provision and scope the Semgrep token

1. Create a token at **https://semgrep.dev/orgs/-/settings/tokens** with the **"Web API"**
   permission (no limited scopes).
2. Provide it to the integration via the **`SEMGREP_APP_TOKEN`** environment variable only.
   - Never commit it, never put it in a file the app reads at runtime, never log it. In Azure, store
     it as a **Key Vault secret** referenced by the Function App setting.
3. **Scope note (verified):** a narrowly-scoped token can call `ListIssues`/`GetIssueCounts` but gets
   **HTTP 403 on `GetIssueFilters`**. The sync does not need `GetIssueFilters`, but if you intend to
   run the full verification harness, use a token with the full "Web API" permission.
4. **Rotation:** rotate by replacing the Key Vault secret; the integration reads it fresh each run.
   No code change needed.

---

## 2. Validate the token (do this first)

```bash
export SEMGREP_APP_TOKEN=...
export SEMGREP_DEPLOYMENT_ID=<your numeric deployment id>   # optional but recommended
uv run python scripts/verify_api.py --check-auth
```

**Expected:** `[preflight] OK: Token valid. Authenticated as user <id> against deployment <id> (<slug>).`

- `401` → token missing/invalid. `403` → token lacks the "Web API" permission or deployment access.
- If you set `SEMGREP_DEPLOYMENT_ID`, preflight **stops on mismatch** — this catches a token pointed
  at the wrong org before any data is read. Confirm the printed `slug` is the org you expect.

---

## 3. Re-run endpoint verification against YOUR deployment (important)

The Semgrep v2 API is `alpha`/Experimental and **behaves differently per deployment**. Do not assume
the demo-org results carry over — regenerate the report for your org:

```bash
uv run python scripts/verify_api.py --full
# writes docs/api_verification_report.md and tests/fixtures/*.json from YOUR deployment
```

Check the report for these, which **change how the integration must be configured**:

- **`#6 aggregateIssueStates`** — if the verdict is **not** "honored", your deployment is **not on the
  Duplo code path**. The state filter is being **silently ignored**. Configure the integration to
  fall back to `status`/`tab` (`reconcile_query(..., use_aggregate_states=False)`).
- **`#1 silent filter ignore`** — confirm it still holds; the integration's response-side assertions
  depend on it. If you see a `FilterAssertionError` at runtime, the API dropped a filter — investigate
  before trusting results.
- **`#4 page size`** — note the largest `limit` that returns 200 within timeout; keep the default
  conservative (100) unless your org tolerates more.

### The silent-filter gotcha (verify in your browser dev-tools too)

A typo'd filter key **or** enum value is dropped without error and returns *everything*. To sanity
check the Semgrep UI's own filters, open browser dev-tools → Network, apply a filter, and confirm the
request body matches what you expect. This is the same class of bug that made a customer's earlier
`autotriage` typo appear to "work."

---

## 4. Dry-run the pipeline against your org (still no Azure)

```bash
uv run python cli.py --dry-run --product code   --mode reconcile
uv run python cli.py --dry-run --product secrets --mode reconcile
uv run python cli.py --dry-run --product sca     --mode reconcile
```

Review the JSON: `summary.by_incident_action` (how many closes/reopens/comments), the
`history_batch_SemgrepFindings_CL` rows, and `filter_violations` (**must be 0**). Adjust the priority
presets / status-mapping table (`src/core/mapping_config.py`) with your SOC if needed — it is data,
designed to be reviewed.

---

## 5. Deploy the Sentinel side  — `TODO(verify in tenant)`

> These steps depend on the Azure Functions app + ARM template, which are intentionally shallow at
> this stage. Treat each as unverified until you confirm the expected outcome.

1. **Custom table + DCR/DCE.** Create `SemgrepFindings_CL` and a Data Collection Rule whose columns
   match `HistoryRow.to_log_dict()` (TimeGenerated, EventId, TransitionKind, MatchBasedId, IssueId,
   RuleId, Repository, FilePath, Line, Severity, Confidence, IssueType, AggregateState, TriageState,
   TriageReason, IgnoreSource, Actor, Note, LineOfCodeUrl, RuleUrl).
   *Expected:* test rows from the Logs Ingestion API appear in the table within a few minutes.
2. **Analytic rule.** Create a Sentinel analytic rule that fires on new findings and **puts
   `matchBasedId` in the alert's custom details** — this is the incident correlation key.
   *Expected:* a new finding produces an incident whose custom details contain `matchBasedId`.
3. **Managed Identity + role.** Grant the Function App's managed identity the **Microsoft Sentinel
   Responder** role (nothing broader) so it can patch incidents.
   *Expected:* the function can read and PATCH incidents; it cannot do anything outside Sentinel.
4. **Function App.** Deploy the timer-triggered function (watermark + `matchBasedId → incidentId`
   correlation map persisted in Storage, with an ETag-conditional watermark commit).
   *Expected:* each timer run advances the watermark only after both sinks succeed.

---

## 6. Tenant-side validation checklist  — `TODO(verify in tenant)`

- [ ] Logs Ingestion: a dry-run batch sent to the DCR appears in `SemgrepFindings_CL` (KQL:
      `SemgrepFindings_CL | sort by TimeGenerated desc | take 20`).
- [ ] Triage a finding **fixed** in Semgrep → its incident closes as **Resolved / TruePositive** with
      a "remediated" comment.
- [ ] Triage a finding as **false positive** → incident closes **FalsePositive**; **acceptable risk /
      won't fix** → **BenignPositive**. The comment distinguishes UI triage (`app`) from inline
      `// nosemgrep` (`code`).
- [ ] Reopen a previously-closed finding in Semgrep → incident **reopens** to Active with the reason.
- [ ] Re-run a cycle with no changes → **no duplicate** table rows and **no incident churn**
      (idempotency via `event_id`).
- [ ] A finding fixed before its incident exists → queued and applied on a later cycle (async race).

---

## 7. Troubleshooting

| Symptom | Likely cause / action |
|---|---|
| `401` on preflight | Token missing/invalid. Check the `SEMGREP_APP_TOKEN` Key Vault reference. |
| `403` on preflight or `GetIssueFilters` | Token lacks "Web API" permission or deployment access. |
| `DEPLOYMENT_MISMATCH` | Token resolves to a different org than `SEMGREP_DEPLOYMENT_ID`. Fix the token or the config — **do not** proceed. |
| `FilterAssertionError` at runtime | The API silently dropped a filter (key/enum). Returned issues don't match the request — investigate before trusting results. |
| HTTP 400 "requires a branch filter" | A query omitted the branch filter. All built-in queries set `onPrimaryBranch: true`; custom filters must too. |
| `aggregateIssueStates` seems ignored | Your deployment isn't on the Duplo path — set `use_aggregate_states=False` (see §3). |
| `429` / rate limiting | The client backs off automatically (honors `Retry-After`). Persistent 429s → lower page size / cycle frequency. |
| Incident not found for a finding | Async-creation race: the analytic rule hasn't created it yet. The retry queue drains on later cycles; it expires with a warning after N attempts. |

---

## 8. Security notes

- The token is read from the environment only and never logged. Validation messages report only
  *whether* it is set/valid and the resolved **deployment/user**, never the token.
- The integration patches Sentinel incidents with the **Responder** role only and never calls a
  mutating Semgrep endpoint.
- Changes touching authentication, authorization, or data storage warrant extra review — flag them.

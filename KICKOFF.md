# Build brief: Semgrep → Microsoft Sentinel integration

You are helping me — a Semgrep Solutions Engineer — build a **customer-deployable** integration
that synchronizes Semgrep AppSec Platform findings into Microsoft Sentinel, such that **finding
status changes in Semgrep propagate to the corresponding Sentinel incident** (close, reopen,
comment). Read this whole brief, then `docs/v2.yaml` (the API spec), then propose a
plan and file tree before writing code.

This brief plus `docs/v2.yaml` are the only source documents. Everything in the
"Verified API facts" section below was confirmed against the actual v2 OpenAPI spec
(`docs/v2.yaml`, committed to this repo). Everything in "What we don't know" is genuinely
unverified and must be resolved by the dry-run harness, never guessed.

---

## 1. The goal, precisely

- **System of record:** Semgrep. Sentinel is a *read-only projection* of finding state. Triage
  happens in Semgrep; the integration observes and reflects it. Sync is one-directional
  (Semgrep → Sentinel). It is never bidirectional.
- **The hard requirement:** when a finding's state changes in Semgrep (open → fixed, open →
  ignored, ignored → reopened, etc.), the matching Sentinel incident is updated to match.
- **Two sinks, two jobs:**
  - An **append-only history table** (`SemgrepFindings_CL` in Log Analytics): one row per state
    transition. Serves hunting, reporting, MTTR, audit. Never claims to be "current state."
  - The **live Sentinel incident**: the mutable object. Created by Sentinel analytic rules,
    *updated* (closed / reopened / commented) by this integration via the Sentinel Incidents API.

## 2. Critical constraint — I have no Azure or Sentinel access

The customer deploys and runs this; I support with scripts only. Therefore **every component must
be verifiable locally with zero Azure dependency**:

- Keep the integration core as **pure, importable Python**. The Azure Functions binding layer is a
  thin wrapper around that core.
- Provide a `--dry-run` CLI that runs the full pipeline against the real Semgrep API (or recorded
  fixtures) and **prints the would-be Sentinel batch + incident actions as JSON** instead of
  calling Azure.
- Mock the Sentinel Logs Ingestion API and Incidents API in tests. Record/replay Semgrep responses
  as JSON fixtures under `tests/fixtures/`.
- Anything only verifiable inside the customer's tenant (DCR deployment, KQL rules, workbook
  rendering, incident automation) goes into `docs/CUSTOMER_RUNBOOK.md` as explicit steps with
  expected outcomes — never silently assumed working.

## 3. Where the documentation lives

- **v2 OpenAPI spec (source of truth):** `docs/v2.yaml` in this repo. Also rendered at
  `https://semgrep.dev/api/v2/docs/` (ReDoc — JS-rendered, so read the committed YAML, not the page).
- **v1 API (fallback reference):** `https://semgrep.dev/api/v1/docs/`
- **Priority/Findings definitions:** `semgrep.dev/docs/semgrep-code/findings`,
  `/semgrep-supply-chain/findings`, and the Secrets equivalent.
- **Bulk triage API:** `semgrep.dev/docs/semgrep-code/triage-remediation`

When in doubt about a field or enum, grep `docs/v2.yaml` — it is authoritative. Do not invent
field names or enum values from memory.

---

## 4. Verified API facts (confirmed against docs/v2.yaml)

**Maturity warning, state it in code comments:** the v2 API is `v2.0.0.alpha`, "a work in
progress." The `ListIssues` endpoint carries an **Experimental** badge ("use at your own risk …
expect significant breaking changes"). v1 is not being deprecated. Design for graceful degradation
and pin to documented fields only.

### Endpoint
- `POST /api/agent/deployments/{deploymentId}/issues` — operationId `IssuesService_ListIssues`.
- Auth: `SemgrepWebToken` (an API token with the **"Web API"** permission, no limited scopes) or
  `SemgrepJWT`. Token from `https://semgrep.dev/orgs/-/settings/tokens`. Env var only
  (`SEMGREP_APP_TOKEN`); never hardcode, never log, never commit.

### Request body (`ListIssuesRequest`) — note camelCase
- `deploymentId` (string)
- `issueTypes` (**array, preferred**): `ISSUE_TYPE_SAST`, `ISSUE_TYPE_SCA`, `ISSUE_TYPE_SECRETS`,
  `ISSUE_TYPE_RESEARCH`, `ISSUE_TYPE_AI_SAST`. (Singular `issueType` exists but is **deprecated** —
  do not use it.)
- `limit` (int), `cursor` (string — empty/omitted = first page)
- `sortBy`: `SORT_BY_SEVERITY | _REF | _REPO | _RULE | _RELEVANT_SINCE | _STATE`;
  `sortDirection`: `SORT_DIRECTION_ASC | _DESC`
- `filter` (object — see below)
- `includeActivityHistory` (bool) — **load-bearing for this project**; see §5.
- `includeRemediation` (bool)

### Pagination
Cursor-based. Request carries `cursor` + `limit`; response returns a `cursor`. Pass it back to get
the next page; empty/absent = done. There is **no total-count field** in the response (use the
`issue_counts` endpoint if a count is needed).

### Filter fields and exact enums (`IssuesFilter`)
**State (use the forward-looking field):**
- `aggregateIssueStates` (**PREFERRED**): `AGGREGATE_ISSUE_STATE_OPEN`, `_FIXED`, `_REMOVED`,
  `_IGNORED_APP`, `_IGNORED_CODE`, `_UNKNOWN`, `_REVIEWING`, `_FIXING`,
  `_PROVISIONALLY_IGNORED_APP`. (Spec note: "Only supported in the Duplo code path" — see
  unknown #6.)
- `status` (**DEPRECATED**, in favor of aggregateIssueStates): `ISSUE_STATUS_UNRESOLVED`, `_FIXED`,
  `_MUTED`, `_REMOVED`
- `tab` (legacy): `ISSUE_TAB_OPEN`, `_IGNORED`, `_CLOSED`, `_REVIEWING`, `_FIXING`,
  `_PROVISIONALLY_IGNORED`

**Delta / time (this is how steady-state sync works — see §5):**
- `timeFilter`: `TIME_FILTER_RELEVANT_SINCE`, `TIME_FILTER_TRIAGED_AT`, `TIME_FILTER_FIXED_AT`
- `since` / `until` (RFC3339 date-time), `relativeSince`: `RELATIVE_SINCE_ONE_MINUTE` …
  `_ONE_DAY` … `_ALL_TIME`

**Triage:**
- `triageReasons`: `FINDING_TRIAGE_REASON_FALSE_POSITIVE`, `_NO_TIME`, `_ACCEPTABLE_RISK`,
  `_NO_TRIAGE_REASON`, `_UNKNOWN`, `_DUPLICATE`

**Cross-product:** `aiVerdicts` (`VERDICT_TRUE_POSITIVE | VERDICT_FALSE_POSITIVE |
VERDICT_NO_VERDICT`), `ids`, `repositoryNames`, `repositoryIds`, `repositoryTags`, `refs`,
`ruleIds`, `teamNames`, `onPrimaryBranch` (bool), `since`/`until`.

**SAST:** `severities` (`SEVERITY_CRITICAL | _HIGH | _MEDIUM | _LOW`), `confidences`
(`CONFIDENCE_HIGH | _MEDIUM | _LOW`), `categories`, `rules`, `rulesets`, `source`
(`SOURCE_PRO | _COMMUNITY | _CUSTOM`), `actions` (`MODE_MONITOR | _COMMENT | _BLOCK | _DISABLED`).

**SCA:** `reachabilities` (`REACHABILITY_REACHABLE`, `_ALWAYS_REACHABLE`,
`_CONDITIONALLY_REACHABLE`, `_UNREACHABLE`, `_UNKNOWN`), `exposures` (coarse:
`REACHABLE | UNREACHABLE | UNKNOWN_EXPOSURE`), `transitivities`
(`DIRECT | TRANSITIVE | UNKNOWN_TRANSITIVITY`), `epssProbabilities`
(`EPSS_PROBABILITY_HIGH | _MEDIUM | _LOW | _NONE`), `scaRuleKind`
(`SCA_RULE_KIND_REACHABLE | _UPGRADE_ONLY | _MALICIOUS_DEPENDENCY | _LEGACY`), `dependencies`,
`cves`, `advisoryIds`.

**Secrets:** `validationStates` (`VALIDATION_STATE_CONFIRMED_VALID`, `_CONFIRMED_INVALID`,
`_VALIDATION_ERROR`, `_NO_VALIDATOR`), `secretTypes`, `excludeHistorical` (bool).

> The original customer ask was "priority findings per product." Definitions:
> **Code** = security category + severity crit/high + confidence high + aiVerdicts
> [`VERDICT_TRUE_POSITIVE`, `VERDICT_NO_VERDICT`] (include NO_VERDICT — most findings are untriaged
> by AI). **Secrets** = severity crit/high + `validationStates: [VALIDATION_STATE_CONFIRMED_VALID]`.
> **SCA** = severity crit/high + reachable. Bake these as named query presets.

### Response (`ListIssuesResponse`)
- `issues`: array of `IssueSummary { issue: Issue, reviewCount, triageCount, allRefs,
  aiSilencedCount, allReviewThreadIds, allReviewComments }`
- `cursor`: string

**`Issue` object — fields relevant to sync:**
- Identity: `id`, `matchBasedId`, `syntacticId`, `ruleId`, `ref`
- **State:** `aggregateState` (native live state — same enum as aggregateIssueStates), `status`,
  `triageState`, `triageReason`, `note`, `isBlocking`
- Timestamps: `createdAt`, `relevantSince`
- Context: `repository`, `filePath`, `line`, `severity`, `confidence`, `message`, `rulePath`,
  `ruleUrl`, `lineOfCodeUrl`, `firstSeenScan`, `lastSeenScan`, `externalTicket`
- AI: `autotriage` (verdict object), `aiTags`
- **`activityHistory`:** array of `ActivityHistoryEvent` — populated by ListIssues **only when
  `includeActivityHistory=true`**; always populated by the single-issue GetIssue RPC.
- GetIssue-only (NOT in list responses): `codeSnippet`, `dataflowTrace`, `commitUrl`,
  `relatedIssues`.

**`ActivityHistoryEvent`:** `date`, `title`, `actor`, `triageReason`, `note`, `historyType`
(`HISTORY_TYPE_STATUS`, `_TRIAGE`, `_AUTOTRIAGE`, `_AUTOTRIAGE_FEEDBACK`, `_AI_TAG`,
`_ANALYSIS_STARTED`, `_REVIEW_COMMENT_SILENCED`, `_TICKET_CREATED`, `_CLICK_TO_FIX_PR_*`,
`_EXCEPTION_REQUEST_*`).

### Other endpoints on the same service (may simplify the build)
- `GET …/issues/v2/{issueId}` (`GetIssue`) — single issue, always includes activityHistory.
- `POST …/issues/export` (`ExportIssues`) — **async** (202 + job), same filter schema. Candidate
  for the one-time backlog bootstrap instead of paginating ListIssues thousands of times.
- `POST …/issue_counts` (`GetIssueCounts`) — counts by filter (fills the missing total-count gap).
- `POST …/issue_filters` (`GetIssueFilters`) — enumerate available filter values for a deployment.
- `POST …/issues/search` (`ListIssueGroups`) — group by rule.
- `PATCH …/findings/v2` (`BulkUpdateIssues`) — **WRITE**: bulk triage update. Not used by this
  integration (sync is one-directional); never call against a customer deployment.

### Full endpoint surface and maturity
The v2 API is large (~200 operations across ~40 services) and **every endpoint relevant here
carries the Experimental badge** (none are Stable). "Experimental" means the schema is a hypothesis
until proven against a live deployment, which is why §6 mandates verifying the integration's
endpoints empirically. The integration itself touches only the small read-mostly subset listed in
§6 — do not call anything outside it.

---

## 5. The architecture to build (corrected by the spec)

A hand-rolled snapshot/diff engine (the obvious first instinct for change detection) is **largely
unnecessary** for status tracking, because the API provides two things such a diff engine would
exist to reconstruct: a server-side delta query, and per-issue activity history. Build this instead:

**Steady-state cycle (frequent, cheap):**
1. Delta query: `ListIssues` with `timeFilter: TIME_FILTER_TRIAGED_AT`, `since: <last_watermark>`,
   `includeActivityHistory: true`, paginating by cursor. Run a parallel query with
   `TIME_FILTER_FIXED_AT` to catch remediations. (Confirm via dry-run whether one combined call
   suffices — see unknown #2.)
2. For each returned issue: read `aggregateState` (the live state) and the latest relevant
   `activityHistory` event (the transition + actor + reason + timestamp).
3. Map the transition to a Sentinel action (table row + incident patch) via the mapping table below.
4. Advance the watermark to the newest processed timestamp **only after** sinks succeed.

**Daily full reconcile (complete, slower):**
- Unfiltered fetch across all `aggregateIssueStates` to (a) detect `AGGREGATE_ISSUE_STATE_REMOVED`
  findings that a delta query can miss, and (b) repair any drift between Semgrep state and open
  Sentinel incidents. This is the self-healing backstop; the delta query is an optimization on top
  of it, never a replacement.

**Persistent state shrinks to:** a watermark timestamp + a `finding_id → sentinel_incident_id`
correlation map. (No more per-finding fingerprint snapshot.)

**Incident lifecycle:**
- **Creation:** Sentinel analytic rules fire on new-finding events (native Sentinel). Put
  `matchBasedId` (stable across rescans) in the alert's **custom details** as the correlation key.
- **Updates:** this integration patches the incident via the Sentinel **Incidents REST API**,
  looked up by that custom detail. Managed Identity + Sentinel Responder role, nothing broader.
- **Idempotency:** every emitted event carries `event_id = hash(matchBasedId, to_state, event_time)`.
  Re-ingesting a known event and re-closing a closed incident are both no-ops, so at-least-once
  delivery is harmless by construction.
- **Async-creation race:** a finding can be fixed before its incident exists. Keep a small
  persisted retry queue of "transitions I couldn't apply yet," drained each cycle, expiring with a
  warning after N attempts.

**Status mapping table (make this a customer-reviewable config object):**

| Semgrep `aggregateState` transition | Sentinel incident action |
|---|---|
| → `OPEN` (new) | analytic rule creates incident |
| `OPEN` → `FIXED` | close, classification Resolved / True positive, comment "remediated" |
| `OPEN` → `IGNORED_APP` / `IGNORED_CODE` (FP) | close, classification False positive |
| `OPEN` → `IGNORED_*` (acceptable risk / won't fix) | close, classification Benign positive |
| → `REVIEWING` / `FIXING` | keep Active, add comment noting intermediate state |
| `IGNORED_*` / `FIXED` → `OPEN` (regression) | reopen → Active, comment with reason |
| → `REMOVED` (detected by reconcile) | close, classification Undetermined, comment |
| `→ PROVISIONALLY_IGNORED_APP` | generally no incident; if one exists, comment, don't close hard |

Distinguish `IGNORED_APP` (triaged in Semgrep UI) from `IGNORED_CODE` (inline `// nosemgrep`) in
the comment text — the customer's SOC will care which.

---

## 6. Endpoint verification — exhaustively test the endpoints the integration uses

Every v2 endpoint carries the Experimental badge, so the schema describes intent, not guaranteed
behavior. The integration depends on a small set of endpoints; **test each of those hard** against
my **demo org only** (never a customer deployment). This is not a survey of the whole API — only
the endpoints this integration actually calls. Build `scripts/verify_api.py` to exercise them,
record real request/response pairs as fixtures, and emit `docs/api_verification_report.md` noting
per endpoint: schema-conformance, observed deviations, and fields present/absent vs the spec.

### The endpoints to verify (the integration's full surface)
1. `IssuesService_ListIssues` — POST `…/deployments/{id}/issues`. **The core.** Verify exhaustively:
   pagination (cursor round-trips, page sizes, termination), every filter the integration uses,
   enum handling, `includeActivityHistory` behavior, and the behavioral unknowns in §6.1.
2. `IssuesService_GetIssue` — GET `…/issues/v2/{issueId}`. Single-issue fetch; confirms
   activityHistory, dataflowTrace, and enrichment fields that may be absent from list responses.
3. `IssuesService_GetIssueCounts` — POST `…/issue_counts`. Total-count gap; reconcile sanity check.
4. `IssuesService_GetIssueFilters` — POST `…/issue_filters`. Discover valid filter values for a
   given deployment (e.g. which secretTypes / rule IDs exist there).
5. `IssuesService_ExportIssues` — POST `…/issues/export`. **Async** (202 + job). Verify the full job
   lifecycle: submit, poll to completion, retrieve output, confirm format/location. Backlog-bootstrap
   candidate.
6. `DeploymentService_GetDeployment` (GET `…/deployments/{id}`) and `MiscService_GetIdentity`
   (GET `…/agent/identity`) — resolve the numeric deployment ID and confirm the token's scope/role
   before anything else runs.

**Explicitly NOT called by this integration** (sync is one-directional): `BulkUpdateIssues`
(PATCH `…/findings/v2`) and any other write/mutating endpoint. Do not exercise these. If you think
the integration needs a write endpoint, stop and ask me first.

> `IssuesService_ListIssueGroups` (POST `…/issues/search`, rule grouping) is available but the
> integration does not currently use it. Leave it out unless I say otherwise.

### 6.0 Token preflight — validate credentials before any other call

Before the harness (or the integration at runtime) calls any data endpoint, run a **preflight
check** that confirms the token is present and correctly scoped, and fails fast with a clear,
non-leaking message otherwise. This is the first thing that runs and the first test to write.

- **Presence:** read `SEMGREP_APP_TOKEN` from the environment only. If unset or empty, exit
  immediately with a clear message naming the env var and where to provision it
  (`https://semgrep.dev/orgs/-/settings/tokens`, "Web API" permission). Do not prompt for it, do
  not read it from a file or CLI arg, do not fall back to a default.
- **Never echo the secret.** Validation messages, logs, and the verification report may state only
  *whether* a token is set and whether it validated — never the value, and never a partial value or
  prefix. Do not log it even at debug level. If you need a stable identifier for logs, log the
  authenticated **user/email or deployment ID returned by the API**, never the token.
- **Validity + scope (one cheap authenticated call):** call `MiscService_GetIdentity`
  (GET `…/agent/identity`) — or `DeploymentService_GetDeployment` — and branch on the result:
  `200` ⇒ token valid; capture the deployment ID and identity for later use. `401` ⇒ token missing
  or invalid (distinguish from network errors — a 401 means bad credentials, a timeout/5xx does
  not). `403` ⇒ token valid but wrong scope/permission (tell me the token likely lacks "Web API"
  permission or deployment access). Any other non-2xx ⇒ surface the status and stop; do not proceed
  to data calls on an unverified token.
- **Deployment match:** confirm the deployment ID the token resolves to matches the one configured
  for this run. A token scoped to a different org silently returning that org's findings is a real
  failure mode — assert they match and stop if they don't.
- **Demo-org guard:** the preflight must also assert (or at minimum loudly log) which deployment it
  authenticated against, so a token accidentally pointed at a customer org is caught before any
  fixtures are recorded. Fixtures come from my demo org only.
- **Surface as its own check:** expose this as `scripts/verify_api.py --check-auth` (and the same
  logic as a reusable `preflight()` in the core), so I can validate a token in isolation without
  running the full suite. Unit-test it with mocked 200/401/403/timeout responses.

### 6.1 Behavioral unknowns — resolvable only by live testing, never by schema

The harness must empirically answer these (primarily against `ListIssues`) and fail loudly on
surprises. Mark each `TODO(verify)` in code until confirmed:

1. **Silent filter ignore.** We strongly believe unknown filter keys are silently dropped (this is
   how the customer's `autotriage` typo "worked"). Verify: send a known-good filter, then the same
   filter plus a bogus key; identical counts ⇒ unknown keys ignored ⇒ the integration must assert
   response-side that returned issues actually satisfy each requested filter.
2. **`since` + `timeFilter` semantics.** Does `TIME_FILTER_TRIAGED_AT` + `since` filter on the
   *transition* time or original relevance time? This determines whether the delta query is
   correct. Test by triaging a finding and re-querying.
3. **Cursor stability under concurrent writes.** Paginating a dataset changing mid-fetch — skips,
   duplicates, or consistent? Determines whether one poll is a clean snapshot.
4. **Max `limit` before timeout.** The MCP server source warns high `limit` causes server-side
   timeouts. Find the safe page size empirically; default conservative (~100).
5. **Enrichment-field population in list vs single responses.** Confirm which of
   `autotriage`/verdict, validation-state, reachability actually appear on issues in a *multi-issue*
   ListIssues response vs only via GetIssue. Gate DCR/table columns on this.
6. **`aggregateIssueStates` availability.** Spec says "Only supported in the Duplo code path."
   Confirm the target deployment is on that path; if not, fall back to `status`/`tab` and document.
7. **ExportIssues job lifecycle.** Polling, completion signal, output format/location — undocumented.
8. **Rate limits.** Not in the spec. Implement backoff + 429 handling regardless; measure headroom.
9. **`matchBasedId` stability across rescans.** The integration uses it as the incident-correlation
   key; confirm it survives rescans unchanged (rescan the demo repo, re-query, compare).

Unknowns 1 and 3 are purely behavioral — no schema can answer them. Do not let the build assume
them away.

---

## 7. Deliverables (build in this order; plan first)

1. `src/core/` — pure Python: Semgrep client (cursor pagination, delta + reconcile query builders,
   response-side filter assertions, backoff/429), the named priority-query presets, transition
   mapper (activityHistory + aggregateState → events), incident-action planner. Full unit tests on
   the mapper, including every row of the status table and the idempotency/event_id invariants.
2. `scripts/verify_api.py` — the **endpoint-verification harness** (§6). Exhaustively exercises the
   integration's endpoints (ListIssues, GetIssue, GetIssueCounts, GetIssueFilters, ExportIssues,
   GetDeployment/GetIdentity) against my demo org, records fixtures, and emits
   `docs/api_verification_report.md`. **Build this early** — its findings (how these experimental
   endpoints actually behave) feed every later design decision. Re-runnable as a standalone SE asset.
3. `src/function_app/` — thin Azure Functions timer wrapper; watermark + correlation-map store
   (with a local-filesystem implementation for dev/dry-run); ETag-conditional commit so an
   overlapping run can't clobber a newer watermark.
4. `cli.py` — `--dry-run` entrypoint that prints the would-be batch + incident actions as JSON.
5. `deploy/azuredeploy.json` — single ARM template: Function App, Storage, DCE, DCR with KQL
   transform, `SemgrepFindings_CL`. Two params: Semgrep token (`securestring`, ideally Key Vault
   reference) + deployment ID (parameterize as a **list** for multi-org). Validate JSON locally;
   flag tenant-only checks.
6. `sentinel/` — analytic rule templates (new finding by severity; matchBasedId in custom details)
   and the Incidents-API patch helpers, plus a workbook JSON. Inline comments throughout.
7. `docs/CUSTOMER_RUNBOOK.md` — deploy steps, tenant-side validation checklist, token scope +
   rotation, the silent-filter-ignore gotcha and dev-tools verification, troubleshooting.
8. `README.md` — repo map, local dev quickstart, test instructions.

---

## 8. Working agreements

- **Plan before coding.** Show me the plan and file tree first. Use plan mode.
- **TDD** for the core mapper and client. `pytest` + `ruff` must pass before every commit. Small,
  scoped commits.
- **Secrets:** env vars only (`SEMGREP_APP_TOKEN`). Never hardcode, never log (not even at debug
  level), never commit `.env`. Validate the token via the §6.0 preflight before any other call, and
  report only whether it is set/valid — never the value or any prefix of it. Scrub recorded fixtures
  of tokens, and **truncate any secret values / code snippets** in finding payloads before committing
  fixtures. Non-negotiable.
- **Customer data:** fixtures come from **my demo org only**, never a customer deployment.
- **Honest-gap framing everywhere:** anything unverified or tenant-dependent is marked
  `TODO(verify)` in code and called out in the runbook. Never paper over a gap.
- **Dependencies:** ask before adding anything beyond `requests`/`azure-functions`/
  `azure-storage-blob`/`azure-monitor-ingestion`/`azure-mgmt-securityinsight`/`pytest`.
- **The spec is truth:** `docs/v2.yaml` overrides memory. Grep it before asserting any field or enum.

Start by reading this brief and `docs/v2.yaml`, then propose the plan and file tree.

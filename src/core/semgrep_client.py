"""Semgrep API v2 HTTP client.

Covers the read-only endpoints this integration uses (brief §6): GetIdentity / GetDeployment
(preflight), ListIssues (+ cursor pagination), GetIssue, GetIssueCounts, GetIssueFilters,
ExportIssues, and the TasksService GetTaskResult poll for the async export job.

The whole v2 surface carries the Experimental badge (none are Stable), so `scripts/verify_api.py`
exercises these against the demo org to confirm real behavior. Retries with exponential backoff on
429/5xx (honoring Retry-After) are built in here; rate limits are not documented (§6.1 #8).

Secrets policy: the bearer token is never logged and never included in repr() output. This client
NEVER calls a write/mutating endpoint (e.g. BulkUpdateIssues) — sync is one-directional.
"""

from __future__ import annotations

import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any

import requests

from .config import DEFAULT_BASE_URL

# Retried with backoff. 429 = rate limit; 5xx = transient server error. A 401/403 is NOT retried
# (it will not change on retry), and a timeout/connection error propagates to the caller.
RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})


@dataclass
class ApiResponse:
    status_code: int
    body: Any | None
    elapsed_ms: float | None = None
    attempts: int = 1


class SemgrepClient:
    def __init__(
        self,
        token: str,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 30.0,
        session: requests.Session | None = None,
        max_retries: int = 4,
        backoff_base: float = 0.5,
        sleep=None,
    ) -> None:
        self._token = token
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._session = session or requests.Session()
        self._max_retries = max_retries
        self._backoff_base = backoff_base
        self._sleep = sleep or time.sleep

    def __repr__(self) -> str:
        return f"SemgrepClient(base_url={self.base_url!r}, token=<redacted>)"

    def _headers(self) -> dict[str, str]:
        # SemgrepWebToken / SemgrepJWT are both HTTP bearer schemes (spec: securitySchemes).
        return {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}

    def _retry_delay(self, resp, attempt: int) -> float:
        header = getattr(resp, "headers", None) or {}
        retry_after = header.get("Retry-After")
        if retry_after is not None:
            try:
                return float(retry_after)
            except (TypeError, ValueError):
                pass
        return self._backoff_base * (2**attempt)

    def request(self, method: str, path: str, json: Any | None = None) -> ApiResponse:
        """Perform a request (with 429/5xx backoff) and return status + parsed body.

        May raise requests.exceptions.RequestException (Timeout, ConnectionError). Callers that
        must distinguish a network failure from an auth failure (preflight) handle those.
        """
        url = f"{self.base_url}{path}"
        start = time.monotonic()
        attempt = 0
        while True:
            resp = self._session.request(
                method, url, headers=self._headers(), json=json, timeout=self.timeout
            )
            status = resp.status_code
            if status in RETRYABLE_STATUS and attempt < self._max_retries:
                self._sleep(self._retry_delay(resp, attempt))
                attempt += 1
                continue
            try:
                body = resp.json()
            except ValueError:
                body = None
            return ApiResponse(
                status_code=status,
                body=body,
                elapsed_ms=(time.monotonic() - start) * 1000.0,
                attempts=attempt + 1,
            )

    # --- preflight (brief §6.0) ---

    def get_identity(self) -> ApiResponse:
        """GET /api/agent/identity (MiscService_GetIdentity).

        200 body: {identity, userId, deploymentId}. userId/deploymentId are populated for API
        tokens, absent for other identity types.
        """
        return self.request("GET", "/api/agent/identity")

    def get_deployment(self, deployment_id: str | int) -> ApiResponse:
        """GET /api/agent/deployments/{deploymentId} (DeploymentService_GetDeployment).

        200 body: {deployment: {id, name, slug, ...}}.
        """
        return self.request("GET", f"/api/agent/deployments/{deployment_id}")

    # --- issues (read-only) ---

    def list_issues(
        self,
        deployment_id: str | int,
        *,
        issue_types: Sequence[str] | None = None,
        filter: dict[str, Any] | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        sort_by: str | None = None,
        sort_direction: str | None = None,
        include_activity_history: bool = False,
        include_remediation: bool = False,
    ) -> ApiResponse:
        """POST /api/agent/deployments/{deploymentId}/issues (IssuesService_ListIssues).

        200 body: {issues: [IssueSummary], cursor}. Cursor-based pagination; empty/absent cursor
        means done. issueTypes (plural) is preferred over the deprecated singular issueType.
        """
        body = self._issues_body(deployment_id, issue_types=issue_types, filter=filter, limit=limit)
        if cursor:
            body["cursor"] = cursor
        if sort_by:
            body["sortBy"] = sort_by
        if sort_direction:
            body["sortDirection"] = sort_direction
        if include_activity_history:
            body["includeActivityHistory"] = True
        if include_remediation:
            body["includeRemediation"] = True
        return self.request("POST", f"/api/agent/deployments/{deployment_id}/issues", json=body)

    def iter_issue_pages(
        self,
        deployment_id: str | int,
        *,
        page_size: int = 100,
        max_pages: int | None = None,
        **list_kwargs: Any,
    ) -> Iterator[ApiResponse]:
        """Yield ListIssues responses page by page, following the cursor until it is empty/absent.

        Yields the error response and stops if a page is non-200. Caps at max_pages if given.
        """
        cursor: str | None = None
        page = 0
        while True:
            resp = self.list_issues(deployment_id, limit=page_size, cursor=cursor, **list_kwargs)
            yield resp
            if resp.status_code != 200:
                return
            cursor = (resp.body or {}).get("cursor")
            page += 1
            if not cursor or (max_pages is not None and page >= max_pages):
                return

    def get_issue(
        self,
        deployment_id: str | int,
        issue_id: str,
        *,
        include_code_snippet: bool | None = None,
    ) -> ApiResponse:
        """GET /api/agent/deployments/{deploymentId}/issues/v2/{issueId} (IssuesService_GetIssue).

        Single issue; always includes activityHistory and (for non-secrets) enrichment fields that
        may be absent from list responses. Snippets are never returned for secrets.
        """
        path = f"/api/agent/deployments/{deployment_id}/issues/v2/{issue_id}"
        if include_code_snippet is not None:
            path += f"?includeCodeSnippet={'true' if include_code_snippet else 'false'}"
        return self.request("GET", path)

    def get_issue_counts(
        self,
        deployment_id: str | int,
        *,
        issue_types: Sequence[str] | None = None,
        filter: dict[str, Any] | None = None,
    ) -> ApiResponse:
        """POST /api/agent/deployments/{deploymentId}/issue_counts (IssuesService_GetIssueCounts).

        200 body: named string counts (open, ignored, ignoredFalsePositive, closed, reviewing, ...).
        Fills the missing total-count gap (ListIssues has no total).
        """
        body = self._issues_body(deployment_id, issue_types=issue_types, filter=filter)
        return self.request(
            "POST", f"/api/agent/deployments/{deployment_id}/issue_counts", json=body
        )

    def get_issue_filters(
        self,
        deployment_id: str | int,
        *,
        issue_types: Sequence[str] | None = None,
        filter: dict[str, Any] | None = None,
    ) -> ApiResponse:
        """POST /api/agent/deployments/{deploymentId}/issue_filters (IssuesService_GetIssueFilters).

        Discovers valid filter values for a deployment (which repos / rules / secretTypes exist).
        """
        body = self._issues_body(deployment_id, issue_types=issue_types, filter=filter)
        return self.request(
            "POST", f"/api/agent/deployments/{deployment_id}/issue_filters", json=body
        )

    def export_issues(
        self,
        deployment_id: str | int,
        *,
        issue_types: Sequence[str] | None = None,
        filter: dict[str, Any] | None = None,
        limit: int | None = None,
    ) -> ApiResponse:
        """POST /api/agent/deployments/{deploymentId}/issues/export (IssuesService_ExportIssues).

        Async: 202 body {taskTokenJwt}. Poll get_task_result(taskTokenJwt) until COMPLETED. Same
        request schema as ListIssues. Candidate for the one-time backlog bootstrap.
        """
        body = self._issues_body(deployment_id, issue_types=issue_types, filter=filter, limit=limit)
        return self.request(
            "POST", f"/api/agent/deployments/{deployment_id}/issues/export", json=body
        )

    def get_task_result(self, task_token_jwt: str) -> ApiResponse:
        """GET /api/tasks/v2/{taskTokenJwt} (TasksService_GetTaskResult).

        200 body: {taskResult: {status, resultString}, taskGroupResult: {...}}. status is one of
        TASK_STATUS_IN_PROGRESS/COMPLETED/FAILED/TERMINATED. The output format inside resultString
        is undocumented (§6.1 #7) — the harness records what it actually is.
        """
        return self.request("GET", f"/api/tasks/v2/{task_token_jwt}")

    @staticmethod
    def _issues_body(
        deployment_id: str | int,
        *,
        issue_types: Sequence[str] | None = None,
        filter: dict[str, Any] | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"deploymentId": str(deployment_id)}
        if issue_types:
            body["issueTypes"] = list(issue_types)
        if filter:
            body["filter"] = filter
        if limit is not None:
            body["limit"] = limit
        return body

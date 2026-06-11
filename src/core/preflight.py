"""Token preflight — the first thing that runs and the first test written (brief §6.0).

Confirms SEMGREP_APP_TOKEN is present, valid, correctly scoped, and resolves to the expected
deployment BEFORE any data endpoint is called. Fails fast with a clear, non-leaking message.
Never echoes the token (or any prefix of it); for logs it surfaces the resolved identity /
deployment instead.

Status branching (per §6.0):
  200 -> token valid; capture deploymentId + identity.
  401 -> token missing or invalid (distinct from a network error).
  403 -> token valid but wrong scope/permission (likely missing the "Web API" permission).
  timeout/connection error -> NETWORK_ERROR, explicitly NOT an auth failure.
  any other non-2xx -> stop; do not proceed to data calls on an unverified token.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

import requests

from .config import Config


class PreflightStatus(StrEnum):
    OK = "OK"
    TOKEN_MISSING = "TOKEN_MISSING"
    UNAUTHORIZED = "UNAUTHORIZED"  # 401 -> bad/missing credentials
    FORBIDDEN = "FORBIDDEN"  # 403 -> valid token, wrong scope/permission
    DEPLOYMENT_MISMATCH = "DEPLOYMENT_MISMATCH"
    NETWORK_ERROR = "NETWORK_ERROR"  # timeout/connection -> NOT an auth failure
    UNEXPECTED = "UNEXPECTED"


@dataclass
class PreflightResult:
    status: PreflightStatus
    message: str
    deployment_id: str | None = None
    deployment_slug: str | None = None
    user_id: str | None = None
    # Observed deviation: the `identity` field is not a clean identifier as the spec implies
    # (`identity: string`). It is a server-side repr dump of the identity object, e.g.
    # "id=… deployment_id=2 user_id=… roles=('agent_cli',) tenant='default' username='…'". Kept
    # raw here for the verification report; routine logging prefers the top-level userId.
    identity: str | None = None

    @property
    def ok(self) -> bool:
        return self.status is PreflightStatus.OK


def preflight(config: Config, client) -> PreflightResult:
    """Validate the token/scope/deployment. Returns a result; never raises on HTTP status."""
    if not getattr(config, "token", None):
        return PreflightResult(PreflightStatus.TOKEN_MISSING, "SEMGREP_APP_TOKEN is not set.")

    try:
        resp = client.get_identity()
    except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as exc:
        return PreflightResult(
            PreflightStatus.NETWORK_ERROR,
            f"Could not reach the Semgrep API to validate the token (network error: "
            f"{type(exc).__name__}). This is not necessarily an auth failure; check connectivity "
            "and retry.",
        )

    if resp.status_code == 401:
        return PreflightResult(
            PreflightStatus.UNAUTHORIZED,
            "Token is missing or invalid (HTTP 401). Check SEMGREP_APP_TOKEN.",
        )
    if resp.status_code == 403:
        return PreflightResult(
            PreflightStatus.FORBIDDEN,
            "Token is valid but lacks the required scope (HTTP 403). The token likely needs the "
            '"Web API" permission and access to this deployment.',
        )
    if resp.status_code != 200:
        return PreflightResult(
            PreflightStatus.UNEXPECTED,
            f"Unexpected response while validating the token (HTTP {resp.status_code}). Not "
            "proceeding to data calls on an unverified token.",
        )

    body = resp.body or {}
    resolved = body.get("deploymentId")
    identity = body.get("identity")
    user_id = body.get("userId")
    user_id = str(user_id) if user_id is not None else None

    if resolved is None:
        return PreflightResult(
            PreflightStatus.UNEXPECTED,
            "GetIdentity returned 200 but no deploymentId; cannot confirm which org the token is "
            "scoped to. Refusing to proceed (a token must resolve to a known deployment).",
            user_id=user_id,
            identity=identity,
        )

    if config.deployment_id and str(config.deployment_id) != str(resolved):
        return PreflightResult(
            PreflightStatus.DEPLOYMENT_MISMATCH,
            f"Token resolves to deployment {resolved} but this run is configured for "
            f"{config.deployment_id}. Refusing to proceed (a token scoped to a different org "
            "silently returning that org's findings is a real failure mode).",
            deployment_id=str(resolved),
            user_id=user_id,
            identity=identity,
        )

    # Demo-org guard: resolve a human-readable slug so an accidental customer-org token is caught
    # loudly before any fixtures are recorded. Non-fatal if this enrichment call fails.
    slug = _resolve_slug(client, resolved)

    who = f"user {user_id}" if user_id else "an identity"
    detail = f"Token valid. Authenticated as {who} against deployment {resolved}"
    if slug:
        detail += f" ({slug})"
    return PreflightResult(
        PreflightStatus.OK,
        detail + ".",
        deployment_id=str(resolved),
        deployment_slug=slug,
        user_id=user_id,
        identity=identity,
    )


def _resolve_slug(client, deployment_id) -> str | None:
    try:
        dep = client.get_deployment(deployment_id)
    except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
        return None
    if dep.status_code != 200:
        return None
    return ((dep.body or {}).get("deployment") or {}).get("slug")

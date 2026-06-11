"""Runtime configuration, sourced from the environment only.

Secrets policy (org + brief §8): SEMGREP_APP_TOKEN is read from the environment ONLY. Never read
it from a file or CLI arg, never fall back to a default, never log it (not even a prefix).
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from .errors import ConfigurationError

DEFAULT_BASE_URL = "https://semgrep.dev"
# Conservative default page size: the spec/MCP source warns a high `limit` can cause server-side
# timeouts on ListIssues. The safe ceiling is an empirical question for the harness (unknown #4).
DEFAULT_PAGE_SIZE = 100

TOKEN_ENV = "SEMGREP_APP_TOKEN"
DEPLOYMENT_ENV = "SEMGREP_DEPLOYMENT_ID"
BASE_URL_ENV = "SEMGREP_BASE_URL"

PROVISION_HINT = (
    f'Set {TOKEN_ENV} in the environment to an API token with the "Web API" permission '
    "(provision at https://semgrep.dev/orgs/-/settings/tokens)."
)


@dataclass(frozen=True)
class Config:
    token: str
    deployment_id: str | None = None
    base_url: str = DEFAULT_BASE_URL
    page_size: int = DEFAULT_PAGE_SIZE

    def __repr__(self) -> str:  # never expose the token in logs/reprs
        return (
            f"Config(deployment_id={self.deployment_id!r}, base_url={self.base_url!r}, "
            f"page_size={self.page_size}, token=<redacted>)"
        )


def load_config(env: dict[str, str] | None = None) -> Config:
    """Build Config from the environment. Raises ConfigurationError if the token is absent."""
    env = os.environ if env is None else env
    token = (env.get(TOKEN_ENV) or "").strip()
    if not token:
        raise ConfigurationError(f"{TOKEN_ENV} is not set or is empty. {PROVISION_HINT}")
    deployment_id = (env.get(DEPLOYMENT_ENV) or "").strip() or None
    base_url = (env.get(BASE_URL_ENV) or "").strip() or DEFAULT_BASE_URL
    return Config(token=token, deployment_id=deployment_id, base_url=base_url.rstrip("/"))

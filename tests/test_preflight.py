import requests

from core.config import Config
from core.preflight import PreflightStatus, preflight
from core.semgrep_client import ApiResponse


class FakeClient:
    """Stand-in for SemgrepClient that returns canned ApiResponses (or raises)."""

    def __init__(self, identity=None, deployment=None, raise_exc=None):
        self._identity = identity
        self._deployment = deployment or ApiResponse(200, {"deployment": {"slug": "demo-org"}})
        self._raise = raise_exc
        self.identity_calls = 0

    def get_identity(self):
        self.identity_calls += 1
        if self._raise is not None:
            raise self._raise
        return self._identity

    def get_deployment(self, deployment_id):
        return self._deployment


def cfg(deployment_id=None):
    return Config(token="x", deployment_id=deployment_id, base_url="https://semgrep.dev")


def test_ok_resolves_deployment_and_slug():
    client = FakeClient(
        identity=ApiResponse(
            200, {"deploymentId": "12345", "userId": "86565", "identity": "demo@semgrep.com"}
        )
    )
    result = preflight(cfg(), client)
    assert result.ok
    assert result.status is PreflightStatus.OK
    assert result.deployment_id == "12345"
    assert result.deployment_slug == "demo-org"
    assert result.user_id == "86565"
    assert result.identity == "demo@semgrep.com"
    # the clean message reports the user id, not the raw identity blob
    assert "86565" in result.message


def test_token_missing():
    result = preflight(Config(token="", deployment_id=None), FakeClient())
    assert result.status is PreflightStatus.TOKEN_MISSING
    assert not result.ok


def test_unauthorized_401():
    result = preflight(cfg(), FakeClient(identity=ApiResponse(401, None)))
    assert result.status is PreflightStatus.UNAUTHORIZED
    assert not result.ok


def test_forbidden_403_mentions_web_api_permission():
    result = preflight(cfg(), FakeClient(identity=ApiResponse(403, None)))
    assert result.status is PreflightStatus.FORBIDDEN
    assert "Web API" in result.message


def test_timeout_is_network_error_not_auth():
    result = preflight(cfg(), FakeClient(raise_exc=requests.exceptions.Timeout()))
    assert result.status is PreflightStatus.NETWORK_ERROR


def test_connection_error_is_network_error():
    result = preflight(cfg(), FakeClient(raise_exc=requests.exceptions.ConnectionError()))
    assert result.status is PreflightStatus.NETWORK_ERROR


def test_unexpected_status_5xx():
    result = preflight(cfg(), FakeClient(identity=ApiResponse(500, None)))
    assert result.status is PreflightStatus.UNEXPECTED


def test_deployment_mismatch_stops():
    client = FakeClient(identity=ApiResponse(200, {"deploymentId": "999", "identity": "x"}))
    result = preflight(cfg(deployment_id="12345"), client)
    assert result.status is PreflightStatus.DEPLOYMENT_MISMATCH
    assert not result.ok
    # client must not be trusted past the mismatch: the resolved id is reported, not the configured
    assert result.deployment_id == "999"


def test_matching_deployment_id_passes():
    client = FakeClient(identity=ApiResponse(200, {"deploymentId": "12345", "identity": "x"}))
    result = preflight(cfg(deployment_id="12345"), client)
    assert result.ok


def test_missing_deployment_id_in_200_is_unexpected():
    result = preflight(cfg(), FakeClient(identity=ApiResponse(200, {"identity": "x"})))
    assert result.status is PreflightStatus.UNEXPECTED


def test_slug_enrichment_failure_is_non_fatal():
    client = FakeClient(
        identity=ApiResponse(200, {"deploymentId": "12345", "identity": "x"}),
        deployment=ApiResponse(403, None),
    )
    result = preflight(cfg(), client)
    assert result.ok
    assert result.deployment_slug is None


def test_no_token_value_leaks_into_messages():
    client = FakeClient(identity=ApiResponse(401, None))
    result = preflight(Config(token="super-secret", deployment_id=None), client)
    assert "super-secret" not in result.message

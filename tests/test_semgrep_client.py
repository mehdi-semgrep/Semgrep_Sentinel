from core.semgrep_client import SemgrepClient


class _FakeResponse:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class _FakeSession:
    """Captures the outgoing request so we can assert on headers/url without real HTTP."""

    def __init__(self, status_code=200, body=None):
        self.captured = {}
        self._status_code = status_code
        self._body = body

    def request(self, method, url, headers=None, json=None, timeout=None):
        self.captured = {
            "method": method,
            "url": url,
            "headers": headers,
            "json": json,
            "timeout": timeout,
        }
        return _FakeResponse(self._status_code, self._body)


def test_repr_hides_token():
    client = SemgrepClient(token="super-secret", base_url="https://semgrep.dev")
    assert "super-secret" not in repr(client)
    assert "<redacted>" in repr(client)


def test_get_identity_sets_bearer_header_and_path():
    session = _FakeSession(status_code=200, body={"deploymentId": "1", "identity": "x"})
    client = SemgrepClient(token="secret", base_url="https://semgrep.dev", session=session)

    resp = client.get_identity()

    assert resp.status_code == 200
    assert resp.body == {"deploymentId": "1", "identity": "x"}
    assert session.captured["headers"]["Authorization"] == "Bearer secret"
    assert session.captured["url"] == "https://semgrep.dev/api/agent/identity"
    assert session.captured["method"] == "GET"


def test_get_deployment_builds_path():
    session = _FakeSession(status_code=200, body={"deployment": {"slug": "demo"}})
    client = SemgrepClient(token="secret", base_url="https://semgrep.dev", session=session)

    client.get_deployment("98765")

    assert session.captured["url"] == "https://semgrep.dev/api/agent/deployments/98765"


def test_non_json_body_becomes_none():
    session = _FakeSession(status_code=204, body=None)
    client = SemgrepClient(token="secret", session=session)

    resp = client.request("GET", "/api/agent/identity")

    assert resp.status_code == 204
    assert resp.body is None

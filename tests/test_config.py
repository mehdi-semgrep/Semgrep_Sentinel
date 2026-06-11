import pytest

from core.config import Config, load_config
from core.errors import ConfigurationError


def test_load_config_missing_token_raises():
    with pytest.raises(ConfigurationError):
        load_config(env={})


def test_load_config_blank_token_raises():
    with pytest.raises(ConfigurationError):
        load_config(env={"SEMGREP_APP_TOKEN": "   "})


def test_load_config_defaults():
    cfg = load_config(env={"SEMGREP_APP_TOKEN": "tok"})
    assert cfg.token == "tok"
    assert cfg.deployment_id is None
    assert cfg.base_url == "https://semgrep.dev"
    assert cfg.page_size == 100


def test_load_config_reads_optional_fields_and_strips_trailing_slash():
    cfg = load_config(
        env={
            "SEMGREP_APP_TOKEN": "tok",
            "SEMGREP_DEPLOYMENT_ID": "12345",
            "SEMGREP_BASE_URL": "https://example.test/",
        }
    )
    assert cfg.deployment_id == "12345"
    assert cfg.base_url == "https://example.test"


def test_token_never_appears_in_repr():
    cfg = Config(token="super-secret-value", deployment_id="1")
    assert "super-secret-value" not in repr(cfg)
    assert "<redacted>" in repr(cfg)

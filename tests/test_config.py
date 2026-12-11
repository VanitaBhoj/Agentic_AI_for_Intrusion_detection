import importlib
import logging
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from src import cicids, config, llm
from src.agents import workflow


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("openrouter", "openrouter"),
        (" OpenRouter ", "openrouter"),
        ("none", "none"),
        ("disabled", "none"),
        ("DISABLED", "none"),
    ],
)
def test_llm_provider_accepts_supported_modes(value, expected):
    assert config._normalize_llm_provider(value) == expected


@pytest.mark.parametrize("value", ["", "anthropic", "false"])
def test_llm_provider_rejects_unsupported_values(value):
    with pytest.raises(ValueError, match="Supported values"):
        config._normalize_llm_provider(value)


def test_llm_provider_defaults_to_openrouter():
    assert config._normalize_llm_provider(None) == "openrouter"


@pytest.mark.parametrize(
    ("provider", "api_key", "expected"),
    [
        ("none", "present", False),
        ("openrouter", "", False),
        ("openrouter", "present", True),
    ],
)
def test_llm_enabled_respects_provider_and_key(
    monkeypatch, provider, api_key, expected
):
    monkeypatch.setattr(llm, "LLM_PROVIDER", provider)
    monkeypatch.setattr(llm, "OPENROUTER_API_KEY", api_key)

    assert llm.llm_enabled() is expected


def test_unsupported_provider_fails_during_config_import():
    root = Path(__file__).resolve().parent.parent
    environment = os.environ.copy()
    environment["LLM_PROVIDER"] = "unsupported-test-provider"
    result = subprocess.run(
        [sys.executable, "-c", "import src.config"],
        cwd=root,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "Unsupported LLM_PROVIDER" in result.stderr


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "not-a-number"])
def test_openrouter_timeout_requires_a_positive_finite_number(monkeypatch, value):
    monkeypatch.setenv("OPENROUTER_TIMEOUT_SECONDS", value)

    with pytest.raises(ValueError, match="OPENROUTER_TIMEOUT_SECONDS"):
        config._positive_float_env("OPENROUTER_TIMEOUT_SECONDS", "30")


def test_cicids_directory_uses_the_dotenv_initialized_config(monkeypatch, tmp_path):
    configured_directory = config.CICIDS2017_DIR
    try:
        monkeypatch.setattr(config, "CICIDS2017_DIR", tmp_path)
        importlib.reload(cicids)

        assert cicids.DEFAULT_DATASET_DIR == tmp_path
        assert cicids.MULTICLASS_CSV == (
            tmp_path / "Multi-Class Classification" / "CICIDS2017.csv"
        )
    finally:
        monkeypatch.setattr(config, "CICIDS2017_DIR", configured_directory)
        importlib.reload(cicids)


def test_openrouter_client_uses_configured_timeout(monkeypatch):
    captured = {}

    class FakeOpenAI:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.responses = SimpleNamespace(
                create=lambda **_: SimpleNamespace(output_text="safe summary")
            )

    openai_module = ModuleType("openai")
    openai_module.APIStatusError = type("APIStatusError", (Exception,), {})
    openai_module.OpenAI = FakeOpenAI
    monkeypatch.setitem(sys.modules, "openai", openai_module)
    monkeypatch.setattr(llm, "llm_enabled", lambda: True)
    monkeypatch.setattr(llm, "OPENROUTER_TIMEOUT_SECONDS", 12.5)

    assert llm.complete("instructions", "input") == "safe summary"
    assert captured["timeout"] == 12.5
    assert captured["base_url"] == "https://openrouter.ai/api/v1"


def test_llm_failure_logs_only_safe_error_metadata(monkeypatch, caplog):
    sensitive_key = "private-api-key-sentinel"
    sensitive_prompt = "confidential-request-content"

    class FailingOpenAI:
        def __init__(self, **_):
            raise RuntimeError(f"{sensitive_key} {sensitive_prompt}")

    openai_module = ModuleType("openai")
    openai_module.APIStatusError = type("APIStatusError", (Exception,), {})
    openai_module.OpenAI = FailingOpenAI
    monkeypatch.setitem(sys.modules, "openai", openai_module)
    monkeypatch.setattr(llm, "llm_enabled", lambda: True)

    with caplog.at_level(logging.WARNING, logger="src.llm"):
        result = llm.complete("private instructions", sensitive_prompt)

    assert result is None
    assert "RuntimeError" in caplog.text
    assert "HTTP status" not in caplog.text
    assert sensitive_key not in caplog.text
    assert sensitive_prompt not in caplog.text
    assert "private instructions" not in caplog.text


def test_api_status_error_logs_status_without_sensitive_details(monkeypatch, caplog):
    sensitive_details = (
        "private-api-key-sentinel authorization=Bearer-secret "
        "response-body-sentinel private-prompt-sentinel"
    )

    class FakeAPIStatusError(Exception):
        status_code = 429
        response_body = "response-body-sentinel"

    class FailingOpenAI:
        def __init__(self, **_):
            raise FakeAPIStatusError(sensitive_details)

    openai_module = ModuleType("openai")
    openai_module.APIStatusError = FakeAPIStatusError
    openai_module.OpenAI = FailingOpenAI
    monkeypatch.setitem(sys.modules, "openai", openai_module)
    monkeypatch.setattr(llm, "llm_enabled", lambda: True)

    with caplog.at_level(logging.WARNING, logger="src.llm"):
        result = llm.complete(
            "private-prompt-sentinel",
            "private-prompt-sentinel",
        )

    assert result is None
    assert "HTTP status 429" in caplog.text
    assert "FakeAPIStatusError" in caplog.text
    assert "private-api-key-sentinel" not in caplog.text
    assert "authorization" not in caplog.text
    assert "Bearer-secret" not in caplog.text
    assert "response-body-sentinel" not in caplog.text
    assert "private-prompt-sentinel" not in caplog.text


def test_llm_failure_preserves_deterministic_threat_analysis_fallback(monkeypatch):
    monkeypatch.setattr(workflow, "complete", lambda *_: None)
    monkeypatch.setattr(workflow, "llm_enabled", lambda: False)
    monkeypatch.setattr(
        workflow,
        "tool_get_attack_mapping",
        lambda _: {"technique_id": None, "technique": None, "tactic": None},
    )
    incident = {
        "incident_id": "fallback-test",
        "attack_type": "PortScan",
        "events": [{"event_id": "alert-fallback"}],
    }
    investigation = {
        "alert_ids": ["alert-fallback"],
        "previous_alerts": [],
        "failed_login_count": 0,
        "rule_evidence": [],
        "asset": {},
    }

    analysis = workflow.threat_analysis_agent(incident, investigation)

    assert analysis["narrative"].startswith("Incident fallback-test")
    assert analysis["llm_used"] is False


def test_env_example_documents_supported_settings_with_safe_placeholders():
    root = Path(__file__).resolve().parent.parent
    example = (root / ".env.example").read_text(encoding="utf-8")
    names = {
        line.split("=", 1)[0]
        for line in example.splitlines()
        if line and not line.lstrip().startswith("#") and "=" in line
    }

    assert {
        "LLM_PROVIDER",
        "OPENROUTER_API_KEY",
        "OPENROUTER_MODEL",
        "OPENROUTER_SITE_URL",
        "OPENROUTER_SITE_NAME",
        "OPENROUTER_TIMEOUT_SECONDS",
        "CICIDS2017_DIR",
        "NEXT_PUBLIC_API_BASE",
        "MAX_STORED_EVENTS",
    }.issubset(names)
    assert "OPENROUTER_API_KEY=" in example
    assert "add your OpenRouter API key" in example
    assert "CICIDS2017_DIR=C:/path/to/CICIDS2017 Dataset" in example

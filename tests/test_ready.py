"""`GET /api/v1/ready`: one answer per dependency the process was configured for.

The readiness gate exists so an orchestrator has something it can act on, unlike
`/api/v1/health` which answers 200 whatever the facts are. These tests pin the two
statuses and what each check names, including the case a deployment is allowed to be
ready in: storage switched off. The served page must not ask an external host on every
load, so one test asserts the page reports readiness without probing.
"""

import types

from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

from src.api import routes
from src.main import app

client = TestClient(app)


class _Model:
    def __init__(self, model_id: str):
        self.id = model_id


class _ModelList:
    """The `models.list` call of an Ollama host, recording the timeout it was asked for."""

    def __init__(self, models):
        self.pulled = models
        self.timeouts = []

    def list(self, timeout=None):
        self.timeouts.append(timeout)
        return [_Model(model_id) for model_id in self.pulled]


class _OllamaHost:
    def __init__(self, model: str, pulled, base_url="http://localhost:11434/v1"):
        self.mode = "ollama"
        self.model = model
        self.base_url = base_url
        self.models = _ModelList(pulled)
        self.client = types.SimpleNamespace(models=self.models)


def _use_ollama(monkeypatch, host):
    """Point the engine at a stand-in Ollama host so readiness can be asked about one."""
    monkeypatch.setenv("TRIAGE_MODE", "ollama")
    monkeypatch.setattr(routes.engine, "_get_analyzer", lambda: host)


def test_ready_answers_200_when_mock_mode_needs_nothing():
    response = client.get("/api/v1/ready")

    assert response.status_code == 200
    payload = response.json()
    assert payload["ready"] is True
    assert payload["checks"]["backend"] == {
        "mode": "mock",
        "model": None,
        "ready": True,
        "reason": "the offline analyzer answers with no model and no key",
    }


def test_ready_reports_disabled_storage_as_ready_with_the_reason():
    payload = client.get("/api/v1/ready").json()

    storage = payload["checks"]["storage"]
    assert payload["ready"] is True
    assert storage["ready"] is True
    assert storage["enabled"] is False
    assert "disabled" in storage["reason"]


def test_ready_reports_enabled_storage_as_ready(configured_storage):
    payload = client.get("/api/v1/ready").json()

    storage = payload["checks"]["storage"]
    assert payload["ready"] is True
    assert storage["enabled"] is True
    assert "sqlite" in storage["reason"]
    assert "triage_reports" in storage["reason"]


def test_ready_fails_when_configured_storage_cannot_be_read(monkeypatch):
    def unreadable():
        raise SQLAlchemyError("could not reach the database")

    monkeypatch.setattr(routes, "storage_state", unreadable)
    response = client.get("/api/v1/ready")

    assert response.status_code == 503
    payload = response.json()
    assert payload["ready"] is False
    assert payload["checks"]["storage"]["ready"] is False
    assert payload["checks"]["storage"]["reason"].startswith(
        "storage state could not be read"
    )


def test_ready_fails_when_openai_mode_has_no_key(monkeypatch):
    """A deployment that starts in `openai` without a key cannot build its analyzer,
    which is the failure readiness names. A runtime switch refuses that mode instead, so
    the only way to be in it is to start in it.
    """
    monkeypatch.setenv("TRIAGE_MODE", "openai")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    def missing_key():
        raise ValueError("OPENAI_API_KEY is missing while in openai mode.")

    monkeypatch.setattr(routes.engine, "_get_analyzer", missing_key)
    response = client.get("/api/v1/ready")

    assert response.status_code == 503
    payload = response.json()
    assert payload["ready"] is False
    assert payload["checks"]["backend"]["ready"] is False
    assert "OPENAI_API_KEY" in payload["checks"]["backend"]["reason"]


def test_ready_accepts_openai_mode_with_a_key(monkeypatch):
    """The `openai` check is about configuration this process holds, not a request to a
    remote host, so it costs nothing and answers without a round trip."""
    monkeypatch.setenv("TRIAGE_MODE", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "a-key-for-the-test")
    monkeypatch.setattr(
        routes.engine,
        "_get_analyzer",
        lambda: types.SimpleNamespace(mode="openai", model=None, base_url=None),
    )
    response = client.get("/api/v1/ready")

    assert response.status_code == 200
    backend = response.json()["checks"]["backend"]
    assert backend["ready"] is True
    assert backend["reason"] == "an OpenAI key is configured for this process"


def test_ready_names_a_model_the_host_does_not_have(monkeypatch):
    host = _OllamaHost("llama3.2", ["qwen2.5:7b"])
    _use_ollama(monkeypatch, host)
    response = client.get("/api/v1/ready")

    assert response.status_code == 503
    backend = response.json()["checks"]["backend"]
    assert backend["ready"] is False
    assert "ollama pull llama3.2" in backend["reason"]
    assert host.models.timeouts == [routes.MODEL_PROBE_TIMEOUT]


def test_ready_accepts_a_model_the_host_lists(monkeypatch):
    host = _OllamaHost("llama3.2", ["llama3.2:latest"])
    _use_ollama(monkeypatch, host)
    response = client.get("/api/v1/ready")

    assert response.status_code == 200
    backend = response.json()["checks"]["backend"]
    assert backend["ready"] is True
    assert "llama3.2" in backend["reason"]


def test_ready_says_so_when_the_host_cannot_be_reached(monkeypatch):
    class Down:
        @staticmethod
        def list(timeout=None):
            raise ConnectionError("connection refused")

    host = _OllamaHost("llama3.2", [])
    host.client = types.SimpleNamespace(models=Down())
    _use_ollama(monkeypatch, host)
    response = client.get("/api/v1/ready")

    assert response.status_code == 503
    backend = response.json()["checks"]["backend"]
    assert backend["ready"] is False
    assert "Could not read the model list" in backend["reason"]


def test_ready_names_the_process_that_answered():
    """A readiness answer identifies its server the same way health does, so an operator
    can tell which process said ready when more than one holds the port."""
    payload = client.get("/api/v1/ready").json()
    health = client.get("/api/v1/health").json()

    assert payload["server"] == health["server"]
    assert payload["server"]["pid"] > 0


def test_health_page_shows_readiness_without_askin_ollama(monkeypatch):
    """The page renders readiness from cheap checks, and says what it did not verify.

    A load that asked Ollama would pay `MODEL_PROBE_TIMEOUT` on every render, so the
    stand-in host raises if anything asks it; the page still answers, and names the
    endpoint that does ask.
    """

    class Asked:
        @staticmethod
        def list(timeout=None):
            raise AssertionError("the served page must not ask Ollama on every load")

    host = _OllamaHost("llama3.2", [])
    host.client = types.SimpleNamespace(models=Asked())
    _use_ollama(monkeypatch, host)
    response = client.get("/health")

    assert response.status_code == 200
    html = response.text
    assert "Ready to serve" in html
    assert "not checked here" in html
    assert "/api/v1/ready" in html


def test_docs_page_lists_the_ready_endpoint():
    html = client.get("/docs").text

    assert "/api/v1/ready" in html

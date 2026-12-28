"""Hermetic tests for the escalation issue leg (integration loop demo, leg 1).

No network: the HTTP client is exercised through a stubbed ``httpx.post``, the same
pattern the AfterAction bridge tests use, and the filing path itself is exercised
through a stub client so the contract (what gets filed, what a refusal returns) is
pinned without GitHub.
"""

import httpx
import pytest

from src import github_issues
from src.api.routes import record_results
from src.config import settings


def _leg(monkeypatch, repo="davioc/loop-demo", token="ghp_test"):
    """Turn the issue leg on for one test; everything else stays at its default."""
    monkeypatch.setattr(settings, "GITHUB_ISSUE_REPO", repo)
    monkeypatch.setattr(settings, "GITHUB_ISSUE_TOKEN", token)


class _StubClient:
    """Records what would be filed and answers with a fake issue."""

    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def create_issue(self, repo, title, body):
        self.calls.append((repo, title, body))
        if self.error is not None:
            raise self.error
        return {"number": 7, "html_url": "https://github.test/issues/7"}


def _report(**overrides):
    report = {
        "incident_id": "INC-LOOP-001",
        "title": "Webhook retry storm",
        "severity": "HIGH",
        "summary": "Upstream retries amplified the error rate.",
        "requires_escalation": True,
        "affected_services": ["payments", "gateway"],
        "recommended_actions": ["Raise the retry ceiling", "Page the on-call"],
    }
    report.update(overrides)
    return report


class TestIssueState:
    def test_off_by_default(self, monkeypatch):
        monkeypatch.setattr(settings, "GITHUB_ISSUE_REPO", "")
        monkeypatch.setattr(settings, "GITHUB_ISSUE_TOKEN", "")
        state = github_issues.issue_state()
        assert state["enabled"] is False
        assert "GITHUB_ISSUE_REPO" in state["reason"]

    def test_repo_without_token_names_the_token(self, monkeypatch):
        _leg(monkeypatch, token="")
        state = github_issues.issue_state()
        assert state["enabled"] is False
        assert "GITHUB_ISSUE_TOKEN" in state["reason"]

    def test_enabled_when_both_set(self, monkeypatch):
        _leg(monkeypatch)
        state = github_issues.issue_state()
        assert state == {"enabled": True, "repo": "davioc/loop-demo"}


class TestMaybeRaiseIssue:
    def test_off_leg_records_a_reason(self, monkeypatch):
        monkeypatch.setattr(settings, "GITHUB_ISSUE_REPO", "")
        result = github_issues.maybe_raise_issue(_report(), {"stored": False})
        assert result["raised"] is False
        assert "GITHUB_ISSUE_REPO" in result["reason"]

    def test_unescalated_run_does_not_file(self, monkeypatch):
        _leg(monkeypatch)
        stub = _StubClient()
        result = github_issues.maybe_raise_issue(
            _report(requires_escalation=False), {"stored": False}, client=stub
        )
        assert result["raised"] is False
        assert "did not escalate" in result["reason"]
        assert stub.calls == []

    def test_escalation_files_the_issue(self, monkeypatch):
        _leg(monkeypatch)
        stub = _StubClient()
        result = github_issues.maybe_raise_issue(
            _report(), {"stored": True, "report_id": "42"}, client=stub
        )
        assert result == {
            "raised": True,
            "number": 7,
            "url": "https://github.test/issues/7",
        }
        repo, title, body = stub.calls[0]
        assert repo == "davioc/loop-demo"
        assert title == "Escalation: Webhook retry storm"
        assert "INC-LOOP-001" in body
        assert "payments" in body and "gateway" in body
        assert "Raise the retry ceiling" in body
        assert "42" in body  # the stored report id rides in the footer

    def test_severity_renders_as_its_value(self, monkeypatch):
        from src.schema import SeverityLevel

        _leg(monkeypatch)
        stub = _StubClient()
        github_issues.maybe_raise_issue(
            _report(severity=SeverityLevel.HIGH), {}, client=stub
        )
        body = stub.calls[0][2]
        assert "- Severity: HIGH" in body
        assert "SeverityLevel" not in body

    def test_refusal_is_returned_not_raised(self, monkeypatch):
        _leg(monkeypatch)
        stub = _StubClient(error=github_issues.GitHubIssueError("403 forbidden"))
        result = github_issues.maybe_raise_issue(_report(), {}, client=stub)
        assert result["raised"] is False
        assert "403 forbidden" in result["reason"]

    def test_transport_failure_is_returned_not_raised(self, monkeypatch):
        _leg(monkeypatch)

        def _boom(*args, **kwargs):
            raise httpx.ConnectError("no route to host")

        monkeypatch.setattr(github_issues.httpx, "post", _boom)
        result = github_issues.maybe_raise_issue(_report(), {})
        assert result["raised"] is False
        assert "GitHub unreachable" in result["reason"]


class TestHttpIssueClient:
    def test_posts_to_the_repos_issues_endpoint(self, monkeypatch):
        _leg(monkeypatch)
        seen = {}

        class _Resp:
            status_code = 201
            text = ""

            def json(self):
                return {"number": 3, "html_url": "https://github.test/issues/3"}

        def _post(url, headers=None, json=None, timeout=None):
            seen["url"] = url
            seen["headers"] = headers
            seen["json"] = json
            return _Resp()

        monkeypatch.setattr(github_issues.httpx, "post", _post)
        client = github_issues.HttpIssueClient("ghp_test")
        out = client.create_issue("davioc/loop-demo", "t", "b")
        assert out["number"] == 3
        assert seen["url"] == "https://api.github.com/repos/davioc/loop-demo/issues"
        assert seen["headers"]["Authorization"] == "Bearer ghp_test"
        assert seen["json"] == {"title": "t", "body": "b"}

    def test_refusal_status_raises(self, monkeypatch):
        class _Resp:
            status_code = 422
            text = "Validation Failed"

        monkeypatch.setattr(
            github_issues.httpx, "post", lambda *a, **k: _Resp()
        )
        client = github_issues.HttpIssueClient("ghp_test")
        with pytest.raises(github_issues.GitHubIssueError):
            client.create_issue("davioc/loop-demo", "t", "b")


class TestRecordResultsWiring:
    def test_metadata_carries_the_leg_outcome(self, monkeypatch):
        monkeypatch.setattr(settings, "GITHUB_ISSUE_REPO", "")
        results = {
            "incident_report": _report(),
            "metadata": {},
        }
        metadata = record_results(results, "raw logs", "test")
        assert metadata["github_issue"]["raised"] is False
        assert "GITHUB_ISSUE_REPO" in metadata["github_issue"]["reason"]
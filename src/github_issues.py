"""
Outbound escalation issues to GitHub (integration epic, loop demo, leg 1).

When a triage run escalates and this is configured, the engine files a GitHub
issue in ``GITHUB_ISSUE_REPO`` so the ticket-triage-agent's webhook has a real
event to pick up: the loop's first handoff. Nothing runs unless both the repo
and a token are configured; an unconfigured deployment keeps escalations
internal, and every run records which leg did or did not fire in
``metadata["github_issue"]``.

Filing an issue is a side effect of triage only when the operator opted in, and
a refusal (bad token, rate limit, missing repo) never turns a stored report
into a 500: the obstacle rides in metadata instead. The issue is the handoff,
not the product; the report stays the product.
"""

import logging
from typing import Any, Dict, Optional, Protocol

import httpx

from src.config import settings

logger = logging.getLogger("incident-triage-engine.github_issues")

API_BASE = "https://api.github.com"


class GitHubIssueError(RuntimeError):
    """The issue could not be filed; the reason names the obstacle."""


class IssueClient(Protocol):
    """The slice of the GitHub REST API this module needs, injectable for tests."""

    def create_issue(self, repo: str, title: str, body: str) -> Dict[str, Any]: ...


class HttpIssueClient:
    """The real client: one POST per escalation, bearer token, no retries."""

    def __init__(self, token: str, timeout: float = 10.0):
        self._token = token
        self._timeout = timeout

    def create_issue(self, repo: str, title: str, body: str) -> Dict[str, Any]:
        response = httpx.post(
            f"{API_BASE}/repos/{repo}/issues",
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
            },
            json={"title": title, "body": body},
            timeout=self._timeout,
        )
        if response.status_code >= 400:
            raise GitHubIssueError(
                f"GitHub refused the issue ({response.status_code}): "
                f"{response.text[:200]}"
            )
        return response.json()


def issue_state() -> Dict[str, Any]:
    """What the issue leg is configured as, with the token excluded.

    Enabled is the operator's intent: a repo without a token cannot file, and a
    token without a repo has nowhere to file. Any missing piece names itself in
    ``reason`` so a metadata gap reads as configuration, not failure.
    """
    repo = settings.GITHUB_ISSUE_REPO.strip()
    if not repo:
        return {
            "enabled": False,
            "reason": "GITHUB_ISSUE_REPO is not set; escalation issues are off",
        }
    if not settings.GITHUB_ISSUE_TOKEN:
        return {
            "enabled": False,
            "reason": "GITHUB_ISSUE_TOKEN is not set; the engine cannot file issues",
        }
    return {"enabled": True, "repo": repo}


def issue_title(report: Dict[str, Any]) -> str:
    """The issue title: the escalation, named after the incident."""
    return f"Escalation: {report.get('title') or 'Untitled incident'}"


def issue_body(report: Dict[str, Any], storage: Dict[str, Any]) -> str:
    """The issue body: the report's conclusions, and where the full record lives."""
    # The report arrives as a model_dump(), so severity can be the enum itself
    # or its string form; both must render as the value, never as the repr.
    severity = getattr(report.get("severity"), "value", report.get("severity"))
    lines = [
        "incident-triage-engine escalated this incident to CRITICAL/HIGH severity.",
        "",
        f"- Incident: `{report.get('incident_id')}`",
        f"- Severity: {severity}",
        f"- Triage: {report.get('summary') or '_No summary._'}",
    ]
    services = report.get("affected_services") or []
    if services:
        lines += ["", "Affected services:", ""]
        lines += [f"- {service}" for service in services]
    actions = report.get("recommended_actions") or []
    if actions:
        lines += ["", "Recommended actions:", ""]
        lines += [f"{n}. {action}" for n, action in enumerate(actions, 1)]
    lines += [
        "",
        "---",
        f"Raised automatically by incident-triage-engine v{settings.VERSION} "
        f"on escalation. Stored report id: "
        f"`{storage.get('report_id', 'unstored')}`.",
    ]
    return "\n".join(lines)


def maybe_raise_issue(
    report: Dict[str, Any],
    storage: Dict[str, Any],
    client: Optional[IssueClient] = None,
) -> Dict[str, Any]:
    """File the escalation issue when configured; never raise into the caller.

    Returns what the leg did: ``{"raised": True, "number": ..., "url": ...}``
    on success, or ``{"raised": False, "reason": ...}`` when the leg is off,
    the run did not escalate, or GitHub refused. A triage run that escalates
    still triaged; the issue is the handoff to the agent's webhook, and a
    refused handoff must not take the report down with it.
    """
    state = issue_state()
    if not state["enabled"]:
        return {"raised": False, "reason": state["reason"]}
    if not report.get("requires_escalation"):
        return {"raised": False, "reason": "the run did not escalate"}
    if client is None:
        client = HttpIssueClient(
            settings.GITHUB_ISSUE_TOKEN, settings.GITHUB_ISSUE_TIMEOUT
        )
    try:
        issue = client.create_issue(
            state["repo"], issue_title(report), issue_body(report, storage)
        )
    except GitHubIssueError as exc:
        logger.warning("Escalation issue refused: %s", exc)
        return {"raised": False, "reason": str(exc)}
    except httpx.HTTPError as exc:
        logger.warning("Escalation issue unreachable: %s", exc)
        return {"raised": False, "reason": f"GitHub unreachable: {exc}"}
    logger.info(
        "Raised escalation issue #%s in %s", issue.get("number"), state["repo"]
    )
    return {
        "raised": True,
        "number": issue.get("number"),
        "url": issue.get("html_url"),
    }
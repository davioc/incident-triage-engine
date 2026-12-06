"""The context budget: how much of a stream a request can send, and what it assumed.

The sizes here decide what a report is drawn from, so the tests are about honesty as much
as arithmetic: an allocation read from the host, a number someone set, and a guess made
when nothing answered are three different answers and must not be reported alike.
"""

import httpx

from src import context_budget
from src.config import settings
from src.context_budget import (
    ContextWindow,
    SOURCE_ASSUMED_DEFAULT,
    SOURCE_HOST_ALLOCATION,
    SOURCE_NOT_APPLICABLE,
    SOURCE_OVERRIDE,
    estimate_tokens,
    fit_lines,
    full_prompt_estimate,
    resolve_context_window,
)
from src.llm_client import StructuredLogAnalyzer

HOST = "http://localhost:11434/v1"


def test_token_estimate_rounds_up_so_a_stream_at_the_edge_is_not_flattered():
    """An estimate that rounds down would let the pipeline send more than the window holds,
    and the request would error instead of degrading."""
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("abcde") == 2
    assert estimate_tokens("x" * 401) == 101


def test_mock_mode_reports_no_window_instead_of_inventing_one():
    """The offline analyzer has no model, so there is no size to report. A number it did
    not read would be a fact the process never verified."""
    window = resolve_context_window("mock")

    assert window.tokens is None
    assert window.source == SOURCE_NOT_APPLICABLE


def test_a_stated_window_wins_over_what_the_host_reports():
    """A deployment that knows its endpoint's context should not be overruled by a read."""

    def probe(model, base_url, timeout):
        return 32768

    window = resolve_context_window(
        "ollama", model="llama3.2", base_url=HOST, override=8192, probe=probe
    )

    assert window.tokens == 8192
    assert window.source == SOURCE_OVERRIDE
    assert window.detail == "TRIAGE_MODEL_CONTEXT_TOKENS"


def test_ollama_mode_asks_the_host_that_answers_and_reports_its_allocation():
    """The allocation is read from the serving host, and the detail names which host said
    so, because that is a fact the process checked rather than one it assumed."""
    seen = {}

    def probe(model, base_url, timeout):
        seen.update(model=model, base_url=base_url, timeout=timeout)
        return 32768

    window = resolve_context_window(
        "ollama", model="llama3.2", base_url=HOST, probe=probe
    )

    assert window.tokens == 32768
    assert window.source == SOURCE_HOST_ALLOCATION
    assert seen["model"] == "llama3.2"
    assert seen["base_url"] == HOST
    assert seen["timeout"] == settings.TRIAGE_CONTEXT_PROBE_TIMEOUT
    assert "allocated by http://localhost:11434 for llama3.2" in window.detail


def test_a_model_the_host_has_not_loaded_is_an_assumption_and_says_so():
    """Not loaded yet is not the same as a small allocation, and the detail says which."""

    def probe(model, base_url, timeout):
        return None

    window = resolve_context_window(
        "ollama", model="llama3.2", base_url=HOST, probe=probe
    )

    assert window.tokens == settings.TRIAGE_ASSUMED_CONTEXT_TOKENS
    assert window.source == SOURCE_ASSUMED_DEFAULT
    assert "not loaded" in window.detail


def test_a_host_that_does_not_answer_is_an_assumption_and_names_the_failure():
    """A host that is down leaves no allocation to read; the report keeps the reason so a
    reader can tell an unreachable host from a loaded model with a small window."""

    def refusing(model, base_url, timeout):
        raise httpx.ConnectError("connection refused")

    window = resolve_context_window(
        "ollama", model="llama3.2", base_url=HOST, probe=refusing
    )

    assert window.tokens == settings.TRIAGE_ASSUMED_CONTEXT_TOKENS
    assert window.source == SOURCE_ASSUMED_DEFAULT
    assert "gave no allocation" in window.detail
    assert "ConnectError" in window.detail


def test_a_model_or_host_that_is_not_configured_leaves_nothing_to_ask():
    """An ollama analyzer without a host has no endpoint to read, so it is sized on the
    assumption and says that is why."""
    window = resolve_context_window("ollama", model=None, base_url=None)

    assert window.tokens == settings.TRIAGE_ASSUMED_CONTEXT_TOKENS
    assert window.source == SOURCE_ASSUMED_DEFAULT
    assert "no model or host configured" in window.detail


def test_openai_mode_sizes_on_the_assumed_default_until_a_window_is_stated():
    """Nothing here reads an OpenAI window, so it is stated as an assumption and points at
    the setting that would make it a fact."""
    window = resolve_context_window(
        "openai", model="gpt-4o", base_url="https://api.openai.com/v1"
    )

    assert window.tokens == settings.TRIAGE_ASSUMED_CONTEXT_TOKENS
    assert window.source == SOURCE_ASSUMED_DEFAULT
    assert "TRIAGE_MODEL_CONTEXT_TOKENS" in window.detail


def test_the_probe_reads_the_loaded_entry_from_the_host_root(monkeypatch):
    """`/api/ps` sits above the OpenAI-compatible `/v1` suffix, and an untagged model name
    has to match the loaded entry rather than any entry the host happens to hold."""
    requested = []

    class _Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"models": [{"model": "llama3.2:latest", "context_length": 32768}]}

    def fake_get(url, timeout):
        requested.append((url, timeout))
        return _Response()

    monkeypatch.setattr(context_budget.httpx, "get", fake_get)

    assert context_budget._read_host_allocation("llama3.2", HOST, 2.0) == 32768
    assert context_budget._read_host_allocation("llama3.2:latest", HOST, 2.0) == 32768
    assert requested[0][0] == "http://localhost:11434/api/ps"
    assert requested[0][1] == 2.0
    assert context_budget._read_host_allocation("phi4-mini", HOST, 2.0) is None


def test_the_analyzer_reports_the_allocation_its_endpoint_gave(monkeypatch):
    """The analyzer is what the pipeline asks, so the read has to go through it and not be
    rebuilt beside it."""

    class _Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"models": [{"model": "llama3.2:latest", "context_length": 32768}]}

    monkeypatch.setattr(context_budget.httpx, "get", lambda url, timeout: _Response())
    monkeypatch.setenv("OLLAMA_BASE_URL", HOST)

    analyzer = StructuredLogAnalyzer(mode="ollama")
    window = analyzer.context_window()

    assert window.tokens == 32768
    assert window.source == SOURCE_HOST_ALLOCATION


def test_the_offline_analyzer_reports_no_window(monkeypatch):
    """Mock mode never reaches the host, so no read is attempted and no size is claimed."""

    def unreachable(url, timeout):
        raise AssertionError("mock mode must not ask a host")

    monkeypatch.setattr(context_budget.httpx, "get", unreachable)

    assert StructuredLogAnalyzer(mode="mock").context_window().tokens is None


def test_prompt_overhead_counts_the_schema_that_travel_with_the_request():
    """The response schema is the largest block of text the pipeline sends, and counting
    only the prose would promise room the request does not have. Runbook text adds to it,
    since retrieval puts those lines in the same prompt."""
    analyzer = StructuredLogAnalyzer(mode="mock")
    runbook = "Restart the pgbouncer pool when the connection limit is reached." * 3

    instructions = estimate_tokens(analyzer._system_prompt())
    without_runbooks = analyzer.prompt_overhead_tokens()
    with_runbooks = analyzer.prompt_overhead_tokens(runbook_context=runbook)

    assert without_runbooks > instructions
    assert abs(with_runbooks - (without_runbooks + estimate_tokens(runbook))) <= 1


def test_lines_are_cut_to_the_room_left_after_the_reply_reserve():
    """The report the model writes back is part of the window, so the lines get what is
    left after the instructions, the schema and that room."""
    lines = ["x" * 100 for _ in range(40)]  # 25 estimated tokens each

    budget, estimate = fit_lines(
        lines, base_tokens=1000, window_tokens=2000, reserve_tokens=900, ceiling=40
    )

    assert budget == 4
    assert estimate <= 2000


def test_a_window_smaller_than_one_line_still_sends_one_line():
    """A report drawn from nothing would be a confident answer built on no evidence, so
    one line goes and the estimate names the overflow instead of hiding it."""
    budget, estimate = fit_lines(
        ["x" * 400],
        base_tokens=1000,
        window_tokens=1000,
        reserve_tokens=1200,
        ceiling=10,
    )

    assert budget == 1
    assert estimate > 1000


def test_an_empty_candidate_list_sends_nothing():
    assert fit_lines([], 100, 5000, 1200, 10) == (0, 1300)


def test_a_large_allocation_does_not_raise_the_line_ceiling():
    """Room and ceiling are separate limits: a bigger window never widens the request a
    caller asked to keep narrow."""
    lines = ["x" * 100 for _ in range(20)]

    budget, estimate = fit_lines(
        lines, base_tokens=0, window_tokens=1_000_000, reserve_tokens=0, ceiling=6
    )

    assert budget == 6
    assert estimate == 6 * 25


def test_no_window_means_the_ceiling_alone_decides():
    """With no window in effect - mock mode - the ceiling governs and the estimate is
    reported so a reader still knows how big the request was."""
    lines = ["x" * 100 for _ in range(20)]

    budget, estimate = fit_lines(
        lines, base_tokens=100, window_tokens=None, reserve_tokens=0, ceiling=6
    )

    assert budget == 6
    assert estimate == 100 + 6 * 25


def test_the_full_estimate_matches_the_sent_estimate_when_nothing_was_dropped():
    """The card names the full estimate as the target a window would have to hold, so
    when no line was dropped the two numbers must agree: a target that differs from
    the estimate of a complete request would be a second, contradicting answer."""
    lines = ["x" * 100 for _ in range(6)]

    budget, estimate = fit_lines(
        lines, base_tokens=100, window_tokens=5000, reserve_tokens=50, ceiling=10
    )
    full = full_prompt_estimate(lines, base_tokens=100, reserve_tokens=50)

    assert budget == 6
    assert full == estimate


def test_the_full_estimate_counts_the_lines_that_were_left_out():
    """The target has to describe the whole error set, not the part that fit: a burst
    cut by the window gets a number larger than the estimate of what was sent."""
    lines = ["x" * 400 for _ in range(20)]  # 100 estimated tokens each

    budget, estimate = fit_lines(
        lines, base_tokens=0, window_tokens=300, reserve_tokens=0, ceiling=20
    )
    full = full_prompt_estimate(lines, base_tokens=0, reserve_tokens=0)

    assert budget == 3
    assert estimate == 300
    assert full == 2000


def test_context_window_is_a_value_not_a_claim():
    """The three sources are distinct values, so a report can tell them apart rather than
    printing one number in three different sentences."""
    assert SOURCE_HOST_ALLOCATION != SOURCE_ASSUMED_DEFAULT != SOURCE_OVERRIDE
    assert ContextWindow(4096, SOURCE_ASSUMED_DEFAULT, "assumed").tokens == 4096

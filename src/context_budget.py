"""How much of a log stream can reach the prompt, and what that number assumed.

The pipeline has always cut a stream down to a window of lines, but the number it cut
with was a constant chosen at construction, and the report then blamed the model's
"context window" for the lines it had dropped - a limit nothing in this process had ever
read. This module works the number from the endpoint that is answering.

Two different ceilings exist and neither is the other:

- The window the *model* advertises, which is what a model card prints.
- The context the *host allocated* for the run, which is what actually errors. Ollama
  sizes it by VRAM (4k below 24 GiB, 32k for 24-48 GiB, 256k above 48 GiB, overridable
  with OLLAMA_CONTEXT_LENGTH), so a llama 3.2 loaded on a small card answers with a
  fraction of its advertised 131,072-token window.

Only the allocation is worth building a budget on, and a host that is not there or a
model that is not loaded yet has no allocation to read: that is reported as an assumed
default rather than guessed at. Token counts are estimated as characters divided by
four. It is an approximation, and every place that uses it says so.
"""

import math
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

import httpx

from src.config import settings

# Rough conversion for English log text. Deliberately conservative: it rounds up, so a
# stream estimated at the edge sends fewer lines rather than overflowing the window.
CHARS_PER_TOKEN = 4

SOURCE_OVERRIDE = "override"
SOURCE_HOST_ALLOCATION = "allocation reported by the host"
SOURCE_ASSUMED_DEFAULT = "assumed default"
SOURCE_NOT_APPLICABLE = "not applicable in mock mode"

# A model name arriving as "llama3.2" has to match the loaded entry spelled
# "llama3.2:latest", and a name already carrying a tag must not match a different tag.
_MODEL_TAG_SEPARATOR = ":"

# Function that reads the allocation from the serving host. Replaced in tests, because
# the real host is a separate process that may be down, loading or absent entirely.
AllocationProbe = Callable[[str, str, float], Optional[int]]


def estimate_tokens(text: str) -> int:
    """Approximate tokens in `text` as characters divided by four, rounded up.

    Rounding up is the point: an estimate that flatters a big stream makes the pipeline
    send more than the window holds, and the request errors instead of degrading.
    """
    if not text:
        return 0
    return math.ceil(len(text) / CHARS_PER_TOKEN)


@dataclass(frozen=True)
class ContextWindow:
    """The window a request is being sized against, and how it was arrived at.

    `tokens` is None when no window applies at all - mock mode answers with no model -
    which is different from a small window: the pipeline's own ceiling governs then.
    """

    tokens: Optional[int]
    source: str
    detail: str


def _host_root(base_url: str) -> str:
    """The serving host's root, without the OpenAI-compatible "/v1" suffix.

    The analyzer talks to `/v1` because that is where the chat endpoint lives; the
    allocation is reported by `/api/ps`, which sits above it.
    """
    root = base_url.rstrip("/")
    if root.endswith("/v1"):
        root = root[: -len("/v1")]
    return root


def _read_host_allocation(model: str, base_url: str, timeout: float) -> Optional[int]:
    """Ask the serving host how much context it allocated for `model`, if it is loaded.

    Returns None when the model is not loaded, when the host does not answer, or when an
    entry carries no allocation. Each of those is a different fact, so the caller keeps
    the exception and says which one it saw.
    """
    wanted = model if _MODEL_TAG_SEPARATOR in model else f"{model}:latest"
    response = httpx.get(f"{_host_root(base_url)}/api/ps", timeout=timeout)
    response.raise_for_status()
    for entry in response.json().get("models", []):
        if entry.get("model") == wanted or entry.get("name") == wanted:
            allocated = entry.get("context_length")
            return int(allocated) if allocated else None
    return None


def resolve_context_window(
    mode: str,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    override: Optional[int] = None,
    timeout: Optional[float] = None,
    probe: AllocationProbe = _read_host_allocation,
) -> ContextWindow:
    """The context this request should be sized against, named by how it was learned.

    A stated override wins: a deployment that knows its endpoint's window should not be
    overruled by a guess. Otherwise Ollama mode asks the host that serves the model, the
    same way readiness does, and reports the allocation it was given. Anything the host
    cannot answer becomes the assumed default, with the reason in `detail`.
    """
    probe_timeout = timeout or settings.TRIAGE_CONTEXT_PROBE_TIMEOUT

    if mode == "mock":
        return ContextWindow(
            tokens=None,
            source=SOURCE_NOT_APPLICABLE,
            detail="the offline analyzer answers with no model and no key",
        )

    if override is not None:
        return ContextWindow(
            tokens=override,
            source=SOURCE_OVERRIDE,
            detail="TRIAGE_MODEL_CONTEXT_TOKENS",
        )

    assumed = settings.TRIAGE_ASSUMED_CONTEXT_TOKENS

    if mode == "ollama":
        if not base_url or not model:
            return ContextWindow(
                tokens=assumed,
                source=SOURCE_ASSUMED_DEFAULT,
                detail="no model or host configured to ask",
            )
        root = _host_root(base_url)
        try:
            allocated = probe(model, base_url, probe_timeout)
        except (httpx.HTTPError, OSError, ValueError) as exc:
            return ContextWindow(
                tokens=assumed,
                source=SOURCE_ASSUMED_DEFAULT,
                detail=f"{root} gave no allocation ({type(exc).__name__})",
            )
        if allocated:
            return ContextWindow(
                tokens=allocated,
                source=SOURCE_HOST_ALLOCATION,
                detail=f"allocated by {root} for {model}",
            )
        return ContextWindow(
            tokens=assumed,
            source=SOURCE_ASSUMED_DEFAULT,
            detail=f"{model} is not loaded at {root} yet",
        )

    return ContextWindow(
        tokens=assumed,
        source=SOURCE_ASSUMED_DEFAULT,
        detail=f"no window known for {model}; TRIAGE_MODEL_CONTEXT_TOKENS states one",
    )


def fit_lines(
    lines: List[str],
    base_tokens: int,
    window_tokens: Optional[int],
    reserve_tokens: int,
    ceiling: int,
) -> Tuple[int, int]:
    """How many of `lines` fit the window, and the estimated size of the prompt.

    `base_tokens` is the text the request carries besides the log lines - the
    instructions and retrieved runbooks - and `reserve_tokens` is what stays free for
    the report the model has to write back. Lines are taken in order until the allowance
    runs out, so the earliest failures are the ones a reader expects to be read.

    Returns `(budget_lines, estimated_prompt_tokens)` for the lines that would be sent
    under `ceiling`. The budget is what the window allowed, which is not what gets sent:
    a caller may cap the request below it, and that cap is reported separately rather
    than quietly rewritten here.
    """
    candidates = lines[:ceiling]
    overhead = base_tokens + reserve_tokens

    if window_tokens is None:
        return len(candidates), overhead + sum(
            estimate_tokens(line) for line in candidates
        )

    allowance = max(window_tokens - overhead, 0)
    total = 0
    count = 0
    for line in candidates:
        cost = estimate_tokens(line)
        if total + cost > allowance:
            break
        total += cost
        count += 1

    # A window smaller than one line still gets one line: a report drawn from nothing
    # would be a confident answer built on no evidence. The estimate then names the
    # overflow, and the degraded reason says what the endpoint actually rejected.
    return max(count, 1 if candidates else 0), overhead + total


def full_prompt_estimate(
    lines: List[str],
    base_tokens: int,
    reserve_tokens: int,
) -> int:
    """What the prompt would carry if every line fit, on the same basis fit_lines uses.

    The card's truncation hint needs a target to name, and a target guessed from the
    lines that were sent says nothing about the ones that were not. This counts the
    real characters of the whole error set over the same overhead, so the number it
    returns is the window a reader would have to hold to lose no line - an estimate,
    labelled as one, rather than a wish.
    """
    return base_tokens + reserve_tokens + sum(
        estimate_tokens(line) for line in lines
    )

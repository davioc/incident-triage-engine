# Architecture Decision Record: Knowledge-Base Grounding via /ask

## Decision

Ground triage in the AfterAction corpus on the read side too. When the bridge is enabled,
the engine asks `POST /api/v1/ask` the same question it uses for runbook retrieval and
carries the answer into the analysis prompt as prior-postmortem context. The read side is
gated on operator intent (`AFTERACTION_ENABLED` with a URL), needs no ingest secret, and
degrades to no context on any failure without changing the triage result.

## Context

Stitch 1 made the engine push stored reports into AfterAction's corpus as postmortems.
Stitch 3 closes the loop in the other direction: a future incident of the same shape
should be answered with what the team already learned, not rediscovered from raw logs.
AfterAction exposes `POST /api/v1/ask`, a read-only retrieval endpoint over its corpus;
the verified end-to-end loop demo (2026-12-28) exercised exactly this shape: triage,
push, ask, with the answer citing the pushed postmortem.

## Decision Drivers

* **Asymmetric stakes**: the push side writes into another service's corpus and is
  deliberately explicit; the read side only informs a prompt, so it can be automatic
  without the same caution.
* **Never weaken triage**: a missing or unreachable corpus must not change severity,
  anomalies or escalation. Grounding is additive context.
* **One question, one query**: the engine already builds a failure query for runbook
  retrieval; reusing it keeps the read cheap and the semantics consistent.
* **Offline-first tests**: the suite must exercise grounding with the bridge stubbed,
  never over the network.

## Alternatives Considered

* **Ask after analysis instead of before**: a second model pass over the finished report
  would enrich the summary, but doubles latency and cost per triage and complicates the
  pipeline's single-pass accounting. Rejected for this stitch.
* **Require the ingest secret on the read side too**: `/ask` is unauthenticated by
  contract; demanding the secret would couple a read gate to a write credential. The
  operator-intent gate (`AFTERACTION_ENABLED` + URL) is sufficient.
* **Embed the corpus locally instead of asking**: a local vector store of pushed
  postmortems would remove the network dependency, but duplicates retrieval logic and
  corpus state that AfterAction already owns. The bridge exists to keep one owner of the
  corpus.
* **Fail the triage when the corpus is unreachable**: contradicts the failure policy;
  a corpus outage is not an incident.

## Rationale

The bridge already owns the AfterAction contract, so the read side lives beside the push
in `src/afteraction.py`: same settings, same timeout, same logging discipline. The engine
treats it exactly like runbook retrieval, including the warning channel, so metadata
(`postmortems_used`, `postmortem_warning`) tells a reader whether this run was grounded
and why not. The prompt cost is counted inside the window plan: `prompt_overhead_tokens`
estimates the grounding block, so a corpus answer can never push log lines out of the
window unaccounted.

## Consequences

* `metadata.postmortems_used` is true only when an answer actually reached the prompt.
* A corpus outage adds `postmortem_warning` and leaves the report untouched.
* Deployments without `AFTERACTION_*` configured behave exactly as before; the feature
  is invisible rather than disabled.
* Any change to AfterAction's `/ask` contract (payload key, response shape) mirrors
  here, per the cross-repo contract rule in the bridge's header comment.
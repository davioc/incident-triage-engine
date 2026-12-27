# Release notes

One section per release, newest first. Each says what changed for someone using the
service, grouped as Feature, Fix and Breaking change. Anything with no user-visible
effect is left out rather than padded.

## 1.12.0 — December 27, 2026

- **Feature:** a stored triage report can become a postmortem in AfterAction. With the bridge
  enabled (`AFTERACTION_ENABLED`, `AFTERACTION_URL`, `AFTERACTION_INGEST_SECRET`),
  `POST /api/v1/reports/{id}/postmortem` renders the stored report as markdown and pushes it,
  HMAC-SHA256 signed, to AfterAction's ingest; re-pushing the same incident replaces its corpus
  document. Off by default: triaging never writes to another service by itself.

## 1.11.0 — December 7, 2026

- **Feature:** the dashboard says what a run read. A read-note card under every report names
  the lines ingested, the error lines found, how many reached the model, the token allocation
  the request was sized against — said as a fact from the host or an assumption, never one
  pretending to be the other — and how many summary passes reviewed the leftover; stored rows
  carry their tags.
- **Feature:** a run can be sized per request. The analyze form carries a ceiling pill beside
  the sample size: blank uses the server default, a filled value overrides the line ceiling for
  that run, 5 to 500. When the ceiling clips a run the report names the knob to raise — the
  ceiling or the model window — with the exact count at which every error line fits.
- **Feature:** pasted payloads estimate their size against the model window before the run, so
  an oversized paste reads as a warning instead of a clipped report.
- **Feature:** the pipeline has an offline harness: `evals/run_evals.py` scores retrieval and
  report fidelity without a live model, so a change can be judged on saved streams without
  API credits.
- **Feature:** stored reports are bounded and clearable. The store caps at
  `STORED_REPORT_LIMIT`, the dashboard offers a two-click quick-clear, and
  `DELETE /api/v1/reports` empties it from the API.
- **Feature:** mock mode judges escalation from its own severity evidence — HIGH escalates,
  MEDIUM does not — so a mock run no longer always reads as an incident.
- **Feature:** the bug form requires a severity and the repo carries sev-1 through sev-4
  labels, so a filed bug arrives triaged.
- **Fix:** the report summary stays the answering endpoint's own sentences. The summary passes
  and the leftover digest that once folded into it now render as their own block under the
  summary, so a large stream reads as a few sentences plus a compact digest instead of a wall
  of cluster lines.

Screenshot: `docs/images/dashboard-ui-ver1.11.0.png`

## 1.10.0 — December 6, 2026

- **Feature:** the service can answer "did the event arrive?" from the app itself.
  `GET /api/v1/webhooks/deliveries` lists recent deliveries, newest first, each with its
  outcome: ingested (with the incident it produced), duplicate, non-actionable, or refused
  with the reason. Refusals — a bad signature, an oversize body, unreadable JSON — are
  listed too, because those are the deliveries a sender wonders about. The view is bounded
  and in-memory per process, so a restart clears it, and the response says so rather than
  pretending otherwise.
- **Feature:** the dashboard says when a sample loaded. A "Sample loaded" notice arrives
  with the burst and retires on Clear, on typing or on a failed fetch, so a chip click that
  failed quietly no longer reads as an empty pane.
- **Fix:** log bursts with ISO-8601 timestamps no longer collapse the report's leftover
  digest into one line per error line: stamps bucket to the minute, so a burst of one
  failure clusters the way the space-separated shape already did.

Screenshot: `docs/images/dashboard-ui-ver1.10.0.png`

## 1.9.0 — December 5, 2026

- **Feature:** triage runs as a visible background job. The dashboard submits the payload and
  then shows a stage bar that advances through parsing, filtering, runbook matching, analysis
  and summarizing with an elapsed clock, so a long analysis reads as progress instead of a
  hang. API clients get the same flow: `POST /api/v1/triage/jobs` answers with a job id at once
  and `GET /api/v1/triage/jobs/{id}` reports the stage; the synchronous endpoint is unchanged.
- **Feature:** a running triage can be stopped. A Stop button appears beside the stage bar
  while a job runs; pressing it cancels the job, cuts the model call in flight and ends the run
  with a "Triage stopped" notice and no report. Every model call also carries a 120-second
  timeout (`TRIAGE_INFERENCE_TIMEOUT`), so a hung backend ends the job instead of holding it
  open forever.
- **Feature:** the parser understands provider-shaped log streams. Streams that wrap each event
  in a provider's own envelope are mapped onto the same parsed-entry shape the engine already
  reads, so a stream copied straight from a provider's interface triages without hand
  reshaping, and the dashboard's sample chips include a provider-shaped burst.
- **Fix:** the report accounts for every error line in the stream. Error lines the first pass
  could not fit in context are clustered by failure signature and reviewed in bounded summary
  passes; a stream larger than the budget reports how many lines went unread instead of
  dropping them silently, and a failed summary pass reads as unread rather than folding into a
  confident report.
- **Fix:** the largest sample chip no longer draws a burst the API refuses: generated bursts
  stay under the request byte ceiling, so every chip loads and analyzes.
- **Fix:** the Health page's closing notes are no longer one block of paragraph; they sit in a
  structured footer, one note per line.

Screenshot: `docs/images/dashboard-ui-ver1.9.0.png`

## 1.8.0 — December 4, 2026

- **Feature:** a report now says how much of the stream its analysis could read, and what
  that limit was. The size a request is built against comes from the endpoint that answers:
  the context the Ollama host allocated for the loaded model, or a number you set as
  `TRIAGE_MODEL_CONTEXT_TOKENS`, and when nothing answered, an assumed default that the
  report states as an assumption rather than as a fact. The report footer gives the lines
  sent, the lines left out, the size used, and where to widen it; token figures are labeled
  as estimates. A stream larger than `TRIAGE_MAX_LOG_BYTES` is refused before any analysis
  instead of being read clipped, so a report never reads as though it covered a stream it
  only saw the head of.
- **Feature:** a deployment can be asked whether it can serve work right now.
  `GET /api/v1/ready` answers `200` when every dependency it was configured for passes and
  `503` naming the one that is failing: storage turned off is ready with its reason, a
  database configured but unreadable is not, a hosted backend with no key is not, and in
  Ollama mode the check asks that host whether the model is present, so a model nobody
  pulled reads as a configuration mistake rather than an outage. The Health page shows
  *Ready to serve* beside the facts it already names, and says plainly when a check was not
  made there.
- **Feature:** engine log lines are JSON objects, one per request with its method, path,
  status and duration, and a request id ties a response to its line. A triage response
  carries `metadata.duration_ms` measured on the pipeline, so the time the analysis took is
  told apart from the time the request took, and an id sent by a tracker or a proxy is kept
  instead of replaced. A refused request is logged too, because a slow rejection is the
  request someone most needs to find.
- **Fix:** the main action reads *Analyze Payload*, and the report footer reads *Pipeline
  reads:*. The button named both steps it performs although a press asks for analysis, with
  the recommendation arriving beside it; the footer's rows already name what they hold.
- **Fix:** a sample burst loaded from a size chip no longer reads as a total outage. A fresh
  draw could come out with almost every request failing, so the incident looked like the whole
  environment had gone down rather than one fault inside ordinary traffic. A fixed share of the
  burst's requests now answer successfully whatever the draw produced, chosen at random among
  ordinary traffic, so the incident stays as dense as the draw made it.
- **Documentation:** the README opens with what the service does in three lines and names
  who it serves, and puts the setup steps, the Docker notes and the self-signed webhook
  curls in blocks that stay closed until you open them. Its screenshot is drawn from a
  running server and named after the release it shows.
- **For contributors:** the contributor notes say a pull request's closing line sits on its
  own final line rather than inside a Notes bullet, and that Notes is prose when there is
  one note and bullets when several fixes or updates need listing.

Screenshot: `docs/images/dashboard-ui-ver1.8.0.png`

## 1.7.0 — November 30, 2026

- **Feature:** the stored-report notice is its own inset surface inside the metrics column.
  It gives the count, how many reports are degraded, and the newest reports; roughly ten
  rows show and older ones come into view by scrolling, so a busy database no longer pushes
  the report down the page.
- **Fix:** counts and rows update after a successful *Analyze & Triage Payload*, newest
  first. Row text regains contrast against the inset fill in dark mode.

Screenshot: `docs/images/dashboard-ui-ver1.7.0.png`

## 1.6.0 — November 30, 2026

- **Fix:** long bursts no longer come back with an empty anomaly list. When a small model
  reports fewer anomalies than the log contains, the engine fills the gap from the lines it
  already read, and the report says which anomalies came from the model and which were
  filled in.

Screenshot: `docs/images/dashboard-ui-ver1.6.0.png`

## 1.5.0 — November 30, 2026

- **Feature:** the header navigates between *Dashboard*, *Health* and *Docs*, and *Health*
  states what is true right now — version, active backend, storage, and the process that
  answered — instead of those facts sitting on the triage page.
- **Fix:** signed tracker events are read in the shape the sender actually posts, so a
  Linear issue triages itself rather than being refused.
- **Fix:** dashboard and API copy is United States English throughout.

## 1.4.1 — November 29, 2026

- **Fix:** scrollbars inside glass panels take the same treatment as the panel around them,
  in light and dark, instead of the browser default.

## 1.4.0 — November 29, 2026

- **Feature:** triage accepts signed events from GitHub and Linear. Give a source its secret
  and its events become reports without anyone pasting a log; a source with no secret is
  refused with a reason, and adding one later needs no rebuild.

## 1.3.0 — November 29, 2026

- **Feature:** one glass material covers panels, controls and pills in both themes, with a
  single type scale across the page.
- **Fix:** a long report is no longer clipped; the whole analysis is reachable.

## 1.2.0 — November 23–29, 2026

- **Feature:** reports are stored when you point the service at a database. With no database
  configured the report endpoints say they are unavailable and why, an unreachable database
  never changes the analysis, and every response says whether the row landed.
- **Feature:** a provenance footer under each report names the backend that answered, the
  lines it read, how many error lines never reached it, and whether the report was stored.
- **Feature:** the dashboard shows what storage holds, and `/api/v1/health` names the process
  that answered, which tells the container apart from a dev server on the same port.
- **Feature:** three sample burst sizes load into the input pane, drawn fresh per request.
- **Fix:** a sample burst loads in lines the parser accepts.
- **For contributors:** issue templates and contributor notes, and the pull-request
  description format pinned; the pipeline decision record now describes what this repository
  does.

Screenshot: `docs/images/dashboard-ui-ver1.1.0.png` covers the interface of this window.

## 1.1.0 — November 22, 2026

- **Feature:** the analysis backend switches at runtime from the dashboard — mock, Ollama
  with Llama 3.2, or a hosted API — without editing the environment or restarting. Switching
  to a hosted backend with no key is refused and leaves the current backend in place.

## 1.0.0 — September to November 20, 2026

- **Feature:** paste a log burst and get a schema-validated incident report — severity,
  affected services, the anomaly lines that carry it, and actions grounded in your own
  runbook — on a dashboard that renders the analysis server-side.
- **Feature:** the same pipeline runs from the command line on a JSON-lines log file, and one
  compose command brings the whole stack up: dashboard and API, the database, and an optional
  local-model container.
- **Fix:** a triage that fails says so instead of returning an empty report, and duplicated
  endpoints collapsed into one surface.
- **Breaking:** the project is named Incident Triage Engine. Image and container names change,
  so a stack brought up under the earlier name must be rebuilt.

Screenshot: `docs/images/dashboard-ui-ver1.0.0.png`

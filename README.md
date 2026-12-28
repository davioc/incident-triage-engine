# Incident Triage Engine

Ingests raw cloud error logs, analyzes them for critical error patterns with a small local
model (Llama 3.2 through Ollama) or a hosted one such as GPT-4o, and produces triage
steps for a quick response: severity, affected services, the anomaly lines that carry the
incident, and recommended actions grounded in your own runbook. With no model configured
it answers from a heuristic fallback, so the first run needs no key. Every result is a
schema-validated `IncidentReport`, so anything downstream can depend on its shape.

**Who it serves**

- **On-call, before anyone is paged.** Paste a burst or pick a sample size; the answer
  names the lines it read and the error lines it never reached.
- **Issue trackers.** A GitHub or Linear event triages itself, arriving as a signed
  webhook instead of a paste.
- **Postmortems.** With a database configured the report is written there, so the record
  quoted a week later is the one the dashboard showed at 02:00.

**Run it once.** `docker compose up`, then open <http://localhost:8000>, pick a sample size
and press **Analyze Payload**. The stack defaults to `mock`, so that first analysis
needs no key and no model; the fuller setup, including the path without Docker, is under
*Quickstart*.

![CI](https://github.com/davioc/incident-triage-engine/actions/workflows/main.yml/badge.svg)

![SRE Triage Dashboard](docs/images/dashboard-ui-ver1.11.0.png)

A four-second loop of the same surface, recorded from a running server by
`scripts/capture_demo_gif.py`: a sample burst loaded, the payload analyzed, the report
card arrived.

![Dashboard demo loop](docs/images/dashboard-demo-v1.11.0.gif)

## Dashboard

The **left column** takes a pasted burst or a sample chip; the **right column** shows the
report card, the stored-report notice, and a **provenance footer** naming the backend that
answered, the lines it read, and how many error lines never reached it. A **stage bar**
between the columns walks the pipeline and names the backend, so a mock run never reads as
LLM work, and carries a **Stop** button that cancels the running job at the next stage
boundary. The header carries navigation, the theme toggle and the version badge; the image
above is drawn from a running server by `scripts/capture_dashboard.py`, not retouched.

## Quickstart

The whole stack, offline, on port 8000:

```bash
docker compose up
```

Without Docker, from a virtual environment with the pinned dependencies installed:

```bash
python -m uvicorn src.main:app --reload --port 8001
```

Open <http://localhost:8000> or <http://127.0.0.1:8001>. `TRIAGE_MODE` defaults to
`mock`, so the first analysis needs no API key and no model. The numbered setup steps,
including activation on Windows and the optional providers, are under *Setup*.

## Architecture and pipeline

A request body is `{"raw_logs": "...", "max_context_lines": 50}`. The dashboard starts a
background job and polls it while `POST /api/v1/triage` answers synchronously, and a job
can be **stopped** mid-run, from the dashboard's Stop button or
`POST /api/v1/triage/jobs/{id}/cancel`, ending as `cancelled`, never `failed`.
`max_context_lines` is a ceiling, not a count: the prompt receives whatever fits the
answering endpoint's context, and a stream over `TRIAGE_MAX_LOG_BYTES` is refused with a
**413** rather than clipped, so a report is never drawn from a truncated stream.

```text
[ JSON Payload: raw_logs ]
            │
            ▼
┌──────────────────────────┐
│  Stage 1: Extraction     │  FastAPI router, Pydantic payload validation
└───────────┬──────────────┘
            │
            ▼
┌──────────────────────────┐
│  Stage 2: Parsing Engine │  Pre-compiled RegEx & ISO-8601 Extractor
└───────────┬──────────────┘   (unparseable lines are counted, not dropped)
            │
            ▼
┌──────────────────────────┐
│  Stage 3: Runbook Match  │  ChromaDB similarity search over docs/runbooks/*.md
└───────────┬──────────────┘   (opt-in: engine(use_runbooks=True))
            │
            ▼
┌──────────────────────────┐  TRIAGE_MODE Routing (switchable at runtime):
│  Stage 4: LLM Analysis   │  ├── mock   -> Heuristic extraction, no network
└───────────┬──────────────┘  ├── ollama -> Local Llama 3.2, json_schema decoding
            │                 └── openai -> GPT-4o tool calling
            ▼
┌──────────────────────────┐
│  Stage 5: Response       │  IncidentReport validation, Slack payload, HTMX fragment
└──────────────────────────┘
```

**Failure policy:** provider and network failures degrade to heuristic analysis and the
report is marked degraded (`requires_escalation = False`, `metadata.degraded` set), so a
fabricated alert never looks like LLM analysis. Output that fails `IncidentReport`
validation is rejected with HTTP 502 rather than silently replaced.

**Report storage** is opt-in. With `DATABASE_URL` unset the report endpoints answer 503
with the reason, deliberately different from the 404 an unknown id gets; with one set,
every triage writes a row and the response says whether it landed
(`metadata.storage.stored`). An unreachable database never changes the analysis. The
store is bounded: each save deletes the oldest rows past `STORED_REPORT_LIMIT`
(default 200), and the dashboard's stored-reports notice carries a two-click quick
clear (`DELETE /api/v1/reports`) for an operator who wants the store empty now.

**The postmortem bridge** is opt-in too. With `AFTERACTION_ENABLED` unset (or
`AFTERACTION_URL` or `AFTERACTION_INGEST_SECRET` missing) the bridge answers 503
with the reason; with all three set, `POST /api/v1/reports/{id}/postmortem`
renders the stored report as markdown and pushes it, signed, to AfterAction's
`POST /api/v1/ingest`. A push is explicit: triaging never writes to another
service by itself, and re-pushing the same incident replaces its corpus document.
After enabling both sides, run one signed push and confirm the document is
citable with a follow-up `/search` on the AfterAction instance.

**The escalation issue leg** is opt-in too, and it is the loop's first handoff.
With `GITHUB_ISSUE_REPO` and `GITHUB_ISSUE_TOKEN` both set, every triage run
that escalates files an issue in that repo, so the ticket-triage-agent's webhook
has a real event to pick up. Each run records what the leg did in
`metadata.github_issue`; when it is off, or GitHub refuses the filing (bad
token, rate limit), the reason rides there and a triaged report never fails
because of the handoff.

### Accepted log shapes

The parser's native format is `YYYY-MM-DD HH:MM:SS [LEVEL] STATUS LATENCYms - message`.
Five provider shapes are adapted onto that same parsed-entry shape before analysis
(`src/provider_log_shapes.py`), so a pasted delivery unit triages instead of landing in
`metadata.unparseable_lines`:

- **CloudWatch:** a `{"events": [...]}` batch, a JSON array of events, or one event per
  line. Maps `timestamp` (epoch milliseconds or ISO) and `message`; the shape carries no
  severity, so the level is derived from the message.
- **CloudTrail:** a delivery file's `{"Records": [...]}` document or a bare array.
  Gzipped delivery files are accepted as bytes. A record carrying `errorCode` is an
  error line; every other field is counted in `metadata.unmapped_fields`, not dropped.
- **Cloud Logging:** a JSON array or one entry per line. Maps `severity` (WARNING becomes
  WARN, NOTICE and DEFAULT become INFO), `timestamp`, `httpRequest.status` and the
  `textPayload`/`message` text.
- **nginx:** combined-format access lines, with or without a trailing request time. The
  level follows the status the same way the sample bursts do (5xx ERROR, 4xx WARN).
- **Kubernetes:** CRI container lines (`<timestamp> stdout F <message>`). The level is
  derived from the message, and the stream and tag are counted as unmapped fields.

Adapted entries travel the same chunked reduction passes as native lines, and the
`TRIAGE_MAX_LOG_BYTES` ceiling still refuses oversized batches with a 413 before
analysis. The report metadata names the shape (`provider_shape`) and what did not map
(`unmapped_fields`).

## Repository structure

```text
src/api/routes.py   # The /api/v1 contract + HTMX HTML fragment rendering
src/api/__init__.py # Standalone API app (mounts that router and the webhook router)
src/api/webhooks.py # Webhook routes: verify the signature, then run the shared pipeline
src/webhooks.py     # GitHub and Linear adapters: payload -> log lines, delivery dedup
src/main.py         # Dashboard app (router + src/web/index.html at /)
src/engine.py       # Parse -> runbook retrieval -> analyze -> alert payload
src/cancellation.py # CancelToken and TriageCancelled: the operator's stop flag
src/job_registry.py # In-memory triage jobs: stage history, backend, terminal status
src/llm_client.py   # mock / ollama / openai modes; json_schema for Ollama, tools for OpenAI
src/log_parser.py   # Log line regex, metrics, synthetic log generator
src/provider_log_shapes.py # Provider shapes mapped onto the parsed-entry shape
src/provider_samples.py    # Provider-shaped sample streams for the shape chips
src/schema.py       # SeverityLevel, LogAnomaly, IncidentReport (Pydantic v2)
src/vector_store.py # ChromaDB runbook index (lazy, created on first use)
src/db/models.py    # triage_reports table (SQLAlchemy 2.0, generic column types)
src/db/session.py   # engine + session scope; DATABASE_URL decides enabled/disabled
src/db/repository.py# save / get / list / delete for stored reports
src/afteraction.py  # Outbound postmortem bridge: sign and push stored reports to AfterAction
src/github_issues.py# Outbound escalation issues: file a GitHub issue when triage escalates
alembic/            # Schema migrations; the URL comes from DATABASE_URL, like the app
alembic.ini         # Migration settings; deliberately carries no database URL
src/web/index.html  # Dashboard UI (HTMX + Tailwind via CDN)
scripts/incident_cli.py         # CLI: JSON-lines log file -> incident report
scripts/ingest_runbooks.py      # CLI: ingest runbooks and probe similarity queries
scripts/capture_dashboard.py    # Playwright: screenshot the dashboard from a live server
docs/runbooks/*.md    # Remediation runbooks indexed for retrieval
docs/adr/             # Architecture decision records (pipeline, database choice)
docs/images/          # One screenshot per release
docs/release-notes.md # What each release changed for someone using the service
tests/                # pytest suite (parser, schema, llm client, engine, jobs, cancel, api, webhooks, cli, db)
Dockerfile            # API + dashboard image (non-root, ONNX model pre-warmed)
docker-compose.yml    # app + Postgres + optional Ollama profile + data volumes
setup.cfg             # flake8 settings aligned with black's 88-char limit
```

## API contract

| Endpoint | What it does |
| --- | --- |
| `POST /api/v1/triage` | Parse, retrieve, analyze, validate. Returns the report plus `metadata`: `context_lines_sent`, `error_lines_beyond_context`, `anomaly_source`, `anomalies_backfilled`, `chunks_reviewed`, `summary_passes_failed`, `lines_reviewed_total`, `lines_summarized`, `lines_unread`, `anomaly_provenance`, `degraded`, `degraded_cause`, `degraded_message`, `duration_ms`, `storage`. |
| `POST /api/v1/triage/jobs` | Same pipeline as a background job: answers `202` with a job id and poll/report URLs instead of holding the request open. `GET /api/v1/triage/jobs/{id}` reports the current stage, its history, the backend answering, and the result once done; `GET /api/v1/triage/jobs/{id}/report` serves the finished HTML fragment, or `409` while the job runs, was cancelled, or failed. `POST /api/v1/triage/jobs/{id}/cancel` stops a running job, which ends as `cancelled`, never `failed`: nothing erred, the operator chose to stop. |
| `GET /api/v1/health` | Version, mode, storage state and reason, and the `server` block naming the answering process. `/health` renders the same facts as glass. |
| `GET /api/v1/ready` | Whether this deployment can serve work now: `ready` plus one check per dependency it can test. Storage disabled still answers `200` with the reason; a database configured but unreachable, or a backend that cannot answer for its mode, is `503`. In Ollama mode the check asks that host for its model list, bounded by a three-second timeout. |
| `GET /api/v1/mode`, `POST /api/v1/mode?mode=…&model=…` | Which backend is active, and switching it for this process without editing `.env` or restarting. Switching to `openai` without a key is a `400` that leaves the previous backend in place. |
| `GET /api/v1/reports?limit=50&severity=HIGH`, `GET /api/v1/reports/{id}`, `DELETE /api/v1/reports/{id}` | Stored reports, newest first; the detail response carries provenance (mode, model, degraded reason, raw log, unparseable count). |
| `DELETE /api/v1/reports` | The quick-clear behind the dashboard's "Clear stored" button: deletes every stored row and answers how many went. |
| `GET /api/v1/reports/summary?limit=20` | Counts, the degraded count and up to `limit` newest rows (default 20, 1–20), plus whether storage is enabled. A dashboard request gets the HTML notice instead of JSON; the notice shows about ten rows and scrolls the rest. |
| `GET /api/v1/sample_logs?size=small\|medium\|large` | Plain text the dashboard's size chips load into the input pane, drawn fresh per request. |
| `GET /api/v1/sample_logs?shape=cloudwatch\|cloudtrail\|gcp_logging\|nginx\|kubernetes[&size=…]` | The same incident written in one provider shape, for the shape chips; a `size` beside it scales the record count, and an unknown shape or size answers 400 naming what is accepted. |
| `GET /api/v1/webhooks` | The events each source accepts, the headers it signs, and whether a secret is configured. |
| `POST /api/v1/webhooks/github`, `POST /api/v1/webhooks/linear` | Signed events, verified before parsing. See *Webhook events*. |
| `GET /api/v1/webhooks/deliveries` | Recent deliveries, newest first, each with its outcome: ingested (with the incident id), duplicate, non-actionable, or refused (with the reason). Bounded and in-memory per process, so a restart clears it and the view says so. |
| `/docs`, `/swagger` | The live schema in the dashboard's glass, and Swagger UI on its own page. |

Every response carries an `X-Request-ID`. A caller that sent one keeps its own, so an id
from a tracker or a proxy still names the same call in the log. The engine writes one JSON
object per request (level, logger, method, path, status, duration), and a triage response
adds `metadata.duration_ms` for the analysis itself, which is a different number from the
time the request spent on the socket. `TRIAGE_LOG_FORMAT=text` gives the readable form for
someone watching a terminal.

## Tech stack

- **Backend:** Python 3.11+, FastAPI, Pydantic v2, `python-dotenv`
- **Frontend:** HTMX + Tailwind CSS (CDN), server-rendered HTML fragments
- **Retrieval:** ChromaDB with the default local embedding function (CPU)
- **AI / LLM:** OpenAI API (`gpt-4o`), Ollama (Llama 3.2), heuristic fallback
- **Persistence:** PostgreSQL via SQLAlchemy 2.0 + Alembic; SQLite as the test double
- **Dev tooling:** pytest, pytest-cov, black, flake8, Playwright (screenshots only)

## Setup

<details>
<summary>Install, run, and configure the optional pieces</summary>

### 1. Install Python

Install Python 3.11 or newer and verify that it is available:

```bash
python --version
```

On Windows, use `py --version` if the `python` command is not available.

### 2. Create a virtual environment

Run these commands from the repository root:

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux/macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

If PowerShell blocks activation, either use the direct Python path shown below or
allow scripts for the current user:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

### 3. Install dependencies

With the virtual environment activated, install the pinned dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Using `python -m pip` ensures packages land in the same Python that runs the
application. On Windows the commands also work without activation:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Coverage and screenshot tooling live in `requirements-dev.txt`, so the runtime image
installs `requirements.txt` alone:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q --cov=src --cov-report=term-missing
```

### 4. Run the API and dashboard

Start the development server on **8001**. The Compose stack publishes 8000 and Docker
relays loopback requests there, so a dev server that also claims 8000 would answer some
of them and the container others:

```bash
python -m uvicorn src.main:app --reload --port 8001
```

Then open <http://127.0.0.1:8001>. The endpoints are listed under *API contract*.

### 5. Index the runbooks (optional, enables retrieval)

The served app queries ChromaDB for runbooks matching the error messages, which grounds
`recommended_actions` in your own remediation docs. The index is built lazily on first
use; ingest it once:

```bash
python scripts/ingest_runbooks.py
```

The database lives in `.chroma_db/` (created automatically). Tests and `run_triage.py`
leave retrieval off, so the suite stays fast and offline.

### 6. Store triage reports (optional)

Set a URL to enable storage; with it unset the stack behaves exactly as before:

```powershell
$env:DATABASE_URL = "postgresql+psycopg://triage:triage@localhost:5432/triage"
python -m alembic upgrade head    # the app never migrates itself outside the container
python -m uvicorn src.main:app --port 8001
```

Every triage writes a row, and the response says whether it landed: `metadata.storage` is
`{"enabled": true, "stored": true, "report_id": "..."}`. A database that cannot be reached
never changes the analysis: the report still comes back with `metadata.storage.stored`
`false` beside the error.
The store bounds itself: every save deletes the oldest rows past `STORED_REPORT_LIMIT`
(default 200), newest first kept. The dashboard's "Clear stored" button empties the
store through `DELETE /api/v1/reports`.
For a quick local look without Postgres, point it at a file:
`$env:DATABASE_URL = "sqlite:///./reports.db"`. The suite uses in-memory SQLite, so it
needs no database service; see `docs/adr/0002-database-selection.md`.

### 7. Run the command-line demo

In a second terminal, activate the same virtual environment and run:

```bash
python run_triage.py            # synthetic logs through a mocked analyzer
python scripts/incident_cli.py path/to/logs.jsonl   # one JSON object per line
```

The CLI runs the same pipeline as the API, prints the report, then the metadata:

```bash
python scripts/incident_cli.py logs.jsonl --mode ollama --model llama3.2 --runbooks
```

Exit codes: `0` success, `1` unreadable or empty log file or an unusable backend,
`2` analyzer output that failed schema validation (the API answers 502 for the same
case). Storage is the API's job, so the CLI never writes to the database.

### 8. Configure an LLM provider

Create a root `.env` (it is not committed) and set one mode:

```dotenv
TRIAGE_MODE=mock
```

For OpenAI, set `TRIAGE_MODE=openai` and provide `OPENAI_API_KEY`; optionally set
`OPENAI_MODEL`, and `OPENAI_BASE_URL` to point the same option at any
OpenAI-compatible endpoint (Azure OpenAI, a Gemini-compatible gateway) by naming its
`/v1` root. The endpoint behind that variable must speak the OpenAI chat-completions
API; a provider whose native API isn't shaped that way needs a compatibility gateway
in front of it. For Ollama, set `TRIAGE_MODE=ollama`, start Ollama locally, and
optionally set `OLLAMA_MODEL` and `OLLAMA_BASE_URL`. An unknown `TRIAGE_MODE` is a
startup error, not a silent fallback.
A provider that fails at runtime degrades to heuristics: the report is labeled
`[DEGRADED]` and leads with a one-line cause (e.g. the provider rejected the API key),
`metadata.degraded` carries the raw reason beside `degraded_cause` and
`degraded_message`, escalation is suppressed, and the dashboard names the cause in amber
with the raw error behind a details block. It also names the backend that answered
(e.g. `Analysis: ollama · llama3.2`).

How much of a stream reaches the model is sized from the endpoint that answers, not from
the window a model card advertises:

- `TRIAGE_MODEL_CONTEXT_TOKENS` states the endpoint's context. Set it when you know the
  number, and it wins over anything this process reads.
- With Ollama and no override, the allocation the host reports for the loaded model is
  used. Ollama sizes context by graphics memory (4,096 tokens below 24 GiB, 32,768 for
  24-48 GiB, 262,144 above 48 GiB), far below the window a model advertises; the host's
  `OLLAMA_CONTEXT_LENGTH` raises it.
- `TRIAGE_ASSUMED_CONTEXT_TOKENS` (4,096 by default) is what a request is sized against
  when nothing answered: a model not loaded yet, or a host that was not reachable. The
  report says the number was assumed rather than read.
- `TRIAGE_REPLY_TOKEN_RESERVE` (1,200 tokens) keeps room for the report the model writes
  back, and `TRIAGE_MAX_CONTEXT_LINES` (50) ceilings lines per request. Lines past the
  ceiling are counted in the report as lines that were not sent.
- `TRIAGE_MAX_LOG_BYTES` (32,000 bytes) refuses an oversized stream with 413 instead of
  analyzing a clipped one; webhook bodies are held to `WEBHOOK_MAX_BODY_BYTES` the same way.
  The dashboard's sample sizes are built to stay inside it, so pressing a chip writes a burst
  the pipeline reads rather than a stream it refuses.
- `TRIAGE_INFERENCE_TIMEOUT` (120 seconds) ceilings a single model call: a call that runs
  past it raises the SDK's timeout error, which the failure policy turns into a degraded
  heuristic report, so a looping model degrades instead of hanging the run.

Token counts are estimated as characters divided by four, and anything derived from an
estimate is labeled as one.

Switching at runtime, from the dashboard's **Serving** button or from curl:

```bash
curl "http://127.0.0.1:8001/api/v1/mode"                      # what is active now
curl -X POST "http://127.0.0.1:8001/api/v1/mode?mode=ollama&model=llama3.2"
curl -X POST "http://127.0.0.1:8001/api/v1/mode?mode=mock"
```

The switch rebuilds the analyzer in the running process only; `.env` stays the default,
and `OLLAMA_MODEL` / `OPENAI_MODEL` supply the model when you omit `model=`.

</details>

## Docker

One command runs the stack: `docker compose up`, then open <http://localhost:8000>.

<details>
<summary>What the image does, and how to point it at Postgres, Ollama or OpenAI</summary>

The image is built from `Dockerfile` and:

- installs the pinned dependencies, then copies only `src/`, `scripts/` and
  `docs/runbooks/`; `.env` is excluded by `.dockerignore`, so no key is baked into a layer;
- pre-warms ChromaDB's ONNX embedding model during the build, so container start does
  not download ~80 MB;
- ingests the runbooks before serving, because the served app turns retrieval on and an
  empty index would return zero matches (upsert is idempotent, so restarting re-ingests);
- persists the index in a named volume (`CHROMA_DB_DIR=/app/.chroma_db`) rather than
  inside the image;
- applies Alembic migrations before serving when `DATABASE_URL` is set, and stops the
  container if a migration fails rather than storing reports in a mismatched schema;
- runs as a non-root user and is checked by `/api/v1/health`, whose `server` block names
  the answering process (hostname `incident-triage-engine-app`, pid, address); the gate an
  orchestrator acts on is `GET /api/v1/ready`, which fails when a configured dependency is
  not answering;
- accepts signed GitHub and Linear events when `GITHUB_WEBHOOK_SECRET` or
  `LINEAR_WEBHOOK_SECRET` is set in the environment; with no secret those endpoints answer
  `503`, so the container never accepts an event it cannot verify;
- pushes postmortems to AfterAction only when `AFTERACTION_ENABLED`,
  `AFTERACTION_URL` and `AFTERACTION_INGEST_SECRET` are all set; otherwise the bridge
  answers `503` instead of pushing to an unverified target;
- files GitHub escalation issues only when `GITHUB_ISSUE_REPO` and
  `GITHUB_ISSUE_TOKEN` are both set; a refused filing is recorded in
  `metadata.github_issue` and never turns a triaged report into a failure.

The stack also starts `postgres:16-alpine`, and the app points at it by default with
`DATABASE_URL=postgresql+psycopg://triage:triage@postgres:5432/triage`, so report storage
is on in the container and off when you run locally without a database. Those credentials
are development defaults; override `POSTGRES_PASSWORD` for anything real, and set
`DATABASE_URL=` (empty) to run the container with storage disabled.

`TRIAGE_MODE` defaults to `mock`, so the stack needs no API key. Compose resolves
`${...}` from your shell **and** the project `.env`, so values there reach the container
even though `.env` is never copied into the image; a leftover `TRIAGE_MODE=openai` with
an expired key makes the stack return `[DEGRADED]` reports.

```bash
docker compose up --build -d
$env:TRIAGE_MODE="openai"; $env:OPENAI_API_KEY="sk-..."; docker compose up --build -d
```

To use Ollama on your host (Llama 3.2, no external API), start Ollama and switch the
mode; the container already targets the host at `host.docker.internal`:

```bash
$env:TRIAGE_MODE="ollama"; docker compose up -d --force-recreate app
```

Changing an environment variable only takes effect when the container is recreated, so
`--force-recreate app` is part of the command. `host.docker.internal` resolves to the
host from inside the container network (declared as `host-gateway`, which also works on
plain Docker Engine on Linux), so your pulled models are visible without publishing a
port. If Ollama is not answering, triage degrades to heuristics rather than failing, and
a missing model says so in the degraded report with the endpoint it looked at.

The `ollama` service sits behind a `llm` profile so the default stack stays small, and
its model volume starts empty, so a model has to be pulled into that container first:

```bash
docker compose --profile llm up -d
docker exec incident-triage-engine-ollama-1 ollama pull llama3.2
$env:TRIAGE_MODE="ollama"; $env:OLLAMA_BASE_URL="http://ollama:11434/v1"; docker compose up -d --force-recreate app
```

Port 8000 belongs to the published stack. Docker relays loopback requests to the
container, so `http://localhost:8000` reaches it even while something else runs on the
host, and the dev server therefore listens on 8001 (`src.main` uses `Settings.TRIAGE_PORT`
as its default). If two servers are running and you are not sure which one answered, ask
it:

```bash
curl "http://localhost:8000/api/v1/health"   # server.hostname is the container name
curl "http://127.0.0.1:8001/api/v1/health"   # server.hostname is your machine, plus its pid
```

Useful commands:

```bash
docker compose ps        # status and health
docker compose logs app  # ingest output + uvicorn logs
docker compose down      # stop; the volumes keep the index and stored reports
docker compose down -v   # stop and delete the index and the database
```

</details>

## Deploy your own

A free-tier public instance is a supported shape: `render.yaml` at the repository
root is a Render blueprint for the same Dockerfile, in mock mode, with the triage
API open behind a per-IP rate limit (`src/rate_limit.py`, 429 on the excess). The
full steps, the production rate-limit check, and the upgrade path to a real model
and managed Postgres live in [docs/deploy.md](docs/deploy.md).

## Webhook events

Set a signing secret per source. A source with no secret answers `503` rather than
accepting unsigned events, so the endpoint is never a public triage form:

```dotenv
GITHUB_WEBHOOK_SECRET=<the secret you typed into the GitHub webhook>
LINEAR_WEBHOOK_SECRET=<the signing secret Linear shows for the webhook>
```

An environment variable of the same name wins over `.env`, so a container can add a
secret without a rebuild. Two limits are configurable: `WEBHOOK_MAX_BODY_BYTES` (bodies
above it are refused with `413` before parsing) and `WEBHOOK_DELIVERY_MEMORY` (how many
delivery ids are remembered for redelivered events).

Point a GitHub webhook at `POST /api/v1/webhooks/github` with the *issues* and *issue
comment* events, and a Linear webhook at `POST /api/v1/webhooks/linear` with the *Issues*
and *Comments* resources ticked. Signing is HMAC-SHA256 over the raw body: GitHub sends a
`sha256=`-prefixed digest in `x-hub-signature-256`, Linear the bare hex digest in
`linear-signature`. Every delivery passes the same gates, and each refusal names its
reason:

| Delivery | Response |
| --- | --- |
| Verified and worth triaging | `200` with the report |
| Body over `WEBHOOK_MAX_BODY_BYTES` | `413`, before parsing |
| Bad or missing signature | `403`, before parsing |
| Unreadable JSON | `400` naming the problem |
| Signed but not worth triaging (`ping`, `closed`, a label delivery) | `200` with a reason |
| Delivery id already handled | `200` with `duplicate: true`, no analyzer call |

`GET /api/v1/webhooks/deliveries` lists recent deliveries, newest first, with their
outcome (refusals and duplicates included), so "did that Linear issue sync?" is answered
from the app instead of the server logs. The view is in-memory per process under the same
`WEBHOOK_DELIVERY_MEMORY` bound as the ledger, and a restart clears it; the view says so.

An issue update is triaged only when the priority, state, label or description changed, so
correcting a title does not re-report the same issue. The response carries the report plus
`normalized_logs` and `synthesized`, which says whether the event's lines were its own or
guessed from its labels; `DESIGN.md` states the verification order in full.

<details>
<summary>Sign one event yourself, to try an endpoint without a sender</summary>

GitHub, with the digest prefixed:

```bash
body='{"action":"opened","repository":{"full_name":"davioc/incident-triage-engine"},"issue":{"number":41,"title":"checkout keeps failing","labels":[{"name":"bug"}],"body":"```text\n2026-11-28 04:00:01 [ERROR] 500 820ms - checkout-service upstream timeout\n```"}}'
sig=$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$GITHUB_WEBHOOK_SECRET" | awk '{print "sha256="$2}')
curl -X POST "http://127.0.0.1:8001/api/v1/webhooks/github" \
  -H "content-type: application/json" -H "x-github-event: issues" \
  -H "x-github-delivery: demo-1" -H "x-hub-signature-256: $sig" \
  --data-binary "$body"
```

Linear, in the shape Linear posts, with the digest unprefixed:

```bash
body='{"action":"create","type":"Issue","webhookId":"demo-2","data":{"identifier":"SEA-8","title":"checkout keeps failing","priorityLabel":"High","labels":[{"name":"incident"}],"team":{"key":"SEA","name":"Seatree"},"createdAt":"2026-11-28T04:00:00Z","description":"```text\n2026-11-28 04:00:01 [ERROR] 500 820ms - checkout-service upstream timeout\n```"}}'
sig=$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$LINEAR_WEBHOOK_SECRET" | awk '{print $2}')
curl -X POST "http://127.0.0.1:8001/api/v1/webhooks/linear" \
  -H "content-type: application/json" -H "linear-event: Issue" \
  -H "linear-delivery: demo-2" -H "linear-signature: $sig" \
  --data-binary "$body"
```

</details>

## Testing

```bash
python -m pytest
```

The suite runs offline: mock analysis, no network, in-memory SQLite. CI runs it on
Python 3.11 through 3.14 with `flake8` and `black --check` over `src`, `tests`,
`scripts`, `alembic` and `run_triage.py`. `tests/test_log_parser.py` pins the strict log
format on purpose: a missing `[LEVEL]`, a status that is not exactly three digits, or
`45 ms` with a space must be rejected.

To redraw the screenshot after a release, start a server and run the capture script with
the dev dependencies installed:

```bash
.\.venv\Scripts\python.exe scripts/capture_dashboard.py --base-url http://localhost:8000
```

It names the file after the version the health endpoint reports, so the README cannot
carry a picture of an older release.

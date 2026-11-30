# 🛠️ Incident Triage Engine

> **Status:** Active - In Progress  
> A modular, high-performance SRE incident triage pipeline and dashboard: it parses raw
> log telemetry, retrieves runbook context, and produces schema-validated root-cause
> reports with escalation alerts — from a pasted burst, an API call, or a signed GitHub
> or Linear webhook event — built with **FastAPI**, **HTMX**, **Tailwind CSS**,
> **ChromaDB**, and **Pydantic**.

![CI](https://github.com/davioc/incident-triage-engine/actions/workflows/main.yml/badge.svg)

---

## 📸 System UI

![SRE Triage Dashboard](docs/images/dashboard-ui-ver1.1.0.png)
*Figure 1: Real-time SRE Log Triage Dashboard rendering extracted anomalies, affected services, and recommended actions.*

---

## 🏗️ Architecture & Pipeline Flow

A request body is a JSON payload (`{"raw_logs": "...", "max_context_lines": 50}`). The
HTMX dashboard posts it with the `json-enc` extension, and the same endpoint serves
API clients and webhooks.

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

**Failure policy:** provider/network failures degrade to heuristic analysis and the
report is marked degraded (`requires_escalation = False`, `metadata.degraded` set), so a
fabricated alert never looks like LLM analysis. Output that fails `IncidentReport`
validation is rejected with HTTP 502 rather than silently replaced.

**Webhook ingestion:** GitHub and Linear can post events instead of a pasted burst.
`POST /api/v1/webhooks/github` verifies `x-hub-signature-256` and
`POST /api/v1/webhooks/linear` verifies `linear-signature` — both HMAC-SHA256 over the raw
body — before the payload is parsed, then turn the event into log lines and run the same
pipeline through the same failure policy. `GET /api/v1/webhooks` lists the events each
source accepts and whether a signing secret is configured. See `DESIGN.md` for the
verification order, deduplication, and how an issue without log lines is turned into one.

---

## 🗂️ Repository Structure

```text
src/api/routes.py   # The /api/v1 contract + HTMX HTML fragment rendering
src/api/__init__.py # Standalone API app (mounts that router and the webhook router)
src/api/webhooks.py # Webhook routes: verify the signature, then run the shared pipeline
src/webhooks.py     # GitHub and Linear adapters: payload -> log lines, delivery dedup
src/main.py         # Dashboard app (router + src/web/index.html at /)
src/engine.py       # Parse -> runbook retrieval -> analyze -> alert payload
src/llm_client.py   # mock / ollama / openai modes; json_schema for Ollama, tools for OpenAI
src/log_parser.py   # Log line regex, metrics, synthetic log generator
src/schema.py       # SeverityLevel, LogAnomaly, IncidentReport (Pydantic v2)
src/vector_store.py # ChromaDB runbook index (lazy, created on first use)
src/db/models.py    # triage_reports table (SQLAlchemy 2.0, generic column types)
src/db/session.py   # engine + session scope; DATABASE_URL decides enabled/disabled
src/db/repository.py# save / get / list / delete for stored reports
alembic/            # Schema migrations; the URL comes from DATABASE_URL, like the app
alembic.ini         # Migration settings; deliberately carries no database URL
src/web/index.html  # Dashboard UI (HTMX + Tailwind via CDN)
scripts/incident_cli.py         # CLI: JSON-lines log file -> incident report
scripts/ingest_runbooks.py      # CLI: ingest runbooks and probe similarity queries
docs/runbooks/*.md    # Remediation runbooks indexed for retrieval
docs/adr/             # Architecture decision records (pipeline, database choice)
tests/                # pytest suite (parser, schema, llm client, engine, api, webhooks, cli, db)
Dockerfile            # API + dashboard image (non-root, ONNX model pre-warmed)
docker-compose.yml    # app + Postgres + optional Ollama profile + data volumes
setup.cfg             # flake8 settings aligned with black's 88-char limit
```

---

## 🧰 Tech Stack

- **Backend:** Python 3.11+, FastAPI, Pydantic v2, `python-dotenv`
- **Frontend:** HTMX + Tailwind CSS (CDN), server-rendered HTML fragments
- **Retrieval:** ChromaDB with the default local embedding function (CPU)
- **AI / LLM Integration:** OpenAI API (`gpt-4o`), Ollama (Llama 3.2), heuristic fallback
- **Persistence:** PostgreSQL via SQLAlchemy 2.0 + Alembic; SQLite as the test double

---

## 🧪 Testing & Local Execution

This project can be run locally with Python.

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

Using `python -m pip` ensures that packages are installed into the same Python
environment used to run the application. On Windows, the commands can also be run
without activation:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Coverage tooling lives in `requirements-dev.txt` so the runtime image installs
`requirements.txt` alone:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q --cov=src --cov-report=term-missing
```

### 4. Run the API and dashboard

Start the development server on **8001**. The Compose stack publishes 8000 and Docker relays
loopback requests there, so a dev server that also claims 8000 would answer some of them and
the container others:

```bash
python -m uvicorn src.main:app --reload --port 8001
```

Then open <http://127.0.0.1:8001> in a browser. Its header carries the navigation —
*Dashboard*, *Health* and *Docs* — so moving between the three views needs a click, not an
address typed into the browser. The application provides:

- Dashboard: <http://127.0.0.1:8001>
- Health page: <http://127.0.0.1:8001/health> — the same facts as `/api/v1/health`
  rendered as glass (mode, storage state and reason, server identity, webhook secrets)
- API reference: <http://127.0.0.1:8001/docs> — every documented operation, read from the
  live schema, in the dashboard's glass
- Interactive API console: <http://127.0.0.1:8001/swagger> — Swagger UI, which keeps its own
  page and palette, so the reference page above is the one that links back
- Health check: <http://127.0.0.1:8001/api/v1/health>
- Triage endpoint: `POST /api/v1/triage`
- Analysis backend: `GET /api/v1/mode` (current backend) and `POST /api/v1/mode?mode=...`
  (switch it for this process — see "Switching the backend at runtime")
- Stored reports: `GET /api/v1/reports`, `GET /api/v1/reports/{id}`,
  `DELETE /api/v1/reports/{id}` — see "Store triage reports"
- Sample log burst: `GET /api/v1/sample_logs?size=small|medium|large` — plain text the
  dashboard's size chips load into the input pane, drawn fresh per request, described
  under "The sample burst" in `DESIGN.md`
- Triage metadata: next to the counts, `POST /api/v1/triage` returns
  `metadata.context_lines_sent`, `metadata.error_lines_beyond_context`,
  `metadata.anomaly_source` and `metadata.anomalies_backfilled`, so a report says how much
  of the stream the model read and whether the anomaly rows came from the model or from the
  filtered log lines

`TRIAGE_MODE` defaults to `mock` when unset, so the dashboard analyzes logs offline with
the heuristic analyzer. Note that the committed root `.env` currently sets
`TRIAGE_MODE=openai`, so triage calls out to OpenAI unless you change it.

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

Report storage is opt-in. With `DATABASE_URL` unset the stack behaves exactly as before
and the report endpoints answer **503** with the reason, which is deliberately different
from the **404** an unknown report id gets. Set a URL to enable it:

```powershell
$env:DATABASE_URL = "postgresql+psycopg://triage:triage@localhost:5432/triage"
python -m alembic upgrade head    # the app never migrates itself outside the container
python -m uvicorn src.main:app --port 8001
```

Every triage then writes a row, and the response says whether it landed:
`metadata.storage` is `{"enabled": true, "stored": true, "report_id": "..."}`. A database
that cannot be reached never changes the analysis — the report still comes back and
`metadata.storage.stored` is `false` alongside the error.

- `GET /api/v1/reports?limit=50&severity=HIGH` — newest first, short form
- `GET /api/v1/reports/summary?limit=20` — counts, degraded count and up to `limit` newest
  rows (default 20, 1–20). A dashboard request gets the HTML notice instead of JSON; the
  notice shows about ten rows and scrolls the rest
- `GET /api/v1/reports/{id}` — the validated report plus provenance (mode, model,
  degraded reason, raw log, unparseable line count)
- `DELETE /api/v1/reports/{id}` — drop one report

For a quick local look without Postgres, point it at a file:
`$env:DATABASE_URL = "sqlite:///./reports.db"`. The test suite uses in-memory SQLite so it
needs no database service — see `docs/adr/0002-database-selection.md`.

### 7. Run the command-line demo

In a second terminal, activate the same virtual environment and run:

```bash
python run_triage.py            # synthetic logs through a mocked analyzer
python scripts/incident_cli.py path/to/logs.jsonl   # one JSON object per line
```

The CLI runs the same pipeline as the API and prints the report, then the metadata:

```bash
python scripts/incident_cli.py logs.jsonl --mode ollama --model llama3.2 --runbooks
```

Exit codes: `0` success, `1` unreadable or empty log file or an unusable backend,
`2` analyzer output that failed schema validation (the API answers 502 for the same case).
Storage is the API's job, so the CLI never writes to the database.

### 8. Run the tests

```bash
python -m pytest
```

`tests/test_log_parser.py` pins the strict log format on purpose: a missing `[LEVEL]`, a
status that is not exactly three digits, or `45 ms` with a space must be rejected.

### Optional: configure an LLM provider

Edit the root `.env` file and set one of the supported modes:

```dotenv
TRIAGE_MODE=mock
```

For OpenAI, set `TRIAGE_MODE=openai` and provide `OPENAI_API_KEY`. For Ollama, set
`TRIAGE_MODE=ollama`, start Ollama locally, and optionally set `OLLAMA_MODEL` and
`OLLAMA_BASE_URL`. An unknown `TRIAGE_MODE` is a startup error, not a silent fallback.

If a provider call fails at runtime, the engine degrades to heuristic analysis: the
report is labeled `[DEGRADED]`, `metadata.degraded` carries the reason, and escalation
is suppressed. The dashboard shows that reason above the report, plus a line naming the
backend that answered (e.g. `Analysis: ollama · llama3.2`). Keep `.env` (and any real
key) out of version control.

### Switching the backend at runtime

The dashboard's **Serving** button (left of *Analyze & Triage Payload*) toggles between
`llama 3.2`, `Other OpenAI` and `Mock mode (default)` without editing `.env` or restarting
the server. The same control is an ordinary API endpoint:

```bash
curl "http://127.0.0.1:8001/api/v1/mode"                      # what is active now
curl -X POST "http://127.0.0.1:8001/api/v1/mode?mode=ollama&model=llama3.2"
curl -X POST "http://127.0.0.1:8001/api/v1/mode?mode=mock"
```

Against the Compose stack the same endpoints are on `http://localhost:8000`, and a switch
there changes the container's process, not your dev server's.

The switch rebuilds the analyzer inside the running process only; `.env` stays the
default, and `OLLAMA_MODEL` / `OPENAI_MODEL` still supply the model when you omit
`model=`. Switching to `openai` without `OPENAI_API_KEY` is a `400` that leaves the
previous backend in place rather than a silent fallback.

### Optional: accept webhook events

Set a signing secret per source. A source with no secret answers `503` rather than
accepting unsigned events, so the endpoint is never a public triage form:

```dotenv
GITHUB_WEBHOOK_SECRET=<the secret you typed into the GitHub webhook>
LINEAR_WEBHOOK_SECRET=<the signing secret Linear shows for the webhook>
```

An environment variable of the same name wins over `.env`, so a container can add a secret
without a rebuild. Two limits are configurable: `WEBHOOK_MAX_BODY_BYTES` (bodies above it
are refused with `413` before parsing) and `WEBHOOK_DELIVERY_MEMORY` (how many delivery ids
are remembered for redelivered events).

Point a GitHub webhook at `POST /api/v1/webhooks/github` with the *issues* and *issue
comment* events. Point a Linear webhook at `POST /api/v1/webhooks/linear` with the
*Issues* and *Comments* resources ticked: Linear subscribes by resource, so ticking
*Issues* delivers every action on it and the action is what decides what this service
does. Signing is HMAC-SHA256 over the raw body: GitHub sends it in `x-hub-signature-256`
prefixed with `sha256=`, Linear sends the bare hex digest in `linear-signature`. Linear
names the resource in `Linear-Event` and the delivery id in `Linear-Delivery`, and posts
a flat object where `type` is the resource, `action` is what happened and `data` is the
entity. A new issue and a new comment are triaged; an issue update is triaged only when
the priority, state, label or description changed, so correcting a title does not produce
another report for the same issue. A signed event that is not worth triaging — a GitHub
`ping`, an `issues` `closed` action, a Linear `IssueLabel` delivery, a deleted issue —
answers `200` with a reason, because a sender retries a `4xx` and one ping would become a
dozen requests. A delivery id already handled answers `200` with `duplicate: true` and no
analyzer call.

The contract itself is readable without a secret:

```bash
curl "http://127.0.0.1:8001/api/v1/webhooks"   # accepted events, headers, secret presence
```

To try one locally without a sender, sign the bytes yourself:

```bash
body='{"action":"opened","repository":{"full_name":"davioc/incident-triage-engine"},"issue":{"number":41,"title":"checkout keeps failing","labels":[{"name":"bug"}],"body":"```text\n2026-11-28 04:00:01 [ERROR] 500 820ms - checkout-service upstream timeout\n```"}}'
sig=$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$GITHUB_WEBHOOK_SECRET" | awk '{print "sha256="$2}')
curl -X POST "http://127.0.0.1:8001/api/v1/webhooks/github" \
  -H "content-type: application/json" -H "x-github-event: issues" \
  -H "x-github-delivery: demo-1" -H "x-hub-signature-256: $sig" \
  --data-binary "$body"
```

The Linear endpoint in the shape Linear posts, with the digest unprefixed:

```bash
body='{"action":"create","type":"Issue","webhookId":"demo-2","data":{"identifier":"SEA-8","title":"checkout keeps failing","priorityLabel":"High","labels":[{"name":"incident"}],"team":{"key":"SEA","name":"Seatree"},"createdAt":"2026-11-28T04:00:00Z","description":"```text\n2026-11-28 04:00:01 [ERROR] 500 820ms - checkout-service upstream timeout\n```"}}'
sig=$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$LINEAR_WEBHOOK_SECRET" | awk '{print $2}')
curl -X POST "http://127.0.0.1:8001/api/v1/webhooks/linear" \
  -H "content-type: application/json" -H "linear-event: Issue" \
  -H "linear-delivery: demo-2" -H "linear-signature: $sig" \
  --data-binary "$body"
```

The response carries the incident report plus `normalized_logs`, the lines the event was
turned into, and `synthesized`, which says whether the event had no lines of its own and
one was guessed from its labels.

---

## 🐳 Docker

One command runs the whole stack:

```bash
docker compose up
```

Then open <http://localhost:8000>. The image is built from `Dockerfile` and:

- installs the pinned dependencies, then copies only `src/`, `scripts/` and
  `docs/runbooks/` — `.env` is excluded by `.dockerignore`, so no key is baked into a layer;
- pre-warms ChromaDB's ONNX embedding model during the build, so container start does
  not download ~80 MB;
- ingests the runbooks before serving, because the served app turns retrieval on and an
  empty index would return zero matches (upsert is idempotent, so restarting re-ingests);
- persists the index in a named volume (`CHROMA_DB_DIR=/app/.chroma_db`) rather than
  inside the image;
- applies Alembic migrations before serving when `DATABASE_URL` is set, and stops the
  container if a migration fails rather than storing reports in a mismatched schema;
- runs as a non-root user and reports readiness through `/api/v1/health`, whose `server`
  block names the answering process (hostname `incident-triage-engine-app`, pid, address);
- accepts signed GitHub and Linear events when `GITHUB_WEBHOOK_SECRET` or
  `LINEAR_WEBHOOK_SECRET` is set in the environment; with no secret those endpoints answer
  `503`, so the container never accepts an event it cannot verify.

The stack also starts `postgres:16-alpine`, and the app points at it by default with
`DATABASE_URL=postgresql+psycopg://triage:triage@postgres:5432/triage`, so report storage
is on in the container and off when you run locally without a database. Those credentials
are development defaults; override `POSTGRES_PASSWORD` for anything real, and set
`DATABASE_URL=` (empty) to run the container with storage disabled.

`TRIAGE_MODE` defaults to `mock`, so the stack needs no API key. To use OpenAI, pass the
key through the environment instead of editing the image:

```bash
docker compose up --build -d
# or with a key resolved from your shell / .env
$env:TRIAGE_MODE="openai"; $env:OPENAI_API_KEY="sk-..."; docker compose up --build -d
```

Note that Compose resolves `${...}` from your shell **and** the project `.env`, so values
there reach the container even though `.env` is never copied into the image. A leftover
`TRIAGE_MODE=openai` with an old key makes the stack run OpenAI and return `[DEGRADED]`
reports; start with `$env:TRIAGE_MODE="mock"` to get offline heuristic analysis.

To use an Ollama running on your host (Llama 3.2, no external API), start Ollama and switch the
mode — the container already targets the host at `host.docker.internal`:

```bash
$env:TRIAGE_MODE="ollama"; docker compose up -d --force-recreate app
```

Changing an environment variable only takes effect when the container is recreated, so
`--force-recreate app` is part of the command. `host.docker.internal` resolves to the host from
inside the container network (declared as `host-gateway`, which also works on plain Docker Engine
on Linux), so your pulled models are visible without publishing a port.

Port 8000 belongs to the published stack. Docker relays loopback requests to the container, so
`http://localhost:8000` reaches it even while something else is running on the host, and the
container carries its own environment (Postgres from the stack, no Ollama unless the profile is
started). The development server therefore listens on 8001: `src/main.py` uses
`Settings.TRIAGE_PORT` as its default and every command above passes `--port 8001` explicitly.

If two servers are running and you are not sure which one answered a request, ask it:

```bash
curl "http://localhost:8000/api/v1/health"   # server.hostname is the container name
curl "http://127.0.0.1:8001/api/v1/health"   # server.hostname is your machine, plus its pid
```

The `ollama` service is defined behind a `llm` profile so the default stack stays small. Its
model volume starts empty, so a model has to be pulled into that container before it can answer:

```bash
docker compose --profile llm up -d
docker exec incident-triage-engine-ollama-1 ollama pull llama3.2
$env:TRIAGE_MODE="ollama"; $env:OLLAMA_BASE_URL="http://ollama:11434/v1"; docker compose up -d --force-recreate app
```

If Ollama is not answering, triage degrades to heuristics rather than failing, and a missing
model says so in the degraded report with the endpoint it looked at.

Useful commands:

```bash
docker compose ps        # status and health
docker compose logs app  # ingest output + uvicorn logs
docker compose down      # stop; the volumes keep the index and stored reports
docker compose down -v   # stop and delete the index and the database
```


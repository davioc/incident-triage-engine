# Deploying the public demo instance

This document is the deploy story for the free-tier public instance: what it runs,
what it refuses to do, and the steps to put it on the internet. It pairs with
`render.yaml` at the repository root, which Render reads as a blueprint.

## What the public instance is

- The same container as local and Compose: one image, one uvicorn process.
- `TRIAGE_MODE=mock`, so a public visitor costs nothing and never burns a provider
  key. Real-model analysis stays a local or Ollama story (see "Bringing a real model
  back" below).
- Open by design: the dashboard and the triage API accept anonymous callers. The
  guard is `src/rate_limit.py`, a per-IP sliding window on both ingest endpoints
  (`POST /api/v1/triage` and `POST /api/v1/triage/jobs`) that answers 429 once
  `TRIAGE_RATE_LIMIT_PER_WINDOW` requests exceed `TRIAGE_RATE_LIMIT_WINDOW_SECONDS`.
- Webhook sources stay unconfigured: with no signing secret an endpoint answers 503
  rather than accepting unsigned events, so a public URL is never a public triage
  form for GitHub or Linear.
- Storage is disabled by default (`DATABASE_URL` empty), so the free instance needs
  no database and restarts lose nothing they promised to keep.

## Steps (Render)

1. Have the repository on GitHub: fork it, or push your own copy. The portfolio
   copy already lives at `davioc/incident-triage-engine`; every step below works
   identically for a fresh fork.
2. Install the Render GitHub app on your account (choose **Only select
   repositories** and pick this one, so the app never sees your other projects),
   then connect the repository from the dashboard. Render reads `render.yaml`,
   asks for a blueprint name, and offers exactly one web service; accept it.
3. Confirm the environment: `TRIAGE_MODE=mock`, the two rate-limit variables, and
   `LOG_FORMAT=json`. Leave `DATABASE_URL` unset.
4. Deploy. The health check path is `/api/v1/health`, so Render only routes traffic
   once the app answers.
5. Verify from outside: `GET /api/v1/health` returns the version, and one triage job
   through the dashboard or `curl` returns a mock report.
6. Optional: attach a custom domain in the service settings; the free plan serves a
   `onrender.com` URL until then.

## Verifying the rate limit in production

```bash
# 31 quick jobs from one address: the last should be a 429.
for i in $(seq 1 31); do
  curl -s -o /dev/null -w "%{http_code} " \
    -X POST "$URL/api/v1/triage/jobs" \
    -H "Content-Type: application/json" \
    -d '{"raw_logs": "[ERROR] service=probe"}'
done
```

The same check from PowerShell, for readers without a bash shell:

```powershell
# 31 quick jobs from one address: the last should be a 429.
$Url = "https://your-service.onrender.com"
1..31 | ForEach-Object {
    try {
        Invoke-RestMethod -Uri "$Url/api/v1/triage/jobs" -Method Post `
            -ContentType "application/json" `
            -Body '{"raw_logs": "[ERROR] service=probe"}' | Out-Null
        "$_ => 202"
    } catch {
        "$_ => $($_.Exception.Response.StatusCode.value__)"
    }
}
```

Expect thirty `202`s and then `429`s until the window slides. The cap is per process;
a plan upgrade to multiple replicas would move the window to a shared store first
(the module docstring in `src/rate_limit.py` names the trade).

## Bringing a real model back

For a private or paid instance with real analysis:

1. Set `TRIAGE_MODE=openai` and provide `OPENAI_API_KEY` as a secret environment
   variable - add `OPENAI_BASE_URL` to reach any OpenAI-compatible endpoint instead of
   OpenAI itself - or point `OLLAMA_BASE_URL` and `OLLAMA_MODEL` at a reachable Ollama
   host with `TRIAGE_MODE=ollama`.
2. Re-run the rate-limit verification: real model calls cost money per request, so
   consider dropping `TRIAGE_RATE_LIMIT_PER_WINDOW` to single digits.
3. Remember the container image carries no key; secrets live in the host's
   environment, never in the repository.

## Persistence, if wanted

Point `DATABASE_URL` at a managed Postgres (Neon, Supabase, or Azure Database for
PostgreSQL) as a secret environment variable and run migrations on boot or in a
release step (`alembic upgrade head`). Stored reports then survive restarts and the
dashboard's stored-reports list lights up. Without it, the instance stays stateless,
which the free tier prefers.

## What this document is not

Not a production runbook. The free instance is a portfolio artifact: mock mode, an
open API behind a rate limit, and no SLA. The production-shaped pieces (migrations,
secrets management, replicas) are named above so the upgrade path is written down
before it is needed.
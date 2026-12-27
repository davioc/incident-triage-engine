# Release checklist

Process note for every release ceremony. A release here is a version bump plus a
user-facing section in `docs/release-notes.md`; the checklist keeps the docs honest
about the shipped state, so nothing stale survives a bump. Adapted from the
after-action-rca release checklist; that repo's roadmap-phase steps do not apply.

## Ceremony steps

- Bump `Settings.VERSION` in `src/config.py`, the single source of truth.
- Write the release section in `docs/release-notes.md` in user terms, grouped as
  Feature, Fix and Breaking change. Anything with no user-visible effect is left
  out rather than padded.
- If the window changes the dashboard surface, re-capture the hero screenshot and
  demo loop in the same PR (`scripts/capture_dashboard.py`,
  `scripts/capture_demo_gif.py`) and repoint the README links.
- Tag the release commit `vX.Y.Z`, push the tag, and publish a GitHub Release whose
  body is the release-notes section.
- Hand follow-ups the automation cannot do: `docker compose build app` then
  `up -d app` for the local container, and a Render redeploy for the public demo.
  `Settings.VERSION` is read at process start, so badges and health pages only
  show the new version after a restart.

## Staleness pass (five items, reviewed in the same ceremony)

- **Quoted numbers.** README test counts and coverage percentages match reality at
  release time. A number that changes updates the doc that quotes it in the same
  breath, never later.
- **Layout and links.** The repository layout block lists every top-level directory
  that exists, and every link in the docs resolves.
- **Runbook truth.** `docs/deploy.md` and `render.yaml` match the live Render
  instance and the current code: resource names, commands, env names, and behavior
  claims such as the rate limiter's keying.
- **Couplings.** `evals/run_evals.py` expectations still match the corpus, the
  sample-log parse assertions and provider shape samples still match `LOG_PATTERN`,
  and CI steps still match the tools they invoke.
- **Orphans.** Anything in `scripts/`, `docs/` or `.github/` that the README, CI or
  the runbook no longer references gets re-referenced or removed.

## Backstop sweep

A full tree walk with fresh eyes: workflows, scripts, docs, the eval harness, and
anything orphaned. Run it quarterly; with the 90-day plan complete there is no
phase-count trigger, so time is the cadence. Record the chosen cadence in
`notes/scoreboard.md` and revisit it whenever scope changes.

## Event-driven reviews

These happen immediately, outside any cadence: model or provider deprecations,
dependency major bumps, Render platform changes, and sample-log parser or shape
changes that widen `LOG_PATTERN`.

## Cross-repo note

ticket-triage-agent is self-contained by design (copied, not shared) and does not
inherit this checklist automatically. If it ever moves to its own workspace, the
checklist applies per repo, and each repo keeps its own version source and notes.
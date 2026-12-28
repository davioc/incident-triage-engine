# Design contract

This file describes the surface the repository actually exposes: the dashboard page, the
API routes, how failures are reported, and what gets stored. It lives at the repository
root rather than in `docs/runbooks/`, because `docs/runbooks/` is the corpus that gets
embedded and retrieved by the analysis stage.

A pull request that changes the dashboard markup, the failure policy, or the storage
behavior updates this file in the same commit. That rule exists so the contract never
drifts from the code it describes.

## One router, two applications

`src/api/routes.py` holds every route. `src/main.py` mounts it and also serves
`src/web/index.html` at `/`; `src/api/__init__.py` mounts the same router without the
page. A route added once is reachable from both applications, so there is no second copy
of a handler to keep in sync.

Each route that the dashboard calls checks the `HX-Request` header. When it is `"true"`
the handler returns an HTML fragment; otherwise it returns JSON. Keeping both shapes in
one handler is what makes the dashboard and the API agree: a fragment and a JSON body
cannot disagree about what happened, because they come from the same branch logic.

## Failure policy

A transport or provider problem during analysis is not a failure of the request. The
engine falls back to heuristics, records the raw reason in `metadata.degraded` beside a
cause code and a one-line message (`degraded_cause`, `degraded_message`), and the
dashboard names it in amber, leading with the message and hiding the raw error in a
details block. `requires_escalation` is suppressed on a degraded report:
a triage that did not reach a model is not evidence that a human should be paged.

A response that does not match the report schema is a failure. Those requests return 502
and nothing is substituted. The rule is that a report is never invented: whatever appears
on screen either came from the model or is labeled as a heuristic.

A model can answer with the severity, summary and service list filled and the anomaly
array empty. That validates, and a stream full of failing lines reads as a clean incident.
When stage 1 filtered error lines and the model returned none, the engine writes the rows
from those lines and records it in `metadata.anomaly_source` and
`metadata.anomalies_backfilled`, and the report card says in amber that those rows came
from the log lines rather than from the model. Attribution reads only the keys that name a
component (`host`, `container`, `pod`, `service`); a line that names none carries
`unattributed` instead of an invented service, which is why parameter tokens such as
`attempt` and `path` never appear where a service name belongs.

## Grounding in the knowledge base

When the bridge is enabled, triage also reads. After runbook retrieval the engine asks the
AfterAction corpus the same question, `POST /api/v1/ask`, and the answer travels into the
prompt as prior-postmortem context, so a report can weave in a root cause and a fix the
team already learned instead of rediscovering them. The read side is gated on the same
operator intent as the push (`AFTERACTION_ENABLED` with a URL) and degrades the same way:
off, unreachable, refused or empty means the analysis proceeds unchanged, with
`metadata.postmortems_used` and `metadata.postmortem_warning` recording what happened.
Grounding enriches context; it never weakens the triage. ADR 0003 records the decision.

## Storage semantics

Report storage is opt-in. `DATABASE_URL` unset means disabled, and the API says so in
plain words rather than pretending there is an empty database.

- `POST /api/v1/triage` always returns the analysis. When storage is disabled, or when a
  configured database cannot be reached, the response carries a `metadata.storage` block
  with `stored: false` and the reason or error. The analysis is not lost because storage
  failed.
- `GET /api/v1/reports` returns 503 when storage is disabled and 200 with an empty list
  when it is enabled and holds nothing. Those two states are different facts, and a
  caller should be able to tell them apart.
- `GET /api/v1/reports/{id}` returns 404 for an unknown id and 503 when storage is
  disabled. `DELETE` behaves the same way.
- `GET /api/v1/reports/summary` answers 200 in both states. Its job is to report a state,
  so it names the reason when nothing is being kept. It returns 503 only when storage is
  configured and unreachable, which is a real failure.

Storage URLs in responses have the password removed. The health endpoint reports the
backend, the masked URL, and the table name; it never echoes credentials.

The same endpoint names the process that answered: `server.hostname`, `server.pid`, and
the address the request was addressed to. Two servers can run from this repository at once
— the Compose container and a host dev server — and they read different configuration, so
a response that looks wrong may simply have come from the other one. The published stack
keeps port 8000; the dev server listens on 8001 (`Settings.TRIAGE_PORT`) so they never
compete for the same address.

## Backend switching

`GET /api/v1/mode` reports the backend this process is using. `POST /api/v1/mode`
rebuilds the analyzer for `mock`, `ollama` or `openai` and keeps the change for the
lifetime of the process. Nothing is written to `.env`, so two servers started from the
same file can serve different backends.

Switching to `ollama` probes the endpoint's model list. A missing model is a warning
shown in the Serving menu, not a rejected switch: the request may still succeed, and the
operator sees which models the endpoint actually offered. Switching to `openai` without
an API key is rejected and the previous backend keeps serving.

The size of a request follows the same rule as its readiness: only what the process can
verify. `src/context_budget.py` sizes the prompt against the context the answering endpoint
holds, never against the window a model card advertises. An override in
`TRIAGE_MODEL_CONTEXT_TOKENS` wins; Ollama mode reads the allocation the host reports for
the loaded model; anything that did not answer - a model not loaded yet, a host that was
not reachable - is sized against `TRIAGE_ASSUMED_CONTEXT_TOKENS` and reported as the
assumption it is. Mock mode has no window at all and says so rather than inventing one.
What the log lines may use is the room left after the instructions, the response schema and
the retrieved runbooks, less `TRIAGE_REPLY_TOKEN_RESERVE`, and `TRIAGE_MAX_CONTEXT_LINES`
ceilings the line count: a ceiling is never raised to fit a larger allocation, lines past it
are counted as lines that were not sent, and a stream over `TRIAGE_MAX_LOG_BYTES` is refused
before any analysis rather than read clipped.

## Webhook ingestion

Two sources can post events to this service: GitHub (`POST /api/v1/webhooks/github`) and
Linear (`POST /api/v1/webhooks/linear`). Both are mounted on the shared router, so the
dashboard app and the API app expose the same paths. An adapter in `src/webhooks.py` owns
one source — its signature header, the events worth triaging, and how a payload becomes log
lines — and ends as text that `parse_log_line` accepts. Nothing in an adapter calls the
analyzer: the route hands the normalized text to `engine.process_raw_logs` through the same
`run_pipeline` helper the dashboard and `POST /api/v1/triage` use, so a webhook event and a
pasted burst fail in exactly the same way.

The order these endpoints answer in is the contract:

1. **Configured.** With no secret set for that source the answer is 503 naming
   `<SOURCE>_WEBHOOK_SECRET`. Accepting an event nobody can verify would make the endpoint a
   public triage form.
2. **Size.** Above `WEBHOOK_MAX_BODY_BYTES` (32 KB by default) the answer is 413, before
   any parsing.
3. **Signature.** HMAC-SHA256 over the *raw* bytes, compared against the source's header —
   `x-hub-signature-256` prefixed with `sha256=` for GitHub, `linear-signature` as a bare
   hex digest for Linear — and 403 before parsing. Verifying first is what keeps a tampered
   body from ever reaching an analyzer.
4. **Readable.** Signed but not readable JSON answers 400 naming what was unreadable.
5. **Actionable.** A signed event that carries nothing to analyze answers 200 with a
   reason: GitHub `ping`, `issues` actions other than `opened` and `reopened`, Linear
   resources other than `Issues` and `Comments`, `create` actions on those resources
   aside, and an `Issues` update whose `updatedFrom` touched nothing this triage reads —
   priority, state, label or description. A sender treats a 4xx as a failed delivery and
   retries it, so refusing a ping would turn one ping into a dozen requests.
6. **Already handled.** A delivery id seen before answers 200 with `duplicate: true` and no
   analyzer call. GitHub's `x-github-delivery` header is the key and Linear's
   `Linear-Delivery` header theirs; each falls back to the id in the payload and then to the
   digest of the body. Ids are kept in a bounded ledger (`WEBHOOK_DELIVERY_MEMORY`, 200 by
   default) so a long-lived server does not grow without limit.

A tracker event is not a log line. When a payload carries no lines the parser already
accepts, the adapter synthesizes one: the level and status come from the issue's labels
(`critical`, `sev-1`, `p0` and `urgent` read as `ERROR 500`; `bug`, `incident`, `sev-2`, `p1`
and `high` as `ERROR 502`; `medium` and `normal` as `WARN 500`; anything else as `INFO 200`),
and an unlabeled issue falls back to `WARN 500`. Lines inside a code fence are preferred
over prose, and duplicates are dropped so one anomaly is not counted twice. The latency on a
synthesized line is `0ms` because a tracker sends no timing data; inventing a latency is
exactly the invented detail this contract forbids. The response carries `synthesized: true`,
so a report built from a guess is never mistaken for a burst.

`GET /api/v1/webhooks` lists what each source accepts, its signature header, and whether a
secret is set — never the secret itself. Secrets are read per request, so a container can
add one without a rebuild.

## The stored-report notice

The dashboard's right column carries one element with `id="storage-status"` that is
rendered by `/api/v1/reports/summary`. It shows how many reports are stored, how many of
them came out of a degraded analysis, and the newest few with their severity, the backend
and model that produced them, and their timestamp. When storage is disabled the same
element says so and names the reason, so the absence is explained instead of looking like
an empty panel.

It is an inset block (`GLASS_INSET_CLASSES`), not a glass panel. It stands inside the glass
output column, and repeating that column's fill stacks two `bg-white/10` layers into a box
lighter than anything around it — which is what made the small mono lines on its rows
unreadable in dark mode. It carries the slate hairline border instead of the bright panel
edge, so it reads as recessed rather than raised, and the amber disabled state drops to
`dark:bg-amber-500/10` for the same reason. Measured in a browser, the inset sits at
`rgb(12,17,33)` against the column's `rgb(28,31,48)` in dark mode, and its mono line reads
at 7.15:1 where the stacked fill gave 4.82:1.

Its meta lines take `INSET_META_CLASSES` rather than `TEXT_META_CLASSES`. An inset is the
*deeper* surface in light mode, so the page's meta voice drops to 4.16:1 against it — below
the floor for a 10px line — and `text-slate-600` restores it to 6.58:1. Dark mode keeps
`slate-400`, where the inset is deep enough to hold 7.15:1 on its own.

It is filled on page load and refreshed after each analysis. There is no polling: when
the triage request completes the page asks htmx for the notice again with `htmx.ajax`,
which swaps in the fragment carrying the new row. A custom event on the notice is not
the mechanism — the notice swaps itself with `outerHTML`, and htmx leaves its triggers
on the element it replaced rather than installing them on the one that came back, so an
event fired there after a swap reaches nothing and the count keeps whatever the page load
showed. A notice that refreshed on a timer would show a number changing for no reason.

The counts come from `report_counts()` in the repository, which reads two counts instead
of pulling every stored payload. The recent rows come from `list_reports()`, newest first,
with a default limit of 20, so the notice is a preview and not a summary of the whole
table. About ten rows show at the notice's own row height and the rest arrives by
scrolling in `.glass-scroll`; a list that grew without a cap pushed the report area down
the page as the database filled up.

## The visual baseline

These are the classes the page had before the glass treatment, written down so the revert
is a list to restore rather than a hunt through old commits. They describe the dark theme;
the light theme mirrors them, and the pair below is what the page ships now.

- Page: `bg-slate-950` on the `html` element with `text-slate-100`; header
  `bg-slate-900/80` above a `border-slate-800` rule.
- Both columns: `bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-2xl`.
- Input pane: textarea `bg-slate-950 border border-slate-800 rounded-lg` with mono
  `text-slate-200` and `focus:ring-2 focus:ring-sky-500`; the primary action is
  `bg-sky-600 hover:bg-sky-500 text-white`, secondary actions and Serving menu rows are
  `bg-slate-800 hover:bg-slate-700 text-slate-300`.
- Report card: `p-6 bg-slate-800 rounded-xl border border-slate-700`, inner rules
  `border-slate-700` and `border-slate-700/50`, anomaly rows
  `bg-slate-900/60 border border-slate-700/50`.
- Severity chips: `SEVERITY_CHIP_CLASSES` in `src/api/routes.py`, rose, amber, yellow and
  emerald text over a tinted fill with a matching border. They are the only colored
  labels, and they stay as written under any surface treatment.
- Notices: disabled storage is `bg-amber-900/20 border border-amber-700/40` with
  `text-amber-200` and `text-amber-300`; a degraded analysis note is `text-amber-400`.
- Empty results panel: `border-2 border-dashed border-slate-800 rounded-lg` over
  `bg-slate-950/50`, with `text-slate-400` and `text-slate-600` text.
- Type: sub-headings are `text-xs font-semibold text-slate-300 uppercase tracking-wider`;
  timestamps and log lines are mono, `text-slate-400` or `text-slate-500` at
  `text-[10px]`. The scale below replaces this, including the three loaded faces, so
  restoring the baseline means dropping the font links and the `@theme` block with it.
- Layout: twelve columns, five for input and seven for output, collapsing to one column
  below the `lg` breakpoint.

## Glass is one material

Glass is not only on the output surfaces: the header, the input column, the output column,
the report card and the stored-report notice all carry the same treatment, so the page is
one material in light and in dark rather than three fills that disagree. Five tokens carry
it, spelled the same in `GLASS_PANEL_CLASSES` (`src/api/routes.py`) and on the surfaces in
`src/web/index.html`:

- Fill: `bg-white/25` in light, `dark:bg-white/10` in dark. A heavier light fill reads as
  a card sitting on the page rather than as the page's own surface.
- Backdrop: `backdrop-saturate-150`, so the blur behind a light panel picks up color
  instead of grey.
- Sheen: `bg-linear-to-br from-white/50 to-transparent`, a diagonal light from the top
  corner; `dark:from-white/10` keeps it quiet in dark.
- Edge: `border-white/80` in light, `dark:border-white/15` in dark. The edge of a panel is
  bright in light because a slate hairline on a near-white fill reads as a flat outline.
- Shadow: `inset-shadow-sm inset-shadow-white/90` for the inner light, and
  `shadow-[0_8px_32px_0_rgba(31,38,135,0.12)]` in light — a drop tinted with the accent
  rather than a grey smudge — with the deeper dark shadow kept.

A separator *inside* a panel is still `GLASS_RULE_CLASSES`
(`border-slate-900/10 dark:border-white/15`) without a border width, and a row inside a
panel is `GLASS_ROW_CLASSES`. A bright edge and a quiet separator are different jobs: a
white hairline inside a near-white fill separates nothing.

A block that stands *on* a glass panel gets the inset fill instead of the glass fill
again. `GLASS_INSET_CLASSES` is `bg-slate-900/5` in light and `dark:bg-slate-950/60` in
dark with a slate hairline border — the same sinking an input uses — and no sheen, no
saturate and no drop shadow. Two glass fills stack, so a notice written with
`GLASS_PANEL_CLASSES` inside a glass column reads lighter than the column it is in, and
`TEXT_META_CLASSES` text on that stack is the copy that goes unread.

Controls sit on the glass rather than beside it, spelled as tokens in
`src/api/routes.py` and identically in `src/web/index.html`:

- Primary action: `CTA_CLASSES` — `bg-indigo-600` with `hover:bg-indigo-500`, white text,
  `shadow-lg shadow-indigo-500/25` and an inset top highlight. A saturated fill is what
  leaves a focal point on translucent surfaces; a translucent button beside them would
  give nothing to press.
- Control height: `CONTROL_SIZE_CLASSES` — `h-11 px-4 py-2.5 text-sm rounded-lg` with the
  button centered inside it. *Serving*, *Analyze Payload* and *Clear* share one
  box; padding alone let a wrapped backend label stretch the menu button past its
  neighbours, which is the drift a reader sees as sloppiness rather than as wrapping.
- Ghost: `GHOST_CLASSES` — `bg-slate-900/5` and `dark:bg-white/10` with the hairline
  border and a hover shift, for *Clear*, the Serving control and the theme control. A
  control keeps the slate hairline while a card gets the bright edge: a ghost with a
  white border on a light glass panel has no visible extent at all.
- Input: `INPUT_CLASSES` — `bg-white/80` and `dark:bg-slate-950/60` with a hairline
  border, then `focus:border-indigo-500` and `focus:ring-2 focus:ring-indigo-500/20`.
  Sinking the field darker in dark mode reads as recessed depth, so it looks like
  something to type into rather than a panel to read. The left column is now glass, so
  this opaque fill is what keeps the textarea legible over whatever sits behind it.
- Badge or pill: `BADGE_CLASSES` — a translucent indigo tint (`bg-indigo-500/15`,
  `border-indigo-500/25`) instead of an opaque sticker, so it ties to the background orb
  without covering the panel behind it. `NEUTRAL_PILL_CLASSES` and `ESCALATION_CLASSES`
  follow the same shape in slate and rose.

Indigo replaced sky as the accent — links (`LINK_CLASSES`), the loading spinner, the
Serving label and the target code in the header — so controls, links and the orb are one
hue rather than two competing ones.

Severity chips keep their classes untouched under any surface treatment, so a label's
meaning does not change with the surface it sits on; the amber notice keeps its own
translucent tint (`AMBER_NOTE_CLASSES`) rather than inheriting the neutral glass ones, and
gives up the material's sheen, saturate and drop shadow — a tinted notice is meant to sit
into the surface, and a shadow lifts it out of it. Text on a glass fill is themed
(`TEXT_TITLE_CLASSES`, `TEXT_BODY_CLASSES`, `TEXT_LABEL_CLASSES`, `TEXT_META_CLASSES`)
because the light fill is near-white and the dark theme's body text would not read on it.

The faint radial wash that used to sit behind the grid is gone: it existed to give the
blur something to work on, and with it the page looked tinted rather than glass. The
background is the plain canvas from the baseline.

## Navigation and the status dot

The header carries the navigation itself. The eye lands on the title first, so the three
pills sit immediately right of it rather than in the far-right corner, where the version
badge and the theme control already live; a cluster in that corner reads as two more small
chips next to them and crowds the row as the viewport narrows. The grid scrolls internally
(`#dashboard-grid` is `overflow-y-auto`), so the header never scrolls away and a sticky band
or a floating pill would add nothing a reader can see — it would only stack a second
translucent surface on the first. The cluster lives inside `#header-nav`, and `/`, `/health`
and `/docs` are the three views it reaches.

- Navigation is the louder thing in the header. The pills take the control size
  (`text-sm font-medium`, `px-3 py-1.5 rounded-lg`); the version badge and the theme
  control stay in the `text-xs` secondary group, because a version number and a theme
  preference are not where a reader wants to go.
- Nothing is hidden below a breakpoint. The endpoint line (`Target:` on the dashboard,
  `Source:` on the health page, `Schema:` on the reference page) is copy about the product,
  so it sits under the title in the same voice as the burst picker's info line
  (`text-[10px] … font-mono`) instead of being dropped on a narrow viewport, and the
  hairlines that used to separate the right-hand items are gone: the groups now separate
  themselves.

- Pills are controls: `NAV_PILL_CLASSES` is `NEUTRAL_PILL_CLASSES`' fill and edge
  (`bg-slate-900/5`, `dark:bg-white/10`, `border border-slate-900/10`,
  `dark:border-white/15`) plus the theme control's hover pair (`hover:bg-slate-900/10`,
  `dark:hover:bg-white/15`) and `transition-colors`. A pill never invents a new glass
  surface, and it never takes the saturated CTA fill: navigation is not the primary
  action of the page.
- The current view is stated by `aria-current="page"`, which the server sets from the
  route it served. One rule keyed on that attribute states the active state — the frosted
  fill plus the pressed chip's indigo edge, without becoming a button — and all three
  templates receive it from `NAV_ACTIVE_CSS`, so the dashboard, `/health` and `/docs`
  cannot drift apart. The markup holds one pill definition rather than a swapped class
  set, and the only thing that changes between visits is color: no motion library, no
  sliding indicator.
- One dot, on the *Health* pill, because that is where a reader looks for status. It is
  substituted from `{{STATUS_DOT_CLASS}}`, which `status_dot_class` derives from the health
  payload; the template carries no color of its own. The pulsing dot that used to sit
  beside the title reported nothing — it pulsed whether anything was wrong or not.
- Three colors, one meaning each: emerald (`bg-emerald-500`) when the process answers
  *and* stores its reports, amber (`bg-amber-500`) when something is off, slate
  (`bg-slate-400 dark:bg-slate-500`) when the facts could not be read at all. Disabled
  storage counts as degraded, so a development run with no `DATABASE_URL` shows amber:
  triage still answers, but nothing is kept. `animate-pulse` is applied only in the
  emerald case, so motion means live rather than decorated, and an unknown fact never
  pretends to be alive.
- `/health` renders the same payload the JSON endpoint returns — mode, storage state and
  reason, hostname/pid/address, and whether each webhook source has a secret — through
  `page_context`, so a page never carries a copy of a fact the server already knows. Its
  closing block is a *Notes* list rather than a paragraph: the dot's meaning first, then
  each endpoint on its own line, because those facts answer different questions and a
  paragraph made a reader read past two of them to reach the one they came for. It
  shares the theme key with the dashboard, so a theme chosen on either page carries to the
  other.
- `/docs` lists this application's own operations, read from `app.openapi()` when the page
  is served — verb tag, mono path, the endpoint's docstring as summary — so the reference
  cannot describe an endpoint the code no longer has, and `/api/v1` only: served pages are
  surfaces, not contract. The interactive console moved to `/swagger`, because Swagger UI
  ships its own page and palette and carries no navigation back; the glass page is the
  surface that links to the console, to `/openapi.json`, and home to *Dashboard* and
  *Health*. Redoc is off — two consoles for one contract is a second place to get lost.

## Type scale and faces

Three faces, loaded from Google Fonts with `display=swap` and configured as the Tailwind
theme so the utilities and the stylesheet agree: Inter as `--font-sans` for UI text, Plus
Jakarta Sans as `--font-heading` for headers, JetBrains Mono as `--font-mono` for metrics,
IDs and the log pane. The stacks behind them are what renders when there is no network.

- Eyebrow or field label: `TEXT_EYEBROW_CLASSES` — `text-xs font-semibold uppercase
  tracking-wider` in `text-indigo-600` and `dark:text-indigo-400`. Used for
  *Affected Services:* and *Status:* on a report, the section headers inside it, the
  *Stored reports* label and the *Analysis backend* menu heading. It is the accent splash
  above a block, so it never carries body copy.
- Main header: `TEXT_GRADIENT_CLASSES` — a vertical fade, `from-slate-900 to-slate-600` in
  light and `from-white to-white/70` in dark, clipped to the text. Used for the page title
  and the two column headers, including the empty-state heading.
- Section subheader: `TEXT_TITLE_CLASSES` — solid `font-heading font-semibold` in
  `text-slate-800` and `dark:text-slate-100`, used for the incident title on a report card
  so a block anchor does not compete with the page header.
- Body: `text-sm leading-relaxed` with `TEXT_BODY_CLASSES`
  (`text-slate-600 dark:text-slate-300`). Softer contrast keeps the bright headers standing
  out; the size and leading are set where the class is applied, because a token that names
  a font size fights the size of the line it lands on.
- `body` gets `-webkit-font-smoothing: antialiased` and the Firefox equivalent. Small light
  text on a dark glass fill is what subpixel antialiasing blurs, and smoothing it is the
  difference between quiet copy being readable and being decoration.

## Light and dark

The page supports both themes and defaults to the system preference. Tailwind v4 reads
configuration from CSS, so `src/web/index.html` repoints the dark variant with
`@custom-variant dark (&:where(.dark, .dark *));` and the theme is a `.dark` class on
`<html>`. The header control names the theme in use and stores the choice under
`triage-theme` in `localStorage`; a stored choice wins over the system, including when the
system changes later, and no choice at all follows the system.

Every class that carries a color is spelled per theme, in both the dashboard and the
fragments rendered from `src/api/routes.py`. Adding a class with only a dark value makes
the light theme unreadable, which is the mistake to watch for here.

## Scrollbars carry the same material

The browser draws scrollbars itself, and its default is a grey channel with a grey thumb —
the one part of a glass panel that arrives in a color the stylesheet never chose. `.glass-scroll`
in the stylesheet block of `src/web/index.html` restates them in the tokens the page already
uses: a thin channel, a transparent track so the fill shows through it, and a thumb in the hue of
the primary action — indigo-600 tinted in light, indigo-300 tinted in dark — so the button, the
links, the orb and the scrollbars are one control color instead of three plus a grey. A hairline
on the thumb gives it an edge the way a panel has one. The stored-report notice carries it on its
recent list, where the rows are capped at about ten lines: a scrollbar there is what makes the
older rows reachable without the notice growing down the page.

**The thumb is a tint of the action's hue, not the action's fill.** The pressed *Analyze Payload*
button carries solid indigo-600 with white copy, and that solid fill is the page's focal
point. A scrollbar appears while a pane is hovered, so a second solid indigo pill in a pane beside
the button would compete with the one thing the page is built around; the thumb sits at 55% ink in
light and 35% in dark, and its hover deepens to indigo-500 / indigo-400, which is the button's own
hover color. Severity chips are untouched — they encode state and must not read as a control.

**The two dialects cannot both apply in one browser.** A browser ignores the `::-webkit-scrollbar`
family on any element whose computed `scrollbar-color` is anything other than `auto`, and Chrome,
Edge and Safari support `scrollbar-color` as well as the pseudo-elements. Declaring both without a
guard is therefore not a belt-and-braces fallback: it silences the pseudo-elements in Chrome and
leaves its default grey square thumb, which is why the first version of this utility looked
unchanged in Chrome. The standard pair now sits inside `@supports (-moz-appearance: none)`, which
only Firefox matches, and the pseudo-elements stay unscoped for every other browser. `scrollbar-gutter`
is declared outside both, because every browser that draws a scrollbar reserves the gutter.

**No arrow buttons.** `::-webkit-scrollbar-button` is declared `display: none` rather than left
undeclared, so Chrome never draws its own. A 6px channel has no room for arrows, and dragging the
thumb already scrolls — buttons would be a second affordance for the same job. If arrows are ever
wanted they need a wider channel, which is a layout change and belongs in an issue, not in a
material rule.

A scrollbar is a hover-time surface in Chrome: with a transparent track it only appears while the
pointer is over the pane or the pane is being scrolled. So a thumb is meant to be noticed when it
appears and invisible otherwise; if it still reads like Chrome's own default, raise the thumb alpha
rather than adding a track — a filled track is the grey this utility exists to remove.

It is applied to the four surfaces that scroll and to nothing else: `#dashboard-grid`, the
`#raw_logs` textarea, `#analysis-column` and `#triage-results`. No scroll wrapper is added and no
overflow is moved between elements — the utility is a material, not a layout change.

`scrollbar-gutter: stable` reserves the channel whether or not a scrollbar is drawn, so a burst
that crosses the pane height never reflows the copy beside it. Padding in place of the gutter is
the wrong trade: it pushes text away from the edge permanently, including on the five-line burst
that draws no scrollbar at all. The track keeps `margin-block: 8px` so a thumb never pokes into a
`rounded-xl` corner.

Nothing on a scrollable surface gets a fade-out mask. A `mask-image` gradient dissolves the last
lines of the pane, which is the defect PR #24 removed: the closing recommendation of a report is
the part a reader needs, and the mask fades the thumb region too because the scrollbar is painted
inside the element it is applied to. If a soft edge is ever wanted, it belongs on a surface that
does not scroll.

## Sections worth finding in the console

The page names its major parts so an inspector can jump straight to one: `#header-nav`,
`#header-nav-cluster`, `#dashboard-grid`, `#ingestion-column`, `#analysis-column`,
`#action-row`, `#triage-results`, `#storage-status` and `#mode-control`. The health page
names `#health-panel` and the reference page `#api-reference-panel` for the same reason,
and all three name the theme control `#theme-toggle`.

`#triage-results` is canvas, not a bordered slot: `bg-slate-50` in light and
`dark:bg-slate-950`, no border at all (the dashed outline read as a field waiting to be
filled), with one decorative orb behind the empty-state icon in
`bg-indigo-400/30` and `dark:bg-indigo-600/30`. Elements swapped into it — report cards,
notices, error cards — keep their own classes; the panel sets the surface, not the type.

The panel scrolls rather than clips. Content is pushed to the middle by the wrapper's
`my-auto` margins, not by centring inside a box with `overflow: hidden`: centring that way
puts equal space above and below the content and hides what does not fit, so a long report
lost its first and last lines. `#dashboard-grid` is `min-h-0 overflow-y-auto`, and the
analysis column keeps its own internal scroll only at `lg`, where the two columns sit side
by side. Below `lg` they stack into one column taller than the viewport and the grid
scrolls.

## The sample burst

The three chips over the input pane load a burst of `small`, `medium` or `large` lines
from `GET /api/v1/sample_logs`, which answers with plain text so the dashboard can drop
the body straight into the textarea. The lines are built in `src/sample_logs.py`, not in
the page, so the demo lives in one place and is tested without reading the HTML. What they
describe is one incident in the order a cloud stack logs it: a PgBouncer pool reaching
`max_pool_size`, Envoy failing the upstream, the gateway shedding traffic with 429s, an
upstream timing out after retries, and one line showing health recovered. `small` is
exactly those five lines; `medium` and `large` spread them through ordinary traffic whose
statuses, hosts and latencies are drawn per request, so pressing a size again writes a
different burst rather than the same text. The draw keeps most requests succeeding,
because a burst where every line failed reads as a total outage rather than an incident,
and timestamps are assigned after the lines are shuffled so the burst reads forward.

Three rules hold it in place. Every line is written in a shape `parse_log_line` accepts,
because the pattern anchors at the start of the line and `process_raw_logs` strips only
the whole string, so an indented fixture lands in `metadata.unparseable_lines` while a
report still renders — which is what issue #16 hid. An unknown size answers 400
naming the accepted sizes rather than returning an empty burst, which would read as a
sample with nothing in it. And every size stays inside `TRIAGE_MAX_LOG_BYTES`, the ceiling a
request may carry, because a chip that draws past it is refused before any analysis and shows
no report at all: the defect issue #65 found when *large* drew about 66 KB against a
32,000-byte limit. `tests/test_sample_logs.py` parses every line of every size, checks the
burst carries failures and mostly succeeding requests, and holds the byte ceiling over fresh
draws;
`tests/test_dashboard.py` checks the chips name sizes the endpoint serves and that the
info line sits above them.

The picker reads as a choice, not a set of buttons. The info line above the chips names
randomized cloud incident logs and says the size fills the pane below, because "what to
load" alone did not say how much or whether pressing it again changed anything. An
unpressed chip is a tint of the primary action rather than a slate pill —
`bg-indigo-500/15` with a `border-indigo-500/25` edge and `text-indigo-700`,
`dark:text-indigo-300` in dark — and the pressed one carries the primary fill itself:
indigo-600 with the button's top highlight, a soft indigo drop and the checkmark, so the
size behind the text on screen is the obvious focal point. The pressed fill needs no light
spelling: white text on indigo-600 reads on a light column as well as a dark one, and that
is the one saturated fill on the input pane besides the submit button. The chips keep their
`px-2 py-1 text-[11px]` size; only the color moved.

## Rules for changing this surface

- Anything rendered from report content is escaped (`_esc` in `src/api/routes.py`).
- A route the dashboard calls returns both shapes, and the JSON shape carries the same
  reason the fragment shows.
- A change to the failure policy, the notice, or the storage states updates this file in
  the same commit, together with the tests that pin the behavior.
- Offline tests stay offline: no API keys, no model download, no database service. The
  suite runs the same repository code against SQLite in memory, and an unreachable
  database is simulated with a path SQLite cannot open.
- Severity chip classes live in `SEVERITY_CHIP_CLASSES` so the report view and the notice
  color the same levels the same way.
- `GLASS_PANEL_CLASSES` renders the report card and the notice, and `src/web/index.html`
  repeats the same fill, saturate, sheen, edge and shadow on the header, the two columns
  and the results canvas. Changing one side leaves the page in two materials.
- `CONTROL_SIZE_CLASSES` is spelled in both places too: the page's *Analyze Payload*
  and *Clear* and the menu button rendered by `/api/v1/mode` must share a height,
  and only the fragment makes that visible when the label wraps.
- The type scale is configured in CSS, not in a JS config object: `@theme` in
  `src/web/index.html` names the faces, and `TEXT_EYEBROW_CLASSES` and
  `TEXT_GRADIENT_CLASSES` in `src/api/routes.py` name the roles. A header that names a
  color instead of a fade loses the glass look; a label that names a fade loses legibility.
- The empty state names what a report contains, because it is the only place that can
  explain a report before one exists. The chip line above the input pane already says where
  sample lines come from, so the canvas copy must not repeat it.
- The report card ends with *Pipeline reads:* in mono: lines read, error lines, how
  many reached the model, and in amber how many were not sent. The line then names what the
  request was sized against - an allocation the host reported, a number set in
  `TRIAGE_MODEL_CONTEXT_TOKENS`, or an assumed default - followed by where to widen it,
  because a reader judging a report over the largest sample burst needs to know which limit stopped
  the prompt and whether that limit was read or guessed. An estimate is labeled as one. It is
  a metric block, so it takes the mono role every other count uses, and it appears only once a
  report exists. The space under the card at wide widths is filled with those numbers rather
  than with padding, because the numbers are the thing a reader needs to judge the report.
- A color class is spelled for both themes. A class that only names a dark value is a
  light-theme bug, and the offline dashboard tests read the served HTML, so the markup a
  browser actually receives is what gets checked.


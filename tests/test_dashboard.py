"""Dashboard route tests: the page the browser gets, not just the API.

The dashboard is served by src/main.py, which mounts the same router as src/api, so the
only thing to check here is the substitution the HTML file relies on.
"""

import re
from pathlib import Path

from fastapi.testclient import TestClient
from src.api.routes import (
    AMBER_FLAG_CLASSES,
    BADGE_CLASSES,
    CONTROL_SIZE_CLASSES,
    CTA_CLASSES,
    DOT_DEGRADED_CLASSES,
    DOT_HEALTHY_CLASSES,
    GLASS_PANEL_CLASSES,
    GLASS_RULE_CLASSES,
    MODE_TAG_CLASSES,
    NAV_ACTIVE_CSS,
    NAV_PILL_CLASSES,
    TEXT_EYEBROW_CLASSES,
    render_storage_status_html,
    render_triage_html,
)
from src.config import settings
from src.context_budget import (
    SOURCE_ASSUMED_DEFAULT,
    SOURCE_HOST_ALLOCATION,
    SOURCE_NOT_APPLICABLE,
)
from src.log_parser import parse_log_line
from src.main import app

client = TestClient(app)

GLASS_FILL = "bg-white/25 dark:bg-white/10"
GLASS_EDGE = "border border-white/80 dark:border-white/15"
GLASS_SHADOW = "shadow-[0_8px_32px_0_rgba(31,38,135,0.12)]"
GLASS_INNER = "inset-shadow-sm inset-shadow-white/90"
GLASS_SHEEN = "bg-linear-to-br from-white/50 to-transparent"
GRADIENT_HEADER = (
    "bg-linear-to-b from-slate-900 to-slate-600"
    " dark:from-white dark:to-white/70 bg-clip-text text-transparent"
)


def _line_containing(html: str, marker: str) -> str:
    """The markup line that carries an id, so a check can say which surface got which
    treatment rather than that the string appears somewhere on the page."""
    return next(line for line in html.splitlines() if marker in line)


def _tag_containing(html: str, marker: str) -> str:
    """The opening tag that carries an id, spanning the lines it is written on. Long
    class lists wrap, so a line-only check would miss a class the tag still applies."""
    start = html.index(marker)
    return html[start : html.index(">", start) + 1]


def test_dashboard_renders_with_badge_version():
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")

    html = response.text
    # Nothing is left to substitute: a stray placeholder would render as literal text.
    assert "{{VERSION}}" not in html
    assert f"v{settings.VERSION}" in html


def test_dashboard_keeps_the_triage_controls():
    html = client.get("/").text
    assert "/api/v1/triage" in html
    assert "Analyze" in html


def test_dashboard_runs_triage_through_the_job_flow():
    """The submit starts a background job (issue #75) and a stage bar tracks it, so
    the page must carry the job endpoint, the progress panel and the polling loop —
    and the form must no longer hold the socket open with a plain HTMX post."""
    html = client.get("/").text
    assert 'onsubmit="submitTriage(event)"' in html
    assert 'hx-post="/api/v1/triage"' not in html
    assert "/api/v1/triage/jobs" in html
    assert 'id="triage-progress"' in html
    assert 'id="triage-progress-stages"' in html
    assert "pollTriageJob" in html
    assert "renderStageChips" in html


def test_dashboard_offers_a_stop_button_for_a_running_job():
    """A run the operator does not want must be stoppable from the page (issue #75):
    the stage bar carries a Stop button that cancels the job through the registry,
    and a cancelled run ends with a notice rather than a report."""
    html = client.get("/").text
    assert 'id="triage-stop"' in html
    assert "stopTriageRun" in html
    assert "/cancel" in html
    assert "showStoppedNotice" in html
    assert "job.status === 'cancelled'" in html


def test_dashboard_spinner_never_claims_an_llm():
    """A mock run is not LLM work (issue #75): the spinner says "Triaging logs" and
    the stage bar names the backend the job reports, so neither sentence overpromises
    the analyzer that is actually answering."""
    html = client.get("/").text
    assert "Processing logs with LLM" not in html
    assert "Triaging logs..." in html
    assert "Analyzing with" in html


def test_dashboard_wires_the_stored_report_notice():
    """The notice fills itself from /api/v1/reports/summary on load and again after a
    triage, so the page must carry the hook rather than a hardcoded count.

    The refresh is a request htmx can actually make. The notice swaps itself with
    outerHTML, and htmx installs triggers on the element it swapped out rather than on
    the one that came back, so a custom event fired on the notice after a swap reaches
    nothing and the count sits at whatever the page load wrote.
    """
    html = client.get("/").text
    assert 'id="storage-status"' in html
    assert 'hx-get="/api/v1/reports/summary"' in html
    assert 'hx-trigger="load"' in html
    assert "storage-refresh" not in html
    assert "htmx.ajax" in html
    assert "#storage-status" in html


def test_dashboard_offers_the_sizes_the_endpoint_serves():
    """The chips name sizes the endpoint accepts, and the loader fetches from it rather
    than carrying its own lines. A chip asking for a size the endpoint rejects would leave
    the pane empty and read like a broken demo."""
    html = client.get("/").text
    chips = re.findall(r'data-size="([a-z]+)"', html)
    assert sorted(chips) == ["large", "medium", "small"]
    assert "/api/v1/sample_logs" in html


def test_dashboard_explains_the_chips_above_them():
    """A reader has to know what the sizes load before pressing one, so the info line sits
    above the chips and names randomized cloud incident logs rather than describing the
    generator."""
    html = client.get("/").text
    info = "Randomized cloud incident logs"
    assert info in html
    assert html.index(info) < html.index('data-size="small"')


def test_dashboard_marks_the_pressed_chip_and_clears_the_pane():
    """The picker shows which size produced the text on screen, and picking a size again
    replaces the previous burst instead of leaving it in the pane."""
    loader = client.get("/").text.split("function loadSampleLogs")[1]
    assert "aria-pressed" in loader
    assert "pane.value = ''" in loader


def test_dashboard_picker_pairs_a_size_with_a_shape():
    """The size row is a pre-selector: pressing a shape refills the pane at the pressed
    size, so one request has to carry both picks and the shape only travels when it is
    not the generic burst."""
    html = client.get("/").text
    loader = html.split("function loadSampleLogs")[1]
    assert "fillSamplePane()" in loader
    fetch = html.split("function fillSamplePane")[1]
    assert "size: sampleSize" in fetch
    assert "params.set('shape', sampleShape)" in fetch


def test_dashboard_sample_burst_parses():
    """What the chips load must survive the parser. parse_log_line anchors at the start
    of the line and process_raw_logs strips only the whole string, so indented lines
    silently count as unparseable — which is what issue #16 hid."""
    for size in ("small", "medium", "large"):
        response = client.get(f"/api/v1/sample_logs?size={size}")
        assert response.status_code == 200
        lines = response.text.splitlines()
        unparseable = [line for line in lines if parse_log_line(line) is None]
        assert not unparseable, f"{size} lines the parser rejects: {unparseable[:3]}"


def test_chips_are_the_primary_action_in_a_lighter_weight():
    """The shape chips took the slate tint of a secondary control while every other control
    on that pane is indigo. They keep their size and their `aria-pressed` state, and take
    the indigo family: a tint of the primary fill when unpressed, the primary fill itself
    when pressed, which white text carries in either theme. The size row is no longer a
    chip at all — it is a segmented track in the same indigo family — so the pane keeps
    one control color across two structurally different controls."""
    html = client.get("/").text
    assert "border border-indigo-500/25 bg-indigo-500/15 text-indigo-700" in html
    assert "dark:text-indigo-300 dark:hover:bg-indigo-500/30" in html
    assert "px-2 py-1 text-[11px] uppercase rounded-full" in html
    assert "background-color: rgb(79 70 229)" in html
    # The slate chip spelling is gone, not merely unused. The chip's classes sit on
    # their own line inside the tag, so read the attribute rather than the line.
    chip_class = re.search(r'data-shape="cloudwatch"[^>]*class="([^"]+)"', html).group(
        1
    )
    assert "border-indigo-500/25" in chip_class
    assert "bg-slate-900/5" not in chip_class


def test_sizes_are_a_segmented_control_with_medium_preselected():
    """Small, Medium and Large stopped reading as peer chips beside the shape chips: they
    are one pill track with a sliding indicator, which says "one mode at a time" the way
    three chips never did. Medium is pressed from the first paint so the shape chips below
    are usable without an extra click, and the indicator's box is set from the pressed
    button's own geometry rather than a hand-tuned left."""
    html = client.get("/").text
    assert 'data-size="medium" aria-pressed="true"' in html
    assert 'data-size="small" aria-pressed="false"' in html
    assert 'data-size="large" aria-pressed="false"' in html
    assert 'class="segment-indicator"' in html
    assert "segment-button" in html
    assert "moveSizeIndicator" in html


def test_a_loaded_sample_offers_the_pane_back():
    """The chips fill the pane silently, so a chip-first visitor never learns the field
    accepts their own logs. The notice that arrives with a sample says so in one line,
    starts hidden so first paint stays clean, and three paths retire it: Clear, a manual
    edit, and a failed fetch that leaves the pane empty."""
    html = client.get("/").text
    assert 'id="sample-notice"' in html
    assert "clear it or paste your own logs" in html
    notice_class = re.search(r'id="sample-notice"[^>]*class="([^"]+)"', html).group(1)
    assert "hidden" in notice_class.split()
    fill = html.split("function fillSamplePane")[1]
    assert "showSampleNotice()" in fill
    assert "hideSampleNotice()" in fill
    assert re.search(
        r"addEventListener\('input', \(\) => \{\s*hideSampleNotice\(\);", html
    )
    assert 'onclick="clearPane()"' in html


def test_one_glass_material_covers_every_surface():
    """Header, input column, output column, report card and notice are one material, so
    dark mode no longer has three fills that disagree. Light carries a lighter fill, a
    saturated backdrop, a sheen, a bright edge and an accent-tinted drop."""
    html = client.get("/").text
    assert html.count(GLASS_FILL) >= 3
    assert GLASS_EDGE in html
    assert "backdrop-saturate-150" in html
    assert GLASS_SHEEN in html
    assert GLASS_INNER in html
    assert GLASS_SHADOW in html
    assert "bg-black/20" not in html
    # No opaque column left over from the previous scheme.
    assert "flex flex-col bg-white dark:bg-slate-900" not in html


def test_header_and_columns_share_the_dark_fill():
    """In dark mode the header and the input column carried their own fills while the
    output column was glass. Each of the three now carries the glass fill on its own tag,
    which is what the reader sees as one page."""
    html = client.get("/").text
    for marker in (
        'id="header-nav"',
        'id="ingestion-column"',
        'id="analysis-column"',
    ):
        assert GLASS_FILL in _line_containing(html, marker)
        assert "dark:bg-white/10" in _line_containing(html, marker)


def test_the_field_inside_the_glass_stays_opaque():
    """A place to type must not be softened by whatever sits behind it, so the column is
    glass while the textarea keeps its own opaque fill."""
    html = client.get("/").text
    assert "bg-white/80 dark:bg-slate-950/60" in html
    assert "focus:border-indigo-500" in html
    assert "focus:ring-2 focus:ring-indigo-500/20" in html


def test_action_row_controls_are_one_height():
    """*Serving*, *Analyze Payload* and *Clear* shared padding but not a height,
    so a wrapped backend label stretched the menu button past its neighbours. All three
    carry the same height token, the page and the rendered fragment alike. The action
    names only the step it performs: analysis is what the press asks for, and the
    recommendation arrives in the pane beside it."""
    html = client.get("/").text
    assert "<span>Analyze Payload</span>" in html
    assert html.count("h-11 px-4 py-2.5 text-sm rounded-lg") >= 2
    assert (
        CONTROL_SIZE_CLASSES
        in client.get("/api/v1/mode", headers={"HX-Request": "true"}).text
    )


def test_the_type_scale_is_loaded_and_applied():
    """Three faces, configured as the Tailwind theme so `font-heading`, `font-sans` and
    `font-mono` are the same faces the stylesheet asks for. Headers fade from the top
    edge; body copy gets the softer contrast and light text on dark glass is smoothed.
    """
    html = client.get("/").text
    assert "Plus+Jakarta+Sans" in html
    assert "Inter" in html
    assert "JetBrains+Mono" in html
    assert "--font-heading:" in html
    assert "--font-mono:" in html
    assert "font-heading" in html
    assert GRADIENT_HEADER in html
    assert "-webkit-font-smoothing: antialiased;" in html


def test_rendered_report_carries_the_eyebrow_scale():
    """Field labels and section headers on a report are indigo eyebrows, while the
    incident title stays solid so a block anchor does not compete with the page header.
    """
    fragment = render_triage_html(
        {"title": "Pool exhaustion", "affected_services": ["gateway"]}
    )
    assert TEXT_EYEBROW_CLASSES in fragment
    assert "Affected Services:" in fragment
    assert "text-base font-heading font-semibold" in fragment


def test_no_hairline_under_the_column_header():
    """The rule under *Triage Analysis & Metrics* separated nothing: the notice and the
    report area below it already have their own surfaces."""
    html = client.get("/").text
    assert "pb-4 mb-4" not in html
    assert 'id="analysis-column"' in html


def test_empty_state_says_what_a_report_contains():
    """The old copy repeated what the chip line above already said. The empty state now
    names the pipeline's output and where the request goes, which is the one place that
    can explain a report before one exists. The heading is spelled in United States
    English, the voice this repository uses everywhere a person reads text."""
    html = client.get("/").text
    assert "No Triage Report Generated" not in html
    assert "Awaiting Telemetry" in html
    assert "grades severity" in html
    assert "POST /api/v1/triage" in html
    assert "Nothing analyzed yet" in html
    assert "Nothing analysed yet" not in html


def test_a_long_report_is_not_clipped():
    """The results panel centered its content inside a box with `overflow: hidden`, and
    below the `lg` breakpoint the columns stack into something taller than the viewport,
    so a report lost its first and last lines. The grid scrolls, the panel scrolls, and
    centring comes from the wrapper's margins rather than from a clipped flex box."""
    html = client.get("/").text
    assert "overflow-hidden" not in _line_containing(html, 'id="dashboard-grid"')
    assert "overflow-y-auto" in _line_containing(html, 'id="dashboard-grid"')
    assert "min-h-0" in _line_containing(html, 'id="dashboard-grid"')
    results = _line_containing(html, 'id="triage-results"')
    assert "overflow-y-auto" in results
    assert "justify-center" not in results
    assert "my-auto" in html


def test_dashboard_glass_covers_the_output_surfaces():
    """The output column and the report card swapped into it are spelled identically, and
    the accent stays one hue: sky was the accent before glass and indigo replaced it."""
    html = client.get("/").text
    assert GLASS_PANEL_CLASSES in html
    assert "bg-indigo-600 hover:bg-indigo-500" in html
    assert "shadow-lg shadow-indigo-500/25" in html
    assert "text-indigo-600 dark:text-indigo-300" in html
    assert "bg-sky-600" not in html
    assert "focus:ring-sky-500" not in html


def test_rendered_pills_are_translucent_tints():
    """Badges and status pills are a tint over the panel they sit on, not an opaque
    sticker that covers it, spelled for both themes."""
    fragment = render_triage_html(
        {"title": "Pool exhaustion", "affected_services": ["gateway"]}
    )
    assert "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300" in fragment
    assert "bg-rose-500/15 text-rose-700 dark:text-rose-300" in fragment
    assert "bg-slate-200 text-slate-700" not in fragment


def test_dashboard_background_is_the_plain_canvas():
    """The radial wash is reverted. It existed to give the blur something to work on, and
    the page read as tinted rather than glassed because of it."""
    html = client.get("/").text
    assert "radial-gradient" not in html


def test_dashboard_carries_both_themes():
    """Dark is a ``.dark`` class the page controls rather than an operating-system-only
    setting: the toggle stores a choice, and the system preference applies until one is
    made."""
    html = client.get("/").text
    assert "@custom-variant dark (&:where(.dark, .dark *));" in html
    assert 'id="theme-toggle"' in html
    assert "prefers-color-scheme" in html
    assert "triage-theme" in html
    assert "dark:bg-slate-950" in html


def test_dashboard_names_the_major_sections():
    """Section ids let someone find one part of the page in the inspector instead of
    reading the markup end to end; these are the names DESIGN.md lists."""
    html = client.get("/").text
    for section in (
        "header-nav",
        "dashboard-grid",
        "ingestion-column",
        "analysis-column",
        "action-row",
        "triage-results",
    ):
        assert f'id="{section}"' in html


def test_empty_results_panel_is_canvas_not_a_slot():
    """The empty state is a surface, not a dashed outline waiting to be filled. The orb
    is its only color, and whatever HTMX swaps in keeps its own classes."""
    html = client.get("/").text
    assert "border-2 border-dashed" not in html
    assert 'id="triage-results"' in html
    assert "bg-slate-50 dark:bg-slate-950" in html
    assert "bg-indigo-400/30 dark:bg-indigo-600/30" in html


def test_rendered_report_card_is_glass():
    """The fragment has to carry the same fill and border as the column it is swapped
    into, and the severity chip keeps its color so a label still means the same thing.
    """
    fragment = render_triage_html({"title": "Pool exhaustion", "severity": "HIGH"})
    assert GLASS_PANEL_CLASSES in fragment
    assert "bg-slate-800" not in fragment
    assert GLASS_RULE_CLASSES in fragment
    assert "text-amber-400 border-amber-500/30 bg-amber-500/10" in fragment


def test_degraded_note_reads_in_both_themes():
    """The amber note sits on a glass fill, so it needs a light-theme value too: the dark
    amber alone is nearly invisible on a near-white panel."""
    fragment = render_triage_html(
        {"title": "Heuristic run", "metadata": {"degraded": "provider timeout"}}
    )
    assert AMBER_FLAG_CLASSES in fragment


def test_degraded_note_leads_with_the_cause_and_hides_the_raw_error():
    """The raw provider error is for debugging, so it hides in a details block: the
    note leads with the one-line cause a person can act on."""
    fragment = render_triage_html(
        {
            "title": "Heuristic run",
            "metadata": {
                "degraded": "AuthenticationError: Error code: 401 - invalid_api_key",
                "degraded_cause": "key_rejected",
                "degraded_message": (
                    "The provider rejected the API key — check the key in .env."
                ),
            },
        }
    )
    assert "Degraded analysis: The provider rejected the API key" in fragment
    assert "Provider error detail" in fragment
    assert "invalid_api_key" in fragment


def test_scroll_surfaces_carry_the_glass_scrollbar_utility():
    """Scrollbars are drawn by the browser, and its default is a grey channel beside a
    translucent fill, a hairline and an indigo chip. Every surface that scrolls names
    `.glass-scroll`, so the scrollbar is the panel's material rather than a fourth one.
    """
    html = client.get("/").text
    for scrollable in (
        'id="dashboard-grid"',
        'id="raw_logs"',
        'id="analysis-column"',
        'id="triage-results"',
    ):
        assert "glass-scroll" in _tag_containing(html, scrollable)


def test_scrollbar_utility_is_defined_once_for_both_themes():
    """One definition rather than per-element one-offs, and both themes spelled in both
    dialects: Firefox reads `scrollbar-color` alone, Chrome, Edge and Safari read the
    pseudo-elements.
    """
    html = client.get("/").text
    assert html.count(".glass-scroll::-webkit-scrollbar-thumb {") == 2
    assert "scrollbar-color: rgba(79, 70, 229, 0.55) transparent;" in html
    assert "scrollbar-color: rgba(165, 180, 254, 0.35) transparent;" in html
    assert "scrollbar-gutter: stable" in html
    assert "margin-block: 8px" in html


def test_scrollbar_thumb_shares_the_action_button_hue():
    """The thumb takes the hue of *Analyze Payload*, so the page has one control
    color across the button, the links, the orb and the scrollbars. It is a tint of that
    hue rather than the button's solid fill: a scrollbar appears while a pane is hovered,
    and a second solid indigo pill would compete with the page's one action. Arrow buttons
    are declared off rather than left out, so Chrome never draws its own.
    """
    html = client.get("/").text
    assert "bg-indigo-600" in CTA_CLASSES
    assert "background-color: rgba(79, 70, 229, 0.55);" in html
    assert "background-color: rgba(99, 102, 241, 0.85);" in html
    assert "background-color: rgba(165, 180, 254, 0.35);" in html
    assert "background-color: rgba(129, 140, 248, 0.70);" in html
    assert ".glass-scroll::-webkit-scrollbar-button { display: none; }" in html


def test_standard_scrollbar_properties_are_firefox_only():
    """A browser ignores the `::-webkit-scrollbar` family wherever `scrollbar-color` is not
    `auto`, and Chrome, Edge and Safari support that property too. Declaring both without a
    guard leaves Chrome its grey square thumb, so the standard pair sits inside a
    Firefox-only block and the pseudo-elements stay outside it.
    """
    html = client.get("/").text
    guard = html.index("@supports (-moz-appearance: none)")
    webkit = html.index(".glass-scroll::-webkit-scrollbar {")
    assert guard < webkit
    block = html[guard:webkit]
    assert "scrollbar-width: thin" in block
    assert "scrollbar-color: rgba(79, 70, 229, 0.55) transparent;" in block
    assert "scrollbar-color: rgba(165, 180, 254, 0.35) transparent;" in block
    assert "::-webkit-scrollbar" not in block
    assert "scrollbar-gutter: stable" not in block
    assert html.index("scrollbar-gutter: stable") < guard


def test_no_scrollable_surface_fades_its_own_end():
    """A mask-image gradient dissolves the last lines of a scrolling pane, which is the
    defect PR #24 removed: the closing recommendation of a report is what a reader needs.
    """
    html = client.get("/").text
    assert "mask-image" not in html
    assert "my-auto" in html


def test_header_nav_links_all_three_views(nav_block):
    """The cluster reaches the dashboard, the health page and the API docs from inside
    the header, so a reader does not have to type an address to move around. It sits
    between the title and the meta group rather than in a band of its own."""
    html = client.get("/").text
    cluster = nav_block(html)
    assert 'href="/"' in cluster
    assert 'href="/health"' in cluster
    assert 'href="/docs"' in cluster
    assert html.index('id="header-nav"') < html.index('id="header-nav-cluster"')
    assert html.index('id="header-nav-cluster"') < html.index('id="dashboard-grid"')


def test_header_nav_marks_exactly_one_current_view(nav_block):
    """One view is current per page. A cluster marking two views, or none, reads as a
    control that does not know where the reader is. The count is taken inside the
    cluster: the rule that reads the attribute names it twice, once per theme."""
    html = client.get("/").text
    cluster = nav_block(html)
    assert cluster.count('aria-current="page"') == 1
    current = _line_containing(cluster, 'aria-current="page"')
    assert current.strip().startswith("<a")
    assert 'href="/"' in current
    assert "Dashboard" in current


def test_nav_pills_are_controls_and_add_no_new_surface(nav_block):
    """Pills carry the badge's fill and edge plus the theme control's hover pair, which
    is the control token set DESIGN.md requires at every site. A second glass fill in
    the header would stack translucent surfaces and read as a floating pill."""
    cluster = nav_block(client.get("/").text)
    assert NAV_PILL_CLASSES in cluster
    assert cluster.count("nav-pill") == 3
    assert "transition-colors" in cluster
    assert "bg-white/25" not in cluster
    assert "bg-indigo-600" not in cluster


def test_the_current_view_is_stated_by_aria_current(nav_block):
    """The active state is one CSS rule keyed on `aria-current="page"`, substituted from
    `NAV_ACTIVE_CSS` so both served pages state it identically. The markup carries one
    pill definition, so a swap to a second class set would be a second source of truth.
    """
    html = client.get("/").text
    assert NAV_ACTIVE_CSS in html
    assert "{{NAV_ACTIVE_CSS}}" not in html
    assert '.nav-pill[aria-current="page"]' in html
    assert "transition-colors" in nav_block(html)


def test_navigation_sits_beside_the_title(nav_block):
    """The eye lands on the title first, so the views sit right of it instead of in the
    far-right corner. The endpoint line moved under the title -- same voice as the burst
    picker's info line -- so the corner holds only the version badge and the theme
    control, and nothing has to disappear on a narrow viewport."""
    html = client.get("/").text
    assert html.index("Incident Triage Engine") < html.index("Target:")
    assert html.index("Target:") < html.index('id="header-nav-cluster"')
    assert html.index('id="header-nav-cluster"') < html.index('id="theme-toggle"')
    assert "hidden sm:" not in html


def test_the_nav_pills_are_louder_than_the_badge_and_the_theme_control(nav_block):
    """Three views are the page's primary navigation; a version number and a theme
    preference are secondary. Spelled at the control size (`text-sm`, `px-3 py-1.5`)
    against the secondary group's `text-xs`, the cluster stops reading as two more small
    chips beside them."""
    assert "text-sm" in NAV_PILL_CLASSES
    assert "px-3 py-1.5" in NAV_PILL_CLASSES
    assert "font-medium" in NAV_PILL_CLASSES

    cluster = nav_block(client.get("/").text)
    assert "text-xs" not in cluster
    assert 'aria-label="Views"' in cluster
    assert "text-xs" in _line_containing(client.get("/").text, "gap-x-3 gap-y-2")


def test_the_decorative_dot_by_the_title_is_gone(nav_block, dot_classes):
    """The dot beside the title pulsed whatever the server's state was, so it decorated
    rather than reported. Exactly one dot remains, on the *Health* pill, and the template
    holds no color for it: the class is substituted from the health facts."""
    template = (
        Path(__file__).resolve().parent.parent / "src" / "web" / "index.html"
    ).read_text(encoding="utf-8")
    assert "{{STATUS_DOT_CLASS}}" in template
    assert "bg-emerald-500" not in template

    html = client.get("/").text
    assert nav_block(html).count("rounded-full") == 1
    assert "rounded-full" not in _line_containing(html, "Incident Triage Engine")
    assert dot_classes(html) in nav_block(html)


def test_status_dot_follows_the_storage_state(dot_classes):
    """With storage off the deployment is degraded even though it answers, so the dot is
    amber and still, and no pulse: motion is reserved for a deployment that stores.
    The template cannot say emerald by hand, which is what the previous header dot did
    regardless of configuration."""
    assert dot_classes(client.get("/").text) == DOT_DEGRADED_CLASSES


def test_status_dot_pulses_only_when_the_deployment_stores(
    dot_classes, configured_storage
):
    """Enabled storage turns the dot emerald and gives it the pulse, because pulse means
    live: a deployment that answers and keeps its reports is the only one worth pulsing.
    """
    assert dot_classes(client.get("/").text) == DOT_HEALTHY_CLASSES


def test_report_says_what_the_pipeline_read():
    """A report over a large burst is analysis of the lines that fit the endpoint's context,
    not of the whole stream. The metric block names what stage 1 read, what reached the
    model, and the allocation the request was sized against - a number read from the host,
    not a window nobody checked - so the reader can judge the report against the limit that
    actually stopped the prompt."""
    fragment = render_triage_html(
        {
            "title": "Pool exhaustion",
            "affected_services": ["checkout-service"],
            "metadata": {
                "total_logs_ingested": 600,
                "error_logs_analyzed": 210,
                "context_lines_sent": 50,
                "error_lines_beyond_context": 160,
                "chunks_reviewed": 2,
                "summary_passes_failed": 1,
                "lines_unread": 160,
                "context_window_tokens": 32768,
                "context_window_source": SOURCE_HOST_ALLOCATION,
                "prompt_tokens_estimate": 1580,
                "context_budget_lines": 50,
                "context_line_ceiling": 200,
                "full_context_tokens_estimate": 5230,
                "unparseable_lines": 4,
                "analysis_mode": "ollama",
                "model": "llama3.2",
            },
        }
    )

    assert "Pipeline reads" in fragment
    assert "Lines read:" in fragment
    assert "Error lines detected:" in fragment
    assert "Sent to model:" in fragment
    assert "Model’s token allocation:" in fragment
    assert "32,768" in fragment
    assert "Estimated prompt:" in fragment
    assert "1,580 tokens" in fragment
    assert "Summary passes reviewed:" in fragment
    assert AMBER_FLAG_CLASSES in fragment
    assert "Unparseable lines:" in fragment
    # The window bound this run, so the hint names the host's knob and the token
    # target the full error set would need - not a list of every knob in the product.
    assert "OLLAMA_CONTEXT_LENGTH" in fragment
    assert "to at least 5,230" in fragment
    assert "every error line fits" in fragment
    assert "TRIAGE_MAX_CONTEXT_LINES" not in fragment
    # The window sentence names the host's own knob in plain words, so the reader
    # holding the model finds it without knowing this process's env.
    assert "num_ctx on Ollama" in fragment


def test_an_assumed_allocation_is_reported_as_an_assumption():
    """When nothing answered, the size used is a guess, and the footer says so rather than
    presenting it as a fact about the endpoint - and points at the settings that change it.
    """
    fragment = render_triage_html(
        {
            "title": "Pool exhaustion",
            "metadata": {
                "total_logs_ingested": 600,
                "error_logs_analyzed": 263,
                "context_lines_sent": 28,
                "error_lines_beyond_context": 235,
                "context_window_tokens": 4096,
                "context_window_source": SOURCE_ASSUMED_DEFAULT,
                "prompt_tokens_estimate": 3980,
                "context_budget_lines": 28,
                "context_line_ceiling": 500,
                "full_context_tokens_estimate": 4100,
            },
        }
    )

    assert "Sent to model:" in fragment
    assert "4,096" in fragment
    assert "(assumed - host reported none)" in fragment
    # An assumed window is a number this process chose, so the hint points at the
    # setting here rather than at the host that reported nothing.
    assert "TRIAGE_MODEL_CONTEXT_TOKENS" in fragment
    assert "to at least 4,100" in fragment
    assert "OLLAMA_CONTEXT_LENGTH" not in fragment
    # The host's knob is named too: the override here is this process's number, but
    # the model's window is the host's to widen.
    assert "num_ctx on Ollama" in fragment


def test_the_digest_and_pass_summaries_render_as_their_own_block():
    """The summary paragraph stays the answering endpoint's own sentences. The
    reduction passes' summaries and the leftover digest ride in metadata and render
    as their own inset block under the summary, so the stream's whole account stays
    visible without the summary reading as a wall of cluster lines."""
    fragment = render_triage_html(
        {
            "title": "Pool exhaustion",
            "summary": "Checkout latency rose with pool exhaustion.",
            "metadata": {
                "total_logs_ingested": 250,
                "error_logs_analyzed": 86,
                "context_lines_sent": 63,
                "error_lines_beyond_context": 23,
                "chunk_summaries": ["Pass one covered the first 23 leftover lines."],
                "leftover_digest": (
                    "checkout | 6 lines | 2026-11-28 09:12 | pool exhausted"
                ),
                "context_window_tokens": 4096,
                "context_window_source": SOURCE_ASSUMED_DEFAULT,
                "prompt_tokens_estimate": 4073,
                "context_budget_lines": 63,
                "context_line_ceiling": 250,
                "full_context_tokens_estimate": 4934,
            },
        }
    )

    assert "Checkout latency rose with pool exhaustion." in fragment
    assert "What the summary passes said:" in fragment
    assert "Pass one covered the first 23 leftover lines." in fragment
    assert "Leftover digest:" in fragment
    assert "checkout | 6 lines | 2026-11-28 09:12 | pool exhausted" in fragment
    # The block sits under the summary paragraph, not inside it.
    assert fragment.index("Checkout latency rose") < fragment.index(
        "What the summary passes said:"
    )


def test_a_report_without_passes_or_digest_has_no_reduction_block():
    """A stream that fits the first pass has no passes and no leftover, so the block
    is absent rather than rendered as an empty inset."""
    fragment = render_triage_html(
        {
            "title": "Pool exhaustion",
            "summary": "One connection failed and the pool drained.",
            "metadata": {
                "total_logs_ingested": 5,
                "error_logs_analyzed": 4,
                "context_lines_sent": 4,
            },
        }
    )

    assert "What the summary passes said:" not in fragment
    assert "Leftover digest:" not in fragment


def test_a_line_ceiling_stops_the_prompt_and_names_its_own_target():
    """When the line ceiling binds while the window still holds room, naming the
    window would send the reader to raise a number that changes nothing. The ceiling
    and the exact line count that would have fit are both known, so the hint names
    the ceiling and its target instead."""
    fragment = render_triage_html(
        {
            "title": "Pool exhaustion",
            "metadata": {
                "total_logs_ingested": 600,
                "error_logs_analyzed": 263,
                "context_lines_sent": 28,
                "context_window_tokens": 32768,
                "context_window_source": SOURCE_HOST_ALLOCATION,
                "context_budget_lines": 28,
                "context_line_ceiling": 28,
                "full_context_tokens_estimate": 4100,
            },
        }
    )

    assert "-line ceiling stopped the prompt at 28 lines" in fragment
    assert "TRIAGE_MAX_CONTEXT_LINES" in fragment
    assert "to 263 and every error line fits" in fragment
    assert "window stopped the prompt" not in fragment
    assert "OLLAMA_CONTEXT_LENGTH" not in fragment


def test_a_burst_that_fits_the_context_window_reports_no_truncation():
    """The amber notice is a warning, not a label: it appears only when lines were left
    out, so a small burst says what it read without implying a loss. Mock mode has no
    window, and says that instead of reporting a size the endpoint never had."""
    fragment = render_triage_html(
        {
            "title": "Pool exhaustion",
            "metadata": {
                "total_logs_ingested": 5,
                "error_logs_analyzed": 4,
                "context_lines_sent": 4,
                "error_lines_beyond_context": 0,
                "context_window_tokens": None,
                "context_window_source": SOURCE_NOT_APPLICABLE,
                "unparseable_lines": 0,
            },
        }
    )

    assert "Pipeline reads" in fragment
    assert "Mock-derived report - no model used." in fragment
    assert "Sent to model:" not in fragment
    assert "Model’s token allocation:" not in fragment
    assert "Unparseable lines:" not in fragment
    assert "raise TRIAGE_MODEL_CONTEXT_TOKENS" not in fragment


def test_stored_rows_tag_their_backend():
    """A stored row says which backend wrote it beside its title, so a mock report
    is told apart at a glance instead of by the mono origin whisper on the right.
    The model name lives in the tag when the row carries one, and a row from before
    the column existed keeps saying so instead of wearing an empty tag."""
    fragment = render_storage_status_html(
        {
            "enabled": True,
            "total": 3,
            "degraded": 0,
            "reports": [
                {
                    "id": "r1",
                    "title": "Mock report",
                    "severity": "HIGH",
                    "analysis_mode": "mock",
                    "model": None,
                    "degraded": False,
                    "created_at": "2026-12-06T21:00:00",
                },
                {
                    "id": "r2",
                    "title": "Model report",
                    "severity": "MEDIUM",
                    "analysis_mode": "ollama",
                    "model": "llama3.2",
                    "degraded": False,
                    "created_at": "2026-12-06T21:05:00",
                },
                {
                    "id": "r3",
                    "title": "Old row",
                    "severity": "LOW",
                    "analysis_mode": None,
                    "model": None,
                    "degraded": False,
                    "created_at": "2026-12-06T21:10:00",
                },
            ],
        }
    )

    assert ">MOCK<" in fragment
    assert ">llama3.2<" in fragment
    # Mock wears the outline tag, model wears the indigo tint: the two backends
    # are told apart by the tag's color before its text is read.
    assert MODE_TAG_CLASSES in fragment
    assert BADGE_CLASSES in fragment
    assert "unknown backend" in fragment
    # The model name is not repeated on the right of its own row anymore.
    assert fragment.count("llama3.2") == 1


def test_report_names_who_wrote_the_anomaly_rows():
    """Backfilled rows are the filtered log lines, not model output, and the provenance
    line has to say so. Without it a heuristic row reads as a model finding."""
    fragment = render_triage_html(
        {
            "title": "Pool exhaustion",
            "anomalies": [
                {
                    "timestamp": "2026-11-28T09:12:00.001Z",
                    "service_name": "checkout-service",
                    "error_code": "503",
                    "message": "envoy upstream connect error",
                }
            ],
            "metadata": {
                "analysis_mode": "ollama",
                "model": "llama3.2",
                "anomaly_source": "pipeline",
                "anomalies_backfilled": 3,
            },
        }
    )

    assert "3 anomaly rows came from the log lines, not the model" in fragment
    assert AMBER_FLAG_CLASSES in fragment
    assert "No specific anomalies flagged." not in fragment


def test_rows_the_model_wrote_need_no_provenance_note():
    """An ordinary report names its backend and stays quiet about rows it did not have
    to repair, so the amber note means one thing only."""
    fragment = render_triage_html(
        {
            "title": "Pool exhaustion",
            "anomalies": [{"service_name": "gateway", "error_code": "500"}],
            "metadata": {"analysis_mode": "mock", "anomaly_source": "model"},
        }
    )

    assert "not the model" not in fragment
    assert "Analysis: mock" in fragment


def test_the_paste_pane_carries_its_estimate_line():
    """The pane answers how big it is before any run: the line is in the served page,
    hidden until the pane has content, and it reads the window and the byte limit from
    the endpoint rather than carrying a copy of either."""
    html = client.get("/").text

    assert 'id="paste-estimate"' in html
    assert (
        'class="hidden px-1 text-[11px] leading-relaxed text-slate-500'
        ' dark:text-slate-400"' in html
    )
    assert "/api/v1/context-window" in html


def test_the_action_row_carries_a_per_run_ceiling_field():
    """The API takes the ceiling per request, so the dashboard exercises it too: the
    field is a labeled pill, a blank value stays out of the request body entirely, and
    its placeholder names the server's env ceiling so a blank field still says what it
    defaults to."""
    html = client.get("/").text

    assert 'id="context-ceiling"' in html
    assert f'placeholder="{settings.TRIAGE_MAX_CONTEXT_LINES}"' in html
    assert "ceiling ? Number(ceiling) : null" in html
    assert "payload.max_context_lines = ceiling" in html
    # The pill reads as part of the row rather than a stray form field: a visible
    # label beside the value, the Serving row's own box and fill, and no browser
    # stepper drawing inside it.
    assert "<span>Ceiling</span>" in html
    assert 'for="context-ceiling"' in html
    assert "#context-ceiling::-webkit-inner-spin-button" in html


def test_the_ceiling_pill_seats_in_the_form_top_row_and_listens_for_the_clip_hint():
    """The pill caps the field it limits: it sits at the form's top-right in flow,
    beside the payload label, not floating off the pane's shoulder. The report's clip
    flag drives its amber border — the page reads the attribute the fragment carries
    and holds the state until the pane changes."""
    html = client.get("/").text

    assert 'id="ceiling-pill"' in html
    # In flow at the form's top row: the payload label and the pill share one
    # justify-between row, and nothing offsets the pill outside its pane.
    assert "flex items-center justify-between gap-3 mb-1" in html
    assert "absolute -top-" not in html
    assert "function setCeilingHint(on)" in html
    assert '[data-ceiling-clipped="true"]' in html
    # The hint retires with whatever the pane still held: typing, clearing and a chip
    # burst all drop the amber border.
    assert "setCeilingHint(false);" in html

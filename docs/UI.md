# Dashboard UI

React + TypeScript SPA served by FastAPI at `/dashboard`. Source in
[`frontend/`](../frontend/README.md); stack rationale in
[ADR 7](PLAN.md#adr-7-react--typescript--vite-for-the-dashboard); live-feed
design in [ADR 8](PLAN.md#adr-8-websocket-live-feed-polled-server-side).

## Screens

| Route | Purpose |
|---|---|
| `/dashboard` | Overview — what needs attention, the severity mix, throughput, top talkers, protocol mix. |
| `/dashboard/alerts` | Searchable, filterable alert log with server-side pagination. |
| `/dashboard/alerts/:id` | Alert detail — detection facts, MITRE mapping, triage, threat intel, packet evidence. |
| `/dashboard/rules` | Loaded rules, with runtime enable/disable and reload. |

## What it looks like

Screenshots of a live instance, taken against a seeded database. Regenerate
them with:

```bash
uv run python scripts/seed_demo_database.py     # ~160 alerts, a few dozen sources
cd frontend && npm run build
uv run network-defender api &
BASE=http://127.0.0.1:8000 ALERT=<alert-uuid> node frontend/shots.mjs
```

The capture script is committed for a reason: a screenshot nobody can
reproduce goes stale the first time the UI changes, and nobody notices,
because a stale screenshot still looks plausible.

### Why the seeder exists

Replaying the thirteen sample captures raises fourteen alerts, which is enough
to prove the pipeline works and shows nothing about this interface. Severity
ranking, the search and severity filters, the phone reflow and the live feed's
hundred-alert ceiling all read as decoration on a list that fits on one
screen — and a screenshot of fourteen rows cannot show whether the ranking
helps or the filter is reachable.

`scripts/seed_demo_database.py` re-stamps the sensitivity corpus's 56 attack
cases onto different hosts and replays each copy through the ordinary
pipeline, so the console fills with around 160 findings from a few dozen
sources. It invents no traffic: every capture is a corpus case that a detector
is labelled to fire on, moved to another address and another hour. It appends
rather than clearing, because deciding an operator's alert history is
disposable is not a seeding script's call — so start from an empty database if
you want exactly one run's worth.

The two constraints that make it work are documented where they live, in
`scripts/demo/hosts.py` and `scripts/demo/clock.py`: every capture in a batch
needs a distinct source, or the detectors report one episode instead of
twenty-four, and the batches need spacing on the capture clock, or the windows
never expire and a repeated source never reports again.

### Overview

![Dashboard overview](images/dashboard-overview.png)

The page leads with **Needs attention**: the critical and high alerts from
the live feed, ranked by severity and only then by recency. Ranking by arrival
time instead would bury a lone critical alert under more recent high ones,
which is the one thing this section exists to prevent. It shows the six most
severe and says so — *"6 most severe of 10"* — rather than silently truncating.

**Alerts by severity** follows, and reconciles: every level is listed, zeros
included, and the five counts add up to the retained total quoted above them.
A count that does not add up is worse than no count, because it is still
believed.

Below that, throughput, then top sources, top destinations and the protocol
mix, each a bar list rather than a pie, because the question is "which is
biggest" and a length answers that better than an angle.

Colour carries one meaning only: severity. Bars, links, the chart and the
navigation are all neutral, so the only saturated things on the page are the
severity badges and threat verdicts. **Only critical is filled** — every other
level is an outline, ranked by hue and border weight.

Filling high as well was tried and dropped: in a real corpus nine of fourteen
alerts are high, so the wall of colour came back and the single critical
stopped leading. One filled level means the rarest and most consequential
alert is the only solid block on the screen. Every level clears 4.5:1 against
all three surfaces in both themes, and the severity word is always rendered.

The badge at top right is the live connection, and it is deliberately
prominent: a dashboard whose socket has quietly dropped shows numbers that
look current and are not. It reads **Live** when connected and
**Reconnecting** while it is not.

"No statistics recorded yet" in the throughput panel is correct here rather
than a bug — the counters come from the sensor's sampler, and this instance
replayed capture files rather than running one. An empty state that says why
it is empty is the difference between a working dashboard and a broken one.

### Alerts

![Alert log](images/dashboard-alerts.png)

Server-side pagination and filtering: the query goes to `/api/v1/alerts` with
`severity`, `status` and `hours`, so filtering a million alerts does not
transfer a million rows. Severity is a badge with a text label, never colour
alone.

### Alert detail

![Alert detail](images/dashboard-alert-detail-dark.png)

The screen an analyst spends their time on, in dark mode. Triage comes first,
directly under the heading: the status control and **Enrich now** are the two
things someone opens this page to do, so they are not below the fold. Then the
detection as a `source → destination` flow with its supporting facts, MITRE
tactic and technique linked out to ATT&CK, threat intelligence, and the raw
evidence the detector based its decision on — `{"unique_internal_destinations":
25}` here.

Two things are worth pointing at. The threat-intelligence panel explains its
own empty state — *"Internal-only traffic is never sent to third parties"* —
which is an eligibility rule from [THREAT_INTEL.md](THREAT_INTEL.md) surfaced
where someone would otherwise assume a failure. And the evidence is shown as
the detector's own numbers rather than as prose, so the alert is arguable.

### Rules

![Rules](images/dashboard-rules.png)

The loaded signature rules, with runtime enable/disable and a reload button
that re-reads `rules/` from disk without restarting the sensor.

The header reconciles — *"3 of 4 rules active"* — and a disabled rule stays in
place, dimmed and de-weighted, rather than disappearing. A toggle whose effect
you cannot see is a toggle you press twice.

### Dark mode

![Overview in dark mode](images/dashboard-overview-dark.png)

Both modes are first-class, not an inverted filter. Every colour is a CSS
custom property switched by `data-theme` on `<html>`, and the severity palette
is chosen separately per mode so the contrast holds against each surface.

### On a phone

The two tables reflow below 700px: each alert and each rule becomes one block
with its labels beside the values, instead of a seven-column grid scrolled
sideways. Horizontal scrolling moves the row's identity — the detector or rule
name — off the left edge, leaving the remaining columns attached to nothing.
The labels are drawn from CSS `attr()`, so the markup stays a real table and
the accessible name of every cell is unchanged.

## Flows

```mermaid
graph LR
    O[Overview] -->|click alert| D[Alert detail]
    O -->|nav| A[Alerts log]
    A -->|click row| D
    A -->|filter, paginate| A
    D -->|change status| D
    D -->|enrich now| D
    D -->|breadcrumb| A
    O -->|nav| R[Rules]
    R -->|toggle, reload| R
```

**Triage path.** An analyst lands on Overview, spots a critical alert, opens
it, reads the description and evidence, checks the threat intel verdict, then
sets the status to acknowledged or false positive. Status controls live on the
detail page rather than the list on purpose: judging an alert should follow
reading it, not a guess from one table row.

**Investigation path.** From an alert, the source address in the intel panel
and the packet evidence answer "what else did this host do?" — the alerts log
filters serve the follow-up.

## Data flow

```
                    REST /api/v1  ──▶ historical queries, config, mutations
browser ─┤
                    WS /ws/live   ──▶ new alerts + counters, pushed
```

Live counters and the recent-alert list come from one shared WebSocket
(one connection per tab, not per component). The throughput chart is the
exception — it reads persisted snapshots over REST, because live counters reset
when the sensor restarts and a chart built on them would lose its history on
every deploy.

## Alert storms

The PRD requires the UI to survive bursts of thousands of alerts. Three
defences, at three layers:

1. **Server-side filtering and pagination.** The alerts log requests one page
   at a time. Fetching everything to filter in the browser would freeze the tab
   and waste the database indices built for these exact queries.
2. **Capped live state.** The WebSocket hook keeps at most 100 alerts in
   memory; older ones are a REST query away. Unbounded growth would leak memory
   and make React re-render an ever-longer list.
3. **Capped frames.** The server sends at most 50 alerts per frame, so a storm
   cannot produce a multi-megabyte message that stalls the browser.

## Theming

Dark by default, following the OS preference on first visit and remembering the
choice after that. The theme is applied by `public/theme.js`, loaded synchronously in `<head>`
**before first paint** — resolving it in React would render the default theme
first and flash the wrong colours on every load.

It is an external file rather than an inline script, and that is not a style
choice. The API serves this page under a Content-Security-Policy whose
`script-src` has no `unsafe-inline`, so the inline version was refused on
every load — causing precisely the flash it existed to prevent, while logging
a CSP violation nobody was reading.

Colours are CSS custom properties switched by `data-theme` on `<html>`, so
components reference semantic names (`--surface`, `--text`, `--sev-critical`)
and the theme decides the value.

## Typography

The interface is set in **Public Sans**, a variable face (weights 100–900)
self-hosted as `frontend/src/styles/public-sans.woff2` and declared in
[`frontend/src/styles/font.css`](../frontend/src/styles/font.css). It is
served from the application rather than a CDN so the dashboard renders
identically on an air-gapped sensor network with no outbound HTTP, which is
where this tool is most likely to run.

It is a **file, not a base64 data URI**, and that distinction is load-bearing.
Embedded as a data URI the face never loaded at all: the API sets no
`font-src`, so fonts fall back to `default-src 'self'`, which does not permit
`data:`. The browser reported the face as an error and silently substituted
Segoe UI — a failure no screenshot reveals, because a fallback font still
renders a plausible page. As a same-origin file the existing policy allows it
unchanged, and the render-blocking stylesheet is 34 kB smaller.

Sizes come from six tokens (`--t-xs` to `--t-xl`); the screens had drifted to
ten, four of them a fraction of a pixel apart.

It is licensed under the SIL Open Font License; the licence travels with it in
[`frontend/src/styles/OFL.txt`](../frontend/src/styles/OFL.txt) and must stay
there in any redistribution.

Numbers use `font-variant-numeric: tabular-nums` in tables and definition
lists, so columns of counts and confidences align on the digit rather than
jittering as values change. Confidence is a percentage everywhere — it read
`0.79` in the log and `91%` on the detail page — and timestamps are 24-hour
throughout, matching the API, the evidence JSON and the captures.

## Accessibility review

Checked against WCAG 2.1 AA.

| Area | What was done |
|---|---|
| **Colour independence** (1.4.1) | Severity always renders its word — "Critical", not a red dot. Roughly 1 in 12 men has a colour vision deficiency, and red-versus-orange is exactly the distinction that fails. Ranked bars always print their count. The active nav item is marked by weight and an underline, not colour. |
| **Contrast** (1.4.3) | Severity palettes were chosen separately per theme; the light theme uses darker variants because the mid-tones that read well on the dark surface fail against white. |
| **Keyboard access** (2.1.1) | Every control is a native `button`, `a`, `input` or `select` — no click handlers on `div`s. Table rows link rather than intercepting clicks, so middle-click and open-in-new-tab work. |
| **Focus visibility** (2.4.7) | A `:focus-visible` outline is defined globally; browser defaults are frequently suppressed by resets, and a keyboard user cannot navigate what they cannot see. |
| **Skip link** (2.4.1) | First focusable element, visible on focus. Without it, reaching content means tabbing through the whole nav on every page. |
| **Headings** (1.3.1) | One `h1` per page, cards use `h2`. Screen reader users navigate by heading rather than reading linearly. |
| **Tables** (1.3.1) | Real `<table>` with `<th scope="col">` and a `<caption>`, so each cell is announced with its column name. |
| **Live regions** (4.1.3) | The connection badge is `role="status"` with `aria-live="polite"` — announced, but not interrupting mid-sentence. Errors use `role="alert"`; a loading message uses `role="status"`, since a spinner that resolves itself should not interrupt. |
| **Motion** (2.3.3) | `prefers-reduced-motion` disables transitions, for users where animation triggers vestibular symptoms. |
| **Zoom / reflow** (1.4.10) | Layout is fluid with `minmax(0, …)` grid columns, and every auto-fit track floor is `min(Xrem, 100%)` so a large browser default font cannot make a column wider than the viewport. Below 700px the alert and rule tables reflow to one block per row rather than scrolling sideways. |
| **Target size** (2.5.8) | Disclosure triangles and checkboxes are padded to at least 24px; the default line box for a `<summary>` is smaller than the minimum. |
| **Non-JS** | A `<noscript>` message points at the REST API, which needs no JavaScript. |

**Known gaps.** Contrast ratios were computed from the palette, not verified
with a contrast tool against rendered output. No screen-reader run-through has
been done — the semantics are correct by construction, but that is not the same
as testing with NVDA or VoiceOver.

## Nielsen's heuristics

| # | Heuristic | How the UI addresses it |
|---|---|---|
| 1 | Visibility of system status | Connection badge shows live/connecting/reconnecting. Every panel has explicit loading, error and empty states. Buttons show "Working…" while a request is in flight. |
| 2 | Match to the real world | SOC vocabulary — severity, triage status, MITRE tactic, top talkers — not invented terms. |
| 3 | User control and freedom | Filters are non-destructive and resettable; breadcrumb returns to the list; triage status can be changed back. Nothing is deleted from the UI. |
| 4 | Consistency and standards | One card component, one severity badge, one table style, one error envelope. MITRE IDs link to attack.mitre.org rather than being reinvented. |
| 5 | Error prevention | Severity, status and time range are dropdowns, so no invalid query can be typed. Page size is capped server-side. Changing a filter resets pagination, preventing a confusing empty page. |
| 6 | Recognition over recall | Filters show their current value; the search box states that it filters the loaded page; the rules page states that toggling does not edit the file. |
| 7 | Flexibility | Deep links to any alert are shareable and survive a reload. Dark and light themes. Keyboard-navigable throughout. |
| 8 | Aesthetic and minimalist design | The list shows a compact projection; full evidence and enrichment appear only on the detail page. |
| 9 | Error recovery | Errors state what failed in plain language and offer "Try again". The API's stable error codes surface as human messages, never raw exceptions. |
| 10 | Help and documentation | Empty states explain what would populate them ("Snapshots appear once the sensor has been running") rather than saying "no data". |

## Testing

```bash
cd frontend && npm test
```

22 tests covering the accessibility properties the components exist to provide
(severity readable without colour, tables announcing columns), the live feed's
reconnect and snapshot-versus-delta handling, the alert cap, and error
surfacing. They assert behaviour rather than snapshotting markup, which would
break on every styling change without catching a real regression.

# Network Defender

[![tests](https://github.com/YanalSerhan/Network-Intrusion-Detection-System/actions/workflows/tests.yml/badge.svg)](https://github.com/YanalSerhan/Network-Intrusion-Detection-System/actions/workflows/tests.yml)
[![quality](https://github.com/YanalSerhan/Network-Intrusion-Detection-System/actions/workflows/quality.yml/badge.svg)](https://github.com/YanalSerhan/Network-Intrusion-Detection-System/actions/workflows/quality.yml)
[![docker](https://github.com/YanalSerhan/Network-Intrusion-Detection-System/actions/workflows/docker.yml/badge.svg)](https://github.com/YanalSerhan/Network-Intrusion-Detection-System/actions/workflows/docker.yml)
[![security](https://github.com/YanalSerhan/Network-Intrusion-Detection-System/actions/workflows/security.yml/badge.svg)](https://github.com/YanalSerhan/Network-Intrusion-Detection-System/actions/workflows/security.yml)
![Coverage](https://img.shields.io/badge/coverage-97%25-brightgreen.svg)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

<!-- The four workflow badges report live CI state. Coverage is hand-written
from `uv run pytest` (which gates at 85%); a live badge would need a
third-party service this project does not use. -->

A modular network intrusion detection system in Python. It watches a network
passively, raises alerts from thirteen heuristic detectors and a YAML
signature engine, enriches them with threat intelligence, and serves them
through a REST API and a live dashboard.

Its detection quality is not asserted but measured three ways: against a
labelled corpus, against an independent IDS (Suricata), and against a day of
real captured traffic — see [Before you rely on it](#before-you-rely-on-it).

![The deployed system: GitHub Actions deploying to an AWS VPC, a workload instance mirrored to a sensor instance that decapsulates VXLAN and runs the detection pipeline, and a Fargate API serving the dashboard from the same database the sensor writes to](docs/images/deployed-system.svg)

That is the whole system in one picture: packets reach the sensor by VPC
Traffic Mirroring, alerts land in RDS, and the API reads the same rows the
sensor wrote. The diagram is generated from
[`docs/diagrams/deployed-system.mmd`](docs/diagrams/deployed-system.mmd) and a
test fails if the picture stops matching its source. The pipeline inside that
one sensor box is drawn stage by stage in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

![The dashboard overview](docs/images/dashboard-overview.png)

The overview leads with what needs attention — critical and high alerts ranked
by severity, not arrival time — and the severity breakdown below it reconciles
against the retained total. The alert detail screen puts triage first, because
setting a status and enriching the source address are what an analyst opens it
to do:

![An alert in detail](docs/images/dashboard-alert-detail-dark.png)

Both themes are first-class, and [docs/UI.md](docs/UI.md) walks through every
screen. Screenshots are generated from a real instance seeded by replaying the
sample captures, so they cannot quietly drift from the code.

## What it does

- **Passive capture** with Scapy — BPF filters, protocol allow/deny lists,
  rate limiting, and PCAP replay through the same code path as live traffic.
- **Thirteen detectors** covering reconnaissance, floods, credential guessing,
  command and control, exfiltration and lateral movement. Each is explained in
  [docs/DETECTORS.md](docs/DETECTORS.md), including what it confuses with.
- **A YAML signature engine**, reloadable at runtime, with windowed
  aggregation. See [docs/RULE_SCHEMA.md](docs/RULE_SCHEMA.md).
- **Alerting** with deduplication, confidence scored against the configured
  thresholds, and MITRE ATT&CK attribution.
- **Threat intelligence enrichment** — reputation, geolocation and RDAP —
  behind a gatekeeper that owns every rate limit, queue and circuit breaker.
- **A REST API and a React dashboard**, with a live WebSocket feed.
- **Measured detection quality.** A 110-case labelled corpus, a 791-point
  parameter sweep, published precision, recall, latency, throughput and
  resource figures: [docs/RESULTS.md](docs/RESULTS.md), with the tuning
  recommendations in [docs/DETECTION_TUNING.md](docs/DETECTION_TUNING.md).

## Before you rely on it

This is a working system whose coverage is measured rather than asserted.
Across 791 grid points on a 110-case labelled corpus — 56 attacks and 54 benign
cases deliberately shaped to overlap them:

> **Mean recall is 0.78 and mean precision 0.81**, at a per-case
> false-positive rate of 0.009. Eight of the twelve tunable detectors catch the
> loud version of their own attack and miss the quiet one, and for **nine** of
> them no threshold separates the attack from benign traffic that looks like
> it — a game client out-rates a UDP flood, a deployment run reaches more hosts
> than a lateral sweep, and a metrics agent is as regular as any beacon.

Two of the misses are not threshold choices but blind spots: a hex-encoded DNS
tunnel cannot exceed the entropy test at any threshold, and a password spray
against a JSON session endpoint matches none of the paths the HTTP detector
counts. Both are kept in the corpus as positive cases so recall pays for them.
[docs/RESULTS.md](docs/RESULTS.md) is the full table.

Until Milestone 21 that figure was 0.41 with five detectors at 0.00, because
no detector read the `time_window_seconds` its own configuration declared —
every one ran on the shared five-second evaluation interval.
[docs/DETECTION_TUNING.md](docs/DETECTION_TUNING.md) has the numbers, what the
fix bought, and what is left that a threshold cannot buy.

Those numbers are the system scoring itself. To check them against an outside
opinion, the same captures are replayed through Suricata, an independent IDS,
and the verdicts compared: the two engines corroborate each other where a
signature can be written, and — more tellingly — three attack classes (ARP
spoofing, DNS tunnelling, beaconing) cannot be expressed as a signature at all,
which is the case for a behavioural detector existing beside a signature one.
[docs/CROSS_VALIDATION.md](docs/CROSS_VALIDATION.md) has the comparison, and
the one capture it showed Network Defender itself misses.

Both of those still use traffic this project made. The last check replays a day
of real captured traffic — one day of [CIC-IDS2017](docs/REAL_TRAFFIC_EVALUATION.md),
with real background noise and labelled attacks — through the detectors:

| Real traffic (CIC-IDS2017) | Network Defender raised | Outcome |
|---|---|---|
| Benign, before any attack | `arp_spoofing`, `port_scan` | **false positive** |
| Port scan (nmap) | `port_scan` + three more | detected, with noise |
| DDoS (to the web server) | `syn_flood` + `port_scan` | detected, with noise |
| Botnet C2 (ARES) | — nothing — | **missed** |

The detectors catch the real scan and the real flood, but they also
false-positive on benign background traffic, miss a real botnet whose beacon is
not metronomic, and — from a scan's replies — flag the *victim* as the scanner.
None of that was visible against the synthetic corpus; all of it is now a
[recorded limitation](docs/ROADMAP.md). The results are regenerated by
`uv run python scripts/run_real_evaluation.py` and committed to
[`research/real_traffic_evaluation.csv`](research/real_traffic_evaluation.csv).

Saying so here rather than shipping quietly is the point: a control someone
believes in and does not have is worse than one they know they lack.

## Quick start

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/YanalSerhan/Network-Intrusion-Detection-System.git
cd Network-Intrusion-Detection-System
uv sync
uv run network-defender replay tests/data/pcaps/tcp_port_scan.pcap
```

```
3 alert(s) from tcp_port_scan.pcap:

  medium   TCP Port Scan              confidence 0.85  45.155.205.233
           Rule 'TCP Port Scan' matched: 3 condition(s) satisfied.
  high     SynScanDetector            confidence 0.83  45.155.205.233
           SYN Scan detected: 40 unique ports targeted.
  high     TcpPortScanDetector        confidence 0.75  45.155.205.233
           TCP Port Scan detected: 40 unique ports scanned.
```

No privileges, no interface, nothing to configure. Thirteen sample captures
ship in `tests/data/pcaps/`, one per attack —
[docs/EXAMPLE_ATTACKS.md](docs/EXAMPLE_ATTACKS.md) walks through all of them.

### Installing it instead

`uv build` produces a wheel that carries `config/`, `rules/` and the
migrations with it, so the installed command works with nothing else present:

```bash
uv build && uv pip install dist/network_defender-*.whl
network-defender replay path/to/capture.pcap
```

To keep configuration somewhere of your own — `/etc/network-defender`, a
mounted volume, a config-management checkout — point `ND_PROJECT_ROOT` at a
directory holding `config/` and `rules/`. Running from a checkout ignores both
and uses the checkout, so editing a rule always does what it looks like it
does.

## Usage

Three ways to run it, because they need different privileges.

**Replay a capture file** — the fastest way to see a detector work:

```bash
uv run network-defender replay path/to/capture.pcap --settle 30
```

**Serve the API and dashboard** — no capture, so no elevated privileges:

```bash
cd frontend && npm install && npm run build && cd ..   # once, to build the SPA
uv run network-defender api                            # http://localhost:8000
uv run network-defender api --port 9000                # overrides api.port
```

| URL | What it is |
|---|---|
| `/` | A landing page linking to the rest |
| `/dashboard` | The SOC dashboard |
| `/docs` | Swagger UI, with a request builder that works |
| `/redoc` | The same contract as reference prose |
| `/api/v1` | The REST API — [docs/API.md](docs/API.md) has a worked session |
| `/ws/live` | Alerts and counters, pushed as they happen |

**Capture live traffic** — needs `CAP_NET_RAW` (or root) and the interface
named by `capture.interface` in `config/setup.json`:

```bash
sudo -E uv run network-defender sensor
```

The sensor and the API are separate processes on purpose: only the sensor
needs raw-socket access, so the HTTP surface runs with no capture capability
at all. `python -m network_defender` is equivalent and needs no install.

**Or run the whole stack in Docker** — the API and a PostgreSQL database, built
from source:

```bash
docker compose up --build api database      # http://localhost:8000
```

The sensor service, the production hardening overlay, and the capabilities each
container does and does not get are covered in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). For AWS — ECS Fargate, RDS, and a
GitHub Actions deploy over OIDC — see [docs/AWS_DEPLOYMENT.md](docs/AWS_DEPLOYMENT.md).

## Architecture

```mermaid
graph LR
    NIC[Interface] --> Capture[capture]
    Capture --> Parser[parser]
    Parser --> Detect[detectors + rules]
    Detect --> Alerts[alerts · dedupe, score, MITRE]
    Alerts --> DB[(database)]
    Alerts --> Intel[threat intel]
    Intel --> Gate[gatekeeper]
    Gate --> Providers[external providers]
    API[REST API + dashboard] --> SDK[SDK]
    SDK --> DB
```

Two rules hold the design up, and both are checked rather than asserted:

1. **The SDK is the sole entry point.** No router, script or CLI constructs or
   drives a service.
2. **The gatekeeper is the sole outbound path.** There is exactly one HTTP
   call site in the repository, inside a provider that cannot be constructed
   without a gatekeeper.

Full C4 diagrams, the deployment topology, and the four places the code
differs from the original plan: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Project structure

```
src/network_defender/    the library — capture, parser, detectors, rules,
                         services, database, api, sdk, cli, shared
frontend/                React + TypeScript dashboard (Vite)
config/                  detectors.json, setup.json, rate_limits.json
rules/                   YAML signature rules
scripts/                 pcap generation, benchmarks, sensitivity analysis
notebooks/               detection_analysis.ipynb
research/                committed sweep results
tests/                   unit/ mirrors src/; integration/, e2e/, performance/
docs/                    everything listed below
```

There is no `dashboard/`, `models/` or `utils/` package; the developer guide
[says where each of those lives and why](docs/DEVELOPER_GUIDE.md#project-structure).

## Configuration

Everything tunable is in `config/*.json`, versioned and validated at startup.
Secrets are environment variables only — copy `.env-example` to `.env`.

```bash
DATABASE_URL=sqlite:///./network_defender.db
API_KEY=                       # unset means the API is unauthenticated
ABUSEIPDB_API_KEY=             # an absent provider is skipped, not failed
ND__CAPTURE__INTERFACE=eth1    # any config field, addressed by its path
```

Every field in `config/setup.json` can be overridden by an `ND__SECTION__KEY`
environment variable, coerced to the field's type and validated at startup, so
a bad value fails fast and names itself. See
[docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Documentation

| | |
|---|---|
| **Start here** | [Example attacks](docs/EXAMPLE_ATTACKS.md) · [How detections work](docs/DETECTORS.md) · [Dashboard](docs/UI.md) |
| **Running it** | [Deployment](docs/DEPLOYMENT.md) · [AWS deployment](docs/AWS_DEPLOYMENT.md) · [Configuration](docs/CONFIGURATION.md) · [REST API](docs/API.md) · [Observability](docs/OBSERVABILITY.md) · [Credentials](docs/CREDENTIALS.md) |
| **Understanding it** | [Architecture](docs/ARCHITECTURE.md) · [Alert system](docs/ALERT_SYSTEM.md) · [Threat intel](docs/THREAT_INTEL.md) · [Rule schema](docs/RULE_SCHEMA.md) |
| **Judging it** | [Results](docs/RESULTS.md) · [Quality (ISO 25010)](docs/QUALITY.md) · [Threat model](docs/THREAT_MODEL.md) · [Building blocks](docs/BUILDING_BLOCKS.md) · [Detection tuning](docs/DETECTION_TUNING.md) · [Sensitivity method](docs/SENSITIVITY_ANALYSIS.md) · [Cross-validation vs Suricata](docs/CROSS_VALIDATION.md) · [Real-traffic evaluation](docs/REAL_TRAFFIC_EVALUATION.md) · [Roadmap and limitations](docs/ROADMAP.md) |
| **Working on it** | [Contributing](CONTRIBUTING.md) · [Developer guide](docs/DEVELOPER_GUIDE.md) · [Testing](docs/TESTING.md) · [Conventions](docs/CONVENTIONS.md) |
| **Extending it** | [Writing a detector, provider or channel](docs/EXTENDING.md) · [Rule schema](docs/RULE_SCHEMA.md) · [Changelog](CHANGELOG.md) |
| **History** | [PLAN](docs/PLAN.md) · [PRD](docs/PRD.md) · [Code review](docs/CODE_REVIEW.md) · [TODO](docs/TODO.md) |

## Development

```bash
uv sync --all-groups      # runtime, dev and research dependencies
uv run pytest             # full suite with coverage; reports land in reports/
uv run ruff check
uv run mypy
uv run pre-commit install
```

1,550+ tests at 97% branch coverage, gated at 85%. Unit tests mirror the source
tree one directory per package; end-to-end tests replay the sample captures
through the SDK with nothing mocked. Detector changes are additionally checked
by a mutation spot check, because coverage says a line ran and mutation
testing says whether the suite would have noticed it being wrong.

[CONTRIBUTING.md](CONTRIBUTING.md) has the standards and the pull request
process; [docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md) has recipes for
adding a detector or a threat intelligence provider.

## Status

Implementation is complete through Milestone 24. Every push runs the full CI
suite on GitHub Actions:

- **Tests** on Python 3.12 and 3.13 against a real PostgreSQL service, plus the
  performance floors and an independent-engine cross-validation against Suricata.
- **Static analysis** — `ruff` and `mypy --strict` — and the frontend build,
  lint and tests.
- **A Docker image build** with a container-level contract check, and a
  full-stack `docker compose up` asserting health and migrations.
- **Security** — `gitleaks` over tree and history, and dependency auditing of
  both the Python and the npm trees.

Two items remain open by nature rather than omission: **branch protection**
(marking the jobs above as *required* status checks is a repository setting,
not code) and the **Milestone 22 submission review**, a final pass against the
project's own checklist. Known limitations, with measurements — including what
real traffic exposed that the synthetic corpus hid — are in
[docs/ROADMAP.md](docs/ROADMAP.md).

## License

MIT — see [LICENSE](LICENSE).

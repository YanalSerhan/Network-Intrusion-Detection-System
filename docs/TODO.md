# Network Defender — Project TODO

> A production-quality, modular Network Intrusion Detection System (IDS) in Python.
> This TODO follows professional software engineering standards: mandatory design
> docs (PRD/PLAN/TODO), SDK-based architecture, API gatekeeper for external calls,
> TDD with ≥85% coverage, `uv`-managed dependencies, strict lint/config hygiene,
> and a 150-line-per-file limit. Estimated effort: 2–3 months.
>
> Legend: `[ ]` = not started · `[~]` = in progress (edit manually) · `[x]` = done

---

## Milestone 0 — Governance & Mandatory Documentation

- [x] Create GitHub repository `network-defender`
- [x] Add `LICENSE` (MIT or Apache-2.0) and `.gitignore` (Python, Docker, IDE, `.env`)
- [x] Create `docs/` directory (mandatory)
- [x] Write `docs/PRD.md` — Product Requirements Document
  - [x] Project overview, problem statement, target users (SOC analyst / student portfolio)
  - [x] Goals, non-goals, and scope boundaries
  - [x] Success metrics / KPIs (detection accuracy, false-positive rate, latency)
  - [x] Functional & non-functional requirements
  - [x] User stories (e.g., "As a SOC analyst, I want to see live alerts…")
  - [x] Assumptions, dependencies, out-of-scope items
  - [x] Timeline with milestones and expected deliverables
- [x] Write `docs/PLAN.md` — Architecture & Planning Document
  - [x] C4 model diagrams (Context, Container, Component, Code)
  - [x] UML diagrams for key workflows (packet → parser → detector → alert)
  - [x] Deployment diagram (Docker Compose topology)
  - [x] Architecture Decision Records (ADRs) with rationale and trade-offs
  - [x] API contract sketch (endpoints, request/response schemas)
- [x] Write `docs/TODO.md` (this file) and keep it updated as the single source of truth
- [x] Write per-mechanism PRDs (mandatory for each major algorithm/subsystem):
  - [x] `docs/PRD_detection_engine.md` — rule engine + detector algorithms
  - [x] `docs/PRD_threat_intel.md` — enrichment provider architecture
  - [x] `docs/PRD_beaconing_detection.md` — statistical beaconing heuristic
  - [x] `docs/PRD_dns_tunneling.md` — DNS tunneling heuristic
  - [x] `docs/PRD_dashboard.md` — dashboard UX and data flow
- [x] Get design docs reviewed/approved (self-review checklist) before writing code
- [x] Set up a **Prompt Engineering Log** (`docs/PROMPT_LOG.md`) documenting any AI-assisted development: prompts used, context/goal, outputs, iterations, lessons learned

---

## Milestone 1 — Project Setup & Environment

- [x] Install Python 3.12+
- [x] Adopt `uv` as the exclusive package/dependency manager (no `pip install`, no `venv`/`python -m venv` directly)
- [x] Initialize project with `uv init` / `pyproject.toml`
- [x] Configure `pyproject.toml`: name, version (`0.1.0` start), description, license, authors
- [x] Add core dependencies via `uv add`: `scapy`, `fastapi`, `uvicorn`, `sqlalchemy`, `pydantic`, `pyyaml`
- [x] Add dev dependencies via `uv add --dev`: `pytest`, `pytest-cov`, `ruff`, `mypy`, `httpx`
- [x] Generate and commit `uv.lock`
- [x] Configure Ruff in `pyproject.toml` (`line-length = 100`, target `py312`, rule sets `E,F,W,I,N,UP,B,C4,SIM`)
- [x] Configure MyPy (strict mode where feasible)
- [x] Configure `pytest` and `[tool.coverage]` sections (`fail_under = 85`)
- [x] Set up pre-commit hooks (ruff, mypy, pytest quick-check)
- [x] Create `src/network_defender/` package layout (see Project Structure section)
- [x] Create `src/network_defender/__init__.py` exporting public API and `__version__`
- [x] Create `src/network_defender/constants.py` for immutable project constants
- [x] Create `src/network_defender/shared/version.py` starting at version `1.00`
- [x] Create `.env-example` with placeholder values for all secrets/config
- [x] Verify `.env`, `*.key`, `*.pem`, `credentials.json` are in `.gitignore`
- [x] Set up Git branching convention (`main`, `develop`, `feature/*`) and commit message convention
- [x] Write initial `README.md` skeleton (Installation, Usage, badges placeholder)
- [x] Configure GitHub repo settings: branch protection on `main`, required PR reviews

---

## Milestone 2 — Core Architecture & SDK Layer

- [x] Design layered architecture: `External Consumers → SDK → Domain Services → Infrastructure`
- [x] Create `src/network_defender/sdk/sdk.py` as the **single entry point** for all business logic
- [x] Ensure CLI, dashboard, and REST API only call through the SDK layer (no business logic in presentation layers)
- [x] Create `src/network_defender/services/` for domain services (capture, parsing, detection, alerting)
- [x] Create `src/network_defender/shared/config.py` — centralized configuration manager
- [x] Create `src/network_defender/shared/gatekeeper.py` — centralized API Gatekeeper for all outbound calls (threat intel APIs)
  - [x] Implement `ApiGatekeeper.__init__(config: RateLimitConfig)`
  - [x] Implement `execute(api_call, *args, **kwargs)` with pre-call rate-limit check
  - [x] Implement FIFO request queue with configurable max depth
  - [x] Implement backpressure signaling when queue is full
  - [x] Implement retry-with-backoff on transient failures
  - [x] Implement `get_queue_status() -> QueueStatus`
  - [x] Log every outbound API call (service, timestamp, result, latency)
  - [x] Ensure no code path calls external APIs directly, bypassing the gatekeeper
- [x] Design object-oriented structure avoiding code duplication:
  - [x] Extract shared logic into base classes or mixins where 2+ classes repeat behavior
  - [x] Ensure every mixin has a single responsibility and can be tested independently
  - [x] Use the Template Method pattern for repeated structured workflows (e.g., detector lifecycle)
- [x] Define "building block" design contract for each core component (Data Input / Data Output / Data Setup docstring convention)
- [x] Enforce single-responsibility, dependency-injectable, independently testable components across the codebase
- [x] Create `config/setup.json`, `config/rate_limits.json`, `config/logging_config.json` (versioned, `"version": "1.00"`)
- [x] Ensure zero hardcoded values (URLs, ports, thresholds, timeouts, API keys) in source code — all via config or `constants.py`/`Enum`

---

## Milestone 3 — Packet Capture Module (`app/capture/`)

- [x] Design `CaptureService` interface (start/stop/status)
- [x] Implement live capture from a selected network interface via Scapy
- [x] Implement interface auto-discovery / listing
- [x] Implement PCAP file reading (offline analysis mode)
- [x] Implement saving captured traffic to PCAP files
- [x] Implement BPF filter support (user-supplied filter strings)
- [x] Implement protocol-level filtering (allow/deny list)
- [x] Implement human-readable packet summaries
- [x] Add support for capturing: Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP
- [x] Add support for parsing DNS at capture layer (query extraction)
- [x] Add support for HTTP capture (clear-text)
- [x] Add support for HTTPS/TLS metadata-only capture (no decryption)
- [x] Add TLS handshake metadata extraction (ClientHello, SNI, cipher suites)
- [x] Implement graceful shutdown / signal handling for long-running capture
- [x] Implement capture rate limiting / backpressure to avoid overload
- [x] Add configuration for capture buffer size, snaplen, promiscuous mode
- [x] Write capture module docstrings (class, module, and function level)
- [x] Keep every file under the 150-line limit; split by protocol/concern if needed

---

## Milestone 4 — Packet Parser (`app/parser/`)

- [x] Design `PacketParser` interface returning a normalized `ParsedPacket` model (Pydantic)
- [x] Extract timestamp
- [x] Extract source IP / destination IP
- [x] Extract source port / destination port
- [x] Extract protocol identifier
- [x] Extract packet length
- [x] Extract TCP flags (SYN, ACK, FIN, RST, PSH, URG)
- [x] Extract DNS query name and record type
- [x] Extract HTTP method and path
- [x] Extract HTTP Host header
- [x] Extract HTTP User-Agent header
- [x] Extract TLS SNI when available
- [x] Handle malformed/truncated packets gracefully (no crashes)
- [x] Define Pydantic models for each protocol's parsed fields
- [x] Write parser unit tests covering valid, malformed, and edge-case packets
- [x] Benchmark parser throughput (packets/sec) as a baseline for performance tests

---

## Milestone 5 — Rule Engine (`app/rules/`)

- [x] Define YAML rule schema (name, severity, enabled, conditions, window)
- [x] Implement rule loader that auto-discovers and loads every `.yaml` file from `rules/`
- [x] Implement rule validation (schema validation via Pydantic) with clear error messages
- [x] Implement hot-reload of rules without restarting the application
- [x] Implement condition evaluators (equality, threshold, regex, time-window aggregation)
- [x] Support enabling/disabling individual rules via config
- [x] Write example rule files for each detector category (see Milestone 6)
- [x] Write rule engine unit tests (valid rules, invalid schema, disabled rules, edge cases)
- [x] Document the rule YAML schema in `docs/`

---

## Milestone 6 — Detection Engine (`app/detectors/`)

- [x] Design a `BaseDetector` abstract class defining the detector lifecycle (`ingest`, `evaluate`, `emit_alert`)
- [x] Ensure new detectors can be added by subclassing, with zero changes to existing code (Open/Closed Principle)
- [x] Implement TCP Port Scan detector
- [x] Implement SYN Scan detector
- [x] Implement SYN Flood detector
- [x] Implement UDP Flood detector
- [x] Implement ICMP Flood detector
- [x] Implement ARP Spoofing detector (gratuitous ARP / MAC-IP mismatch tracking)
- [x] Implement DNS Tunneling heuristic detector (entropy, query length, request frequency)
- [x] Implement SSH Brute Force detector (failed connection counting per rule window)
- [x] Implement HTTP Brute Force detector (auth failure pattern on web endpoints)
- [x] Implement Beaconing Detection (periodicity/interval-variance analysis on outbound connections)
- [x] Implement Suspicious Port Usage detector (non-standard port / service mismatch)
- [x] Implement Large Data Exfiltration detector (outbound byte-volume thresholds)
- [x] Implement Suspicious Internal Lateral Movement detector (internal-to-internal anomalous connections)
- [x] Implement a detector registry/plugin loader (auto-discovers detector modules)
- [x] Implement per-detector configuration (thresholds, enable/disable, sensitivity)
- [x] Write unit tests for each detector using synthetic/crafted traffic scenarios
- [x] Write integration tests combining rule engine + detectors against sample PCAPs
- [x] Benchmark detector performance under sustained high packet rate

---

## Milestone 7 — Alert System (`app/services/alerts/`)

- [x] Define `Alert` Pydantic model: UUID, timestamp, severity, rule triggered, source IP, destination IP, packet summary, confidence score, MITRE ATT&CK tactic
- [x] Implement severity levels enum: Info, Low, Medium, High, Critical
- [x] Implement MITRE ATT&CK tactic mapping table for each detector
- [x] Implement confidence-score calculation logic per detector type
- [x] Implement alert deduplication / correlation (avoid alert storms for the same event)
- [x] Implement alert persistence to the database
  - [x] `AlertRepository` persistence port + bounded in-memory adapter (SQLAlchemy adapter lands in Milestone 9 behind the same interface)
- [x] Implement alert-to-notification hooks (extensible: email, webhook, Slack — stub interfaces)
- [x] Write unit tests for alert creation, deduplication, and severity assignment

---

## Milestone 8 — Threat Intelligence Enrichment (`app/services/threat_intel/`)

- [x] Design a `ThreatIntelProvider` abstract interface for pluggable providers
- [x] Implement malicious IP lookup provider (via public API, routed through API Gatekeeper)
- [x] Implement ASN lookup provider
- [x] Implement geolocation provider
- [x] Implement WHOIS lookup provider (RDAP — structured JSON over HTTPS)
- [x] Implement reputation score aggregation across providers
- [x] Implement threat intel response caching (TTL-based) to reduce API calls
- [x] Implement provider fallback / circuit-breaker on provider failure
- [x] Store all API keys in `.env`, never in source code
- [x] Write unit tests with mocked HTTP responses for each provider
- [x] Write integration test verifying gatekeeper rate limiting is enforced end-to-end
- [x] Document how to add a new threat intel provider (extension guide — `docs/THREAT_INTEL.md`)
- [x] Enrich alerts on a background worker so enrichment never blocks detection
- [x] Refuse to send private/internal addresses to third-party providers

---

## Milestone 9 — Database Layer (`app/database/`, `app/models/`)

- [x] Design SQLAlchemy models: `Packet`, `Alert`, `Rule`, `ThreatIntelCache`, `Statistics`
- [x] Configure SQLite for development (file-based, versioned migration scripts)
- [x] Configure SQLAlchemy engine abstraction to support PostgreSQL later without code changes
- [x] Implement Alembic (or equivalent) migrations
- [x] Implement repository pattern for data access (decouple services from ORM details)
- [x] Implement database indices for common query patterns (source IP, timestamp, severity)
- [x] Implement data retention/cleanup policy (archiving or pruning old packet records)
- [x] Write unit tests for repository CRUD operations
- [x] Write integration tests against a real (test) SQLite database
- [x] Document schema in `docs/PLAN.md` (ERD or table description)
- [x] Back the threat intel cache with the database so reputation survives restarts
- [x] Persist alert-linked packets only (see ADR 5) — full traffic stays in PCAP
- [x] Run retention and statistics snapshots on a scheduler (`MaintenanceService`) — without it retention never fired and the throughput chart had no data

---

## Milestone 10 — REST API (`app/api/`, FastAPI)

- [x] Design API contract (OpenAPI) for all endpoints before implementation
- [x] Implement `/alerts` endpoints (list, filter, get by ID)
- [x] Implement `/packets` endpoints (list, filter, get by ID)
- [x] Implement `/statistics` endpoints (traffic summary, top talkers, protocol distribution)
- [x] Implement `/rules` endpoints (list, get, enable/disable, reload)
- [x] Implement `/health` endpoint (liveness/readiness)
- [x] Implement `/config` endpoints (read current, non-secret configuration)
- [x] Ensure every endpoint delegates to the SDK layer only — no business logic in route handlers
- [x] Implement request validation via Pydantic models
- [x] Implement pagination for list endpoints
- [x] Implement authentication/authorization stub (API key or JWT) for future hardening
- [x] Implement structured error responses (consistent error schema)
- [x] Auto-generate and publish OpenAPI/Swagger docs (`docs/openapi.json`, `/docs`, `/redoc`)
- [x] Write API tests for every endpoint (happy path + error path)
- [x] Add alert triage (`PATCH /alerts/{id}`) and on-demand enrichment endpoints
- [x] Run the API read-only against the shared database (PLAN.md §4 topology)

---

## Milestone 11 — Dashboard (`app/dashboard/`)

- [x] Choose frontend stack (e.g., React/Vue or server-rendered templates) and document the decision as an ADR (ADR 7)
- [x] Implement live traffic view (WebSocket or polling) — WebSocket, polled server-side (ADR 8)
- [x] Implement packets-per-second live chart
- [x] Implement top source IPs widget
- [x] Implement top destination IPs widget
- [x] Implement protocol distribution chart
- [x] Implement alerts timeline visualization (recent-alerts feed, newest first)
- [x] Implement active alerts panel with severity color-coding
- [x] Implement attack statistics summary panel
- [x] Implement search page (query alerts/packets by filters)
- [x] Implement alert detail view (full alert + related packet data + MITRE mapping)
- [x] Implement raw packet viewer (hex/summary view)
- [x] Implement dark mode toggle
- [x] Ensure responsive layout (desktop/tablet/mobile breakpoints)
- [x] Document UI screen flows and interactions (`docs/UI.md`)
- [x] Apply Nielsen's 10 usability heuristics as a design review checklist
- [x] Perform basic accessibility review (contrast, keyboard navigation, ARIA labels)
- [x] Add a rules management page (list, runtime toggle, reload)
- [x] Write frontend component and hook tests (Vitest + Testing Library)

---

## Milestone 12 — Logging & Observability (`app/utils/logging/`)

- [x] Implement structured (JSON) logging configuration
- [x] Implement separate log streams: application logs, security logs, audit logs
- [x] Implement log rotation and retention policy (opt-in rotating files; stdout by default)
- [x] Implement correlation IDs across capture → detection → alert pipeline for traceability
- [x] Ensure no secrets are ever written to logs (handler-level redaction, incl. tracebacks)
- [x] Write tests verifying log format and required fields
- [x] Add HTTP request correlation middleware honouring inbound `X-Correlation-ID`
- [x] Document logging design in `docs/OBSERVABILITY.md`

---

## Milestone 13 — Configuration Management (`configs/`)

- [x] Create capture configuration (`setup.json` → `capture`: interface, BPF filter, buffer size)
- [x] Create logging configuration file (`config/logging_config.json`)
- [x] Create database configuration (`setup.json` → `database`; URL via `DATABASE_URL`)
- [x] Create rules directory path configuration (`setup.json` → `rules_dir`)
- [x] Create dashboard configuration (`setup.json` → `dashboard`: host, port, theme default)
- [x] Create threat intelligence configuration (providers, cache TTL, breaker; API keys via `.env`)
- [x] Create rate limit configuration (`config/rate_limits.json`) per external service
- [x] Validate all configuration files against Pydantic schemas at startup (`validate_all()`, fail-fast)
- [x] Document every configuration option in `docs/CONFIGURATION.md`
- [x] Support `ND__SECTION__KEY` environment overrides with type coercion
- [x] Report every configuration problem in one pass, naming file, field and value

---

## Milestone 14 — Testing & Quality Assurance

- [x] Adopt TDD workflow (Red → Green → Refactor) for all new modules going forward
- [x] Set up `tests/unit/` mirroring `src/` structure
- [x] Set up `tests/integration/`
- [x] Set up shared fixtures in `tests/conftest.py`
- [x] Write unit tests for packet parser (all protocols + malformed input)
- [x] Write unit tests for rule engine (valid/invalid rules, edge cases)
- [x] Write unit tests for every detector module
- [x] Write unit tests for alert system
- [x] Write unit tests for threat intel providers (mocked)
- [x] Write unit tests for database repositories
- [x] Write API integration tests (FastAPI TestClient)
- [x] Write end-to-end tests using sample/synthetic PCAP files representing each attack type
- [x] Write performance tests (sustained packet throughput, detection latency under load)
- [x] Ensure every public function/class has at least one test
- [x] Ensure both the success path and the failure/error path are tested per module
- [x] Mock all external dependencies (threat intel APIs, filesystem, DB) in unit tests
- [x] Configure and enforce ≥85% global test coverage (`fail_under = 85`)
- [x] Ensure no test file exceeds 150 lines (split into logical suites if needed)
- [x] Add mutation-testing spot-check (optional stretch goal) for critical detectors
- [x] Store expected test outputs / golden files for regression testing where applicable
- [x] Publish coverage and pass/fail reports as CI artifacts

---

## Milestone 15 — Code Quality & Static Analysis

- [x] Achieve zero `ruff check` violations across the codebase
- [x] Achieve zero MyPy errors (or documented, justified `# type: ignore`)
- [x] Verify zero hardcoded config-like values in source code (API URLs, ports, thresholds, secrets)
- [x] Verify every module/class/function has a docstring explaining **why**, not just what
- [x] Verify consistent naming conventions (descriptive variables/functions) project-wide
- [x] Verify DRY principle — no duplicated logic blocks across 2+ files
- [x] Enforce single-responsibility functions (short, focused, one job each)
- [x] Audit all files for the 150-line limit; split oversized files by concern
- [x] Run a full code review pass against the Final Checklist (Milestone 20) — findings in `docs/CODE_REVIEW.md`

---

## Milestone 16 — Security & Secrets Management

- [x] Confirm no API keys, tokens, or passwords exist anywhere in source code or Git history
- [x] Confirm all secrets are read exclusively via environment variables
- [x] Confirm `.env` is git-ignored and `.env-example` is committed with placeholder values
- [x] Implement periodic API key rotation guidance/documentation
- [x] Apply principle of least privilege to any credentials used (DB, threat intel APIs)
- [x] Wire `retention_days` through to the pruner, and add `packets_days` / `statistics_days` — the value is configured, validated and reported by `GET /config`, but the pruner uses its own defaults
- [x] Run a secrets-scanning tool (e.g., `gitleaks`/`truffleHog`) in CI
- [x] Document a basic threat model for Network Defender itself (what it protects against, its own attack surface)
- [x] Add input validation/sanitization on all API and dashboard inputs (prevent injection)
- [x] Fix the gatekeeper's rate limiting (found by the Milestone 15 review, `docs/CODE_REVIEW.md`)
  - [x] Count retried requests against the window — failures currently consume no budget, so an outage fires 4x the configured rate
  - [x] Enforce `requests_per_day`, or remove it from config and docs rather than promising a control that does not exist
  - [x] Make the queue real or make `wait_for_slot()` bounded — `max_queue_depth` is currently unreachable and callers block instead of being shed
  - [x] Guard the window with a lock; the worker thread and the synchronous `/enrich` endpoint share it

---

## Milestone 17 — Docker & Deployment

- [x] Write `Dockerfile` for the application (multi-stage build)
- [x] Write `docker-compose.yml` for development (app + DB + dashboard)
- [x] Write a separate production Docker Compose overlay (Postgres, hardened settings)
- [x] Ensure containers run with least-privilege (non-root user, minimal base image)
- [x] Ensure capture container has correct network capabilities (`NET_RAW`, `NET_ADMIN`) scoped minimally
- [x] Document environment variables required for each deployment mode
- [x] Add health checks to Docker Compose services
- [x] Test full stack startup via `docker compose up` end-to-end

---

## Milestone 18 — CI/CD (GitHub Actions)

- [x] Create workflow: run Ruff lint on every push/PR — today it runs only in the pre-commit hooks, so it is enforced on whoever installed them and a lint failure reaches review
- [x] Create workflow: run MyPy type checks — same gap as Ruff above
- [x] Create workflow: run full test suite with coverage gate (≥85%)
- [x] Create workflow: run security checks (dependency audit, secrets scan)
- [x] Create workflow: build Docker image and verify it starts successfully
- [x] Configure workflow to run on multiple Python versions (3.12, 3.13) if feasible
- [x] Publish coverage badge and CI status badge to `README.md`
- [ ] Gate PR merges on all checks passing (branch protection rule) — the only item here that is a repository setting rather than code, so it cannot be committed. The exact job names to mark required are listed under "Required checks" in `CONTRIBUTING.md`; set them in Settings → Rules → Rulesets.

---

## Milestone 19 — Research, Sensitivity Analysis & Visualization

- [x] Design a sensitivity-analysis process for detector thresholds (e.g., port-scan window, brute-force count)
- [x] Run systematic experiments varying key detector parameters and record precision/recall/false-positive rate
- [x] Build a Jupyter notebook (`notebooks/detection_analysis.ipynb`) analyzing results
- [x] Produce comparison visualizations: precision/recall vs. threshold, ROC-style curves per detector
- [x] Produce heatmaps for parameter sensitivity
- [x] Produce time-series charts of alert volume during simulated attack scenarios
- [x] Summarize findings and recommended default thresholds in `docs/`

---

## Milestone 20 — Documentation Finalization

- [x] Write comprehensive `README.md`: overview, features, architecture diagram, folder structure, installation, quick start, screenshots, usage examples
- [x] Write "Threat Model" documentation section
- [x] Write "Example Attacks" walkthrough (how to simulate each detected attack type)
- [x] Write "How Detections Work" explainer per detector
- [x] Publish full API documentation (OpenAPI/Swagger link + narrative guide)
- [x] Write Developer Guide (project structure, how to add a new detector/provider)
- [x] Write Contribution Guide (coding standards, PR process, branch naming)
- [x] Write Future Roadmap section (planned features, known limitations)
- [x] Add architecture diagrams (C4, deployment) to `docs/`
- [x] Add annotated screenshots of the dashboard
- [x] Cross-check README against actual behavior (no stale instructions)
- [x] Fill in the README's usage section — it currently holds a placeholder, not a start command
- [x] Document the project structure, mapping the checklist's `dashboard/`, `models/` and `utils/` onto where they actually live
- [x] Redraw the PLAN.md Level 3 diagram — it predates the detector base classes added in Milestone 15
- [x] Correct `PRD_detection_engine.md`: detectors are discovered in `detectors/impl/`, not `detectors/`
- [x] Backfill `PROMPT_LOG.md` — one entry covers Milestone 0, against 70+ commits since

---

## Milestone 21 — Packaging, Versioning & Extensibility

- [x] Package the project as an installable Python package (`pyproject.toml` metadata complete: name, description, license, authors, dependencies with pinned versions)
- [x] Verify `src/network_defender/__init__.py` exposes public API and `__version__`
- [x] Verify all imports are relative/package-qualified (no absolute path imports) — settled on absolute, enforced by ruff TID252, and documented in `docs/CONVENTIONS.md`
- [x] Start global version at `1.00`; bump on meaningful changes; keep code, config, and rate-limit versions in sync
- [x] Add a plugin/extension architecture for detectors and threat intel providers (documented extension points, lifecycle hooks)
- [x] Document how to extend Network Defender without modifying core code
- [x] Verify components are reusable, decoupled, and independently testable (building-block review)
- [x] Make `time_window_seconds` real: each detector expires its own state on its own window rather than every detector sharing `detection.evaluation_interval_seconds`
- [x] Replace the tumbling evaluation window with a sliding one, so a detection no longer depends on where a burst falls relative to a boundary fixed at process start
- [x] Re-measure the sweep against the fixed windows and apply the resulting configuration. Supersedes the interim plan of raising `detection.evaluation_interval_seconds` to 60: with per-detector windows live the interval is no longer a detection parameter, so it stays at 5.0 and four thresholds move instead
- [x] Give `DnsTunnelingDetector` a registered-domain allowlist and `DataExfiltrationDetector` a destination classification — the corpus shows neither is separable from its benign twin by threshold alone
- [x] Fix `rules/tcp_port_scan.yaml`: it counts SYN packets, not unique destination ports, so it labels a SYN flood, an SSH brute force, a bulk transfer and lateral movement as port scans. Either give the rule schema a distinct-value threshold or retire the rule, which the heuristic detector already covers correctly — see `docs/EXAMPLE_ATTACKS.md`
- [x] Make a threshold rule fire once per window rather than once per packet past the threshold: `hits >= threshold` stays true for the rest of the window, so `lateral_movement.pcap` raises twelve alerts for one behaviour
- [x] Map project quality against ISO/IEC 25010 characteristics (functional suitability, performance efficiency, compatibility, usability, reliability, security, maintainability, portability) and document gaps

---

## Milestone 22 — Final Submission Checklist

- [ ] `README.md` complete and accurate at repo root
- [ ] `docs/PRD.md`, `docs/PLAN.md`, `docs/TODO.md` present and current
- [ ] Per-mechanism PRDs present for detection engine, threat intel, beaconing, DNS tunneling, dashboard
- [ ] Architecture diagrams present and match implementation
- [ ] Prompt Engineering Log present and current (if AI-assisted)
- [ ] All source files under 150 lines with meaningful names and full docstrings
- [ ] Clear separation of concerns across `capture/`, `parser/`, `detectors/`, `rules/`, `dashboard/`, `database/`, `api/`, `models/`, `services/`, `utils/`
- [ ] SDK layer is the sole entry point for all business logic
- [ ] API Gatekeeper mediates all outbound threat-intel API calls with enforced rate limits and queueing
- [ ] No code duplication; shared logic factored into base classes/mixins
- [ ] TDD followed; every public function has ≥1 test; happy-path and error-path both covered
- [ ] Global test coverage ≥85%, verified in CI
- [ ] `ruff check` passes with zero violations
- [ ] No hardcoded values anywhere in source code
- [ ] All configuration in versioned files outside source code
- [ ] No secrets in code or Git history; `.env-example` present and current; `.gitignore` correct
- [ ] `uv` used exclusively for dependency/package management; `uv.lock` and `pyproject.toml` present
- [ ] Sensitivity analysis notebook and visualizations included
- [ ] Dashboard supports dark mode and is responsive
- [ ] Dockerfile and Docker Compose (dev + prod) build and run successfully
- [ ] GitHub Actions CI passes (lint, type-check, tests, coverage, security scan, Docker build)
- [ ] Git history is clean with meaningful commit messages and tagged releases
- [ ] Final review against ISO/IEC 25010 quality characteristics completed

---

## Milestone 23 — External Cross-Validation

Beyond the original plan. The detectors were measured only against a corpus
this project built and scores itself; this milestone replays that corpus
through a second, independent engine (Suricata) and compares the verdicts. See
`docs/CROSS_VALIDATION.md`.

- [x] Author a Suricata rule set at the detectors' own operating points (`config/suricata/network-defender.rules`)
- [x] Build a harness that replays the corpus through both engines and folds their findings to one category vocabulary (`scripts/crossval/`)
- [x] Commit deterministic, reproducible results (`research/cross_validation.csv`)
- [x] Document the method, the three findings, and what it does not establish (`docs/CROSS_VALIDATION.md`)
- [x] Guard the comparison in CI: skip cleanly without Suricata, assert the corroboration/gap/benign contracts with it

---

## Milestone 24 — Evaluation on Real Traffic

Beyond the plan, and the first time the detectors meet traffic this project did
not make: one day of CIC-IDS2017. See `docs/REAL_TRAFFIC_EVALUATION.md`.

- [x] Fetch-and-verify + slice recipe for one real capture, committed without the 8 GB file (`scripts/realtraffic/`)
- [x] Replay real slices through the detectors and score against the dataset's labels (`scripts/run_real_evaluation.py`, `research/real_traffic_evaluation.csv`)
- [x] Write up the findings honestly — benign false positives, the missed botnet, backscatter, over-firing (`docs/REAL_TRAFFIC_EVALUATION.md`)
- [x] Record the real-traffic findings as known limitations (`docs/ROADMAP.md`)

---

## Milestone 25 — Cloud Deployment (AWS)

Beyond the plan. Phase 1: the API and dashboard on managed AWS infrastructure,
deployed from CI without stored credentials. The packet sensor (Phase 2, VPC
Traffic Mirroring) and cloud-native findings (Phase 3) are documented but not
built. See `docs/AWS_DEPLOYMENT.md`.

- [x] Terraform for the API/dashboard stack — ECS Fargate, ALB, RDS PostgreSQL, Secrets Manager, ECR (`deploy/aws/`)
- [x] GitHub Actions deploy via OIDC with no stored AWS keys, guarded by a test (`.github/workflows/deploy.yml`)
- [x] Document the architecture, cost, OIDC trust, and the Phase 2/3 path (`docs/AWS_DEPLOYMENT.md`)

---

## Milestone 26 — Deployment Polish (self-hosted docs, demo seed)

Before Phase 2. Two things a live deployment surfaced: the API docs were blank
under the strict CSP, and a fresh cloud stack had nothing to show. See
`docs/AWS_DEPLOYMENT.md`.

- [x] Self-host Swagger UI and ReDoc so `/docs` and `/redoc` render under the strict CSP, with no CDN and no inline script (`api/docs_ui.py`, `api/docs_assets/`); verified in a real browser
- [x] Scope the one CSP exception ReDoc needs to the `/redoc` response, leaving the application's own policy untouched
- [x] Bundle the sample captures in the image and document a one-off ECS task that replays one into RDS to populate the dashboard (`docs/AWS_DEPLOYMENT.md`)
- [x] Add an `api_auth_enabled` switch so a self-contained demo can show the dashboard with data

---

## Milestone 27 — Frontend Design System & Visual Refinement

The frontend works, is accessible, and already themes through semantic tokens
in `frontend/src/styles/theme.css` — but its visual language is functional
rather than crafted. This milestone treats the whole surface as one designed
system — the React dashboard and its pages, the shared components, the root
landing page, and the self-hosted API docs — and raises it to something
professional, modern and elegant, without losing the token discipline and the
accessibility commitments (skip links, ARIA structure, AA contrast, colour
never the only signal) already in place.

**Design foundation**

- [ ] Write a short design-principles note (voice, density, personality, when to use motion and colour) that the pages are then held to, so "modern and elegant" is a standard rather than a mood
- [x] Rework the token system in `theme.css` into deliberate scales: spacing, a typographic scale (size, weight, line-height), elevation/shadow, radii and motion — all semantic, defined for both themes
- [ ] Settle the colour system: a refined neutral ramp, one brand accent with tints and shades, and the severity ramp re-verified for WCAG AA contrast on both surfaces
- [x] Choose a typeface — a self-hosted pairing (CSP-safe, no CDN) or a deliberate system-font stack — and set up fluid, responsive type

**Layout & navigation**

- [x] Redesign the app chrome (header, primary nav, theme toggle, live-connection status) into a confident modern shell, keeping the skip link and ARIA landmarks
- [x] A responsive layout system with consistent page gutters and max-width that reads well from phone to wide desktop, with no horizontal scroll at any breakpoint

**Pages**

- [x] Overview: a dashboard that reads at a glance — stat tiles, the packets-per-second chart, top sources and destinations, protocol mix, recent alerts — with real visual hierarchy
- [x] Alerts: a scannable triage view with filtering, severity treatment and a density suited to working a queue
- [x] Alert detail: a clear record an analyst can act from — evidence, MITRE mapping, threat intelligence, captured packets
- [x] Rules: a legible management and status view for the signature rules
- [ ] Root landing page (`api/landing.py`): bring it into the same design language as the app rather than a separate look

**Components**

- [x] Refine the shared components to one consistent spec: Card, SeverityBadge, ConnectionBadge, BarList, AlertTable, PacketViewer, ThreatIntelPanel (StatTile was removed — the Overview leads with a triage queue rather than a tile row)
- [ ] Give the charts (PpsChart, BarList) a proper data-visualisation treatment — considered categorical/sequential colour, axes, legends and tooltips (follow the dataviz guidance)
- [ ] Design the loading / empty / error states (`States.tsx`): skeletons, meaningful empty states, recoverable errors — not framework defaults

**Cross-cutting**

- [ ] Purposeful motion and micro-interactions, honouring `prefers-reduced-motion`
- [x] Dark and light themes polished to parity; confirm the pre-paint theme script still prevents a flash of the wrong theme
- [x] Accessibility pass: focus-visible treatment, keyboard flows, labels, and target sizes to WCAG 2.2 AA
- [ ] Theme the self-hosted Swagger/ReDoc to the brand (CSP-safe) so `/docs` matches the rest of the surface

**Verification**

- [x] Screenshot every page in both themes at phone, tablet and desktop widths and review them as a set for consistency
- [x] Keep the frontend lint, type-check and tests green; add visual checks where they earn their place
- [ ] Hold the bundle-size budget and the accessibility/Lighthouse scores — elegance that regresses either is not finished

---

## Milestone 28 — Cloud Phase 2: Live Detection (VPC Traffic Mirroring)

Turns the AWS deployment from a management surface into an IDS watching real
cloud traffic. Gated behind `enable_phase2` so Phase 1 stays cheap. Authored to
AWS best practice and validated on `terraform apply` against a real account
(live packet infrastructure cannot be tested short of running it). See
`docs/AWS_DEPLOYMENT.md`.

- [x] A sensor EC2 instance that builds a VXLAN decap interface and runs the sensor container against it, writing alerts to the same RDS the dashboard reads (`deploy/aws/phase2_compute.tf`, `templates/sensor_userdata.sh.tftpl`)
- [x] A watched workload EC2 (a Fargate ENI cannot be a mirror source), with a baseline web server and `nmap`, reachable over SSM — no SSH keys (`templates/workload_userdata.sh.tftpl`)
- [x] A VPC Traffic Mirror filter, target and session copying the workload's traffic to the sensor (`deploy/aws/phase2_mirroring.tf`)
- [x] Let the sensor reach RDS, and publish a `:latest` image tag the sensor tracks (`deploy/aws/network.tf`, `.github/workflows/deploy.yml`, guarded by a test)
- [x] Document the run, a scan-to-detection demo walkthrough, and a troubleshooting section for the fragile parts — VNI match, MTU, the capability model, interface naming (`docs/AWS_DEPLOYMENT.md`)
- [ ] Validate end to end on a real account: apply, scan the workload, confirm the alert reaches the dashboard — the one step this environment cannot do

---

## Milestone 29 — Evidence, Resilience, Architecture & Demo

The system is built, validated and deployed; this milestone makes the evidence
legible to someone judging it from the outside — concrete numbers, demonstrated
failure behaviour, one clear picture, and a short video of it running. Parts
already exist (the sensitivity sweep's precision/recall/false-positive rate, the
performance suite's latency and throughput budgets, the threat-intel circuit
breaker, the C4 diagrams); the work here is to measure what is missing,
consolidate, and present it well.

**1. Measurable detection results — a published results table** — done, in
[RESULTS.md](RESULTS.md).

- [x] Consolidate per-detector precision, recall and false-positive rate from the sensitivity sweep into one headline results table (`scripts/run_results_digest.py` → `research/detection_results.csv`; published as the table in `RESULTS.md`, and covering `SuspiciousPortDetector`, which has no threshold axis and was therefore absent from the sweep)
- [x] Publish the per-packet detection latency (p95/p99) the performance suite already measures as reported figures, not only as test floors
- [x] Publish sustained throughput (packets/sec) through capture → parse → detect from the throughput suite — reported per stage, which showed parsing to be the bottleneck by nearly an order of magnitude
- [x] Measure and report CPU and memory consumption under a representative load — added `scripts/run_performance_benchmark.py` and `scripts/perf/`; resident growth over a run is the figure that matters for a long-lived sensor, and it is 0.11 MiB
- [x] Gather it into a single results section in the docs, stating the corpus and method so the numbers are honest and reproducible — including which figures reproduce to the byte and which are a timing on one machine

Done alongside it, because the table was not worth publishing over the corpus
that existed:

- [x] Grow the labelled corpus from 49 cases to **110** (56 attack, 54 benign), so every detector has 3–10 positive samples instead of 1–4 and the benign cases land inside the range the attacks occupy
- [x] Record the two detection blind spots the new cases exposed — hex-encoded DNS tunnelling cannot exceed the entropy threshold at any setting, and a password spray against a JSON session endpoint matches none of the HTTP detector's path markers — as positive cases, so recall pays for them
- [x] Correct `UNSEPARABLE_BY_THRESHOLD` from five detectors to the nine the data shows, move it to `scripts/sensitivity/overlaps.py`, and add `tests/unit/sensitivity/test_overlaps.py` so prose about numbers cannot drift from them again
- [x] Seed a demonstration database past a hundred alerts (`scripts/seed_demo_database.py`, ~160 from a few dozen sources), since fourteen rows cannot show what the dashboard is for

**2. Demonstrate resilience — behaviour under failure**

- [ ] PostgreSQL unavailable: readiness returns 503 while liveness stays up, and the process recovers when the database returns — demonstrate, with a test
- [ ] Threat-intel provider times out: the gatekeeper's circuit breaker opens, enrichment is skipped, and detection continues (the breaker exists — show it under an induced timeout)
- [ ] Sensor restart: capture resumes cleanly and no duplicate alerts are raised for in-flight windows
- [ ] Traffic spike: the capture rate limiter sheds load within its budget rather than exhausting memory
- [ ] WebSocket client disconnects: the live feed reconnects with backoff and the server reclaims the connection
- [ ] Malformed packets: the parser records a failure and continues (it already counts failures) — demonstrate under fuzzed input that the pipeline never goes down
- [ ] Write a short resilience document: each failure mode, the expected behaviour, and how it is verified

**3. One clear architecture diagram** — done, in
[ARCHITECTURE.md](ARCHITECTURE.md#deployment).

- [x] Draw a single diagram of the whole deployed system: AWS VPC, Traffic Mirroring, the EC2 sensor and VXLAN decapsulation, the detection pipeline, FastAPI, RDS PostgreSQL, the React dashboard, and the GitHub-Actions deployment path (`docs/diagrams/deployed-system.mmd` → `docs/images/deployed-system.svg`). The sensor's pipeline is one box in it on purpose — the picture answers *where things run*, and drawing the four stages inside it made the figure twice as wide and no clearer
- [x] Keep it rendered and checked, and link it from the README as the first picture to open — `scripts/render_diagrams.mjs` renders it, and the claim ARCHITECTURE.md had made since it was written is now a `quality` job: it also renders every fenced mermaid block in the documentation, so a diagram that will not parse fails CI instead of appearing as an error box on GitHub

Found while doing it:

- [x] Catch a *stale* picture, which is worse than a missing one: the renderer stamps the source's digest into the SVG, so `tests/unit/architecture/test_diagrams.py` can check that the committed picture matches its source without a browser. Comparing rendered bytes instead would fail spuriously — text metrics differ between machines
- [x] Correct a stale claim the new diagram sat next to: ARCHITECTURE.md's deployment section still said Milestone 17 was unimplemented and that no Dockerfile or Compose file existed

**4. A short demonstration video**

- [ ] Record a 2–3 minute walkthrough: the system running in AWS, mirrored traffic reaching the sensor, a detection firing, the alert appearing in the dashboard, and the same alert retrieved historically through the REST API
- [ ] Link it near the top of the README so a reviewer can watch it work in under three minutes

---

## Milestone 30 — Operational Monitoring (health, metrics, SLOs, alerting)

The system has readiness (`/api/v1/health`) and liveness (`/api/v1/health/live`)
probes, exposes capture drop *counts* in the health payload, and samples
packets-per-second for the dashboard — but it does not present the canonical
operational surface an operator expects: short-named probes, a scrapeable
metrics endpoint, explicit SLOs, and alerting when they are breached. The
building blocks exist; this milestone turns them into an operations story.

- [ ] Expose `/healthz` (liveness) and `/readyz` (readiness) as canonical aliases of the existing probes, so orchestrators and uptime checks find them where they look
- [ ] Add a Prometheus-format `/metrics` endpoint exposing the signals that matter operationally: capture **drop rate** (derived from the existing counters), **seconds-since-last-packet**, packets/sec, parse-failure rate, alerts raised, detector-evaluation latency, database up/down, and threat-intel circuit state
- [ ] Track and expose **seconds-since-last-packet** — a silent sensor receiving nothing is the failure a cumulative packet counter hides, and the single most important freshness signal for an IDS
- [ ] Define SLOs explicitly and write them down: capture freshness (seconds-since-last-packet under a threshold), drop rate under a budget, API availability and latency
- [ ] Alert on SLO breach — CloudWatch metric alarms (or Prometheus alerting rules) with an SNS topic, wired into `deploy/aws/` so a mirror session dying or the sensor going silent pages someone
- [ ] Document the operational surface in `docs/OBSERVABILITY.md`: the endpoints, every exported metric and its meaning, the SLOs, and what each alarm indicates

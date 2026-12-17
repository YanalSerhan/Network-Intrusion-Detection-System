# Changelog

One number for the whole project, declared in
`src/network_defender/shared/version.py` and derived everywhere else. It moves
when behaviour someone outside this repository depends on changes: the package
surface in `__init__.py`, the REST API, the configuration schema, or what a
detector does with the same traffic.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions are [PEP 440](https://peps.python.org/pep-0440/); note that `1.00`
normalises to `1.0` in installed distribution metadata.

## [Unreleased]

The version does not move: nothing an outside caller depends on changed — no
package surface, REST API, configuration schema or detector behaviour. These
are additions alongside the system, not to it.

### Added

- **Cloud Phase 2 — live detection (Milestone 28).** The AWS deployment can now
  watch real traffic, not just serve a dashboard: `enable_phase2 = true`
  provisions a sensor EC2 that decapsulates VPC-mirrored traffic on a VXLAN
  interface and runs the sensor container against it, a small workload EC2 to
  watch, and the traffic-mirror session between them, all reached over SSM
  (`deploy/aws/phase2_*.tf`, `templates/`). Alerts land in the same RDS the
  dashboard reads. Off by default, so Phase 1 stays cheap. Authored to best
  practice and validated on apply; `docs/AWS_DEPLOYMENT.md` has the demo
  walkthrough and a troubleshooting section for the live-packet parts.
- **A demo seed for the cloud dashboard (Milestone 26).** The image now bundles
  the sample captures at `/opt/samples/`, and `docs/AWS_DEPLOYMENT.md` documents
  a one-off ECS task that replays one into RDS so a fresh deployment can show
  real detections before a live sensor exists. An `api_auth_enabled` Terraform
  variable lets a throwaway demo run the API open so the dashboard displays that
  data without an authenticating proxy.
- **AWS deployment, Phase 1 (Milestone 25).** Terraform (`deploy/aws/`) for the
  API and dashboard on ECS Fargate behind an ALB, backed by RDS PostgreSQL,
  with secrets in Secrets Manager and images shipped from GitHub Actions over
  OIDC — no stored AWS keys (`.github/workflows/deploy.yml`, guarded by
  `tests/unit/deployment/test_deploy_workflow.py`). The managed-PostgreSQL swap
  is painless because the app already takes its database as components. The
  packet sensor (VPC Traffic Mirroring) and cloud-native findings are
  documented as Phases 2–3 but not built. See `docs/AWS_DEPLOYMENT.md`.
- **Evaluation against real traffic (Milestone 24).** The detectors were
  replayed against one day of CIC-IDS2017 — real captured traffic, not this
  project's synthetic corpus (`scripts/realtraffic/`,
  `research/real_traffic_evaluation.csv`, `docs/REAL_TRAFFIC_EVALUATION.md`).
  It caught the real scan and flood but exposed what the synthetic corpus hid:
  false positives on benign background traffic, a real botnet missed because
  its C2 beacon is not metronomic, and a scan's victim flagged as a scanner
  from its own replies. All recorded as known limitations in `docs/ROADMAP.md`.
  The 8.8 GB capture is not committed — the recipe and results are.
- **Cross-validation against Suricata (Milestone 23).** The detectors were
  measured only against a corpus this project builds and scores itself. The
  same captures now replay through Suricata, an independent IDS configured to
  the detectors' own operating points, and the verdicts are compared
  (`scripts/crossval/`, `research/cross_validation.csv`,
  `docs/CROSS_VALIDATION.md`). Where a signature can be written the two engines
  corroborate; three attack classes (ARP spoofing, DNS tunnelling, beaconing)
  cannot be expressed as a signature at all; and the comparison surfaced that
  the shipped data-exfiltration threshold leaves Network Defender silent on its
  own sample capture.
- **npm dependency auditing in CI.** The `dependency-audit` job audited only
  the Python tree; it now audits the dashboard's npm tree too, at `moderate`
  for shipped code and `high` for build tooling, guarded by
  `tests/unit/deployment/test_security_workflow.py`.

### Fixed

- **`/docs` and `/redoc` rendered blank under the strict CSP (Milestone 26).**
  FastAPI's built-in docs load Swagger UI from a CDN and bootstrap it with an
  inline script, both refused by `default-src 'self'`, so the pages had been
  blank in every deployment. Swagger UI and ReDoc are now vendored into the
  package and served from this origin with an external init script; the global
  CSP is unchanged, and the one exception ReDoc needs is scoped to the `/redoc`
  response. Verified rendering in a real browser with zero CSP violations.
- **The Docker stack job read the wrong level of the health payload** and
  failed with `KeyError: 'dialect'` on a healthy stack; the assertion moved to
  `scripts/ci/assert_stack_health.py`, tested against a real payload.
- **Dashboard dependency advisories**, including two critical issues in the
  test runner; `npm audit` now reports zero across the tree.

## [1.00] — Milestone 21

First version worth numbering. The milestones before this one built the
system; this one made it a package, and found that several things it claimed
to do it did not.

### Fixed

- **Detector windows were not implemented.** Twelve detector configurations
  declared a `time_window_seconds` that no code read: state was cleared by
  `evaluate()`, so every detector's real window was the shared
  `detection.evaluation_interval_seconds` — five seconds, against declared
  windows of up to an hour. Mean recall across the twelve tunable detectors
  was **0.41, with five detectors at 0.00**. Each detector now slides its own
  window over capture time.
- **Windows were tumbling and anchored to process start.** Whether a burst was
  detected depended on when the sensor happened to have been started. Windows
  now slide over packet timestamps, so a replay of the same capture gives the
  same answer every time.
- **A sustained attack was one alert per evaluation.** Detectors and signature
  rules both report a given key once per episode now, and re-arm when the
  condition clears.
- **`rules/tcp_port_scan.yaml` counted SYN packets, not ports**, so it labelled
  a SYN flood, an SSH brute force, a bulk transfer and lateral movement as
  port scans. The rule schema gained `distinct_field`; each shipped rule now
  fires on its own capture and no other.
- **The wheel did not run.** `config/`, `rules/` and `migrations/` were not in
  it, and the project root was inferred from this file's location — the
  interpreter's `lib/` directory once installed. The wheel now carries them,
  and `ND_PROJECT_ROOT` overrides.
- **`network-defender replay` printed the whole alert database**, not the
  capture's own findings, so replaying several files in a row reported all of
  them each time.
- **`DataExfiltrationDetector` counted internal transfers.** A nightly backup
  to an internal file server is not exfiltration; only bytes leaving the
  estate are counted now.

### Changed

- Four thresholds retuned against the working windows: `SynFloodDetector`
  100 → 40, `UdpFloodDetector` 200 → 75, `IcmpFloodDetector` 50 → 20,
  `SshBruteForceDetector` 10 → 12. Mean recall **0.41 → 0.74**. See
  [docs/DETECTION_TUNING.md](docs/DETECTION_TUNING.md).
- `detection.evaluation_interval_seconds` stays at 5.0 and is no longer a
  detection parameter: it decides how soon an alert surfaces, not whether it
  is found. The earlier recommendation to raise it to 60 is withdrawn.
- Imports are absolute and package-qualified throughout, enforced by ruff.
- Version is declared once and derived everywhere else.

### Added

- A public package surface: fourteen documented names in `__init__.py`,
  pinned by tests.
- `DnsTunnelingDetector.allowed_domains` and
  `DataExfiltrationDetector.allowed_destinations`, both shipping empty — the
  mechanism is the deliverable, the list is the operator's.
- Complete distribution metadata: classifiers, keywords, URLs, PEP 639
  licence, and an explicit sdist file list.

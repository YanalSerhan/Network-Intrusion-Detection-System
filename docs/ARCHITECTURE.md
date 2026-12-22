# Architecture

The system as built. [PLAN.md](PLAN.md) is the design document written at
Milestone 0 and kept as a record of what was intended; where the two differ,
this file is the one that matches the code, and the differences are called out
below rather than quietly reconciled.

Every diagram here renders, and that is enforced rather than remembered:
`node scripts/render_diagrams.mjs` renders every fenced mermaid block in this
repository's documentation and fails on the first one that will not parse. A
diagram that fails to parse is an error box on GitHub, and nobody reads a
document's source to find out whether its picture arrived.

## Two rules the whole design rests on

**The SDK is the sole entry point.** No router, script or CLI constructs or
drives a service; they call `NetworkDefenderSDK`. That is what keeps the REST
API, the dashboard and anything embedding this library from drifting apart,
and it is checked: a repository-wide search for the seven service classes
outside `sdk/` and `services/` finds none.

The boundary is about *behaviour*, not about namespaces. Routers and
repositories do import model types from `services/*/models.py` — `Alert`,
`ThreatIntelResult`, `ProviderResult` — because those are the data contract
and copying them would be worse. Importing a type is not reaching past the
SDK; calling a service is.

**The gatekeeper is the sole outbound path.** Every external call goes through
`ApiGatekeeper`, which owns the rate limits, the queue and the circuit
breaker. A provider cannot be constructed without one. A search for `httpx`,
`requests`, `urllib` and `aiohttp` across the repository finds exactly one
call site, inside a provider that already holds a gatekeeper.

## Level 1 — Context

```mermaid
graph TD
    Analyst((SOC analyst)) -->|reads alerts, triages| Dashboard[Dashboard SPA]
    Operator((Operator)) -->|configures, deploys| Sensor
    Dashboard -->|HTTP + WebSocket| API[Network Defender API]
    Sensor[Network Defender sensor] -->|writes alerts| DB[(Database)]
    API -->|reads| DB
    Tap[Network tap or SPAN port] -->|copies traffic| Sensor
    Sensor -->|IP reputation, geolocation, RDAP| Intel[Threat intelligence providers]
```

The sensor is passive. It never transmits on the monitored segment, which is
what lets it sit on a tap and what makes "does it drop packets" the only
availability question worth asking about it.

## Level 2 — Containers

```mermaid
graph TD
    subgraph Sensor process
        Capture[capture · Scapy AsyncSniffer]
        Parser[parser · ParsedPacket]
        Detection[detectors + rules]
        Alerts[alerts · dedupe, score, MITRE]
        Intel[threat_intel · enrichment worker]
        Maintenance[maintenance · retention, statistics]
    end
    subgraph API process
        Routers[api · FastAPI routers]
        Live[live · WebSocket broadcaster]
        Static[dashboard · built SPA]
    end
    SDK[sdk · NetworkDefenderSDK]
    DB[("database · SQLAlchemy + Alembic")]
    Gatekeeper[shared · ApiGatekeeper]

    Capture --> Parser --> Detection --> Alerts --> DB
    Alerts --> Intel
    Intel --> Gatekeeper --> External[External providers]
    Maintenance --> DB
    Routers --> SDK --> DB
    Live --> SDK
    Static -->|/api/v1| Routers
```

The two processes are separate on purpose, and the reason is in
`api/app.py`'s docstring: the API starts only the database service, so it
needs no `CAP_NET_RAW` and can be restarted or scaled without dropping a
packet, because nothing is capturing in it.

## Level 3 — Components

### The capture pipeline

```mermaid
graph LR
    NIC[Interface] --> Sniffer[AsyncSniffer<br/>BPF filter]
    Sniffer --> Callback[packet callback]
    Callback --> Parse["PacketParser.parse_safe()"]
    Parse --> Rules[RuleEngine · YAML signatures]
    Parse --> Detectors[13 heuristic detectors]
    Rules --> Dispatch[alert dispatch]
    Detectors -->|on a timer| Dispatch
    Dispatch --> Dedup[deduplication window]
    Dedup --> Score[confidence + MITRE]
    Score --> Repo[AlertRepository]
    Repo --> DB[(alerts, packets)]
```

`parse_safe` swallows a malformed packet rather than raising, and one
detector's exception is caught and logged rather than stalling the loop. Both
are deliberate: a sensor that stops on the first strange packet is a sensor an
attacker can turn off by sending one.

PCAP replay reuses the same callback rather than a parallel path, which is why
the end-to-end tests exercise the code that runs in production.

### Detection

See [PLAN.md §2 Level 3](PLAN.md) for the class hierarchy and
[DETECTORS.md](DETECTORS.md) for what each detector measures.

### Threat intelligence

```mermaid
graph TD
    Alert[New alert] --> Eligible{"Eligible?<br/>routable, not private"}
    Eligible -->|no| Skip[skipped]
    Eligible -->|yes| Queue[enrichment queue]
    Queue --> Worker[enrichment worker]
    Worker --> Cache{In cache?}
    Cache -->|hit| Merge[aggregate verdicts]
    Cache -->|miss| Breaker{Circuit closed?}
    Breaker -->|open| Merge
    Breaker -->|closed| Gate[ApiGatekeeper]
    Gate -->|rate limit, queue| Provider[Provider · ip-api, RDAP, AbuseIPDB]
    Provider --> Merge --> Store[(enrichment)]
```

Enrichment is asynchronous and best-effort by design: an alert is worth
raising whether or not a third party is reachable, so an outage degrades
enrichment rather than detection. [THREAT_INTEL.md](THREAT_INTEL.md) has the
details.

### API and dashboard

```mermaid
graph TD
    Browser --> Middleware[correlation + security headers]
    Middleware --> Auth{API key configured?}
    Auth -->|yes| Check[X-API-Key, compared in constant time]
    Auth -->|no| Routers
    Check --> Routers[alerts · packets · statistics · rules · health · config]
    Routers --> SDKLayer["SDK operations (no business logic in a handler)"]
    Browser -->|WebSocket| Broadcaster[LiveBroadcaster]
    Broadcaster --> SDKLayer
    Browser -->|"/dashboard/*"| SPA[SPA with history fallback]
```

## Level 4 — Code

The one path worth reading at this level is a packet becoming an alert. It is
three calls deep and every hop is synchronous:

`CaptureService._on_packet` → `PacketParser.parse_safe` →
`DetectionService.process_packet` → (`RuleEngine.evaluate` immediately, and
`BaseDetector.ingest` accumulating) → `PeriodicEvaluator` →
`BaseDetector.evaluate` → `dispatch_detector_alert` → `AlertService.handle` →
`AlertRepository.create`.

`ingest` is on the hot path and must be cheap — a counter update, not a
decision. The decision lives in `evaluate`, which runs on a timer. Ingest
throughput measures tens of thousands of packets per second against a 500
pkt/s floor; [TESTING.md](TESTING.md) explains why the floor is set well below
the measurement.

**That figure is the fast half of the pipeline, and quoting it alone is
misleading.** Parsing is the ceiling: Scapy dissects on the order of a
thousand packets per second, so end to end the sensor is a
thousand-packet-per-second device whatever the detectors can absorb. Detection
being two orders of magnitude faster than parsing is why `ingest` staying
cheap is a rule rather than a worry, and it is also why optimising a detector
would buy nothing. [QUALITY.md](QUALITY.md) has the measured numbers and what
follows from them.

## Deployment

The deployed system in one picture — the deployment path, the AWS network, the
live-detection path, and the two readers of the database:

![The deployed system: GitHub Actions deploying to an AWS VPC, a workload instance mirrored to a sensor instance that decapsulates VXLAN and runs the detection pipeline, and a Fargate API serving the dashboard from the same database the sensor writes to](images/deployed-system.svg)

Three paths meet in it, and each is the answer to a question a reviewer asks:

- **How does code get there?** A push to `main` runs the deploy workflow, which
  assumes an IAM role through OIDC — there are no AWS keys in the repository —
  pushes the image to ECR and registers a task definition pinned to that tag,
  which the Fargate task then pulls. The sensor is not deployed by the workflow
  at all; it pulls `:latest` when it boots, which is why the workflow publishes
  that tag as well as the pinned one.
- **How do packets get there?** A VPC Traffic Mirror session copies every
  packet in and out of the workload's ENI to the sensor's ENI, wrapped in
  VXLAN. The sensor's `vxlan0` interface decapsulates them and the
  container captures on that, which is the only reason a passive sniffer can
  work in a VPC at all — there is no tap or SPAN port to attach to.
- **How does an alert reach an analyst?** The sensor writes to RDS; the Fargate
  task reads the same rows and serves them over REST, a WebSocket and the
  bundled dashboard. The two never talk to each other, which is what lets
  either restart without the other noticing.

The sensor's pipeline is one box there on purpose: that picture answers *where
things run*, and the stages inside it are drawn above, under
[Level 2](#level-2--containers). The database's security group admits the
service and, when Phase 2 is on, the sensor — and nothing else, never the
internet.

The picture is generated from
[`diagrams/deployed-system.mmd`](diagrams/deployed-system.mmd) by `node
scripts/render_diagrams.mjs`, which stamps the source's digest into the SVG;
`tests/unit/architecture/test_diagrams.py` fails if the two drift apart. Edit
the `.mmd`, never the SVG.

### Locally, with Docker Compose

```mermaid
graph TD
    subgraph host["Monitored host or tap"]
        NIC[Interface in promiscuous mode]
    end
    subgraph compose["Docker Compose"]
        SensorC["sensor<br/>(CAP_NET_RAW, host network)"]
        ApiC["api<br/>(no privileges, port 8000)"]
        DBC[("database")]
    end
    NIC --> SensorC
    SensorC --> DBC
    ApiC --> DBC
    Analyst((Analyst)) -->|:8000| ApiC
    SensorC -->|egress, via gatekeeper| Intel[Threat intel]
```

Only the sensor is privileged, and only the sensor makes outbound calls. The
API container needs neither, which means the internet-facing surface is the
one with the fewest capabilities. The `Dockerfile`, `docker-compose.yml` and
the production overlay express exactly this topology; what each container does
and does not get is in [DEPLOYMENT.md](DEPLOYMENT.md).

## Where this differs from PLAN.md

| PLAN.md says | Actually | Why |
|---|---|---|
| A `Detector Manager` | `DetectorRegistry` discovers, `DetectionService` orchestrates | Discovery and orchestration are different jobs and one class doing both could not be tested separately. |
| Every detector subclasses `BaseDetector` directly | Two intermediate base classes absorb the shared counting and breadth loops | Milestone 15; six detectors were carrying copies of the same twenty lines. |
| `dashboard/`, `models/`, `utils/` packages | `frontend/` plus one router, per-package models, `shared/` | See [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md) § Project structure. |
| Per-detector time windows | One shared evaluation interval | Not a decision — a defect, measured in [DETECTION_TUNING.md](DETECTION_TUNING.md) and open under Milestone 21. |

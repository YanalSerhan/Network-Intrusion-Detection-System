# Results

What this system detects, how fast, and what it costs to run. Every figure
here is measured rather than claimed, every one names the corpus and method
behind it, and every one is reproducible from the commands given below.

Read this alongside two documents that deliberately disagree with it:
[CROSS_VALIDATION.md](CROSS_VALIDATION.md), which replays the same captures
through Suricata, and
[REAL_TRAFFIC_EVALUATION.md](REAL_TRAFFIC_EVALUATION.md), which replays real
CIC-IDS2017 traffic and is the least flattering evidence in the repository.
A synthetic corpus can show that a threshold is defensible. It cannot show
that the detectors work on traffic nobody built for them.

## The corpus

110 labelled cases — 56 positive, 54 benign — built in memory from a fixed
seed by `scripts/sensitivity/`. Each case is one host behaving one way for a
bounded period, and its label records which detectors *ought* to fire on it.

Labels are per detector rather than a single "malicious" bit, and that is what
makes the numbers mean anything. A SYN flood is malicious and is not a port
scan, so the flood case is a positive sample for `SynFloodDetector` and a
*negative* sample for `TcpPortScanDetector`: firing there is a false positive,
however malicious the traffic is.

The 54 benign cases are not filler. They are the only reason a false positive
can be counted at all — without them every precision figure would be 1.0 by
construction — and they are deliberately sized to land *inside* the range the
attacks occupy. A monitoring agent taking a service inventory, a load balancer
health-checking ten ports, a database replica shipping eighty megabytes a
minute and a metrics agent posting on a perfectly regular timer are all in
there, because each one is indistinguishable from an attack by the signal its
detector keys on.

| | Cases |
|---|---|
| Positive (a detector should fire) | 56 |
| Benign (no detector should fire) | 54 |
| **Total** | **110** |

Families: recon 17, flood 22, credentials 15, exfiltration 16, beaconing 13,
dns 11, arp 9, baseline 7.

## Detection results

Each detector at the configuration it actually ships with — the threshold in
`config/detectors.json`, at that detector's own `time_window_seconds` — scored
over all 110 cases. `SuspiciousPortDetector` operates on a port list rather
than a number, so it has no threshold to sweep and is measured directly at its
shipped configuration.

| Detector | Threshold | Window | TP | FP | FN | Precision | Recall | FPR | F1 |
|---|---|---|---|---|---|---|---|---|---|
| ArpSpoofingDetector | 5 | 60 s | 4 | 3 | 0 | 0.571 | 1.000 | 0.028 | 0.727 |
| BeaconingDetector | 10 | 3600 s | 6 | 3 | 0 | 0.667 | 1.000 | 0.029 | 0.800 |
| DataExfiltrationDetector | 50 MB | 60 s | 3 | 1 | 1 | 0.750 | 0.750 | 0.009 | 0.750 |
| DnsTunnelingDetector | 50 | 60 s | 3 | 1 | 2 | 0.750 | 0.600 | 0.010 | 0.667 |
| HttpBruteForceDetector | 20 | 60 s | 2 | 0 | 2 | 1.000 | 0.500 | 0.000 | 0.667 |
| IcmpFloodDetector | 20 | 1 s | 4 | 0 | 0 | 1.000 | 1.000 | 0.000 | 1.000 |
| LateralMovementDetector | 20 | 60 s | 3 | 1 | 1 | 0.750 | 0.750 | 0.009 | 0.750 |
| SshBruteForceDetector | 12 | 60 s | 2 | 1 | 2 | 0.667 | 0.500 | 0.009 | 0.571 |
| SuspiciousPortDetector | 4 ports | — | 3 | 1 | 0 | 0.750 | 1.000 | 0.009 | 0.857 |
| SynFloodDetector | 40 | 1 s | 3 | 0 | 1 | 1.000 | 0.750 | 0.000 | 0.857 |
| SynScanDetector | 10 | 10 s | 4 | 0 | 2 | 1.000 | 0.667 | 0.000 | 0.800 |
| TcpPortScanDetector | 15 | 10 s | 8 | 0 | 2 | 1.000 | 0.800 | 0.000 | 0.889 |
| UdpFloodDetector | 75 | 1 s | 4 | 2 | 0 | 0.667 | 1.000 | 0.019 | 0.800 |

**Mean precision 0.813, mean recall 0.794, mean false-positive rate 0.009.**
Across the whole table: 49 true positives, 13 false positives, 13 false
negatives, 1,355 true negatives.

Source: `research/detection_results.csv`, digested from
`research/sweep_metrics.csv` (791 grid points over the same corpus).

### What the misses are

Four of the thirteen false negatives are not threshold choices. They are
blind spots, and they are kept in the corpus as positive cases so that recall
pays for them rather than hiding them:

- **Hex-encoded DNS tunnelling is undetectable at any threshold.**
  `DnsTunnelingDetector` requires a Shannon entropy of 4.5 bits per character.
  A sixteen-symbol alphabet caps entropy at log₂16 = 4.0, so a tunnel that
  encodes its payload as hex passes the entropy test by construction, at any
  query-count threshold. Case: `dns_tunnel_hex_80q`.
- **Password spraying against a JSON session endpoint is invisible.**
  `HttpBruteForceDetector` counts only requests whose path contains `login`,
  `auth`, `signin` or `admin`. A spray against `/api/v1/session` matches none
  of them. Case: `http_password_spray_28`.

The remaining nine are ordinary threshold cost: a case sitting just under the
shipped value, which a lower threshold would catch at the price of one of the
benign cases above it.

### What the false positives are

All thirteen are infrastructure doing its job. The expensive ones:

- A high-availability pair announcing a virtual address, and a live migration
  announcing a guest — gratuitous ARP is exactly what a poisoner sends.
- A metrics agent posting every thirty seconds, which is a perfectly regular
  beacon by any variance test.
- Database replication at eighty megabytes a minute, which is over the
  exfiltration threshold every minute of every day.
- A busy recursive resolver and a game client, both above the UDP threshold.

None can be separated from an attack by the signal its detector reads. That is
the finding, not a defect in the corpus.

### What no threshold can fix

The table above is each detector at one operating point. The sweep's 791 grid
points answer a harder question: is there *any* threshold, at any window, that
separates this detector's attacks from the benign traffic it is scored
against?

For **nine of the twelve** tunable detectors there is not. At the detector's
own window the loudest benign case fires at a threshold at or above the one
the quietest attack needs, so every threshold either misses an attack or
reports a legitimate host:

| Detector | Loudest benign fires up to | Quietest attack fires up to |
|---|---|---|
| `ArpSpoofingDetector` | 8 (lease-renewal duplicate-address detection) | 6 |
| `BeaconingDetector` | 45 (metrics agent, every 30 s) | 12 |
| `DataExfiltrationDetector` | 70 MB (off-site database replication) | 30 MB |
| `DnsTunnelingDetector` | 75 q/min (reputation lookups) | 30 q/min |
| `HttpBruteForceDetector` | 15 (SSO portal behind a NAT gateway) | 5 |
| `LateralMovementDetector` | 25 (deployment run, 26 hosts) | 12 |
| `SshBruteForceDetector` | 20 (deployment run, one session per host) | 5 |
| `SynFloodDetector` | 20 (aggressive port scan) | 20 |
| `UdpFloodDetector` | 200/s (real-time game client) | 75/s |

Only `IcmpFloodDetector` reaches full recall with no false positives anywhere
on the grid. `SynScanDetector` and `TcpPortScanDetector` have a clean gap
between their loudest benign case and their quietest *firing* attack, but both
still miss the slow scans — four minutes of probing does not fit in a
ten-second window, which is a window problem rather than a threshold one.

**This count was five when the corpus was 49 cases.** Nothing about the
detectors changed; the benign cases added here were sized to land inside the
range the attacks occupy, and four more detectors turned out to have no clean
threshold once traffic like that was being scored against them. That is the
main thing a bigger corpus bought: not a better number, a truer one.

Each overlap is recorded with the signal that *would* separate it in
`scripts/sensitivity/overlaps.py`, and
`tests/unit/sensitivity/test_overlaps.py` checks that list against the sweep —
because the prose version of it said five for a while after the data said
nine.

## Latency

Per-packet cost through the detection engine, where every enabled detector
ingests every packet. Measured over 8,340 packets — the thirteen committed
captures replayed twelve times.

| | Latency |
|---|---|
| p50 | 0.016 ms |
| p95 | 0.038 ms |
| p99 | 0.041 ms |
| max | 0.178 ms |

The distribution matters more than the mean. An average hides a stall, and a
sensor that keeps up on paper but blocks for 200 ms every few thousand packets
drops traffic on a busy link — so the figure to read is p99, and the one to
watch is max.

A window flush — one evaluation walking every accumulated window — takes
**1.6 ms**. It runs on a timer in production and blocks the next batch of
ingest while it works.

## Throughput

| Stage | Rate |
|---|---|
| Parse (Scapy packet → `ParsedPacket`) | 7,048 packets/sec |
| Detect (every detector ingests every packet) | 54,283 packets/sec |

Parsing is the bottleneck by nearly an order of magnitude, which is worth
stating plainly: adding detectors is cheap, and the way to make this system
faster is to parse less.

## Resource consumption

Under an end-to-end load of 8,340 packets through capture → parse → detect →
evaluate:

| | Measured |
|---|---|
| CPU time | 1.45 s |
| CPU per packet | 174 µs |
| Peak resident memory | 127 MiB |
| Resident growth over the run | 0.11 MiB |

The last row is the one that matters for a long-lived sensor. Detector state
is bucketed rather than kept per observation — `SlidingCounter` holds 64
buckets per key whatever the window and the packet rate — so memory is
bounded by the number of distinct keys, not by how long the sensor has been
running. A hundred kilobytes of growth across the run is that design working.
The 127 MiB peak is almost entirely the Python interpreter and Scapy.

## Method, and what these figures are not

**The detection figures are reproducible to the byte.** The corpus is built in
memory from a fixed seed, so an unchanged codebase regenerates
`sweep_metrics.csv`, `case_outcomes.csv` and `detection_results.csv`
identically. A diff in those files means a detector changed behaviour. That is
why they are committed rather than generated on demand.

**The performance figures are not.** They are a timing on one machine — the
header of `research/performance.csv` records which — and they will move with
the hardware, the Python build and whatever else the machine is doing. Read
them as an order of magnitude, not a specification. The repeatable form of
these measurements is `tests/performance/`, which asserts floors set two
orders of magnitude below the figures above, so that only a real regression
trips them on a shared runner.

**The corpus is synthetic and balanced, and a real segment is neither.** Half
the cases are attacks; a real link is overwhelmingly benign. A false-positive
rate of 0.009 per case therefore understates the alert volume an analyst would
actually see, which is the point of `research/alert_timeline.csv`: the same
detectors over a composed half-hour of mostly-benign traffic, where a rate
that looks small here becomes a steady stream.

### Reproducing

```sh
uv run python scripts/run_sensitivity_sweep.py      # research/sweep_metrics.csv, case_outcomes.csv
uv run python scripts/run_results_digest.py         # research/detection_results.csv
uv run python scripts/run_performance_benchmark.py  # research/performance.csv
uv run python scripts/run_alert_timeline.py         # research/alert_timeline.csv
uv run pytest -m performance                        # the floors, as a test
```

The sweep takes about a minute; the benchmark, a few seconds.

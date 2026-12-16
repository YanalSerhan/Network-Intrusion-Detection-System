# Cross-Validation Against Suricata

Every number in `docs/DETECTION_TUNING.md` comes from one corpus, tuned and
scored by one codebase. That makes the suite internally consistent and proves
nothing about the outside world: a detector and the test that checks it can
agree with each other and both be wrong about the traffic. This replays the
same captures through [Suricata](https://suricata.io/) — a separate,
widely deployed IDS with a different detection model — and compares what each
engine concludes about identical packets.

The harness is `scripts/crossval/`; the entry point is
`scripts/run_cross_validation.py`; the result is committed at
`research/cross_validation.csv` and reproduced below.

## What this is not

It is **not a benchmark, and the detection counts are not a score.** Two
things make a "Network Defender 11, Suricata 6" reading meaningless:

- The corpus was built to Network Defender's operating points, and Suricata is
  configured to those same points (`config/suricata/network-defender.rules`
  mirrors `config/detectors.json` threshold for threshold). The captures are
  the home team's.
- Those rules are a small, hand-written set, not Suricata's real strength. A
  production Suricata runs the Emerging Threats ruleset — tens of thousands of
  signatures — which this build environment cannot download. With it, Suricata
  would detect more and disambiguate better than it does here.

So this does not measure which tool is better. It measures three things the
count cannot, on identical input, and those are the findings.

## Method

Each of the thirteen committed captures in `tests/data/pcaps/` is replayed
through both engines:

- **Network Defender**, in process through the SDK's offline path — the same
  one the `replay` command uses — with the detector windows flushed once after
  ingest, so the result is deterministic rather than timer-dependent.
- **Suricata** 7, offline over the capture file, `--runmode single` so packet
  order (and therefore every threshold count) is reproducible. The default
  multi-threaded mode tips boundary cases differently between runs; a committed
  result cannot depend on that.

Both engines name findings their own way — detector class names on one side,
signature IDs on the other — so both are folded onto one set of twelve attack
categories (`scripts/crossval/taxonomy.py`) and compared in that vocabulary.

## Results

| Capture | Ground truth | Network Defender | Suricata | Agree |
|---|---|---|---|---|
| `arp_spoofing` | arp_spoofing | arp_spoofing | — | **no** |
| `beaconing` | beaconing | beaconing | — | **no** |
| `benign` | — | — | — | yes |
| `data_exfiltration` | data_exfiltration | — | port_scan | **no** |
| `dns_tunneling` | dns_tunneling | dns_tunneling | — | **no** |
| `http_brute_force` | http_brute_force | http_brute_force | http_brute_force | yes |
| `icmp_flood` | icmp_flood | icmp_flood | icmp_flood | yes |
| `lateral_movement` | lateral_movement | lateral_movement | port_scan | **no** |
| `ssh_brute_force` | ssh_brute_force | ssh_brute_force | ssh_brute_force | yes |
| `suspicious_port` | suspicious_port | suspicious_port | suspicious_port | yes |
| `syn_flood` | syn_flood | syn_flood | http_brute_force, port_scan, syn_flood | **no** |
| `tcp_port_scan` | port_scan | port_scan | port_scan | yes |
| `udp_flood` | udp_flood | udp_flood | udp_flood | yes |

## Finding 1 — corroboration where a signature can be written

On the seven volumetric and port-based categories — port scan, the three
floods, both brute forces, and the suspicious-port match — an engine that
shares none of Network Defender's code fires on the same captures. This is the
point of the exercise: it rules out the possibility that these detections are
artifacts of one implementation agreeing with its own tests. Two independent
engines, at the same operating point, see the same traffic.

## Finding 2 — a signature counts packets; it cannot disambiguate

Three captures show Suricata firing the wrong category, or too many, where
Network Defender fires exactly one:

- **`syn_flood` → three signatures.** The flood is aimed at port 80, so it
  trips the SYN-flood rule, the port-scan rule (it is many SYNs from one
  source) and the HTTP-brute-force rule (they are SYNs to port 80) all at once.
  An analyst gets three alerts for one event. Network Defender raises one.
- **`lateral_movement` → `port_scan`.** One host opening connections to many
  internal hosts is, to a packet-counting rule, indistinguishable from a scan.
- **`data_exfiltration` → `port_scan`.** Likewise: the signature sees SYNs, not
  the bulk outbound transfer that defines exfiltration.

None of this is a mis-tuned rule. It is what a stateless, per-packet signature
*is*: it counts packets matching a pattern, so behaviours that share a packet
pattern share a verdict. Network Defender separates them because its detectors
carry state — unique destination ports, distinct internal peers, bytes sent —
that a signature cannot.

## Finding 3 — some attacks cannot be written as a signature at all

Suricata is silent on `arp_spoofing`, `dns_tunneling` and `beaconing`, and the
silence is structural, not a missing rule. Each detection depends on state a
per-packet rule does not keep, so there is no threshold at which a signature
expresses it:

- **ARP spoofing** is a property of the address table over time; Suricata does
  not even decode ARP.
- **DNS tunnelling** is the Shannon entropy of query names; a signature matches
  bytes and cannot compute a distribution.
- **Beaconing** is the regularity of the gaps between connections; a stateless
  rule sees one packet and cannot measure a rhythm.

The same reasoning puts `data_exfiltration` (flow byte totals) and
`lateral_movement` (distinct-peer counts) partly in this bucket too. This is
the case for a behavioural NIDS existing alongside a signature one: it reaches
a class of attack the signature model cannot represent.

## What it found about Network Defender itself

The comparison is not flattering by construction. On `data_exfiltration`,
**Network Defender is silent** — and correctly so. The shipped threshold is
50 MB of outbound traffic per minute (`config/detectors.json`), and the sample
capture carries about 56 KB. So on that capture neither engine reports
exfiltration: Suricata calls it a port scan, and Network Defender says nothing
at its shipped operating point. (The end-to-end suite exercises that detector
by lowering the threshold to meet the fixture; see
`tests/e2e/test_data_exfiltration.py`.) A self-test would never have surfaced
this; an outside engine replaying the same file did.

## Reproducing

```bash
sudo apt-get install -y suricata
uv run python scripts/run_cross_validation.py
```

Without Suricata installed the harness prints a notice and exits cleanly — a
missing comparison engine is a skipped comparison, not a failure. With it, the
run rewrites `research/cross_validation.csv`; because the captures are fixed
and Suricata runs single-threaded, an unchanged codebase reproduces the file
byte for byte, and a diff there means an engine changed its mind.

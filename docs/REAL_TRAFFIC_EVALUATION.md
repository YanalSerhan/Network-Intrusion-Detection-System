# Evaluation Against Real Traffic (CIC-IDS2017)

Everything else in this project measures the detectors against traffic the
project itself produced: the synthetic corpus in `tests/data/pcaps/`, and the
sensitivity sweep built from it. The cross-validation in
[CROSS_VALIDATION.md](CROSS_VALIDATION.md) added a second *engine* but kept the
same home-made traffic. This adds the thing that was missing: traffic **nobody
here made**.

The source is one day — Friday — of [CIC-IDS2017][cic], captured on a real
testbed with real background traffic and a labelled attack schedule. The
harness (`scripts/realtraffic/`, `scripts/run_real_evaluation.py`) fetches that
one ~8.8 GB capture, verifies it by SHA-256, carves four small slices with
`tcpdump` and `editcap`, replays each through Network Defender, and scores what
fired against the slice's label. The capture and the slices are **not
committed** — only the recipe and the result (`research/real_traffic_evaluation.csv`).

The findings are not flattering. That is the value: the synthetic corpus could
not have shown any of them.

## Results

| Slice | Dataset label | Network Defender raised | Verdict |
|---|---|---|---|
| `real_benign` | Benign, before any attack | `arp_spoofing`, `port_scan` | **false positive** |
| `real_port_scan` | Port scan (nmap) | `port_scan` + `ssh_brute_force`, `suspicious_port`, `syn_flood` | detected, with noise |
| `real_ddos` | DDoS (LOIC to :80) | `syn_flood` + `port_scan` | detected, with noise |
| `real_botnet` | Botnet ARES C2 | — nothing — | **missed** |

The two attacks the detectors are built for at the packet level — the scan and
the flood — were caught. The other two rows are the point.

## Finding 1 — the detectors false-positive on real benign traffic

The `real_benign` slice is one minute of the capture *before any attack begins*
(09:00 on the testbed clock; the first attack is an hour later). By the
dataset's labels it is entirely benign, and it contains no attacker address.
Network Defender raised two alerts on it:

- **`ArpSpoofingDetector`, on seven different hosts**, with ARP counts from 10
  to 87. Ordinary machines — a gateway, servers, a host sending ARP probes
  from `0.0.0.0` — send more ARP in a minute than the detector's threshold of
  five, and it reads the volume as spoofing.
- **`TcpPortScanDetector`, on a server (`192.168.10.3`)** that contacted 28
  distinct ports inside the ten-second window. A busy internal server looks,
  to a distinct-ports counter, like a scanner.

The synthetic benign capture raised nothing, because it was built not to. Real
background traffic is the first thing that had ever disagreed. This is the
single most useful result in the project: the clean sensitivity-sweep
false-positive rates are measured on a corpus with no *real* benign traffic in
it, and real benign traffic trips two detectors in sixty seconds.

## Finding 2 — the real botnet was missed entirely

The ARES botnet is exactly the kind of attack the behavioural layer exists for,
and the one a signature IDS cannot see (see CROSS_VALIDATION.md). Five infected
hosts beaconed to the C2 at `205.174.165.73:8080`, 700–1,470 connections each —
far past the beaconing detector's threshold of ten. It fired on none of them.

The reason is in the timing. `BeaconingDetector` looks for near-metronomic
regularity (`interval_variance_tolerance` = 0.1). The real C2's connection
intervals ran from 0.1 to 98 seconds, median 0.5 — bursty, not metronomic. The
detector's model of a beacon is a clock; this beacon was not a clock, so it was
invisible. Whether to loosen the tolerance (and invite the false positives that
regularity test is suppressing) or to measure periodicity differently is a real
design question the synthetic beacon — which was generated regular — could
never have raised. The port, 8080, is a normal proxy port and correctly not on
the suspicious list, so nothing else caught it either.

## Finding 3 — backscatter makes the victim look like the attacker

On both the scan and the DDoS, `TcpPortScanDetector` fired on
**`192.168.10.50` — the victim**, reporting thousands of distinct ports. The
victim was not scanning. It was *replying*: RST and SYN-ACK packets sent back
from its service ports to the attacker's thousands of ephemeral ports. A
detector that counts distinct destination ports per source cannot tell an
outbound scan from the backscatter of being scanned.

The synthetic captures are one-directional — the attack packets, no realistic
responses — so this whole class of false positive was invisible until a capture
with real two-way traffic.

## Finding 4 — real attacks over-fire

The nmap scan was detected (`port_scan`) but also raised `ssh_brute_force` (it
knocked on port 22 seventeen times), `suspicious_port` (it hit 31337, which is
on the watch list), and `syn_flood` (997 SYNs). The DDoS was detected
(`syn_flood`) but also raised `port_scan`. One attack, up to eight alerts
across several detectors.

This is the same inability to disambiguate that CROSS_VALIDATION.md observed in
Suricata's signatures — and it turns out Network Defender's behavioural
detectors share it on real traffic. A scan aggressive enough to trip the scan
detector is, by construction, also a lot of SYNs to a few interesting ports,
and several detectors each see the part of it that looks like their own attack.

## What this does and does not establish

It is one day of one dataset, and CIC-IDS2017's "benign" traffic is itself
generated, not captured from a production network — so the false-positive
findings are a floor, not a full account. It does not re-measure recall: the
slices are chosen examples, not a scored corpus. What it establishes is
qualitative and solid: **the synthetic corpus was hiding false positives,
a brittle beaconing assumption, and a backscatter blind spot, all of which real
traffic exposes in four one-minute slices.** These are now recorded as known
limitations in [ROADMAP.md](ROADMAP.md) rather than waiting for a deployment to
find them.

## Reproducing

```bash
pip install huggingface_hub            # for the one-time download
sudo apt-get install -y tcpdump wireshark-common   # tcpdump + editcap
uv run python scripts/run_real_evaluation.py
```

The first run fetches the ~8.8 GB capture to a cache and verifies its checksum;
later runs reuse it. Slicing and replay are deterministic, so an unchanged
codebase reproduces `research/real_traffic_evaluation.csv` exactly.

[cic]: https://www.unb.ca/cic/datasets/ids-2017.html

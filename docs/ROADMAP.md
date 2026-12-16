# Roadmap and known limitations

What is not built, what is built and wrong, and what would be worth building
next. The limitations come first, because they are the part a reader needs
before deciding whether to run this.

Everything here is either measured or scoped. Nothing is aspirational.

## Known limitations

### Detection

**Mean recall is 0.74, and half the detectors still miss the quiet half of
their own attack.** Data exfiltration, DNS tunnelling, HTTP brute force, SSH
brute force and lateral movement each catch the loud case and miss the subtle
one; SYN scan catches two cases in three. Measured across 791 grid points in
[DETECTION_TUNING.md](DETECTION_TUNING.md). Until Milestone 21 the figure was
0.41 with five detectors at 0.00, because no detector read the
`time_window_seconds` its own configuration declared — every one of them ran
on the shared five-second evaluation interval. That is fixed; what is left is
the part a window cannot fix.

**Some benign traffic is not separable from an attack by any threshold.** The
corpus shows five detectors whose benign and malicious ranges overlap at their
own window: a ten-second health check against a beacon, encoded reputation
lookups against a DNS tunnel, a nightly backup against a staged archive,
duplicate-address detection against a light ARP poisoner, and a monitoring
server's fan-out against a contained lateral sweep. Each needs a signal the
detector does not currently use, not a better number.

**No baselining, no correlation.** Every threshold is absolute rather than
learned from the segment, so a quiet office and a datacentre span get the same
numbers. A scan followed by a brute force followed by lateral movement is
three unrelated alerts; nothing assembles them into an incident. The
over-firing this produces is visible on real traffic too: one real nmap scan
raised four different detectors at once.

**Real traffic exposes false positives the synthetic corpus hides.** Replaying
one minute of labelled-benign CIC-IDS2017 traffic raised two alerts in sixty
seconds: `ArpSpoofingDetector` on seven ordinary hosts (normal ARP volume
exceeds its threshold of five), and `TcpPortScanDetector` on a busy server
(28 distinct ports in the window). The sweep's false-positive rates are
measured on a corpus with no real benign traffic in it, so they understate
this. Measured in [REAL_TRAFFIC_EVALUATION.md](REAL_TRAFFIC_EVALUATION.md).

**The beaconing detector assumes a metronome; real C2 is not one.** Against the
real ARES botnet in CIC-IDS2017 it fired on nothing: the C2's connection
intervals ran 0.1–98 s, far outside its `interval_variance_tolerance` of 0.1.
The synthetic beacon was generated regular, so this never showed until real
traffic. Loosening the tolerance trades the miss for the false positives that
regularity test is there to suppress — a design question, not a number.

**Backscatter is read as a scan.** When a host is scanned or flooded, its RST
and SYN-ACK replies go back to the attacker's many ephemeral ports, and
`TcpPortScanDetector` — counting distinct destination ports per source — flags
the *victim* as the scanner. The one-directional synthetic captures carry no
replies, so this was invisible until real two-way traffic.

**Encrypted payloads are metadata only.** TLS SNI and offered ciphers, by
explicit PRD non-goal. An attacker operating entirely inside TLS to an
unremarkable destination is not visible.

### Operations

**Images are built but not published.** A multi-stage `Dockerfile` and both
Compose stacks exist and CI starts them, but nothing is pushed to a registry:
there is no release process, and an image nobody can pull is the same as no
image for anyone who wants to deploy without building. See
[DEPLOYMENT.md](DEPLOYMENT.md).

**No blocking, ever.** This is a detection system. It reports floods; it does
not stop them. There is no RST injection and no firewall integration, and
adding one would change the threat model — an inline device is a device an
attacker can use to deny service by triggering it.

**Single-node.** One sensor writing to one database. No clustering, no
sensor-to-sensor correlation, no multi-tenancy.

**SQLite by default.** Fine for a single sensor; PostgreSQL is configured
through the same `DATABASE_URL` and is what a real deployment should use.
Retention is time-based only — see [CONFIGURATION.md](CONFIGURATION.md).

**Authentication is one API key, all-or-nothing, and off when unset.** No
users, no roles, no audit of who triaged what. `/config` reports whether a key
is configured so a deployment that forgot is visible rather than silent, but
there is no rate limiting on failed authentication; put it behind a proxy.

### Scope

**IPv4 and IPv6 addresses are parsed; the detectors are IPv4-shaped.** Private
address classification handles IPv6 unique-local space correctly, but no
detector reasons about IPv6-specific behaviour such as neighbour discovery.

**Synthetic evaluation only.** Every number in this repository comes from
generated traffic. The corpus contains the confusions its author thought of
and cannot report a false positive nobody imagined.

## Planned

Ordered by what the evidence says matters, not by what is easiest.

### Next — correctness of what already exists

1. ~~**Make `time_window_seconds` real.**~~ Done in Milestone 21. Each
   detector now slides its own window over capture time, and the corpus's
   three regimes — one second for floods, ten to sixty for breadth and count
   detectors, an hour for beaconing — are each served by the configuration
   that always declared them.
2. ~~**Sliding windows instead of tumbling ones.**~~ Done in Milestone 21, and
   with them a burst is one alert rather than one per evaluation.
3. ~~**Fix the port-scan rule.**~~ Done in Milestone 21: the rule schema
   gained `distinct_field`, so a rule can express breadth rather than only
   volume, and each shipped rule now fires on its own capture and no other.
4. **Give the unseparable detectors the signal they need** rather than a
   different number. Two of the five are done in Milestone 21: exfiltration
   counts only bytes that leave the estate, which removes the nightly backup
   outright, and DNS tunnelling takes a registered-domain allowlist, which
   closes its overlap with one entry an operator supplies. Beaconing still
   needs destination reputation, and ARP needs MAC-to-IP surveillance.
   [DETECTION_TUNING.md](DETECTION_TUNING.md) §4 names each.

All four are tracked under Milestone 21 in [TODO.md](TODO.md).

### Then — deployment

5. ~~**Containers** (Milestone 17).~~ Done: multi-stage build, non-root with
   `NET_RAW` scoped to the sensor only, a development stack and a hardened
   PostgreSQL overlay for production.
6. ~~**Finish CI** (Milestone 18).~~ Done, bar one repository setting. Ruff,
   mypy, the suite on 3.12 and 3.13 against a real PostgreSQL, the frontend
   build and tests, a dependency audit, a secrets scan and a Docker build that
   starts the stack all run on every push. The new jobs still have to be
   marked as **required status checks** before they block a merge; until then
   they are advisory, and the difference does not show on a pull request.
7. **Publish the images, and tag a release.** The two halves of the same
   missing thing: there is no version to pull and nowhere to pull it from.

### Then — extensibility

8. ~~**A documented plugin interface** for detectors and providers.~~ Done in
   Milestone 21. The claim that the discovery mechanism "already supported
   it" was wrong: importing `detectors/impl/` meant the only way in was to
   put a file inside the installed package, which is a fork with extra steps.
   Extensions now arrive by entry point or configured module path, and
   [EXTENDING.md](EXTENDING.md) is the guide.

### Later — detection quality

9. **The signals still missing.** Destination reputation for beaconing — a
   health check every ten seconds is as regular as any beacon and the detector
   does not look at where it goes — and MAC-to-IP mapping surveillance for
   ARP. The two the corpus named first, a domain allowlist and destination
   classification, landed in Milestone 21.
10. **Alert correlation into incidents**, so a scan, a brute force and lateral
   movement from one source arrive as one story.
11. **Evaluation against labelled real captures.** The single biggest
    improvement available to the sensitivity analysis, and the thing that
    would tell us which of these limitations actually bite.
12. **Per-segment baselining**, so thresholds adapt to what normal looks like
    on the network being watched rather than on the one this was tuned on.

## Explicitly not planned

- **Inline blocking or prevention.** Detection and prevention have different
  failure modes, and a system that can drop traffic is a system whose bugs
  drop traffic.
- **TLS interception.** A PRD non-goal, and the reason is not technical: a
  sensor that can decrypt is a sensor worth attacking for its keys.
- **Agent-based host visibility.** A different product.

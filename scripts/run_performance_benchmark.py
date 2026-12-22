"""
Measure latency, throughput and resource use, and write the figures.

Data Setup:  None; the load is the committed sample captures.
Data Input:  tests/data/pcaps/*.pcap.
Data Output: research/performance.csv.

Usage:
    uv run python scripts/run_performance_benchmark.py [--rounds N] [--output-dir DIR]

The performance suite asserts floors set two orders of magnitude below what
the code achieves, because its job is to catch an order-of-magnitude
regression on whichever runner picked up the job — not to certify a number. A
floor is not a result, so Milestone 29 asks for the same measurements
reported as figures, plus the one nothing measured at all: what a run costs in
CPU and resident memory.

Unlike the sweep, this file is *not* reproducible to the byte. It is a timing
on one machine, so the header it writes records the machine, and the figures
should be read as an order of magnitude rather than a specification.

See docs/RESULTS.md for the published figures and the method.
"""

import argparse
import csv
import platform
from pathlib import Path

from perf.load import capture_files, raw_packets
from perf.profile import latency_rows, resource_rows
from perf.stages import detect_rows, parse_rows

from network_defender.shared.paths import PROJECT_ROOT

DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "research"

#: Enough repetitions that setup cost is negligible and the detectors'
#: per-source state is genuinely populated, while the run stays under a minute.
DEFAULT_ROUNDS = 12

FIELDS = ["measurement", "stage", "value", "unit", "samples", "note"]


def main() -> None:
    """Run every measurement and write the figures."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    captures = capture_files(PROJECT_ROOT)
    packets = raw_packets(PROJECT_ROOT, args.rounds)
    print(f"load: {len(captures)} captures x {args.rounds} rounds = {len(packets):,} packets")

    rows, parsed = parse_rows(packets)
    rows += detect_rows(parsed)
    rows += latency_rows(parsed)
    rows += resource_rows(packets)

    for row in rows:
        print(f"  {row['measurement']:16s} {row['stage']:11s} "
              f"{row['value']:>14,.3f} {row['unit']}")

    path = args.output_dir / "performance.csv"
    with path.open("w", encoding="utf-8", newline="") as handle:
        handle.write(
            f"# machine: {platform.platform()}; python {platform.python_version()}; "
            f"load {len(packets)} packets from {len(captures)} captures\n"
        )
        writer = csv.DictWriter(handle, fieldnames=FIELDS, restval="")
        writer.writeheader()
        writer.writerows(rows)
    print(f"{path.name:24s} {len(rows):4,d} rows  {path.stat().st_size:>8,d} bytes")


if __name__ == "__main__":
    main()

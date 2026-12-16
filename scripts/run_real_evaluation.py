"""
Evaluate Network Defender against real CIC-IDS2017 traffic.

Data Setup:  The Friday capture named in realtraffic/manifest.py, fetched and
             checksum-verified on first run (~8.8 GB).
Data Input:  Optional cache, slice and output directories.
Data Output: research/real_traffic_evaluation.csv, and a printed summary.

Usage:
    uv run python scripts/run_real_evaluation.py

Needs tcpdump and editcap for slicing and huggingface_hub for the download; if
any is missing it says which and exits 0, because this is research tooling run
by hand, not a CI gate. The 8.8 GB capture and the slices are not committed --
only this recipe and the results. See docs/REAL_TRAFFIC_EVALUATION.md.
"""

import argparse
import csv
from pathlib import Path

from crossval import defender
from crossval.report import Verdict, verdict_for
from realtraffic import CITATION, SLICES, SOURCE
from realtraffic.pipeline import build_slice, ensure_source, tools_available

from network_defender.shared.paths import PROJECT_ROOT

DEFAULT_CACHE = Path.home() / ".cache" / "network-defender" / "cic-ids2017"
DEFAULT_OUTPUT = PROJECT_ROOT / "research"
FIELDS = ["slice", "dataset_label", "expected", "detectors_fired", "verdict"]


def evaluate(cache_dir: Path, slice_dir: Path) -> list[dict[str, str]]:
    """
    Fetch, slice and replay, returning one scored row per slice.

    Args:
        cache_dir: Where the big capture lives.
        slice_dir: Where to write the carved slices.

    Returns:
        Rows ready for the CSV, in manifest order.
    """
    source = ensure_source(cache_dir)
    rows: list[dict[str, str]] = []
    for spec in SLICES:
        pcap = build_slice(source, spec, slice_dir)
        fired = defender.categories_for(pcap)
        verdict = verdict_for(spec.expected, fired)
        rows.append(
            {
                "slice": spec.name,
                "dataset_label": spec.label,
                "expected": spec.expected.value if spec.expected else "",
                "detectors_fired": "|".join(sorted(c.value for c in fired)) or "",
                "verdict": verdict.value,
            }
        )
    return rows


def write_csv(rows: list[dict[str, str]], path: Path) -> None:
    """Write the scored rows to ``path``, LF-terminated for a stable diff."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def print_summary(rows: list[dict[str, str]]) -> None:
    """Print each slice's verdict and flag the ones worth reading the write-up for."""
    notable = {Verdict.FALSE_POSITIVE, Verdict.MISSED, Verdict.DETECTED_WITH_NOISE}
    for row in rows:
        mark = "  <-- see write-up" if row["verdict"] in {v.value for v in notable} else ""
        print(f"  {row['slice']:16} {row['verdict']:20} fired=[{row['detectors_fired']}]{mark}")


def main() -> int:
    """Run the evaluation, or skip cleanly if a tool is missing."""
    parser = argparse.ArgumentParser(description="Evaluate against real CIC-IDS2017 traffic.")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--slice-dir", type=Path, default=DEFAULT_CACHE / "slices")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    missing = tools_available()
    if missing:
        print(f"Missing required tools: {', '.join(missing)}. Install them and re-run.")
        return 0

    print(f"Dataset: {SOURCE.note}\nCitation: {CITATION}\n")
    rows = evaluate(args.cache_dir, args.slice_dir)
    write_csv(rows, args.output_dir / "real_traffic_evaluation.csv")
    print_summary(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

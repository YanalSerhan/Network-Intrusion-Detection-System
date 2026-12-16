"""
Replay the sample corpus through Network Defender and Suricata and compare.

Data Setup:  The committed captures in tests/data/pcaps and the rule set in
             config/suricata/network-defender.rules.
Data Input:  Optional output and capture directories.
Data Output: research/cross_validation.csv, and a printed summary.

Usage:
    uv run python scripts/run_cross_validation.py [--output-dir DIR]

Suricata must be installed (apt-get install suricata); without it the script
says so and exits 0, because a missing comparison engine is a skipped
comparison, not a failed build. Results are committed for the same reason the
sweep's are: a change in either engine's verdict should arrive as a reviewable
diff. See docs/CROSS_VALIDATION.md for the method.
"""

import argparse
import csv
from pathlib import Path

from crossval import defender, suricata_engine
from crossval.report import CaptureOutcome, Verdict, tally
from crossval.taxonomy import GROUND_TRUTH

from network_defender.shared.paths import PROJECT_ROOT

DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "research"
DEFAULT_PCAP_DIR = PROJECT_ROOT / "tests" / "data" / "pcaps"
FIELDS = [
    "capture",
    "truth",
    "defender",
    "suricata",
    "defender_verdict",
    "suricata_verdict",
    "agree",
]


def _format(categories: set[str]) -> str:
    """Render a category set as a stable, sorted string for a CSV cell."""
    return "|".join(sorted(categories)) if categories else ""


def run(pcap_dir: Path) -> list[CaptureOutcome]:
    """
    Replay every labelled capture through both engines.

    Args:
        pcap_dir: Directory holding the ``*.pcap`` corpus.

    Returns:
        One outcome per capture, in capture-name order.
    """
    outcomes: list[CaptureOutcome] = []
    for name in sorted(GROUND_TRUTH):
        pcap = pcap_dir / f"{name}.pcap"
        outcomes.append(
            CaptureOutcome(
                capture=name,
                truth=GROUND_TRUTH[name],
                defender=defender.categories_for(pcap),
                suricata=suricata_engine.categories_for(pcap),
            )
        )
    return outcomes


def write_csv(outcomes: list[CaptureOutcome], path: Path) -> None:
    """Write one row per capture to ``path``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        # LF, not csv's default CRLF: the repository stores text with LF
        # (.gitattributes), so writing CRLF here would make every regeneration
        # show a spurious whole-file diff and break the reproducibility the
        # committed result claims.
        writer = csv.DictWriter(handle, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        for outcome in outcomes:
            writer.writerow(
                {
                    "capture": outcome.capture,
                    "truth": outcome.truth or "",
                    "defender": _format(set(outcome.defender)),
                    "suricata": _format(set(outcome.suricata)),
                    "defender_verdict": outcome.defender_verdict,
                    "suricata_verdict": outcome.suricata_verdict,
                    "agree": "yes" if outcome.agree else "no",
                }
            )


def print_summary(outcomes: list[CaptureOutcome]) -> None:
    """Print the per-engine verdict tally and the per-capture disagreements."""
    counts = tally(outcomes)
    for engine in ("defender", "suricata"):
        parts = [
            f"{verdict}={counts[engine][verdict]}" for verdict in Verdict if counts[engine][verdict]
        ]
        print(f"{engine:10} " + "  ".join(parts))
    print()
    for outcome in outcomes:
        if not outcome.agree:
            print(
                f"  {outcome.capture:20} nd={_format(set(outcome.defender)) or '-':24} "
                f"suricata={_format(set(outcome.suricata)) or '-'}"
            )


def main() -> int:
    """Parse arguments, run the comparison, write the CSV, print the summary."""
    parser = argparse.ArgumentParser(description="Cross-validate against Suricata.")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--pcap-dir", type=Path, default=DEFAULT_PCAP_DIR)
    args = parser.parse_args()

    if not suricata_engine.is_available():
        print("Suricata is not installed; skipping. Install it with: apt-get install suricata")
        return 0

    outcomes = run(args.pcap_dir)
    write_csv(outcomes, args.output_dir / "cross_validation.csv")
    print_summary(outcomes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

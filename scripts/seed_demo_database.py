"""
Seed the database with enough alerts to demonstrate the dashboard.

Data Setup:  Writes captures into a working directory, then replays them.
Data Input:  The labelled sensitivity corpus.
Data Output: Alerts in the configured database, and a printed summary.

Usage:
    uv run python scripts/seed_demo_database.py [--replicas N] [--captures-dir DIR]

Replaying the thirteen golden fixtures raises fourteen alerts. Fourteen rows
prove the pipeline works and show nothing about the dashboard: severity
ranking, filtering, paging and the live feed's hundred-alert ceiling are all
invisible on a list that fits on one screen. This re-stamps the corpus's
attack cases onto different hosts and replays each copy, so the console fills
with a few hundred findings from a few dozen sources without inventing any
traffic the corpus does not already describe.

Captures are replayed in batches and the detectors are evaluated once per
batch, which is both faster than settling after each file and closer to what
really happens: one evaluation tick covers every source seen since the last
one. The alerts are raised through the ordinary notification path, so what
lands in the database is what a live sensor would have written.

This appends. It never clears the database — deciding that an operator's
alert history is disposable is not this script's call.
"""

import argparse
import time
from pathlib import Path

from demo.clock import shift
from demo.hosts import POOL
from demo.restamp import restamp
from scapy.utils import wrpcap
from sensitivity.corpus import CORPUS

from network_defender import NetworkDefenderSDK
from network_defender.cli.collector import ReplayCollector
from network_defender.shared.config import load_app_config

DEFAULT_CAPTURES_DIR = Path("build") / "demo-captures"

#: Copies of each attack case, each on different hosts. The 56 attack cases
#: raise about 27 alerts per replica — the rest are cases whose detector
#: legitimately stays quiet at the shipped threshold, which is the same
#: recall the results table reports. Five replicas therefore clears the
#: hundred alerts the dashboard needs to be worth looking at.
DEFAULT_REPLICAS = 5

#: Captures replayed between evaluations. Every case starts at the same
#: capture time, so a batch lands inside one window and one evaluation sees
#: all of it, while `demo.hosts.POOL` guarantees no two captures in the batch
#: share a source — which is what makes them separate episodes rather than
#: one. The two numbers have to match, so the batch takes the pool's size.
BATCH_SIZE = POOL

#: Added to the configured evaluation interval when waiting for a tick, so a
#: slow machine is not raced.
SETTLE_MARGIN = 1.0

#: Capture-time seconds between one batch and the next. Longer than the
#: longest window any detector configures — beaconing's hour — so a batch is
#: evaluated against its own traffic and nothing earlier. Inside a batch the
#: clock does not move at all, because a window has to still hold a capture
#: when the evaluation at the end of the batch runs.
BATCH_SPACING = 3600.0


def _write_captures(directory: Path, replicas: int) -> list[Path]:
    """
    Write one capture per (attack case, replica).

    Args:
        directory: Destination, created if missing.
        replicas:  Copies of each case.

    Returns:
        The capture paths, in replay order.
    """
    directory.mkdir(parents=True, exist_ok=True)
    attacks = [case for case in CORPUS if case.is_positive]
    written: list[Path] = []
    for replica in range(replicas):
        for case in attacks:
            # Indexed across the whole run, not within the replica: two cases
            # in the same batch must not share a source, and most of the
            # corpus's attack cases are sourced from the same host.
            index = len(written)
            path = directory / f"{case.name}__r{replica}.pcap"
            packets = shift(restamp(case.build(), index), index // BATCH_SIZE * BATCH_SPACING)
            wrpcap(str(path), packets)
            written.append(path)
    return written


def _replay(sdk: NetworkDefenderSDK, captures: list[Path], settle: float) -> None:
    """
    Replay every capture, evaluating once per batch.

    Args:
        sdk:      A started SDK.
        captures: Capture paths.
        settle:   Seconds to wait for an evaluation tick.
    """
    for start in range(0, len(captures), BATCH_SIZE):
        batch = captures[start : start + BATCH_SIZE]
        for path in batch:
            sdk.start_capture_from_pcap(path)
        time.sleep(settle)
        print(f"  replayed {min(start + len(batch), len(captures)):4d}/{len(captures)}")


def main() -> None:
    """Build the demonstration captures and replay them into the database."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replicas", type=int, default=DEFAULT_REPLICAS)
    parser.add_argument("--captures-dir", type=Path, default=DEFAULT_CAPTURES_DIR)
    args = parser.parse_args()

    captures = _write_captures(args.captures_dir, args.replicas)
    attacks = sum(1 for case in CORPUS if case.is_positive)
    print(f"captures: {attacks} attack cases x {args.replicas} replicas = {len(captures)}")

    settle = load_app_config().detection.evaluation_interval_seconds + SETTLE_MARGIN
    collector = ReplayCollector()
    sdk = NetworkDefenderSDK.create()
    sdk.start_offline()
    try:
        sdk.register_notification_hook(collector)
        _replay(sdk, captures, settle)
    finally:
        sdk.stop()

    by_severity: dict[str, int] = {}
    for alert in collector.alerts:
        by_severity[alert.severity] = by_severity.get(alert.severity, 0) + 1
    print(f"\n{len(collector.alerts)} alert(s) raised and stored:")
    for severity, count in sorted(by_severity.items(), key=lambda item: -item[1]):
        print(f"  {severity:<10} {count:4d}")


if __name__ == "__main__":
    main()

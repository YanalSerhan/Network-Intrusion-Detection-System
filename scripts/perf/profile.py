"""
Latency distribution and what a run costs the machine.

Data Setup:  A started parser and detection service.
Data Input:  A packet stream.
Data Output: Published figures.

Latency is reported as a distribution rather than a mean, because a mean hides
a stall: a sensor that keeps up on paper but blocks for 200 ms every few
thousand packets drops traffic on a busy link. Resource use is the measurement
nothing took before — the performance suite asserts throughput and latency
floors, and neither notices a sensor that holds every packet it has ever seen.
"""

import time
from typing import Any

from network_defender.parser.models import ParsedPacket
from network_defender.parser.parser import PacketParser
from perf.figure import _row
from perf.measure import SAMPLE_EVERY, distribution, under_load
from perf.service import detection_service


def latency_rows(parsed: list[ParsedPacket]) -> list[dict[str, Any]]:
    """
    Measure per-packet latency through parse and detect, end to end.

    Parsing is timed from already-read packets, so the figure excludes disk
    and the capture driver: it is the pipeline's own cost per packet, which is
    the part this project controls.

    Args:
        parsed: Parsed packets.

    Returns:
        One row per reported percentile.
    """
    service = detection_service()
    latencies = []
    for packet in parsed:
        start = time.perf_counter()
        service.process_packet(packet)
        latencies.append(time.perf_counter() - start)

    spread = distribution(latencies)
    note = "per packet, through the detection engine"
    return [
        _row("latency_p50", "detect", spread.p50_seconds * 1000, "ms", spread.samples, note),
        _row("latency_p95", "detect", spread.p95_seconds * 1000, "ms", spread.samples, note),
        _row("latency_p99", "detect", spread.p99_seconds * 1000, "ms", spread.samples, note),
        _row("latency_max", "detect", spread.max_seconds * 1000, "ms", spread.samples, note),
    ]


def resource_rows(packets: list[Any]) -> list[dict[str, Any]]:
    """
    Measure CPU time and peak resident memory under an end-to-end load.

    Args:
        packets: Raw scapy packets.

    Returns:
        CPU and memory rows.
    """
    parser = PacketParser()
    parser.start()
    service = detection_service()
    processed = 0

    def _work(sample: Any) -> None:
        nonlocal processed
        for index, packet in enumerate(packets):
            parsed = parser.parse_safe(packet)
            if parsed is not None:
                service.process_packet(parsed)
                processed += 1
            if index % SAMPLE_EVERY == 0:
                sample()
        service.evaluate_detectors()
        sample()

    used = under_load(_work)
    megabyte = 1024 * 1024
    return [
        _row("cpu_time", "end_to_end", used.cpu_seconds, "seconds", processed,
             "user plus system, capture → parse → detect → evaluate"),
        _row("cpu_per_packet", "end_to_end", used.cpu_seconds / processed * 1e6, "µs", processed,
             "CPU time divided by packets processed"),
        _row("peak_rss", "end_to_end", used.peak_rss_bytes / megabyte, "MiB", processed,
             "whole process, interpreter and Scapy included"),
        _row("rss_growth", "end_to_end", used.growth_bytes / megabyte, "MiB", processed,
             "peak minus the idle process, so detector state and the packet list"),
    ]

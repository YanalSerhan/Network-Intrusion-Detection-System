"""
Throughput through each stage of the pipeline.

Data Setup:  A started parser and detection service.
Data Input:  A packet stream.
Data Output: Published figures.

Parsing and detection are timed separately so a regression can be attributed
to one of them rather than to "the pipeline". Evaluation is timed too: it runs
on a timer in production and blocks the next batch of ingest while it walks
every window it has accumulated.
"""

from typing import Any

from network_defender.parser.models import ParsedPacket
from network_defender.parser.parser import PacketParser
from perf.figure import _row
from perf.measure import time_stage
from perf.service import detection_service


def parse_rows(packets: list[Any]) -> tuple[list[dict[str, Any]], list[ParsedPacket]]:
    """
    Time parsing, and keep the parsed packets for the stages that follow.

    Args:
        packets: Raw scapy packets.

    Returns:
        (rows, parsed packets).
    """
    parser = PacketParser()
    parser.start()
    parsed: list[ParsedPacket] = []

    def _parse_all() -> None:
        parsed.extend(p for p in (parser.parse_safe(pkt) for pkt in packets) if p is not None)

    seconds = time_stage(len(packets), _parse_all)
    rows = [
        _row("throughput", "parse", len(packets) / seconds, "packets/sec", len(packets),
             f"{len(packets) - len(parsed)} packets the parser declined"),
    ]
    return rows, parsed


def detect_rows(parsed: list[ParsedPacket]) -> list[dict[str, Any]]:
    """
    Time ingest and evaluation through the detection engine.

    Args:
        parsed: Parsed packets.

    Returns:
        Throughput and evaluation rows.
    """
    service = detection_service()

    def _ingest_all() -> None:
        for packet in parsed:
            service.process_packet(packet)

    ingest = time_stage(len(parsed), _ingest_all)
    flush = time_stage(1, service.evaluate_detectors)
    return [
        _row("throughput", "detect", len(parsed) / ingest, "packets/sec", len(parsed),
             "every enabled detector ingests every packet"),
        _row("window_flush", "detect", flush, "seconds", 1,
             "one evaluation over the whole accumulated window"),
    ]

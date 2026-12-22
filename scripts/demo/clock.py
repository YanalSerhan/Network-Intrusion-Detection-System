"""
Moving a case along the capture clock.

Data Setup:  Nothing.
Data Input:  Built packets and an offset.
Data Output: The same packets, later.

Kept apart from `restamp` because it answers a different question. That module
decides *who* the traffic is between; this one decides *when* it happened, and
the two fail in different ways: a wrong address makes a case a duplicate, a
wrong time makes it invisible.
"""

from typing import Any


def shift(packets: list[Any], seconds: float) -> list[Any]:
    """
    Move a case forward on the capture clock, keeping its internal timing.

    Every corpus case is built at the same base time, because the sweep
    replays each one in isolation and the absolute time never matters there.
    It matters here. Detector windows are measured in capture time, so a run
    whose clock never advances never expires a window: a source that has
    already reported its episode stays in it, and the second copy of a case
    raises nothing. Spacing the batches apart draws a line under each one.

    Args:
        packets: Packets as the case built them.
        seconds: How far forward to move the whole case.

    Returns:
        The same packet objects.
    """
    if not seconds:
        return packets
    for packet in packets:
        packet.time = float(packet.time) + seconds
    return packets

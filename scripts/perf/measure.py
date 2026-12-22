"""
The measurements themselves.

Data Setup:  A started parser and detection service.
Data Input:  A packet stream.
Data Output: Latency percentiles, throughput rates and resource figures.

Latency is measured per packet and reported as a distribution, because an
average hides a stall: a sensor that keeps up on paper but blocks for 200 ms
every few thousand packets drops traffic on a busy link. Throughput is
measured per stage as well as end to end, so a regression can be attributed
to parsing or to detection rather than to "the pipeline".
"""

import gc
import os
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

import psutil

#: Resident memory is sampled rather than integrated: the figure that matters
#: for sizing a sensor is the peak, not the mean.
SAMPLE_EVERY = 2_000


@dataclass(frozen=True)
class Distribution:
    """A latency distribution over a run."""

    samples: int
    p50_seconds: float
    p95_seconds: float
    p99_seconds: float
    max_seconds: float


@dataclass(frozen=True)
class Resources:
    """What a run cost the machine."""

    cpu_seconds: float
    peak_rss_bytes: int
    baseline_rss_bytes: int

    @property
    def growth_bytes(self) -> int:
        """Resident memory the run added on top of the idle process."""
        return max(self.peak_rss_bytes - self.baseline_rss_bytes, 0)


def percentile(samples: Iterable[float], fraction: float) -> float:
    """
    Return the value below which the given fraction of samples fall.

    Nearest-rank rather than interpolated, matching
    `tests/fixtures/benchmark.percentile`, so a published figure and the
    suite's assertion are computed the same way.

    Args:
        samples:  Measured values.
        fraction: Between 0 and 1, e.g. 0.95 for p95.

    Returns:
        The sample at that rank.

    Raises:
        ValueError: If there are no samples.
    """
    ordered = sorted(samples)
    if not ordered:
        raise ValueError("percentile() needs at least one sample")
    index = min(len(ordered) - 1, int(round(fraction * len(ordered))) - 1)
    return ordered[max(index, 0)]


def distribution(latencies: list[float]) -> Distribution:
    """
    Summarise per-packet latencies.

    Args:
        latencies: Seconds per packet.

    Returns:
        The distribution.
    """
    return Distribution(
        samples=len(latencies),
        p50_seconds=percentile(latencies, 0.50),
        p95_seconds=percentile(latencies, 0.95),
        p99_seconds=percentile(latencies, 0.99),
        max_seconds=max(latencies),
    )


def time_stage(count: int, work: Callable[[], Any]) -> float:
    """
    Return the seconds a stage took to process `count` items.

    Args:
        count: Items handled, used only by the caller to derive a rate.
        work:  The callable to time.

    Returns:
        Elapsed seconds.
    """
    del count
    start = time.perf_counter()
    work()
    return time.perf_counter() - start


def under_load(work: Callable[[Callable[[], None]], None]) -> Resources:
    """
    Run `work` while watching CPU time and resident memory.

    `work` is handed a `sample` callback and is expected to call it
    periodically; sampling from a second thread would charge the sampler's own
    CPU to the measurement, which on a short run is a visible fraction of it.

    Args:
        work: The load, which calls the callback it is given.

    Returns:
        The resources the run consumed.
    """
    process = psutil.Process(os.getpid())
    gc.collect()
    baseline = process.memory_info().rss
    peak = baseline
    before = process.cpu_times()

    def sample() -> None:
        nonlocal peak
        peak = max(peak, process.memory_info().rss)

    work(sample)
    after = process.cpu_times()
    sample()
    return Resources(
        cpu_seconds=(after.user - before.user) + (after.system - before.system),
        peak_rss_bytes=peak,
        baseline_rss_bytes=baseline,
    )

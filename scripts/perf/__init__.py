"""
Performance measurement for the published results table.

Data Setup:  Nothing.
Data Input:  The committed sample captures.
Data Output: Latency, throughput and resource figures.

The performance *suite* under `tests/performance/` asserts floors: generous
ceilings two orders of magnitude above the observed figures, so that only a
real regression trips them. A floor is not a result. This package takes the
same measurements and reports them as numbers, which is what Milestone 29
asks for — and adds the one the suite never took at all, resource
consumption under load.
"""

"""
Building a demonstration corpus large enough to look like a real console.

Data Setup:  Nothing.
Data Input:  The labelled sensitivity corpus.
Data Output: Captures, each one attack from one source.

Replaying the thirteen golden fixtures raises fourteen alerts, which is enough
to prove the pipeline works and far too few to show what the dashboard is for:
severity ranking, filtering and paging all read as decoration on a list that
fits on one screen. This package re-stamps the corpus's attack cases onto
different hosts so a seeded database holds a few hundred alerts from a few
dozen sources, without inventing any traffic the corpus does not already
contain.

The golden fixtures under `tests/data/pcaps/` are deliberately untouched: the
end-to-end suite and the Suricata cross-validation both pin their contents.
"""

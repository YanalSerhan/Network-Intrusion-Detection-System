"""
Evaluation of Network Defender against real captured traffic.

The detectors were built and scored against a synthetic corpus one author
wrote. The cross-validation in `crossval/` checked that corpus against a second
engine; this checks the detectors against traffic nobody in this project made:
one day of the CIC-IDS2017 dataset, captured on a real testbed network with
real background traffic and labelled attacks.

Real traffic is not committed here -- it is ~8 GB, and the dataset carries its
own citation terms. What is committed is the recipe (which file, verified by
checksum, sliced how) and the results. Running `scripts/run_real_evaluation.py`
on a machine with the dataset reproduces them. See
docs/REAL_TRAFFIC_EVALUATION.md for the method and the findings, which are not
flattering and are the point.
"""

from realtraffic.manifest import CITATION, SLICES, SOURCE, RealSlice

__all__ = ["CITATION", "SLICES", "SOURCE", "RealSlice"]

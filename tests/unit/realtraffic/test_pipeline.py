"""
The pieces of the pipeline that run without 8 GB of pcap or any external tool.

verify_checksum is the guard that a re-mirrored dataset cannot be scored
against silently, so it is worth a test of its own; tools_available is the
guard that decides whether the harness runs at all.
"""

import hashlib
from pathlib import Path

from realtraffic.pipeline import tools_available, verify_checksum


def test_verify_checksum_accepts_the_matching_digest(tmp_path: Path) -> None:
    payload = b"network defender real traffic test"
    sample = tmp_path / "sample.bin"
    sample.write_bytes(payload)

    assert verify_checksum(sample, hashlib.sha256(payload).hexdigest())


def test_verify_checksum_rejects_a_mismatch(tmp_path: Path) -> None:
    """The point of the check: different bytes, different result."""
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"one thing")

    assert not verify_checksum(sample, hashlib.sha256(b"another thing").hexdigest())


def test_tools_available_reports_missing_tools_as_a_list() -> None:
    missing = tools_available()

    assert isinstance(missing, list)
    assert all(isinstance(name, str) for name in missing)

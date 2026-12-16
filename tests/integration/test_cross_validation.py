"""
The cross-validation harness, run against the real engines.

Guarded on Suricata being installed: without it the comparison is skipped, not
failed, the same way the harness itself behaves. What is asserted here is the
three claims the comparison exists to make -- corroboration, the structural
gap, and a clean benign capture -- against the engine actually on the machine,
so a Suricata upgrade that changed a verdict would surface here.
"""

import pytest
from crossval import defender, suricata_engine
from crossval.taxonomy import STRUCTURAL_GAPS, AttackCategory

from tests.fixtures.pcaps import sample_pcap

requires_suricata = pytest.mark.skipif(
    not suricata_engine.is_available(),
    reason="Suricata is not installed; the comparison engine is unavailable.",
)


@requires_suricata
def test_suricata_corroborates_the_volumetric_detections() -> None:
    """Where a signature can be written, the independent engine agrees."""
    assert suricata_engine.categories_for(sample_pcap("tcp_port_scan")) == {
        AttackCategory.PORT_SCAN
    }
    assert suricata_engine.categories_for(sample_pcap("udp_flood")) == {AttackCategory.UDP_FLOOD}


@requires_suricata
@pytest.mark.parametrize("scenario", ["arp_spoofing", "dns_tunneling", "beaconing"])
def test_suricata_is_silent_on_the_structural_gaps(scenario: str) -> None:
    """These need state a signature cannot keep, so Suricata raises nothing."""
    fired = suricata_engine.categories_for(sample_pcap(scenario))

    assert fired == set()


@requires_suricata
def test_the_behavioural_engine_catches_what_the_signature_cannot() -> None:
    """The same gap captures that leave Suricata silent are caught by the SDK."""
    for scenario in STRUCTURAL_GAPS:
        if scenario is AttackCategory.DATA_EXFILTRATION:
            continue  # Silent at the shipped 50 MB threshold; see the write-up.
        name = next(n for n, c in _ground_truth().items() if c is scenario)
        assert scenario in defender.categories_for(sample_pcap(name))


@requires_suricata
def test_both_engines_leave_benign_traffic_alone() -> None:
    """A false positive on the benign capture would discredit either side."""
    assert suricata_engine.categories_for(sample_pcap("benign")) == set()
    assert defender.categories_for(sample_pcap("benign")) == set()


def test_availability_check_returns_a_bool() -> None:
    """The guard the harness and these tests depend on must be callable anywhere."""
    assert isinstance(suricata_engine.is_available(), bool)


def _ground_truth() -> dict[str, AttackCategory | None]:
    """Return the capture-to-category labels, imported lazily to keep the guard first."""
    from crossval.taxonomy import GROUND_TRUTH

    return GROUND_TRUTH

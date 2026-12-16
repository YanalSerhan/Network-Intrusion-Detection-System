"""
The taxonomy is only trustworthy if its maps are total and consistent.

The comparison silently drops any detector, signature or capture the maps do
not mention. These tests make "I forgot to map the new detector" a failure
here, where it is obvious, instead of a category quietly missing from every
future comparison.
"""

import json

from crossval.taxonomy import (
    DETECTOR_CATEGORY,
    GROUND_TRUTH,
    STRUCTURAL_GAPS,
    SURICATA_SID_CATEGORY,
    AttackCategory,
)

from network_defender.shared.paths import PROJECT_ROOT

DETECTORS_CONFIG = PROJECT_ROOT / "config" / "detectors.json"
RULES_FILE = PROJECT_ROOT / "config" / "suricata" / "network-defender.rules"


def test_every_configured_detector_maps_to_a_category() -> None:
    """Add a detector to the shipped config and this fails until it is mapped."""
    configured = set(json.loads(DETECTORS_CONFIG.read_text()))

    assert set(DETECTOR_CATEGORY) == configured


def test_every_ground_truth_label_is_reachable_by_some_detector() -> None:
    """A labelled capture no detector can produce is a label nothing scores."""
    labels = {category for category in GROUND_TRUTH.values() if category is not None}

    assert labels <= set(DETECTOR_CATEGORY.values())


def test_suricata_categories_and_structural_gaps_partition_the_labels() -> None:
    """Every category is expressible as a rule or a named gap: never both, never neither."""
    expressible = set(SURICATA_SID_CATEGORY.values())
    gaps = set(STRUCTURAL_GAPS)

    assert expressible.isdisjoint(gaps)
    assert expressible | gaps == set(AttackCategory)


def test_every_structural_gap_states_a_reason() -> None:
    """A gap with an empty explanation is an assertion with no argument."""
    for category, reason in STRUCTURAL_GAPS.items():
        assert reason.strip(), f"{category} has no stated reason"


def test_every_suricata_sid_has_a_rule_in_the_file() -> None:
    """The SID->category map must match the rules the engine actually loads."""
    rules_text = RULES_FILE.read_text(encoding="utf-8")

    for sid in SURICATA_SID_CATEGORY:
        assert f"sid:{sid};" in rules_text, f"sid {sid} is mapped but not in the rule file"


def test_the_rule_file_defines_no_unmapped_sids() -> None:
    """A rule whose SID is not mapped would fire into a category nobody reads."""
    import re

    defined = {int(match) for match in re.findall(r"sid:(\d+);", RULES_FILE.read_text())}

    assert defined == set(SURICATA_SID_CATEGORY)

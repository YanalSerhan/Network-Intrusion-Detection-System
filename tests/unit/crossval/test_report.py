"""
The verdict logic, tested on hand-written category sets.

These never touch Suricata or the SDK, so they can cover outcomes the sample
corpus happens not to contain -- an engine that detects the truth and
misclassifies in the same breath, a benign capture that fires -- which is
where a real comparison will eventually land.
"""

from crossval.report import CaptureOutcome, Verdict, tally, verdict_for
from crossval.taxonomy import AttackCategory

SCAN = AttackCategory.PORT_SCAN
FLOOD = AttackCategory.SYN_FLOOD


def test_benign_and_silent_is_clean() -> None:
    assert verdict_for(None, set()) is Verdict.CLEAN


def test_benign_and_firing_is_a_false_positive() -> None:
    assert verdict_for(None, {SCAN}) is Verdict.FALSE_POSITIVE


def test_exactly_the_truth_is_detected() -> None:
    assert verdict_for(SCAN, {SCAN}) is Verdict.DETECTED


def test_truth_plus_extra_is_detected_with_noise() -> None:
    assert verdict_for(FLOOD, {FLOOD, SCAN}) is Verdict.DETECTED_WITH_NOISE


def test_an_attack_met_with_silence_is_missed() -> None:
    assert verdict_for(SCAN, set()) is Verdict.MISSED


def test_firing_the_wrong_category_is_misclassified() -> None:
    """The exfiltration case: something fired, but not the true category."""
    assert verdict_for(AttackCategory.DATA_EXFILTRATION, {SCAN}) is Verdict.MISCLASSIFIED


def test_outcome_exposes_both_verdicts_and_set_level_agreement() -> None:
    outcome = CaptureOutcome(
        capture="syn_flood",
        truth=FLOOD,
        defender={FLOOD},
        suricata={FLOOD, SCAN},
    )

    assert outcome.defender_verdict is Verdict.DETECTED
    assert outcome.suricata_verdict is Verdict.DETECTED_WITH_NOISE
    # Both "found" the flood, but they do not agree: the comparison is about
    # the extra category, not the shared one.
    assert outcome.agree is False


def test_agreement_is_set_equality_not_verdict_equality() -> None:
    both_clean = CaptureOutcome("benign", None, set(), set())
    assert both_clean.agree is True


def test_tally_counts_each_engine_separately() -> None:
    outcomes = [
        CaptureOutcome("a", SCAN, {SCAN}, {SCAN}),
        CaptureOutcome("b", FLOOD, {FLOOD}, set()),
        CaptureOutcome("benign", None, set(), set()),
    ]

    counts = tally(outcomes)

    assert counts["defender"][Verdict.DETECTED] == 2
    assert counts["defender"][Verdict.CLEAN] == 1
    assert counts["suricata"][Verdict.DETECTED] == 1
    assert counts["suricata"][Verdict.MISSED] == 1
    assert counts["suricata"][Verdict.CLEAN] == 1

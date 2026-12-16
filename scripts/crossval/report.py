"""
Turn two engines' category sets into a verdict, per capture and in aggregate.

Pure functions over sets, with no reference to Suricata, the SDK or the
filesystem, so the judgement logic is tested on its own against hand-written
verdicts -- including cases the sample corpus does not contain, like an engine
that both detects the truth and misclassifies at once.
"""

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum

from crossval.taxonomy import AttackCategory


class Verdict(StrEnum):
    """How one engine did on one capture."""

    CLEAN = "clean"  # benign capture, engine silent: correct
    FALSE_POSITIVE = "false_positive"  # benign capture, engine fired
    DETECTED = "detected"  # true category fired, nothing spurious
    DETECTED_WITH_NOISE = "detected_with_noise"  # true category plus spurious
    MISCLASSIFIED = "misclassified"  # fired, but not the true category
    MISSED = "missed"  # attack capture, engine silent


def verdict_for(truth: AttackCategory | None, fired: set[AttackCategory]) -> Verdict:
    """
    Judge one engine's category set against the capture's true label.

    Args:
        truth: The category the capture contains, or ``None`` if benign.
        fired: The categories the engine reported.

    Returns:
        The single verdict describing that outcome.
    """
    if truth is None:
        return Verdict.CLEAN if not fired else Verdict.FALSE_POSITIVE
    if truth in fired:
        return Verdict.DETECTED if fired == {truth} else Verdict.DETECTED_WITH_NOISE
    return Verdict.MISSED if not fired else Verdict.MISCLASSIFIED


@dataclass(frozen=True)
class CaptureOutcome:
    """One capture's label and what each engine made of it."""

    capture: str
    truth: AttackCategory | None
    defender: set[AttackCategory]
    suricata: set[AttackCategory]

    @property
    def defender_verdict(self) -> Verdict:
        """The defender's verdict on this capture."""
        return verdict_for(self.truth, self.defender)

    @property
    def suricata_verdict(self) -> Verdict:
        """Suricata's verdict on this capture."""
        return verdict_for(self.truth, self.suricata)

    @property
    def agree(self) -> bool:
        """
        Whether both engines reached the same category set.

        This is set equality, not verdict equality: two engines can both be
        "detected" and still disagree on the spurious extras, and that
        disagreement is exactly what the comparison is looking for.
        """
        return self.defender == self.suricata


def tally(outcomes: list[CaptureOutcome]) -> dict[str, Counter[Verdict]]:
    """
    Count verdicts per engine across a run.

    Args:
        outcomes: One entry per capture replayed.

    Returns:
        A mapping with keys ``"defender"`` and ``"suricata"``, each a counter
        of how many captures fell into each verdict.
    """
    return {
        "defender": Counter(outcome.defender_verdict for outcome in outcomes),
        "suricata": Counter(outcome.suricata_verdict for outcome in outcomes),
    }

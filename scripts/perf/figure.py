"""
One published measurement.

Data Setup:  Nothing.
Data Input:  A measurement's name, stage, value and provenance.
Data Output: The CSV row for it.

A record rather than six positional arguments, because the note travels with
the number. A throughput figure without the load it was taken under is not a
result anyone can check, so the structure makes the note as hard to omit as
the value.
"""

from dataclasses import dataclass
from typing import Any

#: Published figures are rounded here. The run-to-run spread on a shared
#: machine is far wider than this, so more places would be printing noise.
PLACES = 6


@dataclass(frozen=True)
class Figure:
    """One published measurement."""

    measurement: str
    stage: str
    value: float
    unit: str
    samples: int
    note: str

    def row(self) -> dict[str, Any]:
        """Return the CSV row for this figure."""
        return {
            "measurement": self.measurement,
            "stage": self.stage,
            "value": round(self.value, 6),
            "unit": self.unit,
            "samples": self.samples,
            "note": self.note,
        }


def _row(*args: Any) -> dict[str, Any]:
    """Build one results row from positional fields, in `Figure` order."""
    return Figure(*args).row()

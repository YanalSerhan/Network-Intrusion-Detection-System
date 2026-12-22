"""
The services each measurement runs against.

Data Setup:  Loads the shipped detector configuration.
Data Input:  None.
Data Output: A started detection service.

Each stage builds its own rather than sharing one. A detector that has already
ingested the stream has a populated window, so timing a second pass over it
would measure the cost of a full window rather than the cost of ingest.
"""

from network_defender.services.detection import DetectionService
from network_defender.shared.paths import PROJECT_ROOT

#: One mebibyte, for reporting resident memory.
MEGABYTE = 1024 * 1024



def detection_service() -> DetectionService:
    """A detection service with every shipped detector loaded."""
    service = DetectionService(config_dir=PROJECT_ROOT / "config")
    service.registry.load_detectors()
    return service

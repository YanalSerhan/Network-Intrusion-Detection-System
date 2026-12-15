"""
What the Compose files promise, checked against what they contain.

`docker compose config` validates schema and interpolation, and a CI job
builds the image. Neither checks the things that are *wrong but valid*: a
sensor on a bridge network, a published database port in production, an API
with NET_RAW it does not need, a health check pointed at an endpoint that does
not exist. Those are the mistakes that produce a stack which starts cleanly
and watches nothing.

Parsed as YAML rather than shelled out to `docker compose`, so the suite needs
no Docker daemon and no registry access — which is also why these exist: the
environment this was written in could not pull a base image, and "I cannot
test it" is not a reason to ship unverified YAML.
"""

from pathlib import Path
from typing import Any

import pytest

from network_defender.shared.paths import PROJECT_ROOT
from tests.fixtures.compose import load_compose

DEV = PROJECT_ROOT / "docker-compose.yml"
PROD = PROJECT_ROOT / "docker-compose.prod.yml"

#: The capabilities a packet sniffer needs, and the only ones granted anywhere.
SNIFFER_CAPABILITIES = {"NET_RAW", "NET_ADMIN"}


def _load(path: Path) -> dict[str, Any]:
    return load_compose(path)


@pytest.fixture(scope="module")
def dev() -> dict[str, Any]:
    return _load(DEV)


@pytest.fixture(scope="module")
def prod() -> dict[str, Any]:
    return _load(PROD)


def test_both_files_exist_and_parse() -> None:
    assert DEV.is_file() and PROD.is_file()


def test_the_development_stack_is_three_services(dev: dict[str, Any]) -> None:
    """The dashboard is not a service; the API serves it from the image."""
    assert set(dev["services"]) == {"sensor", "api", "database"}


def test_only_the_sensor_is_given_any_capability(dev: dict[str, Any]) -> None:
    """
    The API binds a port and opens no raw socket.

    A capability granted to a service that does not need it is the kind of
    thing nobody notices, because nothing fails.
    """
    for name, service in dev["services"].items():
        granted = set(service.get("cap_add", []))
        if name == "sensor":
            assert granted == SNIFFER_CAPABILITIES
        else:
            assert not granted, f"{name} is granted {granted}"


def test_nothing_runs_privileged(dev: dict[str, Any], prod: dict[str, Any]) -> None:
    """`privileged: true` would grant every capability including the unused ones."""
    for stack in (dev, prod):
        for name, service in stack["services"].items():
            assert not service.get("privileged"), f"{name} is privileged"


def test_the_sensor_watches_the_host_network(dev: dict[str, Any]) -> None:
    """
    On a bridge it sees only its own traffic.

    This is the failure that looks like a tuning problem: the sensor starts,
    reports healthy, and counts zero packets forever.
    """
    assert dev["services"]["sensor"]["network_mode"] == "host"


def test_the_sensor_drops_everything_it_is_not_given(dev: dict[str, Any]) -> None:
    assert dev["services"]["sensor"]["cap_drop"] == ["ALL"]


def test_the_database_health_check_names_the_database(dev: dict[str, Any]) -> None:
    """
    A bare `pg_isready` passes while initialisation scripts are still running.

    The first migration then arrives before the database it names exists —
    a start-up race that appears on a cold volume and never again.
    """
    probe = " ".join(dev["services"]["database"]["healthcheck"]["test"])

    assert "pg_isready" in probe
    assert "-d network_defender" in probe
    assert "-U defender" in probe


def test_the_api_health_check_asks_for_liveness_not_readiness(dev: dict[str, Any]) -> None:
    """
    Liveness must not depend on the database.

    Pointed at /api/v1/health, a database blip would restart an API that is
    working correctly and accurately reporting the outage.
    """
    probe = " ".join(dev["services"]["api"]["healthcheck"]["test"])

    assert "/api/v1/health/live" in probe


def test_services_wait_for_the_database_to_be_ready(dev: dict[str, Any]) -> None:
    for name in ("api", "sensor"):
        condition = dev["services"][name]["depends_on"]["database"]["condition"]
        assert condition == "service_healthy", f"{name} does not wait"

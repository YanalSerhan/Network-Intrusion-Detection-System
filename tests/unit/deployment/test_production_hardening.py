"""
What the production overlay changes, and what it refuses to start without.

Separate from the development-stack contract because these are the assertions
whose absence is invisible: a writable root filesystem, a published database
port, an unbounded container, an API on 0.0.0.0. Every one of them starts
cleanly and runs correctly right up until it matters.
"""

from typing import Any

import pytest

from network_defender.shared.paths import PROJECT_ROOT
from tests.fixtures.compose import load_compose

DEV = PROJECT_ROOT / "docker-compose.yml"
PROD = PROJECT_ROOT / "docker-compose.prod.yml"


@pytest.fixture(scope="module")
def prod() -> dict[str, Any]:
    return load_compose(PROD)


def test_production_hardens_both_application_services(prod: dict[str, Any]) -> None:
    for name in ("api", "sensor"):
        service = prod["services"][name]
        assert service.get("read_only") is True, f"{name} has a writable root"
        assert "no-new-privileges:true" in service.get("security_opt", [])


def test_production_publishes_no_database_port(prod: dict[str, Any]) -> None:
    """Development publishes 5432 for psql; nothing outside production needs it."""
    assert prod["services"]["database"]["ports"] == []


def test_production_keeps_the_api_off_the_public_interface(prod: dict[str, Any]) -> None:
    """One all-or-nothing API key belongs behind a proxy, not on 0.0.0.0."""
    for published in prod["services"]["api"]["ports"]:
        assert str(published).startswith("127.0.0.1:")


def test_production_caps_memory_and_logs(prod: dict[str, Any]) -> None:
    """A flood is the expected input; it must not become an OOM or a full disk."""
    for name in ("api", "sensor", "database"):
        service = prod["services"][name]
        assert service["deploy"]["resources"]["limits"]["memory"], f"{name} is unbounded"
        assert service["logging"]["options"]["max-size"], f"{name} logs without a cap"


@pytest.mark.parametrize("variable", ["POSTGRES_PASSWORD", "ND_CAPTURE_INTERFACE"])
def test_production_refuses_to_start_without_its_required_variables(variable: str) -> None:
    """
    `:?` fails the stack at start. A default would be worse than missing.

    Read from the text rather than the parsed tree because the guard is part
    of the interpolation syntax, which YAML sees as an ordinary string.
    """
    assert f"${{{variable}:?" in PROD.read_text(encoding="utf-8")


def test_neither_stack_interpolates_a_password_into_a_url() -> None:
    """
    An unencoded `@` in a password moves where the host starts.

    See tests/unit/database/test_url_interpolation.py for what that does. The
    components are passed separately and the application assembles the URL.
    """
    for path in (DEV, PROD):
        text = path.read_text(encoding="utf-8")
        assert "DATABASE_PASSWORD" in text, f"{path.name} sets no password component"
        assert "PASSWORD}@" not in text, f"{path.name} interpolates a password into a URL"

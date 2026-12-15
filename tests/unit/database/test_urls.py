"""
Which database the system connects to, and how it is told.

The interesting case is the password. A deployment passes one in, and the
obvious way to use it — interpolate it into `postgresql://user:PASSWORD@host/db`
— is wrong for any password a generator would produce. `s3cr%t@pw` does not
raise: it parses into host `pw@host` with password `s3cr%t`, and the operator
sees "could not translate host name", which points nowhere near the cause.

So the components are passed separately and SQLAlchemy assembles the URL.
These tests are mostly about that staying true.
"""

import pytest
from sqlalchemy.engine import make_url

from network_defender.database.urls import (
    normalise_driver,
    resolve_database_url,
    url_from_components,
)
from network_defender.shared.config_models import DatabaseConfig

#: Every character a URL gives a meaning to, in one password.
AWKWARD_PASSWORD = "s3cr%t@pw:/?#"

COMPONENTS = {
    "DATABASE_HOST": "database",
    "DATABASE_PORT": "5432",
    "DATABASE_NAME": "network_defender",
    "DATABASE_USER": "defender",
    "DATABASE_PASSWORD": AWKWARD_PASSWORD,
}


@pytest.fixture(autouse=True)
def _no_inherited_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests decide what is set; the suite's own DATABASE_URL must not."""
    for name in ("DATABASE_URL", *COMPONENTS):
        monkeypatch.delenv(name, raising=False)


def _set(monkeypatch: pytest.MonkeyPatch, **values: str) -> None:
    for name, value in values.items():
        monkeypatch.setenv(name, value)


def test_components_build_a_url_that_round_trips(monkeypatch: pytest.MonkeyPatch) -> None:
    """The password that comes back out must be the one that went in."""
    _set(monkeypatch, **COMPONENTS)

    parsed = make_url(url_from_components() or "")

    assert parsed.host == "database"
    assert parsed.port == 5432
    assert parsed.username == "defender"
    assert parsed.password == AWKWARD_PASSWORD
    assert parsed.database == "network_defender"


def test_the_assembled_url_is_percent_encoded(monkeypatch: pytest.MonkeyPatch) -> None:
    """Encoded on the wire is what makes the round trip work."""
    _set(monkeypatch, **COMPONENTS)

    assert AWKWARD_PASSWORD not in (url_from_components() or "")


def test_no_host_means_no_assembled_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """DATABASE_HOST is how an operator chooses components over a single URL."""
    _set(monkeypatch, DATABASE_USER="defender", DATABASE_PASSWORD="x")

    assert url_from_components() is None


def test_an_explicit_url_wins_over_components(monkeypatch: pytest.MonkeyPatch) -> None:
    """An operator who wrote a URL meant it."""
    _set(monkeypatch, **COMPONENTS)
    _set(monkeypatch, DATABASE_URL="postgresql://someone@elsewhere:5432/other")

    assert "elsewhere" in resolve_database_url(DatabaseConfig())


def test_components_win_over_the_configured_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """The default is SQLite; a deployment that named a server gets the server."""
    _set(monkeypatch, **COMPONENTS)

    resolved = resolve_database_url(DatabaseConfig())

    assert resolved.startswith("postgresql+psycopg://")


def test_the_default_is_used_when_nothing_is_set() -> None:
    assert resolve_database_url(DatabaseConfig()).startswith("sqlite:///")


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("postgresql://h/d", "postgresql+psycopg://h/d"),
        ("postgresql+psycopg://h/d", "postgresql+psycopg://h/d"),
        ("sqlite:///x.db", "sqlite:///x.db"),
    ],
)
def test_the_postgres_driver_is_made_explicit(given: str, expected: str) -> None:
    """SQLAlchemy maps a bare postgresql:// to psycopg2, which is not installed."""
    assert normalise_driver(given) == expected

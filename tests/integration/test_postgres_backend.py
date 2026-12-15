"""
The system running on the backend a real deployment uses.

"Switching from SQLite to PostgreSQL is a URL change" was the claim, and the
engine module says so in its own docstring. It was not true in three ways, and
all three only appear once something points at a server — which nothing did
until the production container needed one. Two containers cannot sanely share
a SQLite file, so the deployment milestone needs this backend before it needs
anything else.

Skipped unless `ND_TEST_POSTGRES_URL` names a reachable server, so a
contributor with no Postgres still gets a green suite. CI sets it against a
service container, which is the point: the backend production runs on is
exercised on every push rather than on the day someone deploys.

The URL deliberately carries a password containing `%` and `@`. Those are not
exotic: every URL spec percent-encodes `@` as `%40`, so a generated cloud
password reaches this code as a string with a `%` in it.
"""

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import Engine, text

from network_defender.database.engine import create_db_engine
from network_defender.database.migrations import build_alembic_config, upgrade_to_head
from network_defender.database.urls import normalise_driver
from network_defender.shared.config_models import DatabaseConfig

POSTGRES_URL_VAR = "ND_TEST_POSTGRES_URL"

pytestmark = pytest.mark.skipif(
    not os.environ.get(POSTGRES_URL_VAR),
    reason=f"{POSTGRES_URL_VAR} is not set; no PostgreSQL to test against.",
)

#: Every table the initial migration is responsible for creating.
EXPECTED_TABLES = {
    "alembic_version",
    "alerts",
    "packets",
    "rules",
    "statistics",
    "threat_intel_cache",
}


@pytest.fixture()
def postgres_url() -> str:
    """The configured server's URL, exactly as an operator would write it."""
    return os.environ[POSTGRES_URL_VAR]


@pytest.fixture()
def empty_schema(postgres_url: str) -> Iterator[Engine]:
    """
    A database with nothing in it at all, including Alembic's own bookkeeping.

    `Base.metadata.drop_all` is not enough: `alembic_version` is not part of
    the application's metadata, so it survives and tells the next migration
    that the schema is already at head. A test for "migrations build a fresh
    database" that leaves the stamp behind passes by doing nothing.
    """
    engine = create_db_engine(DatabaseConfig(default_url=postgres_url, url_env_var="UNSET"))
    with engine.begin() as connection:
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    try:
        yield engine
    finally:
        engine.dispose()


def test_a_bare_postgresql_url_reaches_the_driver_we_install(postgres_url: str) -> None:
    """
    SQLAlchemy maps `postgresql://` to psycopg2, which is not a dependency.

    That spelling is what a managed database displays and what every tutorial
    writes, so an operator copying it got ModuleNotFoundError at startup.
    """
    bare = normalise_driver(postgres_url.replace("postgresql+psycopg://", "postgresql://"))

    assert bare.startswith("postgresql+psycopg://")


def test_a_percent_in_the_url_survives_alembics_config(postgres_url: str) -> None:
    """
    Alembic stores options in a ConfigParser, which reads `%` as interpolation.

    An unescaped URL raised `ValueError: invalid interpolation syntax` from
    inside configparser — at boot, because migrations run on service start,
    and several frames below anything naming a database.
    """
    percent_url = f"{postgres_url}?application_name=nd%20sensor"

    stored = build_alembic_config(percent_url).get_main_option("sqlalchemy.url")

    assert stored == percent_url


def test_migrations_go_to_the_url_they_are_given(
    empty_schema: Engine, postgres_url: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    Regression: `upgrade_to_head(url)` ignored its argument.

    `build_alembic_config` set `sqlalchemy.url` and `migrations/env.py` built
    its engine from config/setup.json instead, so every migration went
    wherever DATABASE_URL pointed. The suite had set DATABASE_URL to the same
    database it passed in, which is why nothing caught it.
    """
    decoy = f"sqlite:///{tmp_path}/decoy.db"
    monkeypatch.setenv("DATABASE_URL", decoy)

    upgrade_to_head(postgres_url)

    with empty_schema.connect() as connection:
        tables = {
            row[0]
            for row in connection.execute(
                text("select tablename from pg_tables where schemaname = 'public'")
            )
        }

    assert tables >= EXPECTED_TABLES
    assert not (tmp_path / "decoy.db").exists(), "migrated the decoy instead"

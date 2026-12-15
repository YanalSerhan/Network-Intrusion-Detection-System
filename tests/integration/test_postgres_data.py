"""
The repositories, against the backend a real deployment uses.

The repository layer is written once and has only ever been exercised against
SQLite. These are the behaviours where the two backends could plausibly
disagree and where a disagreement would be quiet: a cascade that SQLite only
performs because the engine sets a PRAGMA, and a timestamp that comes back
naive on one backend and aware on the other.

Skipped unless `ND_TEST_POSTGRES_URL` names a reachable server; see
test_postgres_backend.py for why.
"""

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine

from network_defender.database.base import Base
from network_defender.database.engine import create_db_engine, create_session_factory
from network_defender.database.repositories import (
    PacketRepository,
    SqlAlchemyAlertRepository,
)
from network_defender.shared.config_models import DatabaseConfig
from tests.fixtures.builders import make_alert, make_packet

POSTGRES_URL_VAR = "ND_TEST_POSTGRES_URL"

pytestmark = pytest.mark.skipif(
    not os.environ.get(POSTGRES_URL_VAR),
    reason=f"{POSTGRES_URL_VAR} is not set; no PostgreSQL to test against.",
)


@pytest.fixture()
def postgres_engine() -> Iterator[Engine]:
    """An engine on an empty schema, dropped again afterwards."""
    url = os.environ[POSTGRES_URL_VAR]
    engine = create_db_engine(DatabaseConfig(default_url=url, url_env_var="UNSET"))
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_an_alert_and_its_evidence_round_trip(postgres_engine: Engine) -> None:
    """The repositories are written once and must behave on either backend."""
    factory = create_session_factory(postgres_engine)
    alerts = SqlAlchemyAlertRepository(factory)
    packets = PacketRepository(factory)

    alert = make_alert()
    alerts.save(alert)
    packets.save(make_packet(), alert_id=alert.alert_id)

    stored = alerts.get(alert.alert_id)
    assert stored is not None
    assert stored.alert_id == alert.alert_id
    assert stored.severity == alert.severity
    assert len(packets.list_for_alert(alert.alert_id)) == 1


def test_deleting_an_alert_cascades_to_its_packets(postgres_engine: Engine) -> None:
    """
    Evidence must never outlive the finding it supports.

    On SQLite this needs `PRAGMA foreign_keys=ON`, which the engine sets;
    PostgreSQL enforces it natively. Asserting it on both is how we know the
    guarantee is the schema's and not one backend's configuration.
    """
    factory = create_session_factory(postgres_engine)
    alerts = SqlAlchemyAlertRepository(factory)
    packets = PacketRepository(factory)

    alert = make_alert()
    alerts.save(alert)
    packets.save(make_packet(), alert_id=alert.alert_id)

    alerts.clear()

    assert packets.count() == 0


def test_timestamps_come_back_timezone_aware(postgres_engine: Engine) -> None:
    """
    A naive datetime from the database is a retention bug waiting to happen.

    Retention compares stored timestamps against an aware `now`; comparing an
    aware and a naive datetime raises, and the two backends disagree about
    what they hand back unless the column type settles it.
    """
    factory = create_session_factory(postgres_engine)
    alerts = SqlAlchemyAlertRepository(factory)
    alert = make_alert(timestamp=datetime.now(UTC) - timedelta(days=1))
    alerts.save(alert)

    stored = alerts.get(alert.alert_id)

    assert stored is not None
    assert stored.timestamp.tzinfo is not None

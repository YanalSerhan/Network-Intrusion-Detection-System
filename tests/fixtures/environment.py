"""
Keeping the developer's own `.env` out of the test suite.

Scope:       autouse, every test in the suite.
Data Input:  The process environment, and whatever `.env` holds.
Data Output: An environment with no real credentials in it.

Why this exists
---------------
`get_secret` loads `.env` into the process environment on first use. That is
exactly right in production and leaks straight into the suite: with an
`API_KEY` present the API starts enforcing it, the test client does not send
one, and forty-odd tests with nothing to do with authentication fail with
`assert 401 == 422`.

The people who hit it are precisely the ones running the system the way a
deployment runs it. Having configured it properly is what breaks the tests,
which is the worst possible distribution of pain.

Deleting the variables is not enough on its own, and that is the part worth
reading twice. The load is lazy and happens once per process, so deleting
`API_KEY` before anything has called `get_secret` deletes a variable that is
not there yet, and the first real call puts it back. `test_api_auth` was the
only test protected from this, and only because it deletes the key itself
*after* the client fixture has already triggered the load.

So: force the load, then delete. In that order.
"""

from collections.abc import Iterator

import pytest

from network_defender.constants import ENV_ABUSEIPDB_API_KEY, ENV_API_KEY
from network_defender.shared import secrets

#: Credentials that must never reach a test from the developer's machine.
#: DATABASE_URL is deliberately absent: `isolated_database` sets it per test,
#: and that is the mechanism, not a leak.
SECRET_VARS = (ENV_API_KEY, ENV_ABUSEIPDB_API_KEY)


@pytest.fixture(autouse=True)
def _no_developer_secrets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """
    Run every test as though no credentials were configured.

    A test that wants one sets it with `monkeypatch.setenv`, which runs after
    this and is undone after the test.
    """
    # Force the lazy load first. Without this the deletions below are undone
    # by the first call to get_secret, which is where the bug was.
    secrets.load_env()
    for name in SECRET_VARS:
        monkeypatch.delenv(name, raising=False)
    yield

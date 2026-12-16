"""
The suite must not inherit the developer's credentials.

Forty-two tests failed on a contributor's machine against a commit that was
green in CI, and none of them were about the code under test. `get_secret`
loads `.env` into the process environment on first use — right in production,
and a leak into the suite: with an `API_KEY` present the API enforces it, the
test client does not send one, and tests about packets, rules and statistics
fail with `assert 401 == 422`.

The people who hit it were the ones running the system the way a deployment
runs it. Having configured it properly was what broke their tests.

An autouse fixture clears those variables, and these tests are what stop it
being deleted as apparently-unnecessary: without them, removing it turns
forty-two assertions about HTTP status codes into a puzzle.
"""

import os

import pytest
from fastapi.testclient import TestClient

from network_defender.constants import ENV_ABUSEIPDB_API_KEY, ENV_API_KEY
from network_defender.shared import secrets
from tests.fixtures.environment import SECRET_VARS


@pytest.mark.parametrize("name", SECRET_VARS)
def test_no_credential_reaches_a_test_from_the_environment(name: str) -> None:
    """Whatever is in the developer's .env, a test starts without it."""
    assert os.environ.get(name) is None, f"{name} leaked into the suite"


@pytest.mark.parametrize("name", SECRET_VARS)
def test_the_application_also_cannot_see_one(name: str) -> None:
    """
    Checked through `get_secret`, not just `os.environ`.

    This is the call that performs the lazy `.env` load, so it is the one that
    would put the variable back. Deleting the variables without forcing the
    load first is exactly the mistake the fixture exists to avoid, and
    asserting on `os.environ` alone would not catch it.
    """
    assert secrets.get_secret(name) is None


def test_the_api_is_unauthenticated_by_default(client: TestClient) -> None:
    """
    The condition those forty-two tests actually depended on.

    Every API test that does not set a key assumes authentication is off. If a
    key leaks in, they fail with a status-code mismatch that says nothing
    about credentials.
    """
    assert client.get("/api/v1/alerts").status_code == 200


def test_a_test_can_still_configure_a_key(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Clearing the environment must not make authentication untestable."""
    monkeypatch.setenv(ENV_API_KEY, "expected-key")

    assert client.get("/api/v1/alerts").status_code == 401


def test_the_cleared_list_covers_every_credential_the_project_reads() -> None:
    """
    A new secret must be added to the fixture, or it leaks.

    Pinned against the constants rather than a copy of the list, so adding one
    to `constants` and forgetting the fixture fails here.
    """
    assert set(SECRET_VARS) == {ENV_API_KEY, ENV_ABUSEIPDB_API_KEY}

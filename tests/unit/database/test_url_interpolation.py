"""
Why the database URL is assembled rather than interpolated.

Evidence, not behaviour: nothing in `src/` does what these tests do. They
exist because the obvious deployment shortcut -- building
`postgresql://user:PASSWORD@host/db` in a compose file -- is wrong in a way
that does not announce itself, and a future reader deleting
`url_from_components` as over-engineering should have to delete these first.
"""

import pytest
from sqlalchemy.engine import make_url

#: Every character a URL gives a meaning to, in one password.
AWKWARD_PASSWORD = "s3cr%t@pw:/?#"


@pytest.mark.parametrize("password", ["s3cr@pw", "s3cr%t@pw", AWKWARD_PASSWORD])
def test_a_password_containing_an_at_sign_breaks_an_interpolated_url(password: str) -> None:
    """
    The failure this design exists to avoid, pinned so nobody reintroduces it.

    `@` separates the credentials from the host, so an unencoded one in the
    password moves where the host starts. It is also the character a password
    generator reaches for first after letters and digits.

    Not every awkward character does this — `:` and `/` inside a password
    survive SQLAlchemy's parser, and the test below says so rather than
    claiming a broader rule than the one that holds.
    """
    interpolated = f"postgresql://defender:{password}@database:5432/network_defender"

    try:
        parsed = make_url(interpolated)
    except ValueError:
        return  # Failing loudly is the better of the two bad outcomes.

    assert (parsed.host, parsed.password) != ("database", password)


def test_the_silent_case_is_the_one_that_matters() -> None:
    """
    Named separately because a parametrised pass hides which branch ran.

    This one does not raise. It connects to a host called `pw@database`, which
    does not resolve, and the operator is handed a DNS error for a password
    problem.
    """
    parsed = make_url("postgresql://defender:s3cr%t@pw@database:5432/network_defender")

    assert parsed.host == "pw@database"
    assert parsed.password == "s3cr%t"


@pytest.mark.parametrize("password", ["pa:ss", "p/w", "pa%ss"])
def test_other_awkward_characters_happen_to_survive(password: str) -> None:
    """
    Recorded so the rule above is not overstated.

    These parse correctly inside a URL. That is not a reason to interpolate
    one: a deployment does not get to choose which characters its generated
    password contains.
    """
    parsed = make_url(f"postgresql://defender:{password}@database:5432/network_defender")

    assert (parsed.host, parsed.password) == ("database", password)

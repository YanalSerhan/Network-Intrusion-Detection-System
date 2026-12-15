"""
Tests that dashboard paths cannot escape the directory they are served from.

Both routes resolve a user-supplied path against a directory, which is the
shape that serves /etc/passwd when the containment check is missing or wrong.
Split from the serving tests so the file name says which kind of failure a red
build means.

These call `contained_file` directly rather than going over HTTP, and that is
deliberate: both httpx and Starlette normalise `..` out of a URL path before
routing, so a request can never demonstrate that the guard is what stops the
traversal — those tests would pass with the guard deleted. Since Milestone 17
there is exactly one copy of it to test, instead of one per route.
"""

from pathlib import Path

import pytest

from network_defender.api.routers.dashboard_files import contained_file

ESCAPES = [
    "../index.html",
    "../../etc/passwd",
    "sub/../../index.html",
    "/etc/passwd",
    "....//....//etc/passwd",
]


@pytest.mark.parametrize("escape", ESCAPES)
def test_a_path_leaving_the_directory_resolves_to_nothing(
    built_dashboard: Path, escape: str
) -> None:
    assert contained_file(built_dashboard, escape) is None


@pytest.mark.parametrize("escape", ESCAPES)
def test_the_same_holds_for_the_assets_directory(built_dashboard: Path, escape: str) -> None:
    assert contained_file(built_dashboard / "assets", escape) is None


@pytest.mark.parametrize("name", ["index.html", "theme.js", "favicon.svg"])
def test_files_a_build_contains_are_found(built_dashboard: Path, name: str) -> None:
    found = contained_file(built_dashboard, name)

    assert found is not None
    assert found == (built_dashboard / name).resolve()


def test_an_empty_path_is_not_a_file(built_dashboard: Path) -> None:
    """The SPA root asks for "", which must fall through to the shell."""
    assert contained_file(built_dashboard, "") is None

"""
The documentation's diagrams, checked without rendering anything.

Rendering needs mermaid-cli and a browser, which is a CI job
(`scripts/render_diagrams.mjs`), not something a unit test should pull in.
What a unit test *can* catch is the failure that job cannot: a diagram whose
source was edited and whose picture was not regenerated. A stale picture is
worse than a missing one, because it still looks like an answer.

`render_diagrams.mjs` stamps the source's digest into the SVG it produces, so
"is this picture current?" is a hash comparison here rather than a render.
"""

import re
from hashlib import sha256
from pathlib import Path

import pytest

from network_defender.shared.paths import PROJECT_ROOT

SOURCES = PROJECT_ROOT / "docs" / "diagrams"
IMAGES = PROJECT_ROOT / "docs" / "images"
README = PROJECT_ROOT / "README.md"

#: Written by scripts/render_diagrams.mjs as the last line of every SVG.
STAMP = re.compile(r"<!-- source-sha256: ([0-9a-f]{64}) -->")

#: The one picture Milestone 29 asks the README to open with.
DEPLOYED_SYSTEM = "docs/images/deployed-system.svg"


def _diagrams() -> list[Path]:
    """Return every mermaid source that is rendered to a committed image."""
    return sorted(SOURCES.glob("*.mmd"))


def _identifier(path: Path) -> str:
    """Return the source's name, for a readable parametrised test id."""
    return path.name


def _rendered(source: Path) -> Path:
    """Return the image a given source is rendered to."""
    return IMAGES / f"{source.stem}.svg"


def _normalised(source: Path) -> bytes:
    """
    Return the source's bytes with its newlines normalised.

    The repository checks out LF (`.gitattributes`), but a script or an editor
    on Windows can still leave CRLF in the working tree. Hashing raw bytes
    would then stamp a digest only that machine reproduces: green there, red in
    CI, over a file nobody changed.
    """
    return source.read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8")


@pytest.mark.parametrize("source", _diagrams(), ids=_identifier)
def test_every_diagram_source_has_been_rendered(source: Path) -> None:
    """A source with no picture means the README points at nothing."""
    assert _rendered(source).is_file(), (
        f"{source.name} has no rendered image. Run `node scripts/render_diagrams.mjs`."
    )


@pytest.mark.parametrize("source", _diagrams(), ids=_identifier)
def test_every_rendered_diagram_matches_its_source(source: Path) -> None:
    """An edited source with an unregenerated picture is a silent lie."""
    image = _rendered(source)
    stamped = STAMP.search(image.read_text(encoding="utf-8"))
    assert stamped, f"{image.name} carries no source stamp — was it written by hand?"

    expected = sha256(_normalised(source)).hexdigest()
    assert stamped.group(1) == expected, (
        f"{image.name} was rendered from an older {source.name}. "
        f"Run `node scripts/render_diagrams.mjs` and commit the result."
    )


def test_the_check_actually_found_diagrams() -> None:
    """A glob that silently matches nothing would pass forever."""
    assert _diagrams(), f"No .mmd sources under {SOURCES} — is the path right?"


def test_the_readme_opens_with_the_deployed_system() -> None:
    """Milestone 29 asks for one picture, and for it to be the first one."""
    embedded = re.findall(r"!\[[^\]]*\]\(([^)]+)\)", README.read_text(encoding="utf-8"))
    # The CI and licence badges are images too, and they are not pictures of
    # anything: they are remote, and everything this repository draws is local.
    pictures = [path for path in embedded if not path.startswith("http")]

    assert pictures, "The README embeds no pictures of its own at all."
    assert pictures[0] == DEPLOYED_SYSTEM, (
        f"The README's first picture is {pictures[0]}, not the architecture diagram. "
        f"Milestone 29 asks for {DEPLOYED_SYSTEM} to be the first picture to open."
    )

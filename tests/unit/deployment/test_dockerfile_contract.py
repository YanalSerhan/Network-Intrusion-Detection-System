"""
What the image promises, read off the Dockerfile.

No Docker daemon and no registry: this parses the file. That is a deliberate
substitute rather than a preference — the environment this was written in
could not pull a base image, and "I cannot build it" is not a reason to ship
an unchecked Dockerfile. A CI job builds it for real; these catch the things
a successful build would not complain about.

Every assertion here corresponds to something that is wrong but builds
cleanly: a root user, a floating base tag, a toolchain shipped to production,
a secret baked into a layer.
"""

import re

import pytest

from network_defender.shared.paths import PROJECT_ROOT

DOCKERFILE = PROJECT_ROOT / "Dockerfile"


@pytest.fixture(scope="module")
def lines() -> list[str]:
    """Instructions only: comments and blank lines are not the contract."""
    return [
        line.strip()
        for line in DOCKERFILE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


@pytest.fixture(scope="module")
def text() -> str:
    return DOCKERFILE.read_text(encoding="utf-8")


def _instructions(lines: list[str], keyword: str) -> list[str]:
    return [line for line in lines if line.upper().startswith(f"{keyword} ")]


def test_the_build_has_more_than_one_stage(lines: list[str]) -> None:
    """A single stage ships node, uv and a compiler to production."""
    assert len(_instructions(lines, "FROM")) >= 3


def test_every_base_image_is_pinned(lines: list[str]) -> None:
    """
    `:latest`, or no tag, means the image is not reproducible.

    Two builds a month apart would differ, and the difference would surface as
    a behaviour change with no commit behind it.
    """
    for instruction in _instructions(lines, "FROM"):
        image = instruction.split()[1]
        assert ":" in image, f"{image} has no tag"
        assert not image.endswith(":latest"), f"{image} floats"


def test_the_final_stage_drops_to_a_non_root_user(lines: list[str]) -> None:
    """
    A container that does not need root should not have it.

    The sensor needs NET_RAW, which Compose grants to a non-root user; needing
    a capability is not a reason to run as uid 0.
    """
    users = _instructions(lines, "USER")

    assert users, "the image never leaves root"
    assert users[-1].split()[1] != "root"


def test_the_runtime_user_has_a_fixed_uid(text: str) -> None:
    """A bind-mounted volume's ownership has to match a number a human can name."""
    assert re.search(r"--uid\s+\d{4,}", text), "no explicit uid"


def test_libpcap_is_installed(text: str) -> None:
    """
    Scapy imports without it and fails when the sensor opens a socket.

    That is the worst place to discover a missing library: after the container
    reports started, on the first packet.
    """
    assert "libpcap" in text


def test_an_init_process_reaps_and_forwards_signals(lines: list[str]) -> None:
    """Without one, `docker stop` is swallowed by PID 1 and becomes a SIGKILL."""
    entrypoints = _instructions(lines, "ENTRYPOINT")

    assert entrypoints, "no entrypoint"
    assert "tini" in entrypoints[-1]


def test_the_entrypoint_is_the_installed_console_script(lines: list[str]) -> None:
    """`python -m` or a path would bypass the entry point the package declares."""
    assert "network-defender" in _instructions(lines, "ENTRYPOINT")[-1]


def test_the_dashboard_is_copied_in_and_pointed_at(text: str) -> None:
    """
    Build output does not travel in the wheel, so the image must supply it.

    Copying it without setting the variable, or setting the variable without
    copying it, both produce a permanent 503 on /dashboard.
    """
    assert "/opt/dashboard" in text
    assert "ND__DASHBOARD__STATIC_DIR=/opt/dashboard" in text


def test_the_sample_captures_are_bundled_for_the_demo_seed(text: str) -> None:
    """
    The demo seed replays a bundled capture; the wheel does not ship tests/.

    Without this COPY the seed task's `replay /opt/samples/...` fails on a
    missing file, and the dashboard can never be shown with data. See
    docs/AWS_DEPLOYMENT.md.
    """
    assert "/opt/samples" in text


def test_no_secret_is_baked_into_a_layer(lines: list[str]) -> None:
    """
    An ENV holding a credential is in the image forever, for anyone who pulls it.

    Matching on the *value* rather than the name: ND__DATABASE__URL_ENV_VAR is
    a variable name, not a secret, and a check that flagged it would be
    switched off within a week.
    """
    secretish = re.compile(r"\b(PASSWORD|SECRET|API_KEY|TOKEN)\s*=\s*\S", re.IGNORECASE)
    for instruction in _instructions(lines, "ENV") + _instructions(lines, "ARG"):
        assert not secretish.search(instruction), f"possible secret: {instruction}"


def test_the_wheel_is_built_without_an_sdist_round_trip(text: str) -> None:
    """
    `uv build --wheel` builds from the tree; plain `uv build` goes via an sdist.

    The sdist excludes build output, so a force-included path that is not in
    it fails the build. This is the line that keeps config, rules and the
    migrations inside the wheel.
    """
    assert "uv build --wheel" in text


def test_the_dependency_install_refuses_a_stale_lockfile(text: str) -> None:
    """`--frozen` fails rather than resolving versions CI never tested."""
    assert "--frozen" in text

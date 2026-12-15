"""Tests for ND__ environment overrides: collection, coercion and merging."""


import pytest

from network_defender.shared.config_env import (
    apply_overrides,
    collect_overrides,
)
from network_defender.shared.config_errors import ConfigurationError
from network_defender.shared.config_models import AppConfig

# --------------------------------------------------------------------------
# Override collection and coercion
# --------------------------------------------------------------------------


def test_prefixed_variables_become_nested_overrides() -> None:
    overrides = collect_overrides(AppConfig, {"ND__CAPTURE__INTERFACE": "eth1"})
    assert overrides == {"capture": {"interface": "eth1"}}


def test_unprefixed_variables_are_ignored() -> None:
    """A shared container environment is full of unrelated variables."""
    environ = {"PATH": "/usr/bin", "HOME": "/root", "DATABASE_URL": "sqlite://"}
    assert collect_overrides(AppConfig, environ) == {}


def test_integers_are_coerced() -> None:
    overrides = collect_overrides(AppConfig, {"ND__API__PORT": "9000"})
    assert overrides["api"]["port"] == 9000
    assert isinstance(overrides["api"]["port"], int)


def test_floats_are_coerced() -> None:
    overrides = collect_overrides(
        AppConfig, {"ND__DETECTION__EVALUATION_INTERVAL_SECONDS": "2.5"}
    )
    assert overrides["detection"]["evaluation_interval_seconds"] == 2.5


@pytest.mark.parametrize("raw", ["false", "False", "0", "no", "off"])
def test_falsey_strings_become_false(raw: str) -> None:
    """bool('false') is True — the whole reason coercion exists."""
    overrides = collect_overrides(AppConfig, {"ND__CAPTURE__PROMISCUOUS_MODE": raw})
    assert overrides["capture"]["promiscuous_mode"] is False


@pytest.mark.parametrize("raw", ["true", "True", "1", "yes", "on"])
def test_truthy_strings_become_true(raw: str) -> None:
    overrides = collect_overrides(AppConfig, {"ND__CAPTURE__PROMISCUOUS_MODE": raw})
    assert overrides["capture"]["promiscuous_mode"] is True


def test_uncoercible_values_are_left_for_validation() -> None:
    """Guessing would hide the mistake; validation should report it."""
    overrides = collect_overrides(AppConfig, {"ND__API__PORT": "not-a-port"})
    assert overrides["api"]["port"] == "not-a-port"


def test_lists_accept_json() -> None:
    overrides = collect_overrides(
        AppConfig, {"ND__THREAT_INTEL__PROVIDERS": '["whois", "abuseipdb"]'}
    )
    assert overrides["threat_intel"]["providers"] == ["whois", "abuseipdb"]


def test_lists_accept_comma_separated_values() -> None:
    """Friendlier to type in a shell than JSON quoting."""
    overrides = collect_overrides(AppConfig, {"ND__THREAT_INTEL__PROVIDERS": "whois, ip_api_geo"})
    assert overrides["threat_intel"]["providers"] == ["whois", "ip_api_geo"]


def test_a_variable_naming_nothing_is_refused() -> None:
    """
    An override that matches no field must fail rather than vanish.

    This test used to assert the opposite, and its name gave the reason away:
    "collected for validation to reject". Validation never rejected it. The
    override was collected, merged, and silently dropped by Pydantic, which
    does not forbid extra keys — so `ND__CAPUTRE__INTERFACE` left the sensor
    on the wrong interface with no error anywhere.
    """
    with pytest.raises(ConfigurationError, match="does not name any configuration field"):
        collect_overrides(AppConfig, {"ND__NOSUCH__KEY": "value"})


def test_a_path_deeper_than_the_schema_is_refused() -> None:
    """The schema is two levels; ignoring a third implied support for it."""
    with pytest.raises(ConfigurationError):
        collect_overrides(AppConfig, {"ND__A__B__C": "x"})


@pytest.mark.parametrize(
    ("typo", "intended"),
    [
        ("ND__CAPUTRE__INTERFACE", "ND__CAPTURE__INTERFACE"),
        ("ND__CAPTURE__INTERFCE", "ND__CAPTURE__INTERFACE"),
        ("ND__API__PROT", "ND__API__PORT"),
    ],
)
def test_a_near_miss_is_told_what_it_nearly_was(typo: str, intended: str) -> None:
    """At 3am, in a container, the suggestion is the whole value of the check."""
    with pytest.raises(ConfigurationError, match=f"Did you mean {intended}"):
        collect_overrides(AppConfig, {typo: "x"})


def test_unrelated_variables_are_left_alone() -> None:
    """A shared container environment is full of names this does not own."""
    overrides = collect_overrides(
        AppConfig, {"PATH": "/usr/bin", "DATABASE_URL": "sqlite://", "HOME": "/root"}
    )
    assert overrides == {}

# --------------------------------------------------------------------------
# Merging
# --------------------------------------------------------------------------


def test_overrides_merge_without_dropping_siblings() -> None:
    raw = {"capture": {"interface": "eth0", "snaplen": 65535}}
    merged = apply_overrides(raw, {"capture": {"interface": "eth1"}})

    assert merged["capture"] == {"interface": "eth1", "snaplen": 65535}


def test_merging_does_not_mutate_the_input() -> None:
    raw = {"capture": {"interface": "eth0"}}
    apply_overrides(raw, {"capture": {"interface": "eth1"}})
    assert raw["capture"]["interface"] == "eth0"


def test_overrides_can_introduce_a_missing_section() -> None:
    merged = apply_overrides({}, {"api": {"port": 9000}})
    assert merged == {"api": {"port": 9000}}

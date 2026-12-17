"""
The deploy workflow must authenticate by OIDC, never by stored AWS keys.

The whole point of the OIDC setup in deploy/aws/iam.tf is that no long-lived
AWS credential lives in GitHub. A well-meaning edit that pastes an access key
into repository secrets would quietly undo that, and nothing would fail. These
assert the property instead of trusting it.
"""

import re
from typing import Any, cast

import yaml

from network_defender.shared.paths import PROJECT_ROOT

WORKFLOW = PROJECT_ROOT / ".github" / "workflows" / "deploy.yml"
TERRAFORM_IAM = PROJECT_ROOT / "deploy" / "aws" / "iam.tf"


def _workflow() -> dict[str, Any]:
    """Parse the deploy workflow."""
    return cast(dict[str, Any], yaml.safe_load(WORKFLOW.read_text(encoding="utf-8")))


def test_the_workflow_requests_an_oidc_token() -> None:
    """id-token: write is what lets the job get a GitHub OIDC token at all."""
    permissions = _workflow()["permissions"]

    assert permissions.get("id-token") == "write"


def test_it_assumes_a_role_rather_than_using_a_key() -> None:
    """configure-aws-credentials must be given a role to assume, not a key."""
    text = WORKFLOW.read_text(encoding="utf-8")

    assert "role-to-assume:" in text
    assert "aws-actions/configure-aws-credentials" in text


def test_no_aws_key_secrets_anywhere_in_the_workflow() -> None:
    """A stored access key would defeat the point of the OIDC role."""
    text = WORKFLOW.read_text(encoding="utf-8").lower()

    for forbidden in ("aws-access-key-id", "aws_access_key_id", "aws_secret_access_key"):
        assert forbidden not in text, f"{forbidden} should never appear"


def test_deploy_is_manual_not_automatic() -> None:
    """
    The stack must exist before a deploy, so deploys are dispatched by hand.

    `on:` parses to the YAML boolean True, so the trigger block is checked as
    text: workflow_dispatch present, a `push:` trigger absent.
    """
    text = WORKFLOW.read_text(encoding="utf-8")
    trigger = text.split("permissions:", 1)[0]

    assert "workflow_dispatch:" in trigger
    assert not re.search(r"^\s*push:", trigger, re.MULTILINE), "deploy must not run on push"


def test_the_workflow_also_publishes_latest() -> None:
    """
    The Phase 2 sensor pulls `:latest`, so every deploy must move that tag.

    Without this the sensor would pin whatever `:latest` happened to exist when
    it was first launched, and never pick up a new build.
    """
    text = WORKFLOW.read_text(encoding="utf-8")

    assert ":latest" in text


def test_the_oidc_trust_is_scoped_to_one_repository() -> None:
    """A deploy role trusting every repo would let any GitHub repo assume it."""
    iam = TERRAFORM_IAM.read_text(encoding="utf-8")

    assert "token.actions.githubusercontent.com:sub" in iam
    assert "repo:${var.github_repository}:*" in iam

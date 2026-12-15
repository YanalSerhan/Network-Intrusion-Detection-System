"""
Fixtures for tests that serve the built dashboard.

Shared rather than file-local because the serving tests and the path-traversal
tests both need a directory that looks like a real build, and two copies of
that setup would be two chances for them to drift.

It used to monkeypatch three module-level constants into place. It does not
need to any more: where the dashboard is served from is a constructor
argument, so a test hands `create_app` a directory the same way a container
does.
"""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from network_defender.api.app import create_app
from network_defender.sdk.sdk import NetworkDefenderSDK


@pytest.fixture()
def built_dashboard(tmp_path: Path) -> Path:
    """A throwaway directory shaped like a Vite build."""
    static = tmp_path / "static"
    assets = static / "assets"
    assets.mkdir(parents=True)
    (static / "index.html").write_text("<!doctype html><title>Network Defender</title>")
    (assets / "app.abc123.js").write_text("console.log('hi')")
    # Copied verbatim from public/ by the bundler, so they sit beside
    # index.html rather than under assets/ and are not content-hashed.
    (static / "theme.js").write_text("document.documentElement.dataset.theme = 'dark';")
    (static / "favicon.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>")
    return static


@pytest.fixture()
def dashboard_client(
    readonly_sdk: NetworkDefenderSDK, built_dashboard: Path
) -> TestClient:
    """A client over an app serving that directory, as a container would."""
    return TestClient(create_app(sdk=readonly_sdk, static_dir=str(built_dashboard)))

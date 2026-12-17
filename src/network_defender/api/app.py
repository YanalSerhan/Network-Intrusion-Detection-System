"""
FastAPI application factory.

Data Setup:  Builds the SDK once in the lifespan handler and stores it on
             app.state for dependency injection.
Data Input:  HTTP requests.
Data Output: JSON responses defined by the routers.

Topology
--------
This process serves the API; it does **not** run packet capture. That follows
the deployment model in PLAN.md §4: the engine and API are separate containers
sharing a database. The consequences are deliberate — the API needs no
CAP_NET_RAW, and it can be restarted or scaled horizontally without dropping
packets, because nothing is capturing here.

The database service is started so migrations run and repositories are usable;
capture, detection and enrichment services are not, so the API never competes
with the sensor for a network interface.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from network_defender.api.docs_ui import mount_self_hosted_docs
from network_defender.api.errors import register_error_handlers
from network_defender.api.landing import mount_landing
from network_defender.api.live.broadcaster import LiveBroadcaster
from network_defender.api.middleware import CorrelationMiddleware
from network_defender.api.routers import (
    alerts,
    config,
    dashboard,
    health,
    live,
    packets,
    rules,
    statistics,
)
from network_defender.api.routers.dashboard_files import resolve_static_dir
from network_defender.api.security_headers import SecurityHeadersMiddleware
from network_defender.constants import API_PREFIX, API_TITLE, PROJECT_VERSION
from network_defender.observability import setup_logging
from network_defender.sdk.sdk import NetworkDefenderSDK
from network_defender.shared.config import load_app_config

DESCRIPTION = """
REST API for **Network Defender**, a modular Python network intrusion
detection system.

Every endpoint delegates to the internal SDK: no business logic lives in a
route handler, so the API, CLI and dashboard cannot drift apart.

**Authentication** — when an `API_KEY` is configured, requests must carry an
`X-API-Key` header. With no key configured, authentication is disabled so
local development works out of the box.
"""

TAGS_METADATA = [
    {"name": "alerts", "description": "Query and triage security alerts."},
    {"name": "packets", "description": "Packets retained as alert evidence."},
    {"name": "statistics", "description": "Traffic and alert aggregates."},
    {"name": "rules", "description": "Inspect, toggle and reload detection rules."},
    {"name": "health", "description": "Liveness and readiness probes."},
    {"name": "config", "description": "Non-secret runtime configuration."},
    {"name": "live", "description": "WebSocket stream of alerts and counters."},
]


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """
    Build the SDK on startup and release it on shutdown.

    Only the database is started: this process reads what the sensor wrote and
    must not open a capture interface of its own.
    """
    setup_logging(service="network-defender-api")
    sdk = NetworkDefenderSDK.create()
    sdk.start_readonly()
    app.state.sdk = sdk

    broadcaster = LiveBroadcaster(sdk)
    broadcaster.start()
    app.state.broadcaster = broadcaster
    try:
        yield
    finally:
        await broadcaster.stop()
        sdk.stop_readonly()


def create_app(
    sdk: NetworkDefenderSDK | None = None, static_dir: str | None = None
) -> FastAPI:
    """
    Build the FastAPI application.

    Args:
        sdk:        Pre-built SDK to use instead of constructing one. Tests
                    inject a fixture-configured instance; passing one disables
                    the lifespan so the caller keeps control of the service
                    lifecycle.
        static_dir: Where the built dashboard lives. Defaults to
                    `dashboard.static_dir` from configuration, and to the
                    packaged location when that is unset.

    Returns:
        A configured FastAPI application.
    """
    if static_dir is None:
        static_dir = load_app_config().dashboard.static_dir
    app = FastAPI(
        title=API_TITLE,
        description=DESCRIPTION,
        version=PROJECT_VERSION,
        openapi_tags=TAGS_METADATA,
        lifespan=None if sdk is not None else lifespan,
        # Built-in docs disabled; replaced by self-hosted, CSP-safe versions
        # below (docs_ui). openapi_url stays: both replacements fetch it.
        docs_url=None,
        redoc_url=None,
        openapi_url="/openapi.json",
    )

    if sdk is not None:
        app.state.sdk = sdk
        # An SDK supplied here means the caller owns the lifecycle: the
        # broadcaster is attached but left un-started (drive poll_once directly).
        app.state.broadcaster = LiveBroadcaster(sdk)

    # Before the routers, so even error-handler responses run in a correlation scope.
    app.add_middleware(CorrelationMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    register_error_handlers(app)
    mount_landing(app)  # the root landing page
    mount_self_hosted_docs(app)  # self-hosted /docs and /redoc

    for router in (alerts, packets, statistics, rules, health, config):
        app.include_router(router.router, prefix=API_PREFIX)

    # The live socket and the dashboard sit outside /api/v1: one is a transport,
    # the other a user interface, and neither is part of the data contract.
    app.include_router(live.router)
    # static_dir resolved once here: a deployment setting, not a per-request one.
    app.include_router(dashboard.build_router(resolve_static_dir(static_dir)))

    return app

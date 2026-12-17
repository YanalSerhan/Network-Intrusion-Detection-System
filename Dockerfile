# syntax=docker/dockerfile:1.7

# Network Defender — one image, three ways to run it.
#
# The sensor, the API and a replay are the same code with different arguments,
# so they are the same image with different commands. Two images would be two
# chances for the detectors in one to differ from the detectors in the other,
# which is exactly the bug class this project keeps finding.
#
# Build order is deliberate: the dashboard first, because it changes most
# often and nothing else depends on it; then the wheel; then a runtime stage
# that carries neither toolchain.

# ---------------------------------------------------------------------------
# Stage 1 — the dashboard
# ---------------------------------------------------------------------------
FROM node:22-alpine AS dashboard

WORKDIR /build

# Manifests alone first: this layer is cached until a dependency actually
# changes, which is the difference between a 10-second rebuild and a
# 3-minute one on every source edit.
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
# Vite is configured to write into ../src/network_defender/api/static, which
# does not exist in this stage. The output directory is overridden rather than
# the config changed, because that path is what a checkout wants.
RUN npm run build -- --outDir /dashboard --emptyOutDir

# ---------------------------------------------------------------------------
# Stage 2 — the Python wheel
# ---------------------------------------------------------------------------
FROM python:3.13-slim AS wheel

# uv is this project's only supported package manager. The runtime stage
# installs a built wheel with pip instead, because uv's value is resolution
# and locking and there is nothing left to resolve by then.
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv

WORKDIR /build
ENV UV_LINK_MODE=copy

# Same caching reason as the dashboard stage. --frozen fails on a stale
# uv.lock rather than silently resolving different versions than CI tested.
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-dev

COPY src/ ./src/
COPY config/ ./config/
COPY rules/ ./rules/
COPY migrations/ ./migrations/
COPY alembic.ini ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv build --wheel --out-dir /wheels

# ---------------------------------------------------------------------------
# Stage 3 — runtime
# ---------------------------------------------------------------------------
FROM python:3.13-slim AS runtime

# libpcap is what Scapy opens a raw socket through; without it the sensor
# imports fine and fails at start, which is the worst place to discover it.
# tini reaps zombies and forwards signals, so Ctrl-C and `docker stop` reach
# the process rather than being swallowed by PID 1.
RUN apt-get update \
    && apt-get install --no-install-recommends -y libpcap0.8 tini \
    && rm -rf /var/lib/apt/lists/*

# A fixed UID rather than whatever the base image allocates: a bind-mounted
# volume's ownership has to match something, and "whatever useradd picked"
# is not something a Compose file can reference.
RUN groupadd --gid 10001 defender \
    && useradd --uid 10001 --gid defender --no-create-home --shell /usr/sbin/nologin defender

ENV VIRTUAL_ENV=/opt/venv \
    PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN python -m venv "$VIRTUAL_ENV"

# The postgres extra is always installed here, not because a library consumer
# would want it but because both Compose stacks point at a server: two
# containers cannot sanely share a SQLite file. SQLite still works, and is
# what `replay` uses.
RUN --mount=from=wheel,source=/wheels,target=/wheels \
    pip install --no-cache-dir --no-compile "$(ls /wheels/*.whl)[postgres]"

# Configuration, rules and migrations travel inside the wheel (see
# pyproject's force-include), so ND_PROJECT_ROOT only needs setting when an
# operator mounts their own over the top. The dashboard does not travel in the
# wheel — it is build output — so it is copied here and pointed at.
COPY --from=dashboard --chown=root:root /dashboard /opt/dashboard
ENV ND__DASHBOARD__STATIC_DIR=/opt/dashboard

# Sample captures for the demo seed (docs/AWS_DEPLOYMENT.md). A one-off ECS
# task overrides the command to `replay` one of these into the database, so a
# freshly deployed stack can show real detections before a live sensor exists.
# They are tiny (~140 KB) and read-only; nothing in normal operation reads them.
COPY --chown=root:root tests/data/pcaps/ /opt/samples/

# Writable paths. Everything else can be read-only, which the production
# overlay enforces.
RUN install -d -o defender -g defender /var/lib/network-defender /var/log/network-defender
WORKDIR /var/lib/network-defender

USER defender
EXPOSE 8000

# Health is checked by Compose rather than here, because the two roles need
# different probes: the API answers /api/v1/health/live, and the sensor serves
# nothing at all. A HEALTHCHECK baked into the image would have to be one of
# them, and would be wrong for the other.
ENTRYPOINT ["/usr/bin/tini", "--", "network-defender"]
CMD ["api"]

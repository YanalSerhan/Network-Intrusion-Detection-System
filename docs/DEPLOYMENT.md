# Deployment

Three ways to run this, in increasing order of how much you have to decide.
What follows is what each one needs, and what it does not.

| | Where it runs | Database | Dashboard | Privileges |
|---|---|---|---|---|
| **Replay** | a checkout, or an installed wheel | SQLite file | needs a built one | none |
| **Development** | `docker compose up` | PostgreSQL in the stack | built into the image | `NET_RAW` on the sensor only |
| **Production** | the overlay below | PostgreSQL in the stack | built into the image | `NET_RAW` on the sensor only |

## Replay — no deployment at all

```bash
uv sync && uv run network-defender replay tests/data/pcaps/tcp_port_scan.pcap
```

No interface, no privileges, no configuration. The fastest way to confirm the
detectors work. See [EXAMPLE_ATTACKS.md](EXAMPLE_ATTACKS.md).

## Development stack

```bash
docker compose up --build
open http://localhost:8000/dashboard
```

Three services: `sensor`, `api`, `database`. The dashboard is not one — the
API serves it from `/dashboard` out of the image, so there is no second port
and no CORS to configure.

One variable is worth setting:

```bash
ND_CAPTURE_INTERFACE=en0 docker compose up --build
```

The sensor runs with `network_mode: host`, so that is an interface on *your*
machine, not a Docker bridge. This matters more than it looks: a container on
a bridge network sees only its own traffic, so a sensor watching one comes up
healthy, reports zero packets, and looks like a tuning problem.

The development stack publishes PostgreSQL on `127.0.0.1:5432` so you can
point `psql` at it, puts the database password in the compose file, and
disables threat-intel enrichment so test traffic does not spend a rate-limit
budget or tell ip-api.com about addresses from a pcap. All three are wrong in
production and all three are changed by the overlay.

## Production stack

```bash
export POSTGRES_PASSWORD="$(openssl rand -base64 24)"
export ND_CAPTURE_INTERFACE=eth0
export API_KEY="$(openssl rand -hex 32)"

docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

An overlay rather than a second file, so the two stacks cannot drift into
running different software.

`POSTGRES_PASSWORD` and `ND_CAPTURE_INTERFACE` have no defaults: an unset one
fails the stack at start with a message naming it. A default would mean a
production database reachable with a password printed in a public repository.

**The API is published on loopback only.** It has one API key and no roles, so
it belongs behind a reverse proxy that terminates TLS and authenticates
properly. [THREAT_MODEL.md](THREAT_MODEL.md) says what that key does and does
not protect.

### What the overlay hardens

| Setting | Why |
|---|---|
| `read_only: true` + named `tmpfs` | Anything writing somewhere unexpected fails loudly instead of leaving state nobody knows about. Being able to list the writable paths is the point. |
| `no-new-privileges` | A setuid binary in a base image cannot be used to climb back to root. |
| `cap_drop: ALL`, then `NET_RAW` + `NET_ADMIN` on the sensor | The sensor needs a packet socket and promiscuous mode. Nothing else needs anything, and the API gets nothing. |
| No published database port | Nothing outside the stack has business reaching it. |
| Memory limits | A flood is the input the sensor exists to survive. The limit stops one it cannot keep up with from becoming an out-of-memory event on the host it is protecting. |
| Capped log files | The one failure mode most worth avoiding is the monitoring system filling the disk it monitors. |

## Secrets

Only these, and only from the environment — never a config file, never an
image layer.

| Variable | Required | What it does |
|---|---|---|
| `POSTGRES_PASSWORD` | production | The database password. Passed through to the application as `DATABASE_PASSWORD`. |
| `API_KEY` | no | Makes an API key mandatory on every endpoint except the health probes. **Unset means the API and the live WebSocket are unauthenticated.** `/config` reports which, so a deployment that forgot is visible rather than silent. |
| `ABUSEIPDB_API_KEY` | no | That one provider is skipped without it, rather than failing. The others need no credentials. |

## Choosing a database

Two ways, and the second exists for a reason.

```bash
# A single URL. Fine when the password is URL-safe.
DATABASE_URL=postgresql://defender:simplepass@db:5432/network_defender
```

```bash
# Components. Correct for any password.
DATABASE_HOST=db
DATABASE_PORT=5432
DATABASE_NAME=network_defender
DATABASE_USER=defender
DATABASE_PASSWORD='s3cr%t@pw'
```

An explicit `DATABASE_URL` wins if both are set, because an operator who wrote
a URL meant it. Otherwise the components are assembled by SQLAlchemy, which
encodes each part.

**Use the components if anything generated the password.** `@` separates the
credentials from the host, so interpolating `s3cr%t@pw` into a URL produces
something that *parses* — into host `pw@db` with password `s3cr%t` — and the
error you get is "could not translate host name", which points at DNS for a
password problem. Both Compose files pass components for exactly this reason.
`postgresql://` is also accepted and pointed at the installed driver; the bare
scheme otherwise resolves to psycopg2, which is not a dependency.

SQLite remains the default and is appropriate for a single sensor on a quiet
segment. It is not appropriate for the Compose stacks, because two containers
cannot sanely share one file.

## Where it reads from, and where it writes

Two directories, deliberately separate.

| Variable | Default | What lives there |
|---|---|---|
| `ND_PROJECT_ROOT` | the checkout, else the data bundled in the wheel | `config/`, `rules/`, `migrations/` — everything **read** |
| `ND_DATA_DIR` | the checkout, else the working directory | the SQLite file and log files — everything **written** |

In a checkout both are the repository root, which is why they went unnoticed
as one thing for most of this project's life. They are not one thing. An
installed package reads its configuration from inside the installation and
must not write there: before this was separated,
`sqlite:///./network_defender.db` resolved to a database inside
`site-packages`, which is root-owned in the container, read-only under the
production overlay, and — where it worked at all — silently discarded by the
next `pip install --upgrade`.

The container sets its working directory to `/var/lib/network-defender`, so
the default already lands somewhere writable. On a host, the conventional
split works:

```bash
ND_PROJECT_ROOT=/etc/network-defender ND_DATA_DIR=/var/lib/network-defender \
  network-defender sensor
```

## Everything else: `ND__SECTION__KEY`

Every field in `config/setup.json` can be set by an environment variable named
for its path. `ND__CAPTURE__INTERFACE=eth1` sets `capture.interface`. The
double underscore separates levels because single underscores appear inside
key names.

**A variable that names no field is a startup error**, with a suggestion where
one is close:

```
ConfigurationError: Environment variable ND__CAPUTRE__INTERFACE does not name
any configuration field, so setting it would have no effect.
Did you mean ND__CAPTURE__INTERFACE?
```

That check exists because the alternative was worse: the override was read,
found to match nothing, merged, and discarded, so a typo left the sensor on
the default interface and said nothing. In a container these variables are the
only way to configure anything and nobody reads the first ten seconds of
output.

There are 42 accepted names. Rather than listing them here, where they would
go stale, ask the code:

```bash
uv run python -c "
from network_defender.shared.config_names import valid_names
from network_defender.shared.config_models import AppConfig
print('\n'.join(sorted(valid_names(AppConfig, 'ND__', '__'))))"
```

The ones that matter for a deployment:

| Variable | Default | Notes |
|---|---|---|
| `ND__CAPTURE__INTERFACE` | `eth0` | The interface to watch. Wrong value, zero packets, healthy sensor. |
| `ND__CAPTURE__BPF_FILTER` | *(none)* | Narrow what is captured at the kernel, before any Python sees it. The cheapest performance control available. |
| `ND__CAPTURE__MAX_PACKETS_PER_SECOND` | `10000` | Rate cap on ingest. |
| `ND__DATABASE__DEFAULT_URL` | SQLite in the data directory | Only consulted when neither `DATABASE_URL` nor the components are set. |
| `ND__DASHBOARD__STATIC_DIR` | packaged path | Where the built dashboard is. The container sets it; set it yourself if you installed the wheel and built the dashboard elsewhere. |
| `ND__THREAT_INTEL__ENABLED` | `true` | Off for anything replaying test traffic. |
| `ND__RETENTION__ALERTS_DAYS` | `30` | Packets cascade from alerts, so `packets_days` may not exceed this; startup refuses it if it does. |
| `ND__API__WORKERS` | `1` | More than one worker means more than one capture pipeline. Leave it. |

## Checking it worked

```bash
curl -s localhost:8000/api/v1/health/live     # the process is answering
curl -s localhost:8000/api/v1/health          # every component, with counters
curl -s localhost:8000/api/v1/config          # what it actually loaded
```

`/api/v1/health/live` is what the container health check uses, deliberately
rather than `/api/v1/health`: liveness must not depend on the database, or a
database blip restarts an API that is working correctly and accurately
reporting the outage.

If the sensor reports zero packets, in order: is `ND__CAPTURE__INTERFACE` an
interface that exists on the host; is the service on `network_mode: host`; and
does it have `NET_RAW`. The first is the usual answer.

### Confirming the backend

Each component in `/api/v1/health` reports a `status` beside a `detail`
object; the backend-specific fields are inside `detail`, not next to it:

```json
"database": {
  "status": "ok",
  "detail": {"dialect": "postgresql", "schema_revision": "cdf91f36b18f", ...}
}
```

The check worth running after a deploy is that `dialect` says what you
expect. A stack that fell back to the bundled SQLite file reports `status:
"ok"` and serves traffic perfectly well — it is simply writing the alerts
somewhere nobody will look for them. CI runs the same assertion:

```bash
curl -s localhost:8000/api/v1/health > /tmp/health.json
python3 scripts/ci/assert_stack_health.py /tmp/health.json postgresql
```

Two components report `degraded` on an API-only container and are expected
to: `detection`, which loads no detectors because the sensor does detection,
and `threat_intel` when no providers are configured. Neither holds back the
overall `status`.

## What is not here

- **No Kubernetes manifests.** The stack is three services on one host; a
  Helm chart would be more deployment machinery than deployment.
- **No TLS inside the stack.** Traffic between the services does not leave the
  host. TLS at the edge is the reverse proxy's job.
- **No multi-host deployment.** One sensor, one database.
  [ROADMAP.md](ROADMAP.md) is explicit that clustering is not built.

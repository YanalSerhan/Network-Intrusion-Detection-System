"""
The automation that repeats a login honestly.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Negative cases for the two brute-force detectors.

Both detectors key on the source, so the negatives that matter are hosts which
legitimately authenticate over and over from one address: configuration
management opening a session per managed host, and an office NAT gateway
behind which fifty people sign in to the same portal. The second is the
classic cause of a brute-force false positive in production, and no packet
field distinguishes it.
"""

from sensitivity.case import Case, benign
from sensitivity.hosts import AUTOMATION_HOST, EDGE_SERVER, NAT_GATEWAY, internal_range
from sensitivity.traffic_credentials import FAMILY, auth_requests, ssh_attempts


def cases() -> list[Case]:
    """Return every benign credentials case."""
    return [
        benign(
            "config_mgmt_ssh_14",
            lambda: ssh_attempts(AUTOMATION_HOST, internal_range(14), 90.0),
            "Configuration management opening one SSH session per managed "
            "host: fourteen attempts from one source, and fourteen internal "
            "peers — a negative for two detectors at once.",
            FAMILY,
        ),
        benign(
            "ci_runner_ssh_6",
            lambda: ssh_attempts(AUTOMATION_HOST, [EDGE_SERVER] * 6, 60.0),
            "A build runner deploying six times over a minute of work.",
            FAMILY,
        ),
        benign(
            "sso_portal_18",
            lambda: auth_requests(NAT_GATEWAY, b"/auth/session", 18, 60.0),
            "An office behind one NAT address signing in to a portal. The "
            "textbook brute-force false positive.",
            FAMILY,
        ),
        benign(
            "ansible_ssh_run_10",
            lambda: ssh_attempts(AUTOMATION_HOST, internal_range(10), 40.0),
            "A configuration run touching ten hosts — just under the shipped "
            "threshold, where the fourteen-host run above it already costs a "
            "false positive.",
            FAMILY,
        ),
        benign(
            "backup_agent_ssh_9",
            lambda: ssh_attempts(NAT_GATEWAY, internal_range(9, start=140), 55.0),
            "A backup agent collecting from nine hosts on a schedule. Same "
            "shape as the attack, a different source and a reason.",
            FAMILY,
        ),
        benign(
            "monitoring_http_probe_18",
            lambda: auth_requests(AUTOMATION_HOST, b"/healthz", 18, 50.0),
            "Eighteen health probes in a window — just under the HTTP "
            "threshold. The path is not an auth endpoint, which is the only "
            "thing separating it from the attack if the detector reads paths.",
            FAMILY,
        ),
        benign(
            "api_client_poll_16",
            lambda: auth_requests(NAT_GATEWAY, b"/api/v1/alerts", 16, 35.0),
            "An API client polling for new alerts: this product's own "
            "dashboard, at the rate it actually polls.",
            FAMILY,
        ),
    ]

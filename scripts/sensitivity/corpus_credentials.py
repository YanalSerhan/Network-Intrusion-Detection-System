"""
Credential-guessing cases.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Positive cases for the two brute-force detectors.

The spray case is the awkward one. Password spraying tries one password
against many accounts, which keeps per-account failures low and is invisible
to any counter keyed on the username — so the connection count is all that
remains. It targets a JSON session endpoint, which the HTTP detector's path
markers do not match, and it is kept as a positive so that blind spot is
counted rather than hidden.
"""

from sensitivity.benign_credentials import cases as benign_cases
from sensitivity.case import Case, attack
from sensitivity.hosts import ATTACKER, EDGE_SERVER, internal_range
from sensitivity.traffic_credentials import FAMILY, auth_requests, ssh_attempts


def cases() -> list[Case]:
    """Return every credential-guessing case, positive and negative."""
    return attacks() + benign_cases()


def attacks() -> list[Case]:
    """Return every credentials case a detector should fire on."""
    return [
        attack(
            "ssh_brute_slow_8",
            {"SshBruteForceDetector"},
            lambda: ssh_attempts(ATTACKER, [EDGE_SERVER] * 8, 180.0),
            "Eight attempts spread over three minutes — deliberately under "
            "the shipped threshold, so it is caught only by lowering it.",
            FAMILY,
        ),
        attack(
            "ssh_brute_fast_40",
            {"SshBruteForceDetector"},
            lambda: ssh_attempts(ATTACKER, [EDGE_SERVER] * 40, 20.0),
            "A scripted password list at full speed — the loud end of the "
            "brute-force range, which any usable threshold must still catch.",
            FAMILY,
        ),
        attack(
            "http_brute_slow_12",
            {"HttpBruteForceDetector"},
            lambda: auth_requests(ATTACKER, b"/login", 12, 180.0),
            "Twelve login POSTs over three minutes, paced to stay under the "
            "shipped threshold of twenty.",
            FAMILY,
        ),
        attack(
            "http_brute_fast_60",
            {"HttpBruteForceDetector"},
            lambda: auth_requests(ATTACKER, b"/admin/login", 60, 30.0),
            "Sixty POSTs to an admin login in half a minute.",
            FAMILY,
        ),
        attack(
            "ssh_brute_moderate_20",
            {"SshBruteForceDetector"},
            lambda: ssh_attempts(ATTACKER, internal_range(20), 50.0),
            "Twenty hosts tried inside one window, between the slow and fast "
            "cases so the middle of the threshold range is sampled rather "
            "than stepped over.",
            FAMILY,
        ),
        attack(
            "ssh_brute_patient_15",
            {"SshBruteForceDetector"},
            lambda: ssh_attempts(ATTACKER, internal_range(15), 220.0),
            "Fifteen attempts spread over nearly four minutes — under the "
            "rate a sixty-second window sees, caught only once the window "
            "grows. The window axis decides this one.",
            FAMILY,
        ),
        attack(
            "http_brute_moderate_35",
            {"HttpBruteForceDetector"},
            lambda: auth_requests(ATTACKER, b"/login", 35, 45.0),
            "Thirty-five POSTs to a login endpoint: above the shipped "
            "threshold and below the fast case.",
            FAMILY,
        ),
        attack(
            "http_password_spray_28",
            {"HttpBruteForceDetector"},
            lambda: auth_requests(ATTACKER, b"/api/v1/session", 28, 55.0),
            "Password spraying: one password against many accounts, which "
            "keeps per-account failures low and is invisible to any counter "
            "keyed on the username. The connection count is what remains.",
            FAMILY,
        ),
    ]

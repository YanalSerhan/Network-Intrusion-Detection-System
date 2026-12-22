"""
The software that also runs on a timer.

Data Setup:  Nothing.
Data Input:  None.
Data Output: Negative cases for the beaconing detector.

The uncomfortable fact this corpus records is that a great deal of legitimate
software is regular: telemetry agents post on a fixed schedule, health checks
poll on one, and neither jitters. The detector's only defence is the
interval-variance tolerance, and the feed reader — enough connections to
qualify, far too irregular to pass — is the control that measures whether that
defence does any work.
"""

from sensitivity.case import Case, benign
from sensitivity.hosts import CLOUD_STORAGE, EDGE_SERVER, MONITOR, WORKSTATION
from sensitivity.traffic_beaconing import FAMILY, timer


def cases() -> list[Case]:
    """Return every benign beaconing case."""
    return [
        benign(
            "telemetry_agent_60s_20",
            lambda: timer(WORKSTATION, CLOUD_STORAGE, 20, 60.0),
            "A telemetry agent posting once a minute, exactly on the timer. "
            "Identical in shape to the sixty-second beacon above; only the "
            "destination differs, and the detector does not look at that.",
            FAMILY,
        ),
        benign(
            "healthcheck_poll_10s_40",
            lambda: timer(MONITOR, EDGE_SERVER, 40, 10.0),
            "A health check every ten seconds — regular, frequent, and the "
            "negative that a short window is most likely to report.",
            FAMILY,
        ),
        benign(
            "human_browsing_burst",
            lambda: timer(WORKSTATION, CLOUD_STORAGE, 24, 9.0, 0.85),
            "A person reading pages: the same volume as a beacon with none of "
            "the regularity. A control for the variance test itself.",
            FAMILY,
        ),
        benign(
            "ntp_sync_hourly_6",
            lambda: timer(WORKSTATION, EDGE_SERVER, 6, 600.0),
            "A clock synchronising every ten minutes: perfectly regular and "
            "well under the count threshold, which is the only thing keeping "
            "it out of the alert queue.",
            FAMILY,
        ),
        benign(
            "backup_cron_hourly_9",
            lambda: timer(MONITOR, CLOUD_STORAGE, 9, 400.0),
            "A scheduled backup check. Nine connections on a timer — one "
            "under the shipped threshold, so lowering it by one costs this.",
            FAMILY,
        ),
        benign(
            "metrics_push_30s_60",
            lambda: timer(MONITOR, CLOUD_STORAGE, 60, 30.0),
            "A metrics agent shipping every thirty seconds for half an hour. "
            "Sixty perfectly regular connections: the loudest benign beacon "
            "in the corpus and, by shape alone, indistinguishable from the "
            "fast attack case.",
            FAMILY,
        ),
        benign(
            "rss_poller_irregular_20",
            lambda: timer(WORKSTATION, EDGE_SERVER, 20, 180.0, jitter=0.6),
            "A feed reader polling on a loose schedule. Enough connections "
            "to qualify, far too irregular to pass the variance test — the "
            "control for the tolerance parameter.",
            FAMILY,
        ),
    ]

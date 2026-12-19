/**
 * Overview: what needs a decision now, then live traffic and context.
 *
 * Counters and the alert list come from the shared WebSocket, so this page
 * updates without polling. The throughput chart comes from persisted
 * snapshots, which is the only source that survives a sensor restart.
 *
 * ── Why it opens with "Needs attention" ─────────────────────────────────────
 * The page used to lead with four equally-weighted tiles, one of which read
 * "Critical 1" — and that critical alert appeared nowhere else on the screen,
 * because the recent-detections table is ordered by time and the critical
 * detection had scrolled out of it. The single most important fact was a
 * numeral with no route to the thing it counted.
 *
 * The lead section now partitions the alerts already held in memory, so the
 * ones that need a decision are visible and linked. No extra request is made:
 * this is the same live feed, ordered by consequence rather than arrival.
 */
import { BarList } from "../components/BarList";
import { AlertTable } from "../components/AlertTable";
import { Card } from "../components/Card";
import { PpsChart } from "../components/PpsChart";
import { Empty, ErrorState, Loading } from "../components/States";
import { SEVERITIES } from "../api/types";
import { api } from "../api/client";
import { useApi } from "../hooks/useApi";
import { useLive } from "../live/context";
import styles from "./OverviewPage.module.css";

const TOP_N = 6;
const ACTIONABLE = new Set(["critical", "high"]);

/** Queue order for the lead section. The live feed arrives newest-first, which
 *  buries a lone critical alert under more recent high ones — the exact thing
 *  this section exists to prevent. Rank by consequence, then by recency. */
const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** "1 alert" / "2 alerts". Writing "alert(s)" saves the author a line and
 *  spends it on every reader instead. */
function countAlerts(n: number): string {
  return `${n.toLocaleString()} ${n === 1 ? "alert" : "alerts"}`;
}

const CONNECTION_NOTE = {
  open: "Live",
  connecting: "Connecting",
  closed: "Reconnecting — figures below may be behind",
} as const;

function toItems(counts: Record<string, number>, limit = TOP_N) {
  return Object.entries(counts)
    .map(([label, value]) => ({ label, value }))
    .sort((a, b) => b.value - a.value)
    .slice(0, limit);
}

export function OverviewPage() {
  const { alerts, stats, state } = useLive();
  const series = useApi(() => api.getStatisticsSeries(24), []);

  const bySeverity = stats?.alertsBySeverity ?? {};
  const total = stats?.totalAlerts ?? 0;

  // Counts for every level, so the strip below reconciles against the total
  // instead of showing two levels and leaving the remainder unexplained.
  const counted = SEVERITIES.map((severity) => ({
    severity,
    count: bySeverity[severity] ?? 0,
  }));
  const tallied = counted.reduce((sum, row) => sum + row.count, 0);
  const unaccounted = Math.max(0, total - tallied);

  const urgent = alerts
    .filter((alert) => ACTIONABLE.has(alert.severity))
    .slice()
    .sort(
      (a, b) =>
        (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9) ||
        Date.parse(b.timestamp) - Date.parse(a.timestamp),
    );

  const destinations = alerts.reduce<Record<string, number>>((acc, alert) => {
    if (alert.dst_ip) acc[alert.dst_ip] = (acc[alert.dst_ip] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <>
      <div className={styles.pageHead}>
        <h1 className={styles.heading}>Overview</h1>
        {/* Scope in words: how many, over what, and whether the feed is
            current. A quiet dashboard and a broken feed look identical
            without this. */}
        <p className={styles.scope}>
          <span className={styles.tnum}>{total.toLocaleString()}</span> alerts retained ·{" "}
          <span className={styles.tnum}>{(stats?.packetsRetained ?? 0).toLocaleString()}</span>{" "}
          packets kept as evidence ·{" "}
          <span className={state === "open" ? styles.statusOk : styles.statusWarn}>
            {CONNECTION_NOTE[state]}
          </span>
        </p>
      </div>

      <section className={styles.attention} aria-labelledby="attention-heading">
        <div className={styles.attentionHead}>
          <h2 id="attention-heading" className={styles.sectionHeading}>
            Needs attention
          </h2>
          <p className={styles.attentionCount}>
            <span className={styles.tnum}>{counted[0].count}</span> critical ·{" "}
            <span className={styles.tnum}>{counted[1].count}</span> high
          </p>
        </div>

        {urgent.length === 0 ? (
          // "Nothing to act on" and "nothing arriving" are different facts.
          <p className={styles.clear}>
            {alerts.length === 0
              ? "No alerts received on this connection yet."
              : "Nothing above medium in the live feed. Lower-severity detections are listed below."}
          </p>
        ) : (
          <AlertTable
            alerts={urgent.slice(0, TOP_N)}
            caption={
              urgent.length > TOP_N
                ? `${TOP_N} most severe of ${urgent.length} at critical or high severity — see Alerts for the rest`
                : `${countAlerts(urgent.length)} at critical or high severity, most severe first`
            }
          />
        )}
      </section>

      <section className={styles.block} aria-labelledby="mix-heading">
        <h2 id="mix-heading" className={styles.sectionHeading}>
          Alerts by severity
        </h2>
        <p className={styles.blockNote}>
          All {total.toLocaleString()} retained alerts, every level shown so the counts add up.
        </p>

        <ul className={styles.mix}>
          {counted.map(({ severity, count }) => (
            <li key={severity} className={styles.mixRow}>
              <span className={styles.mixLabel}>{severity}</span>
              <span className={styles.mixTrack} aria-hidden="true">
                <span
                  className={`${styles.mixFill} ${styles[severity]}`}
                  style={{ width: total > 0 ? `${(count / total) * 100}%` : "0%" }}
                />
              </span>
              <span className={`${styles.mixValue} ${styles.tnum}`}>{count.toLocaleString()}</span>
            </li>
          ))}
        </ul>

        {unaccounted > 0 && (
          <p className={styles.blockNote}>
            {countAlerts(unaccounted)} carry a severity outside the five levels above.
          </p>
        )}
      </section>

      <section className={styles.block} aria-labelledby="throughput-heading">
        <h2 id="throughput-heading" className={styles.sectionHeading}>
          Throughput
        </h2>
        {/* Unit and interval named, per the brief: a plotted line means
            nothing without them. */}
        <p className={styles.blockNote}>
          Packets per second, from persisted snapshots over the last 24 hours. Live counters reset
          when the sensor restarts; these do not.
        </p>

        {series.loading && <Loading label="Loading throughput" />}
        {series.error && <ErrorState message={series.error} onRetry={series.refresh} />}
        {series.data && <PpsChart points={series.data} />}
      </section>

      <div className={styles.split}>
        <Card title="Recent detections">
          {alerts.length === 0 ? (
            <Empty message="No alerts yet. New detections appear here as they happen." />
          ) : (
            <AlertTable alerts={alerts.slice(0, 8)} caption="Most recent, newest first" />
          )}
        </Card>

        <div className={styles.stack}>
          <Card title="Top sources">
            <BarList
              items={toItems(stats?.topTalkers ?? {})}
              emptyLabel="No alert sources recorded yet."
            />
          </Card>
          <Card title="Top destinations">
            <BarList items={toItems(destinations)} emptyLabel="No destinations recorded yet." />
          </Card>
          <Card title="Protocols">
            <BarList
              items={toItems(stats?.protocolDistribution ?? {})}
              emptyLabel="No protocol data yet."
            />
          </Card>
        </div>
      </div>
    </>
  );
}

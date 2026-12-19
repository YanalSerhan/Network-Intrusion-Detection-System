/**
 * Alert detail: why it fired, what it maps to, and the evidence behind it.
 *
 * Triage actions live here rather than in the list, because deciding an alert
 * is a false positive should follow reading it, not a guess from one table row.
 *
 * ── Why triage sits directly under the heading ──────────────────────────────
 * This page exists so one question can be answered: is this real? The controls
 * that answer it used to be a small card in the right-hand column, below the
 * ATT&CK panel, at the same weight as a read-only reference link. They now sit
 * with the alert they decide, so the action is where the attention already is.
 *
 * The literal strings below are written as JSX expressions rather than plain
 * attribute text. The rendered output is identical; it keeps a raw ampersand
 * out of attribute position, which some TSX parsers (including the one behind
 * this repo's symbol indexing) cannot read.
 */
import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { api } from "../api/client";
import { ALERT_STATUSES, type AlertStatus } from "../api/types";
import { Card } from "../components/Card";
import { PacketViewer } from "../components/PacketViewer";
import { SeverityBadge } from "../components/SeverityBadge";
import { Empty, ErrorState, Loading } from "../components/States";
import { ThreatIntelPanel } from "../components/ThreatIntelPanel";
import { useApi } from "../hooks/useApi";
import styles from "./AlertDetailPage.module.css";

const MITRE_URL = "https://attack.mitre.org";
const MITRE_TITLE = "MITRE ATT&CK";
const NO_MITRE = "No ATT&CK mapping for this detector.";

/**
 * The same clock the alert log uses, plus the year, because a detail page is
 * a record rather than a scan. The default toLocaleString() printed
 * "12/19/2026, 6:06:25 AM" next to a log reading "Dec 19, 06:06:25" — two
 * formats for the same instant, on screens one click apart.
 */
function formatStamp(iso: string): string {
  return new Date(iso).toLocaleString([], {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function AlertDetailPage() {
  const { alertId = "" } = useParams();
  const [busy, setBusy] = useState(false);

  const alert = useApi(() => api.getAlert(alertId), [alertId]);
  const packets = useApi(() => api.getAlertPackets(alertId), [alertId]);

  async function changeStatus(status: AlertStatus) {
    setBusy(true);
    try {
      await api.setAlertStatus(alertId, status);
      alert.refresh();
    } finally {
      setBusy(false);
    }
  }

  async function enrich() {
    setBusy(true);
    try {
      await api.enrichAlert(alertId);
      alert.refresh();
    } finally {
      setBusy(false);
    }
  }

  if (alert.loading) return <Loading label="Loading alert" />;
  if (alert.error) return <ErrorState message={alert.error} onRetry={alert.refresh} />;
  if (!alert.data) return <Empty message="Alert not found." />;

  const data = alert.data;

  return (
    <>
      <nav className={styles.breadcrumb} aria-label="Breadcrumb">
        <Link to="/alerts">Alerts</Link>
        <span aria-hidden="true"> / </span>
        <span>{data.rule_triggered}</span>
      </nav>

      <header className={styles.header}>
        <div className={styles.identity}>
          <SeverityBadge severity={data.severity} />
          <h1 className={styles.heading}>{data.rule_triggered}</h1>
        </div>
        <p className={styles.description}>{data.description}</p>
      </header>

      {/* The decision, beside the thing being decided. */}
      <section className={styles.triage} aria-label="Triage">
        <label className={styles.statusField}>
          <span className={styles.fieldLabel}>Status</span>
          <select
            className="control"
            value={data.status}
            disabled={busy}
            onChange={(event) => changeStatus(event.target.value as AlertStatus)}
          >
            {ALERT_STATUSES.map((value) => (
              <option key={value} value={value}>
                {value.replace("_", " ")}
              </option>
            ))}
          </select>
        </label>

        <div className={styles.enrichField}>
          <button type="button" className="control" onClick={enrich} disabled={busy}>
            {busy ? "Working…" : "Enrich now"}
          </button>
          <span className={styles.hint}>Queries threat-intel providers for the source address.</span>
        </div>
      </section>

      {/* The claim, stated as a flow rather than eight equal label/value pairs:
          an analyst reads "who reached what, over which protocol" first. */}
      <section className={styles.block} aria-label="Detection">
        <h2 className={styles.sectionHeading}>Detection</h2>

        <p className={styles.flow}>
          <span className={styles.endpoint}>
            {data.src_ip ?? "unknown source"}
            {data.src_port ? `:${data.src_port}` : ""}
          </span>
          <span aria-hidden="true" className={styles.arrow}>
            →
          </span>
          <span className={styles.endpoint}>
            {data.dst_ip ?? "unknown destination"}
            {data.dst_port ? `:${data.dst_port}` : ""}
          </span>
          {data.protocol && <span className={styles.proto}>{data.protocol}</span>}
        </p>

        <dl className={styles.definitions}>
          <div>
            <dt>Confidence</dt>
            <dd>{(data.confidence * 100).toFixed(0)}%</dd>
          </div>
          <div>
            <dt>Occurrences</dt>
            <dd>{data.occurrences}</dd>
          </div>
          <div>
            <dt>First seen</dt>
            <dd>{formatStamp(data.timestamp)}</dd>
          </div>
          <div>
            <dt>Last seen</dt>
            <dd>{formatStamp(data.last_seen)}</dd>
          </div>
          <div>
            <dt>Raised by</dt>
            <dd>{data.source === "rule_engine" ? "Rule engine" : "Detector"}</dd>
          </div>
        </dl>
      </section>

      <div className={styles.split}>
        <Card title={MITRE_TITLE}>
          {data.tactic || data.technique ? (
            <ul className={styles.mitre}>
              {data.tactic && (
                <li>
                  <span className={styles.fieldLabel}>Tactic</span>
                  <a href={`${MITRE_URL}/tactics/${data.tactic}/`}>{data.tactic}</a>
                </li>
              )}
              {data.technique && (
                <li>
                  <span className={styles.fieldLabel}>Technique</span>
                  <a href={`${MITRE_URL}/techniques/${data.technique.replace(".", "/")}/`}>
                    {data.technique}
                  </a>
                </li>
              )}
            </ul>
          ) : (
            <Empty message={NO_MITRE} />
          )}
        </Card>

        <Card title="Threat intelligence">
          <ThreatIntelPanel intel={data.threat_intel} />
        </Card>
      </div>

      <section className={styles.block} aria-label="Evidence">
        <h2 className={styles.sectionHeading}>Evidence</h2>

        <details className={styles.details} open>
          <summary>Detector evidence</summary>
          <pre className={styles.json}>{JSON.stringify(data.evidence, null, 2)}</pre>
        </details>

        {packets.loading && <Loading label="Loading packets" />}
        {packets.error && <ErrorState message={packets.error} onRetry={packets.refresh} />}
        {packets.data?.length === 0 && (
          <Empty message="No packet evidence was retained for this alert." />
        )}
        {packets.data?.map((packet, index) => (
          <PacketViewer key={`${packet.timestamp}-${index}`} packet={packet} index={index} />
        ))}
      </section>
    </>
  );
}

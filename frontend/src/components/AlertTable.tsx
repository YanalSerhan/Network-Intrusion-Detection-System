/**
 * Alert table.
 *
 * A real <table> with <th scope="col">, not a grid of divs: screen readers
 * announce the column name with each cell, which is what makes a dense table
 * navigable without sight.
 *
 * Rows are links rather than click handlers on <tr>, so middle-click and
 * "open in new tab" work and keyboard focus lands somewhere meaningful.
 *
 * Each cell carries a `data-label`. Below 700px the table reflows to one
 * block per alert and the stylesheet prints that label beside the value via
 * attr(), because a seven-column log on a phone either scrolls the row name
 * out of sight or truncates a column an analyst needs. The label is drawn
 * from CSS, so the accessible table semantics and its text are unchanged.
 */
import { Link } from "react-router-dom";

import type { AlertSummary } from "../api/types";
import { SeverityBadge } from "./SeverityBadge";
import styles from "./AlertTable.module.css";

/**
 * One clock for the whole product: 24-hour, no meridiem.
 *
 * The log previously read "Dec 19, 06:07:09 AM" while the detail page showed
 * "12/19/2026, 6:06:25 AM" — three formats for one kind of value. AM/PM also
 * costs three characters per row to distinguish times a security log already
 * disambiguates, and every other timestamp in this system (the API, the JSON
 * evidence, the captures) is 24-hour.
 */
function formatTime(iso: string): string {
  return new Date(iso).toLocaleString([], {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function AlertTable({
  alerts,
  caption,
}: {
  alerts: AlertSummary[];
  caption: string;
}) {
  return (
    <div className={styles.scroll}>
      <table className={styles.table}>
        <caption className={styles.caption}>{caption}</caption>
        <thead>
          <tr>
            <th scope="col">Severity</th>
            <th scope="col">Time</th>
            <th scope="col">Detector or rule</th>
            <th scope="col">Source</th>
            <th scope="col">Destination</th>
            <th scope="col" className={styles.numeric}>
              Confidence
            </th>
            <th scope="col" className={styles.numeric}>
              Count
            </th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.alert_id}>
              <td data-label="Severity">
                <SeverityBadge severity={alert.severity} />
              </td>
              <td className={styles.time} data-label="Time">{formatTime(alert.timestamp)}</td>
              <td data-label="Detector or rule">
                <Link className={styles.link} to={`/alerts/${alert.alert_id}`}>
                  {alert.rule_triggered}
                </Link>
              </td>
              <td className={styles.mono} data-label="Source">{alert.src_ip ?? "—"}</td>
              <td className={styles.mono} data-label="Destination">{alert.dst_ip ?? "—"}</td>
              <td className={styles.numeric} data-label="Confidence">
                {Math.round(alert.confidence * 100)}%
              </td>
              <td className={styles.numeric} data-label="Count">{alert.occurrences}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

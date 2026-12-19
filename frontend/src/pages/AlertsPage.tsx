/**
 * Searchable, filterable alert log.
 *
 * Filtering and pagination are **server-side**. The PRD calls out alert storms
 * of thousands of alerts; fetching them all to filter in the browser would
 * freeze the tab and defeat the database indices built for exactly these
 * queries. The client only ever holds one page.
 *
 * The free-text box filters the current page only, and says so — pretending to
 * search everything while only seeing 100 rows would be worse than not
 * offering it.
 *
 * Presentation note: the filters are one row of shared controls rather than a
 * framed panel. They act on everything below them, so boxing them made the
 * page read as two unrelated cards instead of one scope and its result.
 */
import { useState } from "react";

import { api } from "../api/client";
import { ALERT_STATUSES, SEVERITIES, type AlertStatus, type Severity } from "../api/types";
import { AlertTable } from "../components/AlertTable";
import { Empty, ErrorState, Loading } from "../components/States";
import { useApi } from "../hooks/useApi";
import styles from "./AlertsPage.module.css";

const PAGE_SIZE = 50;
const WINDOWS = [
  { value: "", label: "Any time" },
  { value: "1", label: "Last hour" },
  { value: "24", label: "Last 24 hours" },
  { value: "168", label: "Last 7 days" },
];

/** "1 alert" / "2 alerts", because "alert(s)" spends the reader's attention
 *  to save the author a conditional. */
function countAlerts(n: number): string {
  return `${n.toLocaleString()} ${n === 1 ? "alert" : "alerts"}`;
}

export function AlertsPage() {
  const [severity, setSeverity] = useState<Severity | "">("");
  const [status, setStatus] = useState<AlertStatus | "">("");
  const [hours, setHours] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);

  const offset = page * PAGE_SIZE;
  const alerts = useApi(
    () =>
      api.listAlerts({
        severity: severity || undefined,
        status: status || undefined,
        hours: hours ? Number(hours) : undefined,
        limit: PAGE_SIZE,
        offset,
      }),
    [severity, status, hours, offset],
  );

  // Changing a filter must reset to the first page, or a user on page 4 of
  // "high" alerts sees an empty page 4 of "critical" ones and assumes there
  // are none.
  function updateFilter<T>(setter: (value: T) => void) {
    return (value: T) => {
      setter(value);
      setPage(0);
    };
  }

  const needle = search.trim().toLowerCase();
  const visible = (alerts.data?.items ?? []).filter((alert) =>
    needle
      ? [alert.rule_triggered, alert.src_ip, alert.dst_ip, alert.protocol]
          .filter(Boolean)
          .some((field) => String(field).toLowerCase().includes(needle))
      : true,
  );

  const filtered = Boolean(severity || status || hours);

  return (
    <>
      <div className={styles.pageHead}>
        <h1 className={styles.heading}>Alerts</h1>
        <p className={styles.scope}>
          Page {page + 1}, up to {PAGE_SIZE} alerts per page. Filters run on the server; the
          search box narrows only the rows already on this page.
        </p>
      </div>

      <div className={styles.controls} role="group" aria-label="Filter alerts">
        <label className={`${styles.field} ${styles.searchField}`}>
          <span className={styles.label}>Search this page</span>
          <input
            className="control"
            type="search"
            value={search}
            placeholder="Detector, IP or protocol"
            onChange={(event) => setSearch(event.target.value)}
          />
        </label>

        <label className={styles.field}>
          <span className={styles.label}>Severity</span>
          <select
            className="control"
            value={severity}
            onChange={(event) => updateFilter(setSeverity)(event.target.value as Severity | "")}
          >
            <option value="">All severities</option>
            {SEVERITIES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </label>

        <label className={styles.field}>
          <span className={styles.label}>Status</span>
          <select
            className="control"
            value={status}
            onChange={(event) => updateFilter(setStatus)(event.target.value as AlertStatus | "")}
          >
            <option value="">All statuses</option>
            {ALERT_STATUSES.map((value) => (
              <option key={value} value={value}>
                {value.replace("_", " ")}
              </option>
            ))}
          </select>
        </label>

        <label className={styles.field}>
          <span className={styles.label}>Time range</span>
          <select
            className="control"
            value={hours}
            onChange={(event) => updateFilter(setHours)(event.target.value)}
          >
            {WINDOWS.map((window) => (
              <option key={window.value} value={window.value}>
                {window.label}
              </option>
            ))}
          </select>
        </label>
      </div>

      <section className={styles.results} aria-label="Results">
        {alerts.loading && <Loading label="Loading alerts" />}
        {alerts.error && <ErrorState message={alerts.error} onRetry={alerts.refresh} />}

        {alerts.data && visible.length === 0 && (
          <Empty
            message={
              needle
                ? "No alerts on this page match your search."
                : filtered
                  ? "No alerts match these filters. Widen the time range or clear a filter."
                  : "No alerts have been recorded yet."
            }
          />
        )}

        {alerts.data && visible.length > 0 && (
          <>
            <AlertTable
              alerts={visible}
              caption={
                needle
                  ? `${visible.length} of ${alerts.data.items.length} on this page match “${search.trim()}”`
                  : `${countAlerts(visible.length)} on this page`
              }
            />
            <nav className={styles.pager} aria-label="Pagination">
              <button
                type="button"
                className="control"
                disabled={page === 0}
                onClick={() => setPage(page - 1)}
              >
                Previous
              </button>
              <span className={styles.pageLabel} aria-live="polite">
                Page {page + 1}
              </span>
              <button
                type="button"
                className="control"
                disabled={!alerts.data.meta.has_more}
                onClick={() => setPage(page + 1)}
              >
                Next
              </button>
            </nav>
          </>
        )}
      </section>
    </>
  );
}

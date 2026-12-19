/**
 * Loaded detection rules, with runtime enable/disable.
 *
 * Toggling here is a runtime override — the YAML file on disk is untouched and
 * a reload restores it. The page says so, because a control that silently
 * reverts on restart is worse than one that explains itself.
 *
 * Presentation note: a disabled rule is dimmed and labelled, so the effect of
 * a toggle is visible on the row that produced it. Previously an enabled and a
 * disabled rule were identical apart from a checkbox tick, which made it easy
 * to turn off a detector and not notice.
 */
import { useState } from "react";

import { api } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";
import { Empty, ErrorState, Loading } from "../components/States";
import { useApi } from "../hooks/useApi";
import styles from "./RulesPage.module.css";

export function RulesPage() {
  const rules = useApi(() => api.listRules(), []);
  const [busy, setBusy] = useState<string | null>(null);

  async function toggle(name: string, enabled: boolean) {
    setBusy(name);
    try {
      await api.setRuleEnabled(name, enabled);
      rules.refresh();
    } finally {
      setBusy(null);
    }
  }

  async function reload() {
    setBusy("__reload__");
    try {
      await api.reloadRules();
      rules.refresh();
    } finally {
      setBusy(null);
    }
  }

  const items = rules.data?.items ?? [];
  const active = items.filter((rule) => rule.enabled).length;

  return (
    <>
      <div className={styles.pageHead}>
        <h1 className={styles.heading}>Rules</h1>
        <p className={styles.scope}>
          Toggling a rule takes effect immediately but does not edit its YAML file. Reloading
          restores whatever is on disk.
        </p>
      </div>

      <div className={styles.toolbar}>
        <p className={styles.count}>
          {rules.data ? (
            <>
              <span className={styles.tnum}>{active}</span> of{" "}
              <span className={styles.tnum}>{items.length}</span> rules active
            </>
          ) : (
            "\u00a0"
          )}
        </p>
        <button type="button" className="control" onClick={reload} disabled={busy !== null}>
          {busy === "__reload__" ? "Reloading…" : "Reload from disk"}
        </button>
      </div>

      <section className={styles.panel} aria-label="Loaded rules">
        {rules.loading && <Loading label="Loading rules" />}
        {rules.error && <ErrorState message={rules.error} onRetry={rules.refresh} />}
        {rules.data && items.length === 0 && (
          <Empty message="No rules loaded. Add a .yaml file to the rules directory." />
        )}

        {items.length > 0 && (
          <div className={styles.scroll}>
            <table className={styles.table}>
              <thead>
                <tr>
                  <th scope="col">Rule</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Window</th>
                  <th scope="col" className={styles.numeric}>
                    Threshold
                  </th>
                  <th scope="col">Groups by</th>
                  <th scope="col">Enabled</th>
                </tr>
              </thead>
              <tbody>
                {items.map((rule) => (
                  <tr
                    key={rule.name}
                    className={rule.enabled ? undefined : styles.disabledRow}
                    data-busy={busy === rule.name ? "true" : undefined}
                  >
                    <th scope="row" className={styles.name}>
                      {rule.name}
                    </th>
                    <td data-label="Severity">
                      <SeverityBadge severity={rule.severity} />
                    </td>
                    <td className={styles.muted} data-label="Window">
                      {rule.window ? `${rule.window}s` : "per packet"}
                    </td>
                    <td className={styles.numeric} data-label="Threshold">{rule.threshold}</td>
                    <td className={styles.mono} data-label="Groups by">{rule.group_by}</td>
                    <td data-label="Enabled">
                      <label className={styles.toggle}>
                        <input
                          type="checkbox"
                          checked={rule.enabled}
                          disabled={busy !== null}
                          onChange={(event) => toggle(rule.name, event.target.checked)}
                        />
                        {/* Explicit text: a checkbox alone is announced only as
                            "checked", which is ambiguous in a dense table. */}
                        <span>{rule.enabled ? "Enabled" : "Disabled"}</span>
                      </label>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

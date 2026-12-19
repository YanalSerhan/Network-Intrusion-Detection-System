/**
 * Page chrome: skip link, header, navigation and main region.
 *
 * The skip link is the first focusable element on the page. Without it a
 * keyboard or screen-reader user must tab through every nav item on every
 * navigation before reaching content (WCAG 2.4.1).
 *
 * The header carries no decorative mark. Live state is already reported by
 * ConnectionBadge with a word, so a second coloured dot beside the product
 * name would be ornament competing with a real signal.
 */
import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";

import { useTheme } from "../hooks/useTheme";
import { ConnectionBadge } from "./ConnectionBadge";
import styles from "./Layout.module.css";

const NAV_ITEMS = [
  { to: "/", label: "Overview", end: true },
  { to: "/alerts", label: "Alerts", end: false },
  { to: "/rules", label: "Rules", end: false },
];

/** Single-colour theme icons: they inherit currentColor, so they stay legible
 *  in both palettes without a second asset. */
function ThemeIcon({ theme }: { theme: string }) {
  if (theme === "dark") {
    return (
      <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
        <circle cx="10" cy="10" r="3.6" />
        <path strokeLinecap="round" d="M10 2.2v1.6M10 16.2v1.6M17.8 10h-1.6M3.8 10H2.2M15.5 4.5l-1.1 1.1M5.6 14.4l-1.1 1.1M15.5 15.5l-1.1-1.1M5.6 5.6L4.5 4.5" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <path strokeLinejoin="round" d="M16.5 12.4A7 7 0 0 1 7.6 3.5a7 7 0 1 0 8.9 8.9Z" />
    </svg>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const { theme, toggleTheme } = useTheme();

  return (
    <>
      <a className={styles.skipLink} href="#main">
        Skip to main content
      </a>

      <header className={styles.header}>
        <div className={styles.inner}>
          <span className={styles.brand}>Network Defender</span>

          <nav aria-label="Primary">
            <ul className={styles.navList}>
              {NAV_ITEMS.map((item) => (
                <li key={item.to}>
                  <NavLink
                    to={item.to}
                    end={item.end}
                    className={({ isActive }) =>
                      isActive ? `${styles.navLink} ${styles.navLinkActive}` : styles.navLink
                    }
                  >
                    {item.label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </nav>

          <div className={styles.actions}>
            <ConnectionBadge />
            <button
              type="button"
              className={styles.themeButton}
              onClick={toggleTheme}
              // The control's purpose is an icon, so it needs an accessible
              // name; aria-pressed conveys that it is a toggle, not an action.
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              aria-pressed={theme === "light"}
            >
              <ThemeIcon theme={theme} />
            </button>
          </div>
        </div>
      </header>

      <main id="main" className={styles.main} tabIndex={-1}>
        {children}
      </main>
    </>
  );
}

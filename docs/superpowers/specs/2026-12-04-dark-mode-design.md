# signal-web: dark mode (design, short)

Status: approved by the owner (2026-12-03: "Dark mode can go in 0.1.0", after Claude's
proposal below). Small change.
Superseded in part by 2026-12-04-ui-tweaks-design.md §2 (dark by default, sun/moon toggle, no system detection).

## Intent
Follow the operating system's light/dark setting, with a manual override.

## Decisions
- **Default "System":** `prefers-color-scheme`, live-updated when the OS setting changes.
- **Toggle "System / Light / Dark"** in the chats screen (renderer), one control.
- **Persisted in the vault**, not the browser (owner rule: all persisted data lives only in
  the encrypted container on the phone): record `settings/theme`, versioned
  (`ThemeRecord::V1 { mode: System|Light|Dark }`, discriminant rule as in model.rs).
  Before unlock (pairing, lock screen, shell cards) the system setting always applies;
  after unlock the stored choice applies; on lock it falls back to system.
- **Both compartments themed:** shell (top page, dialogs) and renderer (sandboxed iframe).
  The shell is the source of truth for the effective theme and tells the renderer
  (`ViewUpdate { t: "theme", mode: "light"|"dark" }`, effective, not the setting); the
  renderer never reads storage. The renderer also gets the setting (`System|Light|Dark`) for
  the toggle's state.
- **Implementation:** CSS custom properties for every colour now hard-coded in
  `ui/src/renderer/renderer.css` and `ui/src/shell.css` (and `web/` pages if they have
  colours), `:root[data-theme="dark"]` overrides, `color-scheme` set accordingly.
- **QR code stays dark-on-light** in both themes (scanners need the contrast).
- Contrast: text ≥ 4.5:1, large text/UI ≥ 3:1 in both themes.

## Approaches
- Chosen: CSS variables + `data-theme` on both documents, shell-driven. One source of truth,
  no storage in the renderer.
- Rejected: `@media (prefers-color-scheme)` only (no manual override).
- Rejected: storing the choice in localStorage (violates the owner's persistence rule).

## Left to the builder
Exact dark palette (neutral, accessible), control placement and wording.

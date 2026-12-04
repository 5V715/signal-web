# signal-web: pre-0.1.0 UI tweaks (design, short)

Status: approved by the owner (2026-12-04: full-screen images; "discreet toggle (sun and
moon)", answers "Two states", "Dark by default"). Small change. Supersedes the theme
behaviour of 2026-12-04-dark-mode-design.md where they differ.

## 1. Full-screen image view
- Clicking a shown image (or its new "Full screen" button, for keyboard users) opens a
  viewer overlay inside the renderer, which already fills the whole window: dark backdrop,
  the image fitted (`object-fit: contain`), a close button (✕, accessible name "Close").
- Closes on ✕, Escape, or a click on the backdrop (not on the image). Focus moves into the
  viewer on open and back to the tile on close; while open, the rest of the UI is `inert`.
- Uses the tile's existing blob URL — no second URL. Anything that revokes the tile's URL
  (close image, conversation switch, screen change, lock, prune, image error) also closes
  the viewer.
- Not the browser Fullscreen API: it would need `allow="fullscreen"` on the sandboxed
  iframe; the overlay gives the same view without widening the sandbox.

## 2. Theme toggle: sun/moon, dark by default
- One small icon button in the chats header: shows a sun in dark mode ("Switch to light")
  and a moon in light mode ("Switch to dark"); one click flips and saves the choice.
- Default is **dark**: the system preference is no longer read (browsers report "light" when
  no preference is set, so "no preference" cannot be detected). Before unlock, after lock
  and with no stored choice: dark.
- Storage unchanged: `settings/theme` `ThemeRecord::V1`; the UI only writes Light or Dark; a
  stored `System` (from the previous build) is read as Dark. No record format change.
- Removed: the "System / Light / Dark" segmented control, the `prefers-color-scheme`
  listener and the generated `@media (prefers-color-scheme: dark)` block; the served palette
  defaults to dark (no light first frame), light via `data-theme="light"`.
- Icons: inline SVG drawn in the renderer's existing safe DOM style (no innerHTML),
  `currentColor`, ≥ 44 px touch target, visible focus ring. Contrast test still covers both
  palettes.

## Approaches
- Viewer: chosen in-renderer overlay; rejected Fullscreen API (sandbox permission) and
  opening a new tab (would need a URL outside the renderer).
- Theme: chosen two-state toggle per owner; rejected three-state cycle (owner's choice).

## Left to the builder
Icon geometry, viewer animation (none or minimal), exact placement in the header.

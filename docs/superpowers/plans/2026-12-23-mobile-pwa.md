# Phone and tablet layout, Android navigation, installable app Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** signal-web works on a Pixel 9a (Chrome, Android) and on tablets like Signal Android. It has single-pane phone screens, two-pane tablet screens, a back chain owned by the shell's history, long-press and swipe gestures, and an installable PWA whose manifest and icons are signed bundle files. Desktop stays as it is.

**Architecture:**
- **Layout.** The trusted shell page computes the layout (`phone` / `tablet` / `desktop`) and `touch` with `matchMedia` on the top window. It tells the renderer with one fixed `layout` update. The renderer switches its CSS through `:root[data-layout=…]` and `:root[data-touch]` attributes, so a rule without that prefix is a desktop rule, as today.
- **History.** The shell owns `history`/`popstate` through a small `NavHistory` (new `ui/src/nav.ts`). The renderer reports the levels it has open (`navPush`/`navBack`, no ids), and the shell tells it the level a user back landed on (`navLevel`).
- **Closing a chat.** A new id-less `closeConversation` (renderer → shell → worker) gives phone and tablet a "no chat open" state after back.
- **PWA.** `manifest.webmanifest` and three PNG icons are generated deterministically from `scripts/make-icons.mjs`. They are copied into the bundle by `scripts/bundle.sh`, and so are signed and served by the service worker like every file.

**Tech Stack:** TypeScript (shell, renderer, worker), CSS, Node (build, icon generator, tests with linkedom, headless Chrome over CDP for e2e), Rust (relay content-type table only).

**Spec:** `docs/superpowers/specs/2026-12-23-mobile-pwa-design.md` (owner-approved, binding).

## Global Constraints

- **Security:** maximum security. The renderer is untrusted.
  - It gets no access to `history`, the URL, `window.top` or `parent` beyond today's port.
  - New messages carry no ids or content. Every new message is validated on both sides (`parseRendererAction` in the shell, `parseViewUpdate` in the renderer, `parseShellCommand` in the worker), each with `exactKeys`.
- **No data leaks:** no chat id, name or content in the URL, the history state, `document.title` (stays `signal-web`), the manifest, or the app switcher. A history state is exactly `{ nav: "base" | "chat" | "viewer" | "sheet" | "dialog", n: <integer counter> }`.
- **Signed bundle:** `manifest.webmanifest` and `icons/*.png` are signed bundle files, never relay-only extras.
  - Content types: `webmanifest` → `application/manifest+json`, `png` → `image/png`, in both `web/release.mjs` `CONTENT_TYPES` and `relay/src/static_files.rs` `content_type`.
- **CSP:** it only gains `manifest-src 'self'`. Trusted Types policies are unchanged. The renderer uses `textContent` and CSSOM custom properties only (`style.setProperty`, as render.ts already does). It sets no `style` attributes and no new sinks (`scripts/check-sinks.sh`).
- **Desktop unchanged:** a fine pointer or hover gives the desktop layout and behaviour at every width > 600 px, including today's stacked layout between 600 and 880 px. It has no history entries and back leaves the page. The phone layout (≤ 600 px) also applies to a narrow desktop window. With a fine pointer that window keeps the "…" menus and gets no gestures.
- **Layout queries**, exact, defined once in `ui/src/nav.ts`:
  - `PHONE_QUERY = "(max-width: 600px)"`
  - `TABLET_QUERY = "(min-width: 600.02px) and (pointer: coarse) and (hover: none)"`
  - `COARSE_QUERY = "(pointer: coarse)"`
- **Touch interactions** only with `touch === true`, which means a coarse pointer and the phone or tablet layout. History entries only in the phone and tablet layouts.
- **Install:** offered only through Chrome's own install menu. There is no `beforeinstallprompt` handler and no install UI of the app's own.
- **Icon:** an original icon, not Signal's logo or a look-alike: no circle, no dashed ring, no blue Signal bubble. App name "Signal Web".
- **Reduced motion:** with `prefers-reduced-motion: reduce` there is no slide and no swipe translation animation.
- **Commits:**
  - Test first, then commit (the controller pushes). Never amend or force-push.
  - Trailers:
    - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
    - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`
- **Checks (repo root), every task:**
  - `npm run --prefix ui build && node --test --test-concurrency=1 'ui/test/*.test.mjs' && scripts/check-sinks.sh` (the build runs tsc).
  - `node --test --test-concurrency=1 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'`
  - When `relay/` changed: `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked`.
  - The Chrome e2e runs with `BUNDLE_E2E=1` (CI wasm job). Locally: `BUNDLE_E2E=1 node --test scripts/test/renderer-layout.test.mjs` after the ui build, when Chrome is available.

### Rulings (decided here; see the report)

- **R1 The shell decides the layout.** The renderer does not run its own media queries: it applies the shell's `layout` update. One source of truth means the shell's history rules and the renderer's CSS can never disagree. The iframe is inset by the safe areas, so its width can differ from the window's. The renderer defaults to desktop until the first `layout` arrives, and `mount()` posts it first.
- **R2 Keyboard:** `interactive-widget=resizes-content` in the viewport meta of `INDEX_APP` and `web/index.html`, and the frame is sized with `100dvh`. The layout viewport shrinks above the keyboard, so the composer stays above it with no `visualViewport` code and no new messages.
- **R3 Safe areas** are applied by the shell. `env(safe-area-inset-*)` is 0 inside an iframe, so `shell.css` insets `iframe.renderer` by the four insets and the shell's `--bg` fills the strips. On desktop every inset is 0, so it renders exactly as today.
- **R4 Levels:** `chat` < `viewer` < `sheet` (renderer-owned) and `dialog` (shell-owned, on top).
  - `sheet` covers every renderer overlay except the viewer: the message action sheet and menu, the reaction picker, confirms, the reactor list, the media dialog, the emoji dialog, and the two ⋮ menus.
  - The inline mention list and the `:emoji` completion are not levels (Android closes the keyboard first anyway).
  - Opening a second chat while one is open adds no entry.
- **R5 Unknown history entries** are treated as the base: the chat list, and the entry is replaced by a base state. This covers an entry from before a reload, or a forward step onto a popped entry. They never reopen anything. Cost: after a reload mid-chat, leaving the app can take one extra back.
- **R6 No "Copy" or "Info" action:** neither exists in signal-web ("info if present"). Copy would need clipboard access for the renderer, which would widen its reach. The long-press sheet offers exactly `entriesOf(m)`, with React replaced by the reaction row.
- **R7 Search** stays as the field directly under the list's top bar (always visible), not an icon that expands.
- **R8 Theme colours:** `theme_color`, `background_color` and `<meta name="theme-color">` are `#121417`, the dark `--bg` of `ui/src/palette.css`.
- **R9 `closeConversation` goes to the worker too**, so a closed chat is no longer "open". Otherwise its notifications stay suppressed and the worker keeps reloading its page. The command carries no id: it closes whatever is open.

## Review Focus

1. **Back pressed again while a renderer-initiated back is still in flight** (fast double back, or a sheet closed by its button followed by the system back): history settles exactly one level per press, never reopens a level and never leaves the app early (Task 3 `back_during_a_renderer_back_in_flight_settles_one_level_per_press`).
2. **Rotation phone → tablet → phone with the viewer open, then a resize to a desktop window:** the chat and viewer stay open and the entries stay through phone ↔ tablet; desktop collapses to the base entry without closing the chat (Task 3 `layout_changes_keep_levels_and_desktop_collapses`).
3. **Forward button, or a reload, onto a stale chat entry after a lock:** the chat list shows, no chat opens, and the shell posts no `navLevel` other than `list` (Task 3 `stale_or_forward_entry_never_reopens_a_chat`).
4. **A new message re-renders the timeline during a long press or a swipe** (the bubble's node is replaced): no sheet opens for the vanished node, no reply starts, and no translation stays (Task 4 `rerender_during_long_press_or_swipe_cancels_it`).
5. **A vertical scroll on touch that starts on a message, slow or with a slight sideways drift:** it scrolls and never starts a reply or a long press (Task 4 `vertical_scroll_never_starts_a_reply_or_long_press`).

## File Structure

- Create:
  - `ui/src/nav.ts` (shell only): the queries, `layoutOf`, `LayoutEnv`, `browserLayoutEnv`, `HistoryEnv`, `browserHistoryEnv`, `NavHistory`;
  - `ui/test/nav.test.mjs`;
  - `scripts/make-icons.mjs`: deterministic PNG generator, no dependencies;
  - `scripts/test/icons.test.mjs`;
  - `scripts/test/pwa-install.test.mjs`: BUNDLE_E2E, the signed dist under the SW in Chrome;
  - `web/manifest.webmanifest`;
  - `web/icons/icon-192.png`, `web/icons/icon-512.png`, `web/icons/icon-maskable-512.png`.
- Modify:
  - `ui/src/protocol.ts`: `Layout`, `NavLevel`, the new messages and validators;
  - `ui/src/shell-app.ts`, `ui/src/shell.ts`, `ui/src/shell.css`;
  - `ui/src/renderer/main.ts`, `ui/src/renderer/render.ts`, `ui/src/renderer/texts.ts`, `ui/src/renderer/renderer.css`;
  - `ui/src/worker-logic.ts`;
  - `ui/build.mjs` (`INDEX_APP`);
  - `web/index.html`, `web/release.mjs`;
  - `scripts/bundle-tools.mjs`, `scripts/bundle.sh`, `scripts/image-smoke.mjs`;
  - `relay/src/static_files.rs`;
  - `scripts/test/renderer-layout.test.mjs`, `scripts/test/headers.test.mjs`, `scripts/test/bundle.test.mjs`;
  - `web/test/release.test.mjs`;
  - `ui/test/{protocol,shell,render,worker,layout,build}.test.mjs`;
  - `.github/workflows/ci.yml` (`E2E_DIST` for the install test);
  - `docs/protocol/signal-facts.md` (new §8), `README.md`.

---

### Task 1: Layout detection, top bars and ⋮ menus

**Files:**
- Create: `ui/src/nav.ts` (layout part), `ui/test/nav.test.mjs`
- Modify:
  - `ui/src/protocol.ts`: `layout` ViewUpdate;
  - `ui/src/shell-app.ts`: `ShellEnv.layout`, posting it, `data-layout` on the shell's `<html>`;
  - `ui/src/shell.ts`: real env;
  - `ui/src/renderer/main.ts`: `chatsScreen` L877-972, `refreshPane` L1591;
  - `ui/src/renderer/texts.ts`: new fixed strings;
  - `ui/src/renderer/renderer.css`, `ui/src/shell.css`.
- Test: `ui/test/{nav,protocol,shell,render,layout}.test.mjs`

**Interfaces:**
- Produces in `ui/src/protocol.ts`:
  - `export type Layout = "phone" | "tablet" | "desktop";` and `export const LAYOUTS: readonly Layout[]`.
  - `export type NavLevel = "chat" | "viewer" | "sheet";` and `export const NAV_LEVELS: readonly NavLevel[] = ["chat", "viewer", "sheet"]` (rank = index).
  - ViewUpdate `| { t: "layout"; mode: Layout; touch: boolean }`. Shell-issued. In `parseViewUpdate`: `exactKeys(o, ["mode", "touch"])`, `oneOf(o, "mode", LAYOUTS)`, `bool(o, "touch")`. `touch: true` is refused with `mode: "desktop"`.
- Produces in `ui/src/nav.ts`:
  - `PHONE_QUERY`, `TABLET_QUERY`, `COARSE_QUERY` (the Global Constraints values).
  - `export function layoutOf(matches: (q: string) => boolean): { mode: Layout; touch: boolean }`:
    - `phone` if PHONE_QUERY matches;
    - else `tablet` if TABLET_QUERY matches;
    - else `desktop`.
    - `touch = mode !== "desktop" && matches(COARSE_QUERY)`.
  - `export interface LayoutEnv { matches(q: string): boolean; onChange(fn: () => void): void }`. `onChange` fires on a change of any of the three queries.
  - `export function browserLayoutEnv(win: Window): LayoutEnv`: `win.matchMedia(q)` plus `addEventListener("change")` for each query.
  - `export const DESKTOP_LAYOUT_ENV: LayoutEnv`: never matches (the default when `env.layout` is absent).
- `ShellEnv.layout?: LayoutEnv`. The shell keeps `layout: { mode, touch }`.
  - It sets `env.doc.documentElement.dataset.layout = mode` for phone and tablet, and removes it for desktop.
  - `mount()` posts `{ t: "layout", ...layout }` before `release`.
  - On `onChange` it recomputes and posts only when the result differs.
- Renderer state: `let layout: { mode: Layout; touch: boolean } = { mode: "desktop", touch: false }`. `ui` gains `side` (the `aside`) and `overflow` buttons.
- Renderer: `apply` `layout` sets `doc.documentElement.dataset.layout` (phone and tablet; removed for desktop) and `dataset.touch` (present only when true), then calls `refreshLayout()`.
  - `function refreshLayout(): void` is idempotent and updates the drawn chats screen in place.
  - The h1 reads `"Signal"` in phone and tablet, `"Chats"` on desktop.
  - The ⋮ buttons are hidden (`hidden = true`) on desktop.
- New controls, all present in the DOM, `hidden` on desktop:
  - List top bar: `button.ghost.overflow`, `aria-label` `LAYOUT_TEXT.moreOptions = "More options"`, text `"⋮"` (U+22EE), `aria-haspopup="menu"`. It sits after the Lock button in `.side-actions`.
  - Conversation header: the same `button.ghost.overflow` after `autoKeep`.
- `function openOverflow(kind: "list" | "chat", opener: HTMLElement): void` opens a `div.overflow-menu` overlay. It uses `renderActionMenu` items, `modalKeys`, closes on the backdrop, and is part of `busy()`.
  - Its state is `let overflow: { kind: "list" | "chat"; node: HTMLElement; opener: HTMLElement } | null` and `function closeOverflow(refocus: boolean): void`.
  - `list` items, in order:
    - the theme item, `LAYOUT_TEXT.lightTheme = "Light theme"` or `LAYOUT_TEXT.darkTheme = "Dark theme"` (the theme it switches to): the same `send({ t: "setTheme", ... })` as `themeToggle`;
    - `MEDIA_TEXT.entry`: `openMediaDialog()`;
    - `"Reset"`: `send({ t: "resetData" })`.

    Each closes the menu first.
  - `chat` item: `"Keep media automatically"` with `role="menuitemcheckbox"` and `aria-checked` from the conversation's `autoKeep`. It sends the same `setAutoKeep` as the header toggle.
- CSS: every new rule's selectors start with `:root[data-layout]`, `:root[data-layout="phone"]`, `:root[data-layout="tablet"]` or `:root[data-touch]`. They go in one section that starts with `/* ---- phone and tablet ---- */`, at the end of renderer.css. In phone and tablet:
  - `.side-actions .theme-toggle`, `.side-actions` media/Reset buttons (give them classes `media-entry`, `reset-entry`) and `.pane-head .toggle` get `display: none`;
  - the Lock button shows its icon only (the text goes in a `.vh` span; `aria-label` "Lock");
  - the list top bar (`.side-head`) and the conversation bar (`.pane-head`) are 56 px high and on one line (`flex-wrap: nowrap`).
- Shell CSS: `:root[data-layout] .overlay { align-items: flex-end; padding: 0 }` and `:root[data-layout] .dialog { max-width: none; border-radius: 16px 16px 0 0 }`. Shell dialogs become bottom sheets.

- [ ] **Step 1: Write the failing tests**

```js
// nav.test.mjs
test("layout_of_follows_the_spec_queries", () => {
  const m = (on) => (q) => on.includes(q);
  assert.deepEqual(layoutOf(m([PHONE_QUERY, COARSE_QUERY])), { mode: "phone", touch: true });
  assert.deepEqual(layoutOf(m([PHONE_QUERY])), { mode: "phone", touch: false });   // narrow desktop window
  assert.deepEqual(layoutOf(m([TABLET_QUERY, COARSE_QUERY])), { mode: "tablet", touch: true });
  assert.deepEqual(layoutOf(m([COARSE_QUERY])), { mode: "desktop", touch: false }); // coarse with hover
  assert.deepEqual(layoutOf(m([])), { mode: "desktop", touch: false });
  assert.equal(PHONE_QUERY, "(max-width: 600px)");
  assert.equal(TABLET_QUERY, "(min-width: 600.02px) and (pointer: coarse) and (hover: none)");
});
// protocol.test.mjs
test("layout_update_is_validated_exactly", () => {
  assert.deepEqual(parseViewUpdate({ t: "layout", mode: "phone", touch: true }), { t: "layout", mode: "phone", touch: true });
  for (const bad of [{ t: "layout", mode: "watch", touch: false }, { t: "layout", mode: "phone" },
    { t: "layout", mode: "phone", touch: 1 }, { t: "layout", mode: "desktop", touch: true },
    { t: "layout", mode: "phone", touch: false, convId: "x" }]) assert.equal(parseViewUpdate(bad), null);
});
// shell.test.mjs (fakeEnv gains `layout`: a fake LayoutEnv with `set(list)` that fires onChange)
test("shell_posts_the_layout_first_on_mount_and_on_change_only", ...)
// first renderer post is { t: "layout", mode: "desktop", touch: false } without env.layout;
// with phone queries: { mode: "phone", touch: true } first, html[data-layout=phone];
// set() to the same result posts nothing; to tablet posts one update; to desktop removes data-layout
// render.test.mjs
test("desktop_chats_screen_is_unchanged_by_the_layout_code", ...)
// before any layout update and after { mode: "desktop" }: h1 "Chats", every .overflow hidden,
// theme toggle, Load media, Reset, Lock and "Keep media automatically" are visible buttons in their old order
test("phone_list_overflow_menu_holds_theme_media_and_reset", ...)
// layout phone: h1 "Signal"; ⋮ opens .overflow-menu with ["Light theme", MEDIA_TEXT.entry, "Reset"] (dark theme);
// "Light theme" sends { t: "setTheme", mode: "light" } and closes the menu; "Reset" sends { t: "resetData" };
// the media item opens .media-dialog; Escape closes the menu and focuses the ⋮ button
test("conversation_overflow_toggles_keep_media", ...)
// tablet, chat open: ⋮ in .pane-head opens one menuitemcheckbox aria-checked "false"; a click sends
// { t: "setAutoKeep", convId, on: true }
// layout.test.mjs
test("phone_and_tablet_rules_are_scoped_to_the_layout_attributes", ...)
// every rule after the "---- phone and tablet ----" marker has only selectors starting with
// ':root[data-layout' or ':root[data-touch'; no rule before the marker mentions data-layout/data-touch/.overflow
```

- [ ] **Step 2: Run** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/nav.test.mjs ui/test/protocol.test.mjs ui/test/shell.test.mjs ui/test/render.test.mjs ui/test/layout.test.mjs`. Expected: FAIL (`nav.js` missing, `layout` unknown).
- [ ] **Step 3: Implement** the Interfaces. In `shell.ts` set `layout: browserLayoutEnv(window)`.
- [ ] **Step 4: Run** the step 2 command and the Global Constraints checks. Expected: PASS.
- [ ] **Step 5: Commit** `ui: phone and tablet layout detection, top bars and overflow menus`, with the trailers.

---

### Task 2: Phone single-pane screens, tablet two panes, closing a chat, safe areas and keyboard

**Files:**
- Modify:
  - `ui/src/protocol.ts`: `closeConversation` in RendererAction and ShellCommand;
  - `ui/src/renderer/main.ts`: `openConversation` L1531, a new `closeConversation`, `refreshPane`;
  - `ui/src/shell-app.ts`: `onAction` beside `openConversation` L1037;
  - `ui/src/worker-logic.ts`: L1510;
  - `ui/src/renderer/renderer.css`, `ui/src/shell.css`;
  - `ui/build.mjs` (`INDEX_APP` viewport), `web/index.html` (viewport).
- Test: `ui/test/{protocol,render,shell,worker,layout,build}.test.mjs`

**Interfaces:**
- Consumes: Task 1's `layout` and `refreshLayout()`.
- Produces:
  - RendererAction and ShellCommand `| { t: "closeConversation" }`, each `exactKeys(o, [])`.
  - Renderer `function closeConversation(): void`. It does nothing when `st.current === null`. Otherwise it does the teardown `openConversation` does for the old chat:
    - the `removedOpen` cleanup, `revokeAll()`, `queue.dropCopies(st.current)`, `drafts.clear(st.current)`;
    - `closeViewer(false)`, `closeAction("drop")`, `closeReactions("drop")`, `closeEmojiDialog(false)`, `closeOverflow(false)`;
    - `st.msgs.clear()`, `forgetCompose()`, `st.current = null`;
    - then `send({ t: "closeConversation" })`, `refreshList()`, `refreshPane()`.
  - ← button: `button.nav-back` with `aria-label` `LAYOUT_TEXT.back = "Back"` and text `"←"`. It is first in `.pane-head` and shown only with `data-layout="phone"`. Task 3 makes its click a history back (`navBack`). Until then it calls `closeConversation()`.
  - `.chats` gets `data-open` while `st.current !== null`. `function refreshPanes(): void` sets `ui.side.inert = phone && open` and `pane.inert = phone && !open`, or both false outside phone. It is called from `refreshLayout`, `openConversation`, `closeConversation` and `refreshPane`.
  - Shell `closeConversation`, only when `screen === "chats" && openConv !== null`:
    - `openConv = null; refreshAllowed = false; membersAsked = false; membersWaiting = null`;
    - `shownMsgs.clear(); shownFailed.clear()`;
    - every pending save dropped, and the save dialog closed (as `openConversation` does);
    - then `toWorker({ t: "closeConversation" })`.
  - Worker `case "closeConversation": openConv = null; return;`
- CSS (phone/tablet section):
  - Phone: `.chats` is `position: relative; flex-wrap: nowrap`. `.side` and `.pane` are `position: absolute; inset: 0; max-width: none; min-width: 0`.
  - `.pane` has `transform: translateX(100%)` with `transition: transform 200ms ease-out, visibility 0s 200ms`, and `visibility: hidden`. `.chats[data-open] .pane` has `transform: none; visibility: visible; transition: transform 200ms ease-out`.
  - Inside `@media (prefers-reduced-motion: reduce)`, `:root[data-layout="phone"] .pane { transition: none }`.
  - Tablet: `.chats { flex-wrap: nowrap }`, `.side { flex: 0 0 min(360px, 40%); max-width: none; min-width: 0 }`, `.pane { flex: 1 1 0 }`. The existing `.empty` placeholder shows with no chat.
  - Bottom sheets: in phone and tablet, `.action-menu`, `.react-picker`, `.delete-confirm`, `.media-dialog`, `.emoji-dialog` and `.overflow-menu` use `align-items: flex-end; padding: 0`. Their box takes the full width, `max-width: none` (the media box `max-width: 600px`), with `border-radius: 16px 16px 0 0`. The viewer stays full screen.
  - Phone `.messages` and `.composer` paddings: 12 px sides.
- `shell.css` `iframe.renderer`: margins `env(safe-area-inset-top, 0px) env(safe-area-inset-right, 0px) env(safe-area-inset-bottom, 0px) env(safe-area-inset-left, 0px)`.
  - `width: calc(100% - env(safe-area-inset-left, 0px) - env(safe-area-inset-right, 0px))`.
  - `height: calc(100dvh - env(safe-area-inset-top, 0px) - env(safe-area-inset-bottom, 0px))`.
  - The `display: block; border: 0` of today's rule stay.
- Viewport meta in `INDEX_APP` and `web/index.html`, exactly `width=device-width, initial-scale=1, viewport-fit=cover, interactive-widget=resizes-content` (R2). The renderer srcdoc's own viewport meta is unchanged.

- [ ] **Step 1: Write the failing tests**

```js
// protocol.test.mjs
test("close_conversation_carries_nothing", ...) // { t } accepted by parseRendererAction and parseShellCommand; with id/convId → null
// render.test.mjs
test("phone_shows_one_screen_and_back_closes_the_chat", ...)
// layout phone, chats with CONV: .chats has no data-open, pane inert; open CONV → data-open, side inert,
// .nav-back present in .pane-head; click it → sent ends with { t: "closeConversation" }, .chats without data-open,
// .pane holds .empty, drafts of CONV cleared, the row no longer .sel
test("tablet_shows_two_panes_with_a_placeholder_and_no_back_arrow", ...)
// layout tablet: neither pane inert, .empty "Select a chat to start messaging." without a chat, .nav-back hidden by CSS rule
test("rotation_between_phone_and_tablet_keeps_the_open_chat", ...)
// chat open in phone → layout tablet → st.current same, pane shows its messages; → phone: data-open still set
test("messages_for_a_closed_chat_are_ignored", ...) // after closeConversation, a "messages" for CONV draws nothing
// shell.test.mjs
test("close_conversation_forgets_the_open_chat_in_shell_and_worker", ...)
// after openConversation(c1) + closeConversation: worker got { t: "closeConversation" }; a react for c1 is refused;
// an incoming for c1 with notifications on is shown (notifier no longer treats it as the open chat);
// closeConversation with no chat open sends nothing
// worker.test.mjs
test("close_conversation_stops_reloads_of_the_closed_chat", ...)
// open aci:1, closeConversation, historyImported ["aci:1"] → core.messages not called again
// layout.test.mjs
test("phone_slide_honours_reduced_motion_and_tablet_side_width", ...)
// ':root[data-layout="phone"] .pane' transition contains "transform 200ms"; inside the reduced-motion block → "none";
// ':root[data-layout="tablet"] .side' flex === "0 0 min(360px, 40%)"
// build.test.mjs
test("index_pages_allow_cover_and_resize_content_for_the_keyboard", ...) // both viewport metas equal the exact string
// shell.css check (in layout.test.mjs, reading ui/src/shell.css)
test("shell_frame_is_inset_by_the_safe_areas", ...) // margin/width/height of iframe.renderer as specified
```

- [ ] **Step 2: Run** the ui build plus `node --test --test-concurrency=1 ui/test/protocol.test.mjs ui/test/render.test.mjs ui/test/shell.test.mjs ui/test/worker.test.mjs ui/test/layout.test.mjs ui/test/build.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command, the full checks, and `BUNDLE_E2E=1 node --test scripts/test/renderer-layout.test.mjs` when Chrome is available (the desktop widths must stay green). Expected: PASS.
- [ ] **Step 5: Commit** `ui: phone single-pane and tablet two-pane screens, closing a chat, safe areas`, with the trailers.

---

### Task 3: Shell-owned history and the back chain

**Files:**
- Modify:
  - `ui/src/nav.ts`: `HistoryEnv`, `browserHistoryEnv`, `NavHistory`;
  - `ui/src/protocol.ts`: `navPush`, `navBack`, `navLevel`;
  - `ui/src/shell-app.ts`: `openDialog`/`closeDialog` L447-470, `showState` L1345, `retire`, the layout change, the lock;
  - `ui/src/shell.ts`;
  - `ui/src/renderer/main.ts`.
- Test: `ui/test/{nav,protocol,shell,render}.test.mjs`

**Interfaces:**
- Consumes: Task 1's `NAV_LEVELS`, `Layout` and `layout`; Task 2's `closeConversation()`.
- Produces in `ui/src/protocol.ts`:
  - RendererAction `| { t: "navPush"; level: NavLevel } | { t: "navBack" }`, with `exactKeys` and `oneOf(NAV_LEVELS)`.
  - ViewUpdate `| { t: "navLevel"; level: "list" | NavLevel }`: the renderer's top level after a user back.
- Produces in `ui/src/nav.ts`:
  - `export type NavState = { nav: "base" | NavLevel | "dialog"; n: number }`
  - `export interface HistoryEnv { state(): unknown; push(s: NavState): void; replace(s: NavState): void; go(delta: number): void; onPop(fn: (state: unknown) => void): void }`
  - `export function browserHistoryEnv(win: Window): HistoryEnv` wraps `pushState(s, "")` and `replaceState(s, "")`, with no URL argument ever, and `popstate`.
  - `export class NavHistory`:
    - `constructor(h: HistoryEnv, onLevel: (top: "list" | NavLevel) => void, onDialogBack: () => void)`
    - `start(): void`: `replace({ nav: "base", n: next })`.
    - `push(level: NavLevel): void`: refused (no-op) unless its rank is above the top renderer entry.
    - `back(): void`: the renderer closed its top level.
    - `pushDialog(): void` and `closeDialog(): void`: a shell dialog opened, or closed by its own buttons.
    - `collapse(): void`: back to the base entry (lock, desktop, leaving the chats screen); `onLevel` is not called.
    - `levels(): ("base" | NavLevel | "dialog")[]`, for tests.
  - Algorithm, which the tests pin:
    - It keeps `entries` (base first), `pending` (`go` calls not yet answered by a `popstate`) and `queue` (push, pushDialog, back and closeDialog calls made while `pending > 0`, or renderer calls made while a dialog entry is on top).
    - `back()` and `closeDialog()` pop the entry from `entries` at once, then call `go(-1)` and `pending++`.
    - `collapse()` calls `go(-(entries.length - 1))` if that is > 0, then `pending++`, and clears `queue`.
    - On `popstate`:
      - if `pending > 0`: `pending--`; when it reaches 0, flush `queue` in order; return.
      - Otherwise (a user back) find `state.n` in `entries`:
        - not found, or not a `NavState` (R5): drop every entry above base, `replace` a fresh base, `onDialogBack()` if a dialog entry was dropped, `onLevel("list")` if a renderer entry was dropped;
        - found at index i below the top: entries above i are dropped; a dropped dialog calls `onDialogBack()` once; if renderer entries were dropped, `onLevel(top renderer level at or below i, or "list")`.
    - `n` is a counter per page load, starting at 1. The state holds nothing else.
- Shell wiring:
  - `ShellEnv.history?: HistoryEnv` (absent: no history at all, as on desktop). `shell.ts` passes `browserHistoryEnv(window)`.
  - `nav = new NavHistory(env.history, (lvl) => renderer?.post({ t: "navLevel", level: lvl }), () => cancelDialog())`, with `nav.start()` at boot.
  - `navPush` and `navBack` are handled only when `screen === "chats"` and `layout.mode !== "desktop"`. Otherwise they are dropped.
  - `openDialog` calls `nav.pushDialog()` in phone and tablet.
  - `closeDialog` from a button or Escape calls `nav.closeDialog()`. A popstate that removes the dialog calls `cancelDialog()`, which is the dialog's Cancel: `closeDialog()` without a second history step, and for the notifications dialog it is "Not now".
  - `nav.collapse()` runs when:
    - the layout becomes desktop;
    - `showState` leaves `chats` (lock, unlink, reset);
    - `requestLock`/`clearForLock` runs;
    - `retire()` runs.
- Renderer:
  - `let reported: NavLevel[] = []` holds what the shell was told.
  - `function navLevels(): NavLevel[]` returns, in rank order: `chat` if `st.current !== null`; `viewer` if `viewer`; `sheet` if any of `action`, `reactors`, `mediaDialog`, `emojiDialog`, `overflow` is open.
  - `function reportNav(): void` (phone and tablet on the chats screen only): it takes the common prefix of `reported` and `navLevels()`, sends one `navBack` per reported level beyond it (top first), then one `navPush` per new level, and sets `reported`. It is called at the end of every open and close function of those overlays, and in `openConversation`/`closeConversation`.
  - On a `layout` change desktop → phone/tablet: `reported = []` and `reportNav()`, so an open chat gets its entry. On phone/tablet → desktop: `reported = []`. On phone ↔ tablet: no change.
  - `apply` `navLevel` closes every open level above `level`: sheet overlays with their "user" close, the viewer with `closeViewer(true)`, and the chat with `closeConversation()`. It first sets `reported` to the prefix up to `level`, so these closes send no `navBack`. It is ignored on desktop.
  - The ← button calls `closeConversation()`, so `reportNav` sends the `navBack`.
  - On `screen` (any) and `wipe`: `reported = []`.
  - The notification click (`openChat`) needs no special code: `openConversation` then `reportNav` pushes `chat`, or pops viewer and sheet when they were open on another chat.

- [ ] **Step 1: Write the failing tests**

```js
// nav.test.mjs (fake HistoryEnv: an array of states + index; go() is async: applied on flush(), which fires onPop)
test("push_back_and_user_back_walk_the_levels", ...)
// start → [base]; push chat, viewer, sheet → states have only { nav, n }; user back → onLevel("viewer"); back twice → "chat", "list"
test("pushes_must_rise_in_rank", ...) // push chat twice, viewer before chat, sheet then viewer → refused
test("back_during_a_renderer_back_in_flight_settles_one_level_per_press", ...)   // Review Focus 1
// [base, chat, sheet]: nav.back() (renderer closed the sheet), then before flush the user presses back:
// after both popstates: entries [base] , onLevel called once with "list", fake index 0, no further go()
test("pushes_queue_behind_an_unanswered_back", ...) // back() then push("viewer") before flush → pushed only after the popstate
test("dialog_entry_cancels_on_back_and_defers_renderer_calls", ...)
// [base, chat, dialog]: renderer back() is queued; user back → onDialogBack once, then the queued back runs
test("collapse_returns_to_the_base_entry_without_onLevel", ...)
test("stale_or_forward_entry_never_reopens_a_chat", ...)   // Review Focus 3
// popstate with { nav: "chat", n: 999 }, with { nav: "chat" } and with "x" → onLevel("list") only, replace(base) called
// protocol.test.mjs
test("nav_messages_carry_only_a_level", ...) // navPush chat|viewer|sheet ok; "dialog"/"list"/extra keys refused;
// navBack exactKeys; navLevel list|chat|viewer|sheet ok, "dialog" refused
// shell.test.mjs (fakeEnv gains `history`: the same fake)
test("desktop_never_touches_history", ...) // navPush on desktop → no push; dialogs → no entries
test("lock_collapses_history_to_the_base_entry", ...) // phone, chat + viewer pushed, Lock → go(-2), renderer remounted gets no navLevel
test("layout_changes_keep_levels_and_desktop_collapses", ...)   // Review Focus 2
// phone [base, chat, viewer] → tablet: unchanged; → desktop: collapse, renderer not told to close; → phone: renderer re-pushes
test("back_on_a_shell_dialog_is_cancel", ...) // phone: openLink → confirm dialog + dialog entry; user back → dialog gone, openWindow not called;
// Cancel button → closeDialog → go(-1); notifications dialog back → "Not now" cooldown set
test("history_state_and_title_hold_no_chat_data", ...) // after opening a chat with id/title: every pushed state matches /^\{"nav":"[a-z]+","n":\d+\}$/ and doc.title === "signal-web"
// render.test.mjs
test("renderer_reports_levels_and_follows_nav_level", ...)
// phone: open chat → sent navPush chat; open viewer → navPush viewer; Escape → navBack; long-press-free path:
// open the "…" menu → navPush sheet; apply navLevel "list" → menu, viewer and chat closed, no navBack sent, closeConversation sent
test("notification_open_adds_the_chat_level_once", ...) // openChat on list → navPush chat; openChat of another chat while viewing → navBack (viewer) only
test("desktop_renderer_sends_no_nav_messages", ...)
test("switch_from_desktop_to_phone_pushes_the_open_levels", ...)
```

- [ ] **Step 2: Run** the ui build plus `node --test --test-concurrency=1 ui/test/nav.test.mjs ui/test/protocol.test.mjs ui/test/shell.test.mjs ui/test/render.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the full checks. Expected: PASS.
- [ ] **Step 5: Commit** `ui: shell-owned history with the Android back chain`, with the trailers.

---

### Task 4: Touch interactions (long press, action sheet, swipe to reply)

**Files:**
- Modify:
  - `ui/src/renderer/main.ts`: `refreshMessages` L3180 (msgEls), `openMenu`/`openPicker` L2574-2607, the list rows;
  - `ui/src/renderer/render.ts`: `renderReactionPicker` reuse, no change of its signature;
  - `ui/src/renderer/renderer.css`.
- Test: `ui/test/render.test.mjs`

**Interfaces:**
- Consumes: Task 1's `touch` (`:root[data-touch]`), Task 3's `reportNav()`.
- Constants in main.ts:
  - `LONG_PRESS_MS = 500`
  - `MOVE_SLOP_PX = 10`
  - `SWIPE_REPLY_PX = 64`
  - `SWIPE_MAX_PX = 96`
  - `EDGE_PX = 24`: a pointerdown with `clientX < EDGE_PX` starts no gesture, which leaves the zone to the system back gesture.
- Gestures listen on `msgSection` with pointer events (`pointerdown/move/up/cancel`). They act only when `layout.touch && e.pointerType === "touch"`, and track one `pointerId`. `const msgIdOf = new WeakMap<HTMLElement, string>()` is filled where `msgEls.set` runs. The gesture state is `{ id, node, x0, y0, timer, mode: "pending" | "swipe" | "scroll" | "pressed" }`.
  - A move of `|dy| > MOVE_SLOP_PX` before `|dx| > MOVE_SLOP_PX` → `scroll`: the gesture ends and the timer is cleared.
  - `dx > MOVE_SLOP_PX` and `|dx| > 2·|dy|`, and the message has a Reply entry → `swipe`: `node.style.setProperty("--swipe", min(dx, SWIPE_MAX_PX) + "px")`, and the timer is cleared. On pointerup with `dx ≥ SWIPE_REPLY_PX` → `startReply(id)`. `--swipe` is removed on every end.
  - The timer (`win.setTimeout`, absent → no long press) fires in `pending` → `pressed`: `openSheet(id)`, and the next `click` on the section is swallowed once.
  - Any end, and any `refreshMessages` that replaces or detaches `node`, clears the state.
- `function openSheet(msgId: string): void` opens a `div.action-sheet` overlay through `openOverlay("menu", …)` (so `action.kind === "menu"`; `returnTo` stays "msg-actions"). It holds:
  - the reaction row `renderReactionPicker(ourReaction(m), pick, doc, more)` when the entries include React (`ACTION_TEXT.react`). Its pick and More act as in `openPicker`/`openMoreEmoji`, with the sheet as the overlay;
  - then `renderActionMenu(entries without the React entry)`.
  - With neither, it does nothing.
- `.msg-actions` ("…") is hidden with `:root[data-touch] .msg-actions { display: none }`, which removes it from tab order as well. `actionsFor` is unchanged, so desktop and fine-pointer phone keep it.
- `contextmenu` is prevented on `msgSection` and `ui.list` only when touch.
- Chat rows: a long press (timer fired before pointerup) swallows the following click, so the chat does not open. Nothing else happens.
- CSS:
  - `:root[data-touch] .msg { touch-action: pan-y; user-select: none; -webkit-touch-callout: none; transform: translateX(var(--swipe, 0px)) }`
  - `:root[data-touch] .conv { user-select: none; -webkit-touch-callout: none }`
  - `.action-sheet` uses the bottom-sheet rules of Task 2. The reaction row is on top, and the items take the full width.
  - Reduced motion: no `transition` on `.msg` transform. The snap back has `transition: transform 150ms` only outside reduced motion.

- [ ] **Step 1: Write the failing tests** (helper `touchChat(layout)`: `actionChat` plus a `layout` update and a fake `setTimeout`/`clearTimeout` on the window with `fire()`; `pointer(node, type, { x, y, id = 1, pointerType = "touch" })` dispatches an Event with those properties)

```js
test("long_press_opens_the_reaction_row_and_action_sheet", ...)
// phone touch, incoming message: pointerdown at (100,10), fire() → .action-sheet with 6 .react-emoji + More and
// items [Reply, ...] without "React"; navPush sheet sent; a click right after does nothing; tapping 👍 sends react
test("swipe_right_starts_a_reply", ...)
// pointerdown (100,10) → move (180,14) → up: reply bar shows the message; --swipe set during the move, removed after
test("short_swipe_and_edge_start_do_nothing", ...) // dx 40 → no reply; pointerdown at x 10 → no gesture at all
test("vertical_scroll_never_starts_a_reply_or_long_press", ...)   // Review Focus 5
// move (104,40) then (180,44) → no reply; fire() after the scroll → no sheet; slow drift (106,30) → scroll
test("rerender_during_long_press_or_swipe_cancels_it", ...)   // Review Focus 4
// pointerdown, then a live "messages" append re-renders → fire() opens nothing; swipe in progress + re-render → up starts no reply,
// the new node has no --swipe
test("fine_pointer_phone_keeps_menus_and_no_gestures", ...)
// layout { mode: "phone", touch: false }: .msg-actions present and opens the menu; mouse pointerType and touch events start nothing
test("long_press_on_a_chat_row_does_nothing", ...) // pointerdown on .conv, fire(), up, click → no openConversation sent, no overlay
test("deleted_or_read_only_messages_get_no_swipe_reply", ...) // a tombstone and a chat that may not send: swipe → no reply
```

- [ ] **Step 2: Run** the ui build plus `node --test --test-concurrency=1 ui/test/render.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the full checks. Expected: PASS.
- [ ] **Step 5: Commit** `ui: long-press action sheet and swipe to reply on touch`, with the trailers.

---

### Task 5: Installable app: manifest, icons, CSP, content types, bundle

**Files:**
- Create: `web/manifest.webmanifest`, `scripts/make-icons.mjs`, `web/icons/{icon-192,icon-512,icon-maskable-512}.png` (generated), `scripts/test/icons.test.mjs`
- Modify:
  - `ui/build.mjs` (`INDEX_APP`), `web/index.html`;
  - `scripts/bundle-tools.mjs` (`buildHeaders`), `scripts/bundle.sh`, `scripts/image-smoke.mjs`;
  - `web/release.mjs` (`CONTENT_TYPES`), `relay/src/static_files.rs` (`content_type` L74 and its tests);
  - `docs/protocol/signal-facts.md` (new `## 8. Phone layout and installed app` before "Design deltas"), `README.md` (install on Android: Chrome menu → Install app).
- Test:
  - `scripts/test/{icons,headers,bundle}.test.mjs`;
  - `web/test/release.test.mjs`;
  - `ui/test/build.test.mjs`;
  - the relay `static_files.rs` tests.

**Interfaces:**
- `web/manifest.webmanifest`, exactly these keys:

  ```json
  { "name": "Signal Web", "short_name": "Signal Web", "start_url": "/", "scope": "/", "display": "standalone",
    "background_color": "#121417", "theme_color": "#121417",
    "icons": [
      { "src": "/icons/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any" },
      { "src": "/icons/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any" },
      { "src": "/icons/icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable" } ] }
  ```

  It has no `orientation`.
- `scripts/make-icons.mjs`:
  - `export function iconPng(size: number, maskable: boolean): Buffer`;
  - `main()` writes the three files into `web/icons/`.
  - PNG: RGBA 8-bit, one IDAT from `zlib.deflateSync(raw, { level: 9 })`, CRCs from `zlib.crc32`, with no time or text chunks. Each pixel is the mean of a 4×4 supersample grid, so the output is deterministic.
  - Drawing in unit coordinates (S = size). The spec leaves the artwork to the builder, and this is the original design:
    - background: maskable fills the square with `#121417`; "any" draws a `#121417` rounded square with corner radius 0.18 S on transparency;
    - a rounded rectangle from (0.22, 0.24) to (0.78, 0.70), radius 0.08, fill `#78a2f5` (dark `--accent`);
    - a tail triangle (0.30, 0.70), (0.42, 0.70), (0.30, 0.80) in the same fill;
    - a keyhole cut out in `#121417`: a circle at (0.50, 0.43) with r 0.06, plus a rectangle x 0.475-0.525, y 0.43-0.58.

    All of it lies within 0.40 S of the centre, the maskable safe zone.
- `index.html` and `INDEX_APP` head gain `<link rel="manifest" href="/manifest.webmanifest">` and `<meta name="theme-color" content="#121417">`. The title stays `signal-web`.
- `buildHeaders`: `"manifest-src 'self'"` right after `"img-src 'self' blob:"`. Nothing else changes.
- `CONTENT_TYPES.webmanifest = "application/manifest+json"` (png is already there). Relay: `Some("webmanifest") => "application/manifest+json"`.
- `bundle.sh`, after the web loop:
  - `cp "$ROOT/web/manifest.webmanifest" "$OUT/"`;
  - `mkdir -p "$OUT/icons"` and copy `web/icons/*.png` (the same "differs from ui/build" guard as vendor/);
  - add `manifest.webmanifest icons/icon-192.png icons/icon-512.png icons/icon-maskable-512.png` to the required-files loop.
- `image-smoke.mjs`: a check `pwa_files_have_their_content_types`, which wants `/manifest.webmanifest` as `application/manifest+json` and the three icons as `image/png`.
- facts §8:
  - 8.1 No notifications while the app is closed or in the background. DIFFERS: Signal Android has FCM, signal-web has no web push. Messages arrive only while the app is open.
  - 8.2 The back chain mirrors Signal Android (spec goal 2), with R4 and R5.
  - 8.3 R6 (no Copy or Info).

- [ ] **Step 1: Write the failing tests**

```js
// icons.test.mjs
test("committed_icons_are_the_generator_output", ...) // iconPng(192,false), (512,false), (512,true) byte-equal web/icons/*
test("icons_have_the_declared_sizes_and_are_rgba_png", ...) // signature, IHDR width/height, colour type 6, bit depth 8
test("maskable_icon_keeps_its_drawing_in_the_safe_zone", ...)
// decode (inflateSync, filter 0 rows): every pixel farther than 0.40·S from the centre equals #121417 opaque
test("manifest_names_the_app_and_its_icons", ...) // exact key set and values above; no "orientation"; every icon src exists in web/
// headers.test.mjs
test("csp_gains_only_manifest_src_self", ...) // directives(csp).get("manifest-src") deepEqual ["'self'"]; directive count = old + 1
// release.test.mjs
test("content_types_cover_the_app_manifest_and_icons", ...) // contentTypeFor("manifest.webmanifest"), ("icons/icon-192.png")
// build.test.mjs
test("index_pages_link_the_manifest_and_theme_colour", ...) // INDEX_APP and web/index.html contain both tags; title "signal-web"
// bundle.test.mjs (BUNDLE_E2E): in bundle_sh_builds_a_signable_dist assert the four PWA files are in dist/ and in manifest.json files
```

```rust
#[test]
fn content_type_covers_the_app_manifest_and_icons() {
    assert_eq!(content_type(Path::new("manifest.webmanifest")), "application/manifest+json");
    assert_eq!(content_type(Path::new("icons/icon-512.png")), "image/png");
}
```

- [ ] **Step 2: Run** `node --test --test-concurrency=1 scripts/test/icons.test.mjs scripts/test/headers.test.mjs web/test/release.test.mjs` and `cargo test -p relay content_type_covers`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. Run `node scripts/make-icons.mjs` once and commit its PNGs.
- [ ] **Step 4: Run** the step 2 commands and the full checks, Rust included. Expected: PASS.
- [ ] **Step 5: Commit** `web: installable app (signed manifest and original icons, manifest-src, content types)`, with the trailers.

---

### Task 6: End-to-end in Chrome: phone, tablet and installability

**Files:**
- Modify: `scripts/test/renderer-layout.test.mjs`, `.github/workflows/ci.yml` (wasm job: `E2E_DIST="$RUNNER_TEMP/dist" BUNDLE_E2E=1 node --test 'scripts/test/*.test.mjs'`)
- Create: `scripts/test/pwa-install.test.mjs`

**Interfaces:**
- Consumes:
  - `ui/build/nav.js` (`PHONE_QUERY`, `TABLET_QUERY`, `COARSE_QUERY`, `layoutOf`), imported in node;
  - Task 1-4 classes: `.chats[data-open]`, `.side`, `.pane`, `.nav-back`, `.overflow`, `.action-sheet`;
  - Task 5's files.
- renderer-layout:
  - The loop gets cases `{ width, height, touch }`: `1600×775`, `800×775` (desktop as today), `380×775` with touch (phone), and `1024×768` with touch (tablet).
  - Touch uses `Emulation.setTouchEmulationEnabled({ enabled: true, maxTouchPoints: 5 })` and `mobile: true` for 380. The test first asserts `matchMedia(COARSE_QUERY).matches` in the top page.
  - The page's layout comes from `layoutOf(q => <evaluated in the top page>)` and is posted as `{ t: "layout", ... }` before `release`, as the shell does.
  - Asserted per case:
    - the existing renderer/shell `scrollHeight === innerHeight`;
    - phone: after the row click, `.pane` covers the window width (`getBoundingClientRect().width === innerWidth`), `.side` has `inert`, and `.nav-back` is visible;
    - tablet: the `.side` width is 360 ± 1 and `.pane` takes the rest;
    - desktop 800: the stacked layout as today, with `.overflow` hidden;
    - phone and tablet: the expected `mode` from `layoutOf`, so `800×775` without touch must give `desktop`.
- pwa-install, skipped unless `BUNDLE_E2E=1` and `E2E_DIST` is set:
  - A node `http` server serves `E2E_DIST` files with the `.headers.json` headers and `contentTypeFor` (web/release.mjs). `/` serves `index.html`. It counts requests per path.
  - Chrome opens `http://127.0.0.1:<port>/`. The test waits up to 120 s for `navigator.serviceWorker.controller` and for `document.querySelector('link[rel=manifest]')` on the app page (`index-app.html` from the SW).
  - `Page.getAppManifest` → `url === origin + "/manifest.webmanifest"`, `errors` is empty, and the parsed `data.name === "Signal Web"`.
  - `Page.getInstallabilityErrors` → none. If headless Chrome reports an error only because of its environment, add its id to an explicit `ENV_ONLY` list with a comment. A `manifest-*`, `*-icon-*` or `start-url-*` error id is never allowed.
  - A page `fetch("/manifest.webmanifest")` returns status 200, `content-type: application/manifest+json`, and a `content-security-policy` equal to `.headers.json`'s. The server's count for that path does not grow during this fetch, so the SW served it from its verified cache.

- [ ] **Step 1: Write the failing tests:** the cases and the `pwa_manifest_is_served_signed_by_the_service_worker_and_installable` test above.
- [ ] **Step 2: Run** `npm run --prefix ui build && BUNDLE_E2E=1 node --test scripts/test/renderer-layout.test.mjs` (Chrome needed). Tasks 1-5 are in, so the new cases should pass once written. A FAIL is a real layout bug: fix it in the owning task's code, not in the test. The install test runs in CI (it needs the signed dist). Locally it is skipped without `E2E_DIST`.
- [ ] **Step 3: Implement** the test changes and the ci.yml env.
- [ ] **Step 4: Run** the step 2 command and the full checks. Expected: PASS. The CI wasm job runs both tests.
- [ ] **Step 5: Commit** `test: phone, tablet and installability e2e in Chrome`, with the trailers.

# Optional notifications Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Optional, content-free notifications for new incoming messages while signal-web is open in a tab. They are off by default, the setting lives in the vault, and the shell owns the Notification API.

**Architecture:**
- **Core:** a vault setting `settings/notify` (V1, a single bool), read and written like the theme.
- **Worker:** reports the setting after unlock and stores changes.
- **Shell:** a small `notifier.ts` module with an injected Notification environment. It asks for permission when the renderer's switch is clicked. It shows one fixed-text notification (title "Signal", body "New message", one tag) for an incoming live message when the tab is hidden or that chat isn't open. A click opens that chat.
- **Renderer:** shows the switch and the "blocked" note.

**Tech Stack:** Rust core (wasm-bindgen), TypeScript (strict, no deps), `node --test` with linkedom.

**Spec:** `docs/superpowers/specs/2026-12-20-notifications-design.md`

## Global Constraints

- **Content-free notifications:** title `"Signal"`, body `"New message"`, tag `"signal-web"`, `silent: false` (OS default sound), no `data`, no icon or image. No name, text, id or count anywhere in the notification.
- **Off by default.** The setting is stored only in the vault (`settings/notify`, record V1, strict decode). There is no browser storage of the setting.
- **When to notify:** only for an incoming (`outgoing: false`), live (`append: true`) message that is not from a history import. Notify only if the tab is hidden (`visibilityState !== "visible"`) or that conversation isn't the open one. Our own sync-transcript messages never notify.
- **Rate:** at most one notification per 5 s. Later messages inside the window replace the shown one at the window's end (same tag), never pile up.
- **Click:** focus the tab (`window.focus()`), close the notification, and open the chat of the latest notified message. That chat id is kept in shell memory only.
- **Lock, unlink, reset, another tab, integrity alert:** close any shown notification, forget the remembered chat, and stop notifying until the next unlock reports the setting.
- **The renderer never calls the Notification API.** The shell owns it, as it owns dialogs.
- **No service worker push subscription.**
- **Permission:** requested in the shell right after the renderer's click message (the click's user activation reaches the parent frame).
  - If the browser rejects for lack of a gesture, or the result is `"default"`, the shell opens its own small dialog, "Allow notifications?", with the buttons "Allow" (asks again) and "Not now".
  - If the result is `"denied"`, the setting stays off and the renderer shows "Notifications are blocked in this browser."
- **Fixed texts (verbatim):**
  - "Notifications are blocked in this browser."
  - "Allow notifications?"
  - "Allow", "Not now"
  - switch labels "Turn on notifications" and "Turn off notifications"
- **Parsers:** every new message gets a strict parser (exactKeys, own data properties, fixed allowlists).
- **Process:** never force-push or amend. Implementers commit only. CI is the wasm32 gate.

## Review Focus

1. **A history import of 5,000 messages, or older-page loads, while notifications are on:** no notification at all.
2. **A burst of 20 incoming messages in 2 s:** exactly one notification shows, then at most one more after 5 s. They never stack.
3. **Lock while a notification is shown:** it closes, and a click on a stale notification after unlock opens nothing.
4. **Permission denied, or a browser that refuses `requestPermission` from the click:** the switch stays off and shows the blocked note, or the shell dialog appears once. No loop of prompts.
5. **The open chat is visible and a message arrives there:** no notification. With the tab hidden: one.

Each line has a test in its owning task, marked "Review Focus N".

---

### Task 1: Core and worker: the stored setting

**Files:**
- Modify: `core/src/client.rs` (`get_notify`/`set_notify` next to the theme), `core/src/model.rs` (`NotifyRecord` V1 plus a codec table row), `core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`, `ui/src/protocol.ts`, `ui/src/worker-logic.ts`
- Test: `core/src/client/tests.rs`, `core/src/model.rs` tests, `ui/test/protocol.test.mjs`, `ui/test/worker.test.mjs`

**Interfaces:**
- **Produces:**
  - Core:
    - `NotifyRecord::V1 { on: bool }` in namespace `settings`, key `notify`. Decode is strict. A missing record means off.
    - `Client::get_notify() -> Result<bool>` and `Client::set_notify(on: bool) -> Result<()>`, which commits through the receiver's commit gate as `set_theme` does.
  - wasm: `getNotify(): Promise<boolean>` and `setNotify(on: boolean): Promise<void>`.
  - ShellCommand: `{ t: "setNotify"; on: boolean }`.
  - WorkerEvent: `{ t: "notifySetting"; on: boolean }`. The worker posts it after unlock, alongside `themeSetting`, and after each successful `setNotify`. A failed `setNotify` posts the stored value again.
  - Generation and stale-read handling follows the theme's pattern in `worker-logic.ts`, including the counter that keeps an older read from overwriting a newer set.

- [ ] **Step 1: Write the failing tests:**
  - `notify_record_roundtrip_and_strict_decode`;
  - `notify_defaults_off_and_persists` (set true, reopen, then get returns true);
  - protocol: parse and refuse `setNotify` and `notifySetting` (a non-bool, an extra key);
  - worker:
    - `notify_setting_posted_after_unlock`;
    - `set_notify_stores_and_reports`;
    - `failed_set_notify_reports_stored_value`;
    - `stale_notify_read_does_not_overwrite_newer_set`.
- [ ] **Step 2: Run** core `cargo test notify`, then ui `npm run build && npm test`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full core suite, clippy with `-D warnings`, fmt, and the ui build and tests. Expected: pass.
- [ ] **Step 5: Commit** `core+worker: stored notifications setting`.

### Task 2: Shell: the notifier

**Files:**
- Create: `ui/src/notifier.ts`, `ui/test/notifier.test.mjs`
- Modify: `ui/src/shell-app.ts` (route `setNotify` from the renderer, handle `notifySetting`, feed `messages` events to the notifier, open the dialog, handle lock/forget/stop), `ui/src/shell.ts` (real Notification env), `ui/src/protocol.ts`
- Test: `ui/test/notifier.test.mjs`, `ui/test/shell.test.mjs`

**Interfaces:**
- **Consumes:** Task 1's `setNotify` command and `notifySetting` event.
- **Produces:**
  - `interface NotifyEnv`:
    - `permission(): "default" | "granted" | "denied" | "unsupported"`
    - `request(): Promise<"default" | "granted" | "denied">`, which rejects if there's no gesture
    - `show(onClick: () => void): { close(): void }`, which creates the fixed notification
    - `hidden(): boolean`
    - `focus(): void`
    - `now(): number`
    - `setTimer(fn, ms): unknown` and `clearTimer(t): void`
  - `class Notifier`, constructed as `new Notifier(env)`:
    - `setEnabled(on: boolean)`: off closes and forgets.
    - `onMessages(convId: string, items: Message[], append: boolean, openConv: string | null, historyActive: boolean)`. It notifies only per the Global Constraints, with the 5 s window and a trailing replace.
    - `clear()`: closes, forgets the chat and cancels the timer.
    - `clickedChat(): string | null` is used through the click callback.
  - **Shell flow:**
    - A renderer `RendererAction { t: "setNotify"; on: boolean }` (strict) arrives on the chats screen.
    - `on: false`: send the command.
    - `on: true`:
      - If permission is `"granted"`, send the command.
      - Otherwise call `env.request()` at once. `"granted"` sends the command; `"denied"` posts the renderer `notifyBlocked`. A rejection or `"default"` opens the "Allow notifications?" dialog once; its "Allow" calls `request()` again and "Not now" changes nothing.
      - `"unsupported"` posts `notifyBlocked`.
  - **ViewUpdate:**
    - `{ t: "notifySetting"; on: boolean }`, forwarded on the chats screen.
    - `{ t: "notifyBlocked" }`, fixed.
    - `{ t: "openChat"; convId: string }`, posted on a notification click, only for a known conversation.
  - **History detection:** `historyActive` is true while `historyPhase` is non-null, or while the screen isn't chats.
  - Lock, `forgetSession`, `stop()` and `retire()` call `notifier.clear()`. `notifySetting` with `on` calls `setEnabled`.

- [ ] **Step 1: Write the failing tests (`notifier.test.mjs`, with a fake env):**
  - `incoming_live_message_with_hidden_tab_notifies` (Review Focus 5);
  - `visible_open_chat_does_not_notify` (Review Focus 5);
  - `other_chat_visible_notifies`;
  - `outgoing_older_page_and_history_never_notify` (Review Focus 1);
  - `burst_shows_one_then_one_after_window` (Review Focus 2);
  - `fixed_content_only` (title, body and tag exact, no data);
  - `click_focuses_and_reports_latest_chat`;
  - `clear_closes_and_forgets` (Review Focus 3);
  - `disabled_never_notifies`.

  Shell:
  - `set_notify_granted_sends_command`;
  - `set_notify_denied_posts_blocked` (Review Focus 4);
  - `request_rejected_opens_dialog_once` (Review Focus 4);
  - `dialog_allow_requests_again`;
  - `click_opens_chat_only_if_known`;
  - `lock_clears_notifier_and_stale_click_opens_nothing` (Review Focus 3);
  - `set_notify_off_chats_screen_dropped`.
- [ ] **Step 2: Run** `npm run build && npm test`. Expected: FAIL.
- [ ] **Step 3: Implement.** `shell.ts`'s real env uses `Notification`, `Notification.requestPermission()`, `document.visibilityState`, `window.focus()` and `setTimeout`.
- [ ] **Step 4: Run** `npm run build && npm test`. Expected: pass.
- [ ] **Step 5: Commit** `shell: content-free notifications with permission flow`.

### Task 3: Renderer: the switch; docs

**Files:**
- Modify: `ui/src/renderer/main.ts` (header switch, `notifySetting`/`notifyBlocked`/`openChat` handling), `ui/src/renderer/render.ts` (a bell icon like `themeIcon`), `ui/src/renderer/texts.ts`, `ui/src/renderer/renderer.css`, `ui/README.md`, `docs/RELEASE.md`, `ui/test/build.test.mjs` (allow exactly one bell icon SVG, as strict as the theme and attach icons)
- Test: `ui/test/render.test.mjs`, `ui/test/build.test.mjs`

**Interfaces:**
- **Consumes:** Task 2's `notifySetting`, `notifyBlocked` and `openChat` updates and the `setNotify` action.
- **Produces:**
  - **The switch:** an icon button in the chats header, beside the theme button.
    - Off: a bell with a slash, `aria-label="Turn on notifications"`.
    - On: a bell, `aria-label="Turn off notifications"`.
    - `aria-pressed` reflects the state, and a click sends `setNotify` with the opposite value.
    - The button shows the last `notifySetting`. Until one arrives it shows off.
  - **Blocked:** `notifyBlocked` shows "Notifications are blocked in this browser." in a `role="status"` line in the header, and the switch stays off.
  - **openChat:** opens that conversation exactly as a row click does.
  - **Docs:**
    - ui/README.md describes the messages, the fixed content and why.
    - docs/RELEASE.md gets manual checks for Chrome, Firefox and Safari: the permission prompt from the switch, the fallback dialog, one notification for a hidden tab, none for a visible open chat, a click opening the chat, lock closing it, and the OS notification centre showing only "Signal / New message".

- [ ] **Step 1: Write the failing tests:**
  - render:
    - the switch's labels and `aria-pressed` follow `notifySetting`;
    - a click sends `setNotify` with the opposite value;
    - `notifyBlocked` shows the text verbatim;
    - `openChat` opens the chat.
  - build: exactly one bell SVG is allowed; a second one fails.
- [ ] **Step 2: Run** `npm run build && npm test`. Expected: FAIL.
- [ ] **Step 3: Implement and update the docs.**
- [ ] **Step 4: Run** `npm run build && npm test`. Expected: pass.
- [ ] **Step 5: Commit** `renderer: notifications switch; docs`.

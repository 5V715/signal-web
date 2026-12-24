# Phone layout, installable app, Signal-Android navigation (design)

Owner request 2026-12-23: "Please add a mobile phone layout next which is also pwa and navigating
like the mobile client". The owner approved the proposed design ("Go on"), then added "Yeah do tablet and phone Layout".

## Intent
The owner wants to use signal-web on his phone (a Pixel 9a, Chrome on Android) like an app: installed
on the home screen, opening full screen, one screen at a time, with the Android back gesture moving
between screens as Signal Android does. Today there is one desktop layout. Below about 880 px the
chat list stacks above the chat. There is no web app manifest, no history handling, and no touch
gestures.

## Goals
1. **Phone layout**, only when the frame is phone-narrow: width ≤ 600 px (controller call; the
   Chromebook Duet in tablet mode keeps the two-pane layout).
   - **Chat list screen**, full screen:
     - top bar with "Signal" (no Signal logo), search, the notification bell and Lock;
     - the list fills the rest;
     - the CI build banner and the core-failed bar stay at the top, as today.
   - **Conversation screen**, full screen:
     - top bar with ← back, the avatar and the chat name;
     - the timeline;
     - the composer fixed at the bottom. It stays above the on-screen keyboard (the visual
       viewport), and every screen respects the safe areas (notch and gesture bar).
   - Opening a chat slides the conversation in from the right; back slides it out. Reduced motion
     means no slide.
   - The viewer, dialogs, pickers and the emoji picker open full screen or as bottom sheets.
2. **Navigation like Signal Android:**
   - Back, whether the system gesture, the button or the app's ← arrow, steps one level:
     open sheet/menu/picker → viewer → conversation → chat list → leave the app.
   - The browser history is used for this. The shell page owns `history` and `popstate`: the
     renderer is a sandboxed srcdoc frame with no history of its own. The shell tells the renderer
     the current level with fixed messages, and the renderer asks the shell to push or pop with
     fixed messages, as the existing navigation messages already do.
   - No chat id, name or content appears in the URL or in the history state. The state holds only
     the level and an opaque counter.
   - Reload or relaunch opens the chat list. A history entry after a lock never reopens a chat.
3. **Touch interactions like Signal Android**, in the phone and tablet layouts, and only with a
   coarse pointer. A mouse user in a narrow desktop window keeps the "…" menu and gets no swipe.
   - A long press on a message opens the reaction row and the action sheet in place of the "…"
     menu. The actions are the existing ones: reply, copy, edit, delete, download, info if present.
   - Swiping a message to the right starts a reply.
   - Tapping a chat opens it; a long press on a chat does nothing (Signal's selection mode is out
     of scope).
4. **Installable app (PWA):**
   - A web app manifest (`/manifest.webmanifest`) and icons go into the signed bundle, so they are
     covered by the signed manifest and the service worker like every other file.
   - The manifest sets:
     - `name` "Signal Web" and `short_name` "Signal Web";
     - `start_url` "/" and `scope` "/";
     - `display` "standalone", with no `orientation` (portrait would lock tablets);
     - `background_color` and `theme_color` set to the app's dark background;
     - icons at 192 and 512 px, plus a maskable 512 px icon.
   - The icon is an original design, not Signal's logo or a look-alike.
   - `index.html` links the manifest and sets `theme-color` and `viewport-fit=cover`.
   - The CSP gains `manifest-src 'self'`, and the content-type table gains `.webmanifest` and
     `.png`.
   - Install is offered through Chrome's own install menu; the app shows no install prompt of its
     own.
5. **Tablet layout** (owner: "do tablet and phone Layout"), modelled on Signal Android on tablets:
   - It applies to touch-first devices wider than a phone: frame width > 600 px and
     `(pointer: coarse)` and no `(hover: hover)`. Examples: the Chromebook Duet in tablet mode, or
     an Android tablet.
   - Two panes: the chat list on the left (about 360 px, or 40% below 900 px) and the open
     conversation on the right. With no chat open, the right pane shows an empty placeholder.
   - It uses the same top bars as the phone screens, in their own panes, with no ← back in the
     conversation bar.
   - It uses the phone's touch interactions (goal 3), its bottom sheets, and its safe-area and
     keyboard handling.
   - Back steps sheet → viewer → closes the conversation (the right pane returns to the
     placeholder) → leaves the app.
   - A rotation or resize between phone and tablet keeps the open chat and the history level.
6. **Desktop:** devices with a fine pointer or hover keep the desktop layout and behaviour exactly as
   today, at every width, including the stacked layout between 600 and 880 px. The phone layout
   (≤ 600 px) applies to desktops too, when the window is that narrow.

## Non-goals
- Notifications while the app is closed or in the background. Signal has no web push, so messages
  arrive only while the app is open. This limit is stated in the facts doc.
- The tabs of Signal Android (calls, stories), the new-chat button and chat selection mode, unless
  the features behind them already exist in signal-web.
- iOS-specific behaviour.
- Offline use beyond what the service worker already does.

## Anti-goals
- **The renderer gaining reach:** no access to `history`, the URL, `window.top`, or new message
  types carrying ids or content. The renderer stays untrusted.
- **Leaking data:** a chat id, name or message text in the URL, the history state, the manifest, the
  page title or the app switcher.
- **Breaking the signed-bundle model:** the manifest and icons must be signed bundle files, not
  relay-served extras.
- **A worse desktop:** no change to the desktop layout.

## Constraints
- Owner: maximum security; mirror Signal (Android here, Desktop wins elsewhere); no keys in CI;
  persistent data only in the vault.
- CSP otherwise unchanged; Trusted Types stay; the renderer gets textContent only.
- Threat note: Chrome's install service (e.g. WebAPK minting) may fetch the manifest and icons
  straight from the relay, without the service worker, so nothing verifies them there: a
  dishonest relay could swap the home-screen name and icon at install time. It can never swap
  app code, which the SW still verifies; this is the relay's trust-on-first-use, as for
  `index.html`.
- Existing tests stay green, including the renderer-layout e2e. Extend it to the phone layout at
  380 px, with no page taller than the window.

## Approaches
- **A (picked by the owner): a responsive phone mode in the same renderer**, with shell-owned
  history and the PWA manifest in the signed bundle. One code base, and desktop is untouched.
- B: a separate mobile renderer bundle. It doubles the UI code and the review surface.
- C: a native wrapper app (TWA). It is outside signal-web's model and needs a Play signing key.

## Header controls (builder check)
- **Chat list:** the top bar shows "Signal", search, the bell and Lock, plus a ⋮ overflow menu.
  The menu holds the theme toggle, "Load media" (media picker settings) and Reset. It works like
  Signal Android's ⋮ menu and sits at the existing sheet/menu level of the back chain.
- **Notify status and history/media panels:** they stay as they are now, under the top bar, inside
  the list screen.
- **Footer** (build info): it stays at the bottom of the list screen.
- **Conversation:** a ⋮ in its top bar holds "Keep media automatically".
- A separate Settings screen, as on Signal Android, is left for later.

## History in each layout (builder check)
- History entries are used only in the phone and tablet layouts. Desktop keeps today's behaviour:
  no entries, and back leaves the page.
- When the layout changes:
  - from desktop to phone or tablet with a chat open, the shell adds that chat's level;
  - from phone or tablet to desktop, the shell steps back to the base entry and keeps the chat open
    as on desktop.
- Lock collapses the history to the base entry. A notification click adds the conversation level.
  Back on a shell-owned dialog means Cancel.
- Rotating a phone to landscape can switch it to the tablet layout (wider than 600 px, coarse
  pointer). That is a live layout change under goal 5, and it is tested.

## Decided by me, open to the owner's correction
- Layout choice: phone = width ≤ 600 px (any device); tablet = width > 600 px with a coarse
  pointer and no hover; desktop = everything else.
- The app name is "Signal Web" with an original icon.
- Swipe-to-reply and long-press menus are included; chat selection mode is not.
- The header controls, history per layout, orientation and pointer gating, as set out in the two
  sections above.

## Left to the builder
The exact CSS, the animation timing, the icon artwork (simple, original, dark), message names, and
how the keyboard inset is measured (`visualViewport` vs `interactive-widget`).

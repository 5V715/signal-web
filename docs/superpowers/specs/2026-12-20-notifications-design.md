# signal-web: optional notifications

Status: short design, approved in conversation on 2026-12-20 ("Please go on"). Content level
(a), "New message" only, is Claude's call as the default, and the owner can change it.

## Intent

The owner wants optional notifications for new messages. The owner's standing rules: maximum
security, and persisted data only in the encrypted vault.

## Facts that shape it

- **Notifications only work while signal-web is open in a tab,** visible or in the background.
  Signal's servers have no push to a closed browser tab, so there is no Web Push.
- **Notification text is copied into the operating system's notification centre,** and some
  systems keep that history on disk. That is outside the vault. So the content is fixed text.

## Goals

- A switch in the chats header turns notifications on or off. It is off by default. Turning it
  on asks the browser for permission; if permission is denied, the switch stays off and shows
  "Notifications are blocked in this browser."
- **The switch's permission flow (Claude's call):**
  - The renderer's switch sends an action, as the theme toggle does. The shell calls
    `Notification.requestPermission()` while the click's user activation is still valid (it
    reaches the parent frame).
  - If the browser refuses for lack of a gesture, the shell opens its own small dialog, "Allow
    notifications?", with a button that asks again.
- **When one appears:** a notification shows for an incoming message (not our own, not history
  import) only when the tab is hidden, or when that conversation isn't open.
- **Content:** the title is "Signal" and the body is "New message". There is no sender, group or
  text. A single `tag` makes each notification replace the previous one, so they never pile up.
  They are silent unless the OS default plays a sound.
- **Click:** clicking focuses the tab and opens the chat of the latest message. The chat is
  remembered in memory only, never in the notification.
- **Storage:** the setting is stored in the vault, with versioned storage of settings like the
  theme. Locking closes any shown notification and stops notifications until unlock.

## Non-goals

- Showing names or text (options b and c). They can be added later as an explicit opt-in, with a
  warning about the OS history.
- Sounds, badges on the tab icon, per-chat mute.

## Anti-goals

- No content, name or id in the notification: not in the title, body, tag or data.
- No service worker push subscription.
- The renderer never calls the Notification API. The shell owns it, the way it owns dialogs.

## Approaches

- **A: the shell shows notifications from the worker's message events (picked).** The shell
  already sees `messages` events, and it is the only same-origin top page with permission APIs.
- **B: the service worker shows them.** It adds nothing without push, and it would have to touch
  message events. Rejected.

## Left to the builder

Debounce. Proposal: at most one notification per 5 s; later messages replace the shown one. Also
how "incoming and new" is told apart from history and older-page loads (`append` and `outgoing`
on the messages event).

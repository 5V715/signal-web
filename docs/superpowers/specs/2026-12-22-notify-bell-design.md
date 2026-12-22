# Notification bell: one icon button for on/off and content (short design)

Approved by the owner 2026-12-22 ("Go on" on the proposal).

## Intent
Desktop's "Show" dropdown under the bell looks out of place. The owner wants the bell button alone to
carry the state: icon only, and a hover text that says what the mode does and that the OS can see and
store what is shown.

## Design
- **Control:** the dropdown (`.notify-content-row`, its `<select>` and label) goes. The existing bell
  button cycles: Off -> "No name or content" -> "Name only" -> "Name, content, and actions" -> Off.
  Turning on always starts at the most private state.
- **Icons:** currentColor SVG, built with DOM APIs like the existing icon:
  - off: bell with a slash;
  - `count`: plain bell;
  - `name`: bell with a person dot;
  - `message`: bell with text lines.

  The accent colour shows that notifications are on.
- **Hover text:** `title`, with `aria-label` set to the same text:
  - off: "Notifications off"
  - count: "Notifications: no name or content. Your device only learns that a message arrived."
  - name: "Notifications: name only. Your device's system can see and store the sender's name,
    outside the encrypted vault."
  - message: "Notifications: name and content. Your device's system can see and store the sender's
    name and the message text, outside the encrypted vault."
- **After each click:** a short status line (`role="status"`) names the new state for about 2 s,
  because touch devices have no hover.
- **Behaviour:**
  - Unchanged: the permission request on the first step out of Off, the blocked and unsupported
    notes, and the rule that nothing is optimistic (the icon shows only what the shell last reported).
  - A click while an answer is pending is ignored.
  - Off -> on sends `setNotifyContent count` first and then `setNotify on`, and the bell waits
    for both answers. The worker turns notifications on only after that content is stored (and
    not at all if storing it failed), so they are never on with older content. The steps from count to name to
    message send `setNotifyContent`. Message -> off sends `setNotify off`. The stored content stays
    at its last value; turning on again starts at count.
- **Desktop:** facts §6.13 records this as a UI difference (Desktop: dropdown), by owner ruling.

## Approaches
1. A cycling icon button, as above. Picked by the owner.
2. A popover menu of four icons. More clicks, and it is still a menu.
3. Keep the dropdown and restyle it. The owner rejected this.

## Left to the builder
The exact SVG paths, and how the status line fades.

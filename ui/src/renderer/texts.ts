// SPDX-License-Identifier: AGPL-3.0-only
// Fixed user-visible texts shared by the DOM builders (render.ts) and the pure modules
// (compose.ts), so the pure ones need no DOM code. Every text here is static English.

import type { AttachmentSendError, NotKept, SendState } from "../protocol.js";

/** What a group chat shows in place of the composer, per sendState (constraint C3). */
export const SEND_STATE_TEXT: Readonly<Record<Exclude<SendState, "ok">, string>> = Object.freeze({
  loading: "Loading group…",
  unavailable: "Can't load this group",
  "not-member": "You're not a member of this group.",
  "admins-only": "Only admins can send messages.",
  pending: "Accept the invite on your phone to send messages.",
  ended: "This group has ended.",
});

/** Why our own copy of a sent attachment is not kept (constraint C3), as a muted line. */
export const NOT_KEPT_TEXT: Readonly<Record<NotKept, string>> = Object.freeze({
  full: "Not kept on this device (storage full). Available for about 45 days.",
  noCopy: "Not kept on this device. Available for about 45 days.",
});

/** A failed outgoing attachment message whose bytes are gone (constraint C1). */
export const ATTACH_AGAIN_TEXT = "Not sent. Attach the file again to resend.";

/** Fixed text per send error ("" for cancelled: "Not sent" says it all). */
export function sendErrorText(code: AttachmentSendError): string {
  switch (code) {
    case "network": return "No connection. Try again.";
    case "too-large": return "This file is too large to send.";
    case "identity changed": return "Safety number changed. Check it, then try again.";
    case "locked": return "Unlock to send.";
    case "not-member": case "admins-only": case "pending": case "ended": return SEND_STATE_TEXT[code];
    case "cancelled": return "";
    default: return "Couldn't send. Try again.";
  }
}

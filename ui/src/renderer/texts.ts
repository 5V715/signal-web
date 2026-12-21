// SPDX-License-Identifier: AGPL-3.0-only
// Fixed user-visible texts shared by the DOM builders (render.ts) and the pure modules
// (compose.ts), so the pure ones need no DOM code. Every text here is static English.

import { MAX_SEND_ATTACHMENT_BYTES, type AttachmentSendError, type NotKept, type SendState } from "../protocol.js";
import { formatSize } from "../bytes.js";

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

/** Fixed texts of the send queue's waiting files. */
export const QUEUE_TEXT = Object.freeze({
  /** Drops this chat's files waiting to send (the running one keeps its own Cancel). */
  cancelWaiting: "Cancel waiting files",
  /** The line shown while this chat's files wait behind another chat's upload. */
  waitingLine: (n: number): string => `${n} ${n === 1 ? "file" : "files"} waiting to send`,
  /** The sending bubble's count of this chat's files behind it. */
  moreWaiting: (n: number): string => `${n} more waiting`,
});

/** Fixed texts of the draft strip and its refusals (R4, R7, C2, unchanged files). */
export const DRAFT_TEXT = Object.freeze({
  tooMany: "At most 10 files at a time.",
  /** R7: the limit in the app's formatSize ("Files up to 102.2 MB can be sent."). */
  tooLarge: `Files up to ${formatSize(MAX_SEND_ATTACHMENT_BYTES)} can be sent.`,
  empty: "This file is empty.",
  unreadable: "This file can't be read.",
  captionTooLong: "Caption too long.",
  /** The renderer's memory budget for drafts and queued sends is used up. */
  overBudget: "Send or remove some files first.",
  /** Nothing is held, yet the batch does not fit the budget: some of it was added. */
  tooLargeTogether: "These files are too large together. Add fewer at a time.",
  unchanged: "Sent unchanged. Files can contain hidden details, like location.",
  /** C2: a still image the browser cannot decode is blocked, never sent unchanged. */
  blocked: "This photo format can't be cleaned. Save it as JPEG and try again.",
  preparing: "Preparing…",
  /** Send pressed while a draft is still being read or cleaned (the typed text stays). */
  waitReady: "Wait until the files are ready.",
  /** Send pressed when only drafts that can't be sent are left (the typed text stays). */
  removeBlocked: "Remove the files that can't be sent first.",
  photo: "Photo",
  /** A failed message's unnamed image that is not a JPEG (GIF, WebP, PNG; sent unchanged, mostly). */
  image: "Image",
  file: "File",
});

/** The notifications switch: its two labels and the note shown when the browser blocks them. */
export const NOTIFY_TEXT = Object.freeze({
  on: "Turn on notifications",
  off: "Turn off notifications",
  blocked: "Notifications are blocked in this browser.",
  unsupported: "Notifications can't be shown in this browser.",
});

/** The meta-line marker of an edited message. */
export const EDITED_TEXT = "Edited";

/** What a message deleted for everyone shows in place of its content. */
export const DELETED_TEXT = "This message was deleted";

/**
 * Replies, mentions and spoilers: Desktop's English strings (`_locales/en/messages.json`,
 * Desktop 8.42.0-alpha.1; docs/protocol/signal-facts.md 4.9).
 */
export const QUOTE_TEXT = Object.freeze({
  /** icu:originalMessageNotFound: under a quote whose original is not stored or deleted; the jump toast. */
  notFound: "Original message not found",
  /** icu:Quote__original-message-and-group-not-found: a private reply whose group is not stored. */
  groupNotFound: "Original message and group not found",
  /** icu:Quote__unknown-group: after the author of such a private reply. */
  unknownGroup: "Unknown group",
  /** icu:quote--donation: a gift-badge quote. */
  donation: "Donation",
  /** The " · " between the author and the group title (Quote.dom.tsx `&middot;`). */
  separator: " · ",
});

/** Type labels of a quoted attachment without text (Desktop's `getTypeLabel`); "file" shows its name. */
export const QUOTE_ATTACHMENT_TEXT = Object.freeze({
  photo: "Photo", // icu:photo
  video: "Video", // icu:video
  gif: "GIF", // icu:message--getDescription--gif
  audio: "Audio", // icu:audio
  voice: "Voice Message", // icu:voiceMessage
});

/** icu:MessageTextRenderer--spoiler--label: the accessible name of a hidden spoiler. */
export const SPOILER_LABEL = "Spoiler";

/**
 * Reactions: Desktop's English strings (`_locales/en/messages.json`, Desktop 8.42.0-alpha.1;
 * docs/protocol/signal-facts.md 5.12). The "+N" chip and the counts are no strings (a literal
 * "+" and a number, `Message.dom.tsx` L589).
 */
export const REACTION_TEXT = Object.freeze({
  /** icu:Message__reaction-emoji-label--you: a chip we are in. */
  you: (emoji: string): string => `You reacted with ${emoji}`,
  /** icu:Message__reaction-emoji-label--single: a chip of one other person. */
  single: (title: string, emoji: string): string => `${title} reacted with ${emoji}`,
  /** icu:Message__reaction-emoji-label--many: a chip of several (the count is always above 1). */
  many: (count: number, emoji: string): string => `${count} ${count === 1 ? "person" : "people"} reacted with ${emoji}`,
  /** icu:ReactionViewer__Label: the reactor list's accessible name. */
  label: "Reactions",
  /** icu:ReactionsViewer--all, then thin space, middle dot, thin space and the count (ReactionViewer.dom.tsx L229). */
  all: (count: number): string => `All\u2009·\u2009${count}`,
  /**
   * The "+N" chip's accessible name (DIFFERS, facts 5.9): the literal "+N" (no string, as its
   * visible text) and the labels above of the first three groups it stands for, ", "-separated.
   */
  more: (count: number, labels: readonly string[]): string => [`+${count}`, ...labels.slice(0, 3)].join(", "),
  /** icu:close: the reactor list's close button (also the image viewer's). */
  close: "Close",
});

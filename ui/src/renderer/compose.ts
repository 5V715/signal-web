// SPDX-License-Identifier: AGPL-3.0-only
// Composing attachments (pure, no DOM): the send queue. Task 5 adds the drafts.
//
// SendQueue is globally serial: at most one attachment send runs across all
// conversations, the rest wait in one FIFO in enqueue order (the shell refuses a second
// concurrent send, and one upload at a time keeps the memory rule). Before each send it
// keeps a retry copy of up to RETRY_COPY_MAX bytes (R2), then transfers the original.
// Every copy it drops, and every queued buffer on clearAll, is zero-filled.

import {
  isSendBuffer, isSendCaption, isSendDimension, isSendFileName, type AttachmentSendError, type RendererAction,
} from "../protocol.js";
import { SEND_STATE_TEXT } from "./render.js";

/** Largest file whose bytes are copied for Retry (R2): 32 MiB. */
export const RETRY_COPY_MAX = 32 * 1024 * 1024;

/**
 * One file to send. `label` ("Photo" or the file name) and `size` are for the sending
 * bubble only and never leave the renderer.
 */
export interface Outgoing {
  bytes: ArrayBuffer;
  fileName: string | null;
  w: number;
  h: number;
  caption: string | null;
  label: string;
  size: number;
}

/** What the open chat shows for the running send of a conversation. */
export interface RunningView {
  messageId: string | null;
  sent: number;
  total: number;
  label: string;
  size: number;
}

/** What a failed send leaves for the UI: a note to show when no stored message carries it. */
export interface FailedOutcome {
  convId: string;
  /** The stored "Not sent" message, or null (refused before it was stored, or not saved). */
  messageId: string | null;
  /** Fixed text for the open chat when there is no message to show it on; else null. */
  note: string | null;
}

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

const ATTACH_AGAIN = "Not sent. Attach the file again to resend.";

interface Item {
  convId: string;
  out: Outgoing;
  /** A failed message sent again, or null. */
  retryOf: string | null;
  /** Its chat was left while it waited: no retry copy is made for it (R6). */
  noCopy?: boolean;
}

interface Running {
  item: Item;
  /** The retry copy (at most RETRY_COPY_MAX bytes), or null. */
  copy: ArrayBuffer | null;
  messageId: string | null;
  sent: number;
  total: number;
}

interface Kept {
  /** The failed item with `out.bytes` the retry copy. */
  item: Item;
  error: AttachmentSendError;
}

/** Key of a message: ids ("<sender>.<ts>") are unique within a conversation only. */
const key = (convId: string, messageId: string): string => `${convId}\n${messageId}`;

/** Zero-fill `b` (a transferred, detached buffer has no bytes left: nothing to do). */
function wipe(b: ArrayBuffer | null): void {
  if (b === null) return;
  try { new Uint8Array(b).fill(0); } catch { /* detached */ }
}

/** Zero-fill whatever bytes a refused item holds: a buffer, or a typed array's or view's buffer. */
function wipeAny(v: unknown): void {
  try {
    if (v instanceof ArrayBuffer) wipe(v);
    else if (ArrayBuffer.isView(v)) new Uint8Array(v.buffer).fill(0);
  } catch { /* nothing to wipe */ }
}

/** `out` passes the shell's sendAttachment rules (the same predicates as its parser). */
function sendable(out: Outgoing): boolean {
  return isSendBuffer(out.bytes) && isSendDimension(out.w) && isSendDimension(out.h) &&
    isSendFileName(out.fileName) && isSendCaption(out.caption);
}

export class SendQueue {
  private readonly post: (a: RendererAction, transfer: Transferable[]) => void;
  private queue: Item[] = [];
  private run: Running | null = null;
  /**
   * The last send was refused with "upload in progress" (another upload holds the slot):
   * nothing is sent until a later done/failed or enqueue, so a refusal never spins.
   */
  private stalled = false;
  /** Retry copies of failed messages, by key(convId, messageId). */
  private kept = new Map<string, Kept>();

  constructor(send: (a: RendererAction, transfer: Transferable[]) => void) {
    this.post = send;
  }

  /**
   * Queue `items` of `convId` in order; the first goes now if no send runs anywhere. An
   * item the shell would refuse (and so never answer) is not queued but zero-filled.
   * Returns how many were refused (the caller shows "Not sent.").
   */
  enqueue(convId: string, items: Outgoing[]): number {
    let refused = 0;
    for (const out of items) {
      if (!sendable(out)) {
        wipeAny(out.bytes);
        refused++;
        continue;
      }
      this.queue.push({ convId, out, retryOf: null });
    }
    this.stalled = false;
    this.pump();
    return refused;
  }

  /** The running send of `convId` links to its stored message. */
  onStarted(convId: string, messageId: string): void {
    const r = this.run;
    if (r && r.item.convId === convId) r.messageId = messageId;
  }

  onProgress(convId: string, sent: number, total: number): void {
    const r = this.run;
    if (!r || r.item.convId !== convId) return;
    r.sent = sent;
    r.total = total;
  }

  /** The running send of `convId` succeeded: its copy goes, the next item is sent. */
  onDone(convId: string): void {
    const r = this.run;
    if (!r || r.item.convId !== convId) {
      // Not ours: another upload (one that refused ours) ended, so ours may go now.
      this.unstall();
      return;
    }
    wipe(r.copy);
    this.run = null;
    this.pump();
  }

  /**
   * The running send of `convId` failed. "upload in progress": it was refused before it
   * began, so it goes back to the head (its bytes re-made from the copy) and waits.
   * Otherwise its copy stays for Retry (if it has one and a stored message) and the
   * queue continues. Returns what the open chat should show, or null.
   */
  onFailed(convId: string, error: AttachmentSendError, notSaved = false): FailedOutcome | null {
    const r = this.run;
    if (!r || r.item.convId !== convId) {
      this.unstall();
      return null;
    }
    this.run = null;
    if (error === "upload in progress") {
      this.stalled = true;
      if (r.copy === null) {
        // The refused buffer was wiped and nothing was kept: it cannot go again.
        return { convId, messageId: null, note: ATTACH_AGAIN };
      }
      this.queue.unshift({ ...r.item, out: { ...r.item.out, bytes: r.copy } });
      return null;
    }
    const messageId = notSaved ? null : r.messageId;
    if (messageId !== null && r.copy !== null) {
      const k = key(convId, messageId);
      wipe(this.kept.get(k)?.item.out.bytes ?? null);
      this.kept.set(k, { item: { ...r.item, out: { ...r.item.out, bytes: r.copy } }, error });
    } else {
      wipe(r.copy);
    }
    const text = sendErrorText(error);
    const note = messageId !== null ? null : text ? `Not sent: ${text}` : "Not sent.";
    this.pump();
    return { convId, messageId, note };
  }

  /** Send failed message `messageId` of `convId` again from its copy (queued like any send). */
  retry(convId: string, messageId: string): boolean {
    const k = this.kept.get(key(convId, messageId));
    if (!k) return false;
    this.kept.delete(key(convId, messageId));
    this.queue.push({ ...k.item, retryOf: messageId });
    this.stalled = false;
    this.pump();
    return true;
  }

  /** A copy of failed message `messageId` of `convId` is kept (and no retry of it is queued or running). */
  canRetry(convId: string, messageId: string): boolean {
    return this.kept.has(key(convId, messageId));
  }

  /** The error of failed message `messageId` whose copy is kept, or null. */
  failedError(convId: string, messageId: string): AttachmentSendError | null {
    return this.kept.get(key(convId, messageId))?.error ?? null;
  }

  /** A retry of `messageId` of `convId` is queued or running. */
  pending(convId: string, messageId: string): boolean {
    const r = this.run?.item;
    if (r && r.convId === convId && r.retryOf === messageId) return true;
    return this.queue.some((i) => i.convId === convId && i.retryOf === messageId);
  }

  /** The running send, only if it belongs to `convId`. */
  running(convId: string): RunningView | null {
    const r = this.run;
    if (!r || r.item.convId !== convId) return null;
    return { messageId: r.messageId, sent: r.sent, total: r.total, label: r.item.out.label, size: r.item.out.size };
  }

  /** Items of `convId` waiting to be sent (not the running one). */
  waiting(convId: string): number {
    return this.queue.filter((i) => i.convId === convId).length;
  }

  /** Failed message `messageId` was removed: its copy goes. */
  forget(convId: string, messageId: string): void {
    const k = this.kept.get(key(convId, messageId));
    if (!k) return;
    wipe(k.item.out.bytes);
    this.kept.delete(key(convId, messageId));
  }

  /**
   * Chat switch (R6): every retry copy goes; the queue and the running send stay. Items of
   * `left` (the chat that was left) still waiting get no copy when they are sent.
   */
  dropCopies(left: string | null = null): void {
    for (const i of this.queue) if (i.convId === left) i.noCopy = true;
    for (const k of this.kept.values()) wipe(k.item.out.bytes);
    this.kept.clear();
    if (this.run) {
      wipe(this.run.copy);
      this.run.copy = null;
    }
  }

  /** Lock: everything goes, zero-filled. Late events of the dropped send are ignored. */
  clearAll(): void {
    this.dropCopies();
    for (const i of this.queue) wipe(i.out.bytes);
    this.queue = [];
    this.run = null;
    this.stalled = false;
  }

  private unstall(): void {
    if (!this.stalled) return;
    this.stalled = false;
    this.pump();
  }

  /** Send the head item if nothing runs (and no refusal is pending). Never more than one. */
  private pump(): void {
    while (this.run === null && !this.stalled) {
      const item = this.queue.shift();
      if (!item) return;
      const bytes = item.out.bytes;
      const copy = !item.noCopy && bytes.byteLength <= RETRY_COPY_MAX ? bytes.slice(0) : null;
      this.run = { item, copy, messageId: item.retryOf, sent: 0, total: 0 };
      const o = item.out;
      try {
        this.post({
          t: "sendAttachment", convId: item.convId, bytes, fileName: o.fileName, width: o.w, height: o.h,
          caption: o.caption, retryOf: item.retryOf,
        }, [bytes]);
      } catch {
        // Not posted (no answer will come): drop it, zero-filled, and go on.
        wipe(copy);
        wipe(bytes);
        this.run = null;
      }
    }
  }
}

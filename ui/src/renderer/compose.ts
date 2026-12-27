// SPDX-License-Identifier: AGPL-3.0-only
// Composing attachments (pure, no DOM): the drafts and the send queue.
//
// Drafts holds the files picked, pasted or dropped into a chat until Send. Photos are
// cleaned (re-encoded without metadata) as they are added; the original stays in memory
// only so another quality can be chosen. Every buffer it drops is zero-filled and every
// preview URL revoked: on remove, take (URLs only: the bytes are handed over), chat
// switch and lock. Nothing is ever written anywhere but memory.
//
// SendQueue is globally serial: at most one attachment send runs across all
// conversations, the rest wait in one FIFO in enqueue order (the shell refuses a second
// concurrent send, and one upload at a time keeps the memory rule). Before each send it
// keeps a retry copy of up to RETRY_COPY_MAX bytes (R2), then transfers the original.
// Every copy it drops, and every queued buffer on clearAll, is zero-filled.

import {
  LIMITS, MAX_DIMENSION, MAX_FILE_NAME_BYTES, MAX_SEND_ATTACHMENT_BYTES,
  isSendBuffer, isSendCaption, isSendDimension, isSendFileName, STYLE_KINDS, type AttachmentSendError, type EditKeep, type EditRangeView,
  type MemberView, type MentionOut, type RendererAction, type StyleKind, type StyleOut,
} from "../protocol.js";
import { classify, cleanPhoto, type Codec, type Kind, type Quality } from "./clean.js";
import { ATTACH_AGAIN_TEXT, DRAFT_TEXT, sendErrorText } from "./texts.js";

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
  /** A reply: the quoted message of the open chat (never with a retry). */
  replyTo?: string;
  /** Mentions of `caption` (only with one; never with a retry). */
  mentions?: MentionOut[];
  /** Style ranges of `caption` (only with one, non-empty; never with a retry). */
  styles?: StyleOut[];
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
  /** Posts to the shell; false (or a throw) when it was not posted. */
  private readonly post: (a: RendererAction, transfer: Transferable[]) => boolean | void;
  private queue: Item[] = [];
  private run: Running | null = null;
  /**
   * The last send was refused with "upload in progress" (another upload holds the slot):
   * nothing is sent until a later done/failed or enqueue, so a refusal never spins.
   */
  private stalled = false;
  /** Retry copies of failed messages, by key(convId, messageId). */
  private kept = new Map<string, Kept>();

  constructor(send: (a: RendererAction, transfer: Transferable[]) => boolean | void) {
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
        return { convId, messageId: null, note: ATTACH_AGAIN_TEXT };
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
    const { replyTo: _r, mentions: _m, styles: _s, ...out } = k.item.out;
    this.queue.push({ ...k.item, out, retryOf: messageId });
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

  /** Bytes the queue holds in this renderer: unposted items, the running send's copy and kept retry copies. */
  heldBytes(): number {
    let n = held(this.run?.copy ?? null);
    for (const i of this.queue) n += held(i.out.bytes);
    for (const k of this.kept.values()) n += held(k.item.out.bytes);
    return n;
  }

  /** Items of `convId` waiting to be sent (not the running one). */
  waiting(convId: string): number {
    return this.queue.filter((i) => i.convId === convId).length;
  }

  /** Items of `convId` waiting that are new messages (not an old one being sent again). */
  waitingNew(convId: string): number {
    return this.queue.filter((i) => i.convId === convId && i.retryOf === null).length;
  }

  /**
   * "Cancel waiting files": the items of `convId` waiting to be sent (not the running one,
   * which has its own Cancel) are dropped, zero-filled. A waiting retry goes too (its message
   * then offers "Attach the file again"). Returns how many were dropped.
   */
  dropWaiting(convId: string): number {
    const gone = this.queue.filter((i) => i.convId === convId);
    this.queue = this.queue.filter((i) => i.convId !== convId);
    for (const i of gone) wipe(i.out.bytes);
    return gone.length;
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

  /**
   * `convId` was opened again: its items still waiting get their retry copy after all (a
   * copy is only skipped for a chat that is not open when its item is sent).
   */
  reopened(convId: string): void {
    for (const i of this.queue) if (i.convId === convId) delete i.noCopy;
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
      let posted: boolean | void;
      try {
        posted = this.post({
          t: "sendAttachment", convId: item.convId, bytes, fileName: o.fileName, width: o.w, height: o.h,
          caption: o.caption, retryOf: item.retryOf,
          // A retry resends the stored quote, mentions and styles: none go with it.
          ...(item.retryOf === null && o.replyTo !== undefined ? { replyTo: o.replyTo } : {}),
          ...(item.retryOf === null && o.mentions !== undefined && o.caption !== null ? { mentions: o.mentions } : {}),
          ...(item.retryOf === null && o.styles !== undefined && o.styles.length > 0 && o.caption !== null ? { styles: o.styles } : {}),
        }, [bytes]);
      } catch {
        posted = false;
      }
      if (posted === false) {
        // Not posted (no answer will come): drop it, zero-filled, and go on.
        wipe(copy);
        wipe(bytes);
        this.run = null;
      }
    }
  }
}

// ---- drafts --------------------------------------------------------------------------

/** At most this many drafts at a time (R4). */
export const MAX_DRAFTS = 10;

/**
 * Most bytes the renderer holds for sending, across all conversations: draft bytes, photo
 * originals, preview blobs, files not yet read (their declared size) and the send queue's
 * unposted items and retry copies. A batch that would pass it is refused.
 */
export const DRAFT_BUDGET_BYTES = 2 * MAX_SEND_ATTACHMENT_BYTES;

/** Unchanged images up to this size get a preview (a second copy, as a Blob); larger ones show name and size. */
export const PREVIEW_MAX_BYTES = 16 * 1024 * 1024;

/** The byte length of `b` (0 for null or a detached buffer). */
function held(b: ArrayBuffer | null): number {
  try { return b === null ? 0 : b.byteLength; } catch { return 0; }
}

/** A file to add: its name and size (as the browser reports them) and its bytes on demand. */
export interface DraftFile {
  name: string;
  size: number;
  read(): Promise<ArrayBuffer>;
}

/** Object URLs for previews (URL.createObjectURL/revokeObjectURL in the renderer; fakes in tests). */
export interface DraftUrls {
  create(b: Blob): string;
  revoke(u: string): void;
}

export interface Draft {
  id: number;
  /** The file's name as given (untrusted; shown as text only). */
  name: string;
  size: number;
  kind: Kind;
  quality: Quality;
  /** The cleaned output for photos, the original for others; null while cleaning or blocked. */
  bytes: ArrayBuffer | null;
  /** Preview URL: photos, and unchanged images that decoded. */
  url: string | null;
  w: number;
  h: number;
  state: "cleaning" | "ready" | "blocked";
}

interface DraftEntry {
  convId: string;
  draft: Draft;
  /** A photo's original, kept for setQuality (null for others and once blocked). */
  original: ArrayBuffer | null;
  /** Bumped by setQuality: a cleaning run whose generation is stale throws its result away. */
  gen: number;
  /**
   * Counted toward the budget on top of the held buffers: the declared size while the file
   * is not read yet, twice the original while a photo is cleaned, else 0.
   */
  reserved: number;
  /** Size of the preview Blob behind `draft.url` (0 when none). */
  previewBytes: number;
}

/** The image type of an unchanged image's preview blob, from its magic bytes. */
function unchangedType(b: Uint8Array): string {
  if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) return "image/gif";
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return "image/png";
  if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46) return "image/webp";
  return "";
}

/** A decoded size as the send rules allow: an integer clamped to 0..MAX_DIMENSION (0 when not a number). */
function dimension(n: number): number {
  return Number.isFinite(n) && n > 0 ? Math.min(MAX_DIMENSION, Math.floor(n)) : 0;
}

/** `name` cut to at most MAX_FILE_NAME_BYTES UTF-8 bytes on a code point; null when empty. */
export function sendFileName(name: string): string | null {
  let bytes = 0;
  let out = "";
  for (const ch of name) {
    const cp = ch.codePointAt(0)!;
    // A lone surrogate encodes as U+FFFD (3 bytes), as TextEncoder and the core count it.
    const n = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    if (bytes + n > MAX_FILE_NAME_BYTES) break;
    bytes += n;
    out += ch;
  }
  return out.length > 0 && isSendFileName(out) ? out : null;
}

export class Drafts {
  private readonly codec: Codec;
  private readonly urls: DraftUrls;
  private readonly onChange: (convId: string) => void;
  private readonly queued: () => number;
  private readonly budget: number;
  /** In order of adding, across conversations. */
  private entries: DraftEntry[] = [];
  private nextId = 1;
  /** Files are read and cleaned one at a time (memory), in the order they were added. */
  private work: Promise<void> = Promise.resolve();

  /**
   * `onChange(convId)`: a draft of `convId` changed after an await (cleaned, blocked, dropped).
   * `queued()`: bytes the send queue holds (SendQueue.heldBytes), counted toward the budget.
   * `budget`: DRAFT_BUDGET_BYTES (smaller in tests only).
   */
  constructor(
    codec: Codec, urls: DraftUrls, onChange: (convId: string) => void = () => {}, queued: () => number = () => 0,
    budget: number = DRAFT_BUDGET_BYTES,
  ) {
    this.codec = codec;
    this.urls = urls;
    this.onChange = onChange;
    this.queued = queued;
    this.budget = budget;
  }

  /** Bytes held for sending now: every draft's, plus the queue's (see DRAFT_BUDGET_BYTES). */
  private heldBytes(): number {
    let n = this.queued();
    for (const e of this.entries) n += e.reserved + held(e.draft.bytes) + held(e.original) + e.previewBytes;
    return n;
  }

  /**
   * Add `files` to `convId` as drafts. The whole batch is refused (nothing read) when it
   * would make more than MAX_DRAFTS (R4), when a file is over MAX_SEND_ATTACHMENT_BYTES, or
   * when one is empty (R7), checked in that order. Then as many files as fit in
   * DRAFT_BUDGET_BYTES (declared sizes), in order, are added and the rest refused, unread:
   * "Send or remove some files first." when something was held already, else "These files
   * are too large together." Resolves once every file added is read and cleaned, to the
   * refusal text or null. A file whose bytes turn out empty, too large or unreadable is
   * dropped (zero-filled) and its text returned.
   */
  async add(convId: string, all: DraftFile[]): Promise<string | null> {
    if (this.list(convId).length + all.length > MAX_DRAFTS) return DRAFT_TEXT.tooMany;
    if (all.some((f) => !(f.size <= MAX_SEND_ATTACHMENT_BYTES))) return DRAFT_TEXT.tooLarge;
    if (all.some((f) => !(f.size > 0))) return DRAFT_TEXT.empty;
    if (all.length === 0) return null;
    const held = this.heldBytes();
    let room = this.budget - held;
    let fit = 0;
    while (fit < all.length && all[fit]!.size <= room) room -= all[fit++]!.size;
    const files = all.slice(0, fit);
    const over = fit < all.length ? (held > 0 ? DRAFT_TEXT.overBudget : DRAFT_TEXT.tooLargeTogether) : null;
    if (files.length === 0) return over;
    const batch = files.map((f): [DraftEntry, DraftFile] => [{
      convId, original: null, gen: 0, reserved: f.size, previewBytes: 0,
      draft: {
        id: this.nextId++, name: String(f.name), size: f.size, kind: { kind: "file" }, quality: "standard",
        bytes: null, url: null, w: 0, h: 0, state: "cleaning",
      },
    }, f]);
    for (const [e] of batch) this.entries.push(e);
    let refusal: string | null = over;
    const run = this.work.then(async () => {
      for (const [e, f] of batch) {
        const text = await this.prepare(e, f);
        refusal ??= text;
      }
    });
    this.work = run.catch(() => {});
    await run;
    return refusal;
  }

  /** Remove draft `id`: its URL is revoked, its bytes and original zero-filled. */
  remove(id: number): void {
    const e = this.entries.find((x) => x.draft.id === id);
    if (!e) return;
    this.entries = this.entries.filter((x) => x !== e);
    this.drop(e);
  }

  /** Choose photo draft `id`'s quality: it is cleaned again from the original. */
  async setQuality(id: number, q: Quality): Promise<void> {
    const e = this.entries.find((x) => x.draft.id === id);
    if (!e || e.original === null || e.draft.quality === q) return;
    const d = e.draft;
    const k = d.kind;
    if (k.kind !== "photo") return;
    const alpha = k.alpha;
    d.quality = q;
    d.state = "cleaning";
    this.dropPreview(e);
    const gen = ++e.gen;
    const run = this.work.then(() => this.clean(e, gen, alpha));
    this.work = run.catch(() => {});
    await run;
  }

  /** The drafts of `convId`, in order (copies; `bytes` is the live buffer). */
  list(convId: string): Draft[] {
    return this.entries.filter((e) => e.convId === convId).map((e) => ({ ...e.draft }));
  }

  /** Drop every draft of `convId` (chat switch). */
  clear(convId: string): void {
    const gone = this.entries.filter((e) => e.convId === convId);
    this.entries = this.entries.filter((e) => e.convId !== convId);
    for (const e of gone) this.drop(e);
  }

  /** Drop every draft (lock, pair screen). */
  clearAll(): void {
    const gone = this.entries;
    this.entries = [];
    for (const e of gone) this.drop(e);
  }

  /**
   * Hand the ready drafts of `convId` over, in order, the caption on the last (R3). Their
   * URLs are revoked and they leave the list; the bytes go to the caller unwiped. Nothing
   * is taken while a draft is still cleaning, or when `caption` is too long. Blocked
   * drafts are never taken: they stay until removed. A blank caption is none.
   */
  take(convId: string, caption: string | null): Outgoing[] {
    const mine = this.entries.filter((e) => e.convId === convId);
    if (mine.some((e) => e.draft.state === "cleaning")) return [];
    const cap = caption === null || caption.trim() === "" ? null : caption;
    if (!isSendCaption(cap)) return [];
    const ready = mine.filter((e) => e.draft.state === "ready" && e.draft.bytes !== null);
    if (ready.length === 0) return [];
    this.entries = this.entries.filter((e) => !ready.includes(e));
    return ready.map((e, i): Outgoing => {
      const d = e.draft;
      const bytes = d.bytes!;
      d.bytes = null;
      this.dropPreview(e);
      wipe(e.original);
      e.original = null;
      const image = d.kind.kind !== "file";
      return {
        bytes,
        fileName: image ? null : sendFileName(d.name),
        w: d.w, h: d.h,
        caption: i === ready.length - 1 ? cap : null,
        label: d.kind.kind === "photo" ? DRAFT_TEXT.photo : d.name || DRAFT_TEXT.file,
        size: bytes.byteLength,
      };
    });
  }

  private live(e: DraftEntry): boolean {
    return this.entries.includes(e);
  }

  /** Read and prepare one draft. Returns a refusal text, or null. */
  private async prepare(e: DraftEntry, f: DraftFile): Promise<string | null> {
    if (!this.live(e)) return null;
    let bytes: ArrayBuffer;
    try {
      bytes = await f.read();
    } catch {
      return this.refuse(e, null, DRAFT_TEXT.unreadable);
    } finally {
      e.reserved = 0;
    }
    if (!(bytes instanceof ArrayBuffer)) return this.refuse(e, null, DRAFT_TEXT.unreadable);
    if (bytes.byteLength === 0) return this.refuse(e, bytes, DRAFT_TEXT.empty);
    if (bytes.byteLength > MAX_SEND_ATTACHMENT_BYTES) return this.refuse(e, bytes, DRAFT_TEXT.tooLarge);
    if (!isSendBuffer(bytes)) return this.refuse(e, bytes, DRAFT_TEXT.unreadable);
    // Again with the real length (the declared size may differ).
    if (this.heldBytes() + bytes.byteLength > this.budget) return this.refuse(e, bytes, DRAFT_TEXT.overBudget);
    if (!this.live(e)) {
      wipe(bytes);
      return null;
    }
    const d = e.draft;
    d.size = bytes.byteLength;
    const kind = classify(new Uint8Array(bytes, 0, Math.min(bytes.byteLength, 65536)));
    d.kind = kind;
    if (kind.kind === "photo") {
      e.original = bytes;
      await this.clean(e, e.gen, kind.alpha);
      return null;
    }
    d.bytes = bytes;
    if (kind.kind === "unchanged" && kind.image && bytes.byteLength <= PREVIEW_MAX_BYTES) await this.preview(e, bytes);
    if (this.live(e)) {
      d.state = "ready";
      this.onChange(e.convId);
    }
    return null;
  }

  /** Drop draft `e` for `text`, its bytes zero-filled. A draft already dropped reports nothing (null). */
  private refuse(e: DraftEntry, bytes: ArrayBuffer | null, text: string): string | null {
    wipe(bytes);
    if (!this.live(e)) return null;
    this.entries = this.entries.filter((x) => x !== e);
    this.onChange(e.convId);
    return text;
  }

  /**
   * Clean photo draft `e` from a copy of its original (cleanPhoto wipes its input). While it
   * runs, twice the original counts toward the budget (the copy, and the codec's Blob of it).
   */
  private async clean(e: DraftEntry, gen: number, alpha: boolean): Promise<void> {
    if (!this.live(e) || e.gen !== gen || e.original === null) return;
    e.reserved = 2 * e.original.byteLength;
    let r: Awaited<ReturnType<typeof cleanPhoto>>;
    try {
      r = await cleanPhoto(e.original.slice(0), alpha, e.draft.quality, this.codec);
    } finally {
      e.reserved = 0;
    }
    if (!this.live(e) || e.gen !== gen) {
      // Removed, cleared or re-cleaned meanwhile: this result is nobody's.
      if (r.ok) wipe(r.bytes);
      return;
    }
    const d = e.draft;
    if (!r.ok) {
      // C2: blocked, never sent unchanged. No other quality can help: the original goes.
      wipe(e.original);
      e.original = null;
      d.state = "blocked";
    } else {
      d.bytes = r.bytes;
      d.w = dimension(r.w);
      d.h = dimension(r.h);
      d.url = this.urls.create(new Blob([r.bytes], { type: alpha ? "image/png" : "image/jpeg" }));
      e.previewBytes = r.bytes.byteLength;
      d.state = "ready";
    }
    this.onChange(e.convId);
  }

  /**
   * Size and preview of an unchanged image, from a copy (zero-filled after). An image that
   * does not decode is still sent, with size 0x0 and no preview.
   */
  private async preview(e: DraftEntry, bytes: ArrayBuffer): Promise<void> {
    const copy = bytes.slice(0);
    let img: Awaited<ReturnType<Codec["decode"]>> = null;
    try {
      img = await this.codec.decode(copy);
    } catch {
      img = null;
    } finally {
      wipe(copy);
    }
    if (img === null) return;
    try {
      if (!this.live(e)) return;
      const d = e.draft;
      d.w = dimension(img.w);
      d.h = dimension(img.h);
      d.url = this.urls.create(new Blob([bytes], { type: unchangedType(new Uint8Array(bytes, 0, Math.min(4, bytes.byteLength))) }));
      e.previewBytes = bytes.byteLength;
    } finally {
      try { img.close(); } catch { /* best effort */ }
    }
  }

  private dropPreview(e: DraftEntry): void {
    const d = e.draft;
    if (d.url !== null) this.urls.revoke(d.url);
    d.url = null;
    e.previewBytes = 0;
    if (d.kind.kind === "photo") {
      // A photo's output is re-made from the original; others' bytes are the original.
      wipe(d.bytes);
      d.bytes = null;
    }
  }

  private drop(e: DraftEntry): void {
    const d = e.draft;
    if (d.url !== null) this.urls.revoke(d.url);
    d.url = null;
    e.previewBytes = 0;
    wipe(d.bytes);
    d.bytes = null;
    wipe(e.original);
    e.original = null;
  }
}

// ---- styles in the composer (text styles plan R2-R4, R6, R7) -----------------------------

/** A style run of the composer: [start, end) of the textarea's value (UTF-16 code units). */
export interface DraftSpan { start: number; end: number; style: StyleKind }

/** [start, end) of a text. */
interface Span { start: number; end: number }

const isHigh = (c: number): boolean => c >= 0xd800 && c <= 0xdbff;
const isLow = (c: number): boolean => c >= 0xdc00 && c <= 0xdfff;

/** `xs` as a sorted union: overlapping or touching spans merged, empty ones dropped (fresh objects). */
function union(xs: readonly Span[]): Span[] {
  const sorted = xs.filter((x) => x.start < x.end).map((x) => ({ start: x.start, end: x.end })).sort((a, b) => a.start - b.start);
  const out: Span[] = [];
  for (const x of sorted) {
    const last = out[out.length - 1];
    if (last && x.start <= last.end) last.end = Math.max(last.end, x.end);
    else out.push(x);
  }
  return out;
}

/** `xs` without [a, b). */
function cut(xs: readonly Span[], a: number, b: number): Span[] {
  return xs.flatMap((x) => {
    if (x.end <= a || x.start >= b) return [x];
    const parts: Span[] = [];
    if (x.start < a) parts.push({ start: x.start, end: a });
    if (x.end > b) parts.push({ start: b, end: x.end });
    return parts;
  });
}

/**
 * Span `x` after the text's [p, oldEnd) was replaced by `n` characters: it loses the deleted
 * part (null when nothing is left), then the insertion joins it only strictly inside it (R3).
 */
function moved(x: Span, p: number, oldEnd: number, n: number): Span | null {
  const at = (i: number): number => (i <= p ? i : i >= oldEnd ? i - (oldEnd - p) : p);
  let start = at(x.start);
  let end = at(x.end);
  if (start >= end) return null;
  if (start < p && p < end) end += n;
  else if (start >= p) { start += n; end += n; }
  return { start, end };
}

/**
 * A place where an insertion is hidden (see StyleSpans): `left` by a deletion of spoiler text,
 * with `inner` the deletion gaps that deletion swallowed, each at offset `o` of the deleted text
 * and with its own swallowed gaps (a tree). A UX aid only: the diff check in `build` is the guard.
 */
interface Gap { at: number; left: boolean; inner: Inner[] }
interface Inner { o: number; inner: Inner[] }

/** Styles of a cut, copied or dragged selection, relative to its start (renderer memory only). */
export interface StyleClip { spans: DraftSpan[]; freed: Span[] }

/** A style's index in the core's order (the sort key after the start, R2). */
const styleOrder = (k: StyleKind): number => STYLE_KINDS.indexOf(k);

/**
 * The style ranges of a text of `cover`'s per-style marks: one per maximal run of each style
 * (Desktop's `getTextAndRangesFromOps`), a run that covers either half of a surrogate pair
 * covering both, sorted by start, then the core's style order (R2).
 */
function coverRanges(text: string, cover: ReadonlyMap<StyleKind, Uint8Array>): StyleOut[] {
  const out: StyleOut[] = [];
  for (const [style, c] of cover) {
    for (let i = 0; i + 1 < text.length; i++) {
      if (isHigh(text.charCodeAt(i)) && isLow(text.charCodeAt(i + 1)) && (c[i] === 1 || c[i + 1] === 1)) c[i] = c[i + 1] = 1;
    }
    let i = 0;
    while (i < text.length) {
      if (c[i] !== 1) { i++; continue; }
      const start = i;
      while (i < text.length && c[i] === 1) i++;
      out.push({ start, length: i - start, style });
    }
  }
  return out.sort((a, b) => a.start - b.start || styleOrder(a.style) - styleOrder(b.style));
}

/** Marks for `text` of `spans` (each at `out(i)` of its characters; -1: none). */
function coverOf(text: string, spans: readonly DraftSpan[], out: (i: number) => number): Map<StyleKind, Uint8Array> {
  const cover = new Map<StyleKind, Uint8Array>();
  for (const r of spans) {
    let c = cover.get(r.style);
    if (!c) { c = new Uint8Array(text.length); cover.set(r.style, c); }
    for (let i = r.start; i < r.end; i++) {
      const j = out(i);
      if (j >= 0 && j < text.length) c[j] = 1;
    }
  }
  return cover;
}

/**
 * Whether the whole text of one of `body`'s spoiler runs (`ranges`, merged) occurs in `text`
 * anywhere not wholly under its spoiler `styles` or text the user toggled out of a spoiler
 * (`freed`, marks per character of `text`). The content check behind the shadow (fix round 1
 * ruling), e.g. for hidden text moved elsewhere.
 */
function spoilerTextShown(body: string, ranges: readonly EditRangeView[], text: string, styles: readonly StyleOut[],
  freed: Uint8Array | undefined): boolean {
  const hidden = union(ranges.filter((r) => r.kind === "spoiler").map((r) => ({ start: r.start, end: Math.min(r.start + r.length, body.length) })));
  if (hidden.length === 0) return false;
  // covered[i] = characters of text before i that are hidden or freed.
  const covered = new Uint32Array(text.length + 1);
  const on = new Uint8Array(text.length);
  if (freed) on.set(freed.subarray(0, text.length));
  for (const r of styles) if (r.style === "spoiler") on.fill(1, r.start, r.start + r.length);
  for (let i = 0; i < text.length; i++) covered[i + 1] = (covered[i] ?? 0) + (on[i] ?? 0);
  for (const h of hidden) {
    const secret = body.slice(h.start, h.end);
    for (let i = text.indexOf(secret); i >= 0; i = text.indexOf(secret, i + 1)) {
      if ((covered[i + secret.length] ?? 0) - (covered[i] ?? 0) !== secret.length) return true;
    }
  }
  return false;
}

/** The largest edit distance the diff check aligns (beyond it an edit over hidden text is refused). */
const MAX_DIFF = 2000;

/** `s` as code points and the UTF-16 index of each. */
function codePoints(s: string): { cp: Int32Array; at: Int32Array } {
  const cp = new Int32Array(s.length);
  const at = new Int32Array(s.length);
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.codePointAt(i) ?? 0;
    cp[n] = c;
    at[n++] = i;
    if (c > 0xffff) i++;
  }
  return { cp: cp.subarray(0, n), at: at.subarray(0, n) };
}

/**
 * The pairs (i of `a`, j of `b`, UTF-16 indexes) a shortest edit script keeps unchanged: Myers'
 * O((N+M)D) greedy diff over code points (so no halves of different surrogate pairs match),
 * after the common prefix and suffix. `visit` is called for each code unit of each kept code
 * point. The middle is aligned only when `middle(from, to)` (its UTF-16 range in `a`) says it
 * matters. False when that needs more than `maxD` edits (the middle is not visited then).
 */
function alignedPairs(a: string, b: string, maxD: number, visit: (i: number, j: number) => void,
  middle: (from: number, to: number) => boolean): boolean {
  const A = codePoints(a);
  const B = codePoints(b);
  const keep = (x: number, y: number): void => {
    const i = A.at[x] ?? 0;
    const j = B.at[y] ?? 0;
    visit(i, j);
    if ((A.cp[x] ?? 0) > 0xffff) visit(i + 1, j + 1);
  };
  const na = A.cp.length;
  const nb = B.cp.length;
  let s = 0;
  while (s < na && s < nb && A.cp[s] === B.cp[s]) s++;
  let e = 0;
  while (e < na - s && e < nb - s && A.cp[na - 1 - e] === B.cp[nb - 1 - e]) e++;
  for (let x = 0; x < s; x++) keep(x, x);
  for (let x = 0; x < e; x++) keep(na - 1 - x, nb - 1 - x);
  const n = na - s - e;
  const m = nb - s - e;
  if (n === 0 || m === 0) return true;
  if (!middle(A.at[s] ?? 0, s + n < na ? A.at[s + n] ?? a.length : a.length)) return true;
  const max = Math.min(n + m, maxD);
  const off = max + 1;
  const v = new Int32Array(2 * max + 3);
  // trace[d]: v for k in [-d-1, d+1] before step d.
  const trace: Int32Array[] = [];
  let found = -1;
  for (let d = 0; d <= max && found < 0; d++) {
    trace.push(v.slice(off - d - 1, off + d + 2));
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && (v[off + k - 1] ?? 0) < (v[off + k + 1] ?? 0)) ? v[off + k + 1] ?? 0 : (v[off + k - 1] ?? 0) + 1;
      let y = x - k;
      while (x < n && y < m && A.cp[s + x] === B.cp[s + y]) { x++; y++; }
      v[off + k] = x;
      if (x >= n && y >= m) { found = d; break; }
    }
  }
  if (found < 0) return false;
  let x = n;
  let y = m;
  for (let d = found; d >= 0; d--) {
    const t = trace[d] as Int32Array;
    const at = (k: number): number => t[k + d + 1] ?? 0;
    const k = x - y;
    const prevK = d === 0 ? 0 : k === -d || (k !== d && at(k - 1) < at(k + 1)) ? k + 1 : k - 1;
    const prevX = d === 0 ? 0 : at(prevK);
    const prevY = prevX - prevK;
    while (x > prevX && y > prevY) { x--; y--; keep(s + x, s + y); }
    x = prevX;
    y = prevY;
  }
  return true;
}

/**
 * The diff check (fix round 3 ruling, history-free): whether a character of one of `body`'s
 * spoilers that an alignment of `body` and `text` keeps unchanged would go out neither under a
 * spoiler of `styles` nor in text the user toggled out of a spoiler (`freed`). With `bounded`
 * (original hidden text may still be in the text: round 4) it is also true, fail-closed, when
 * hidden text lies where the texts are too far apart to align (more than MAX_DIFF edits).
 */
function keptSpoilerShown(body: string, ranges: readonly EditRangeView[], text: string, styles: readonly StyleOut[],
  freed: Uint8Array | undefined, bounded: boolean): boolean {
  const hidden = new Uint8Array(body.length);
  let any = false;
  for (const r of ranges) {
    if (r.kind !== "spoiler") continue;
    hidden.fill(1, r.start, Math.min(r.start + r.length, body.length));
    any = any || r.length > 0;
  }
  if (!any) return false;
  const ok = new Uint8Array(text.length);
  if (freed) ok.set(freed.subarray(0, text.length));
  for (const r of styles) if (r.style === "spoiler") ok.fill(1, r.start, r.start + r.length);
  let shown = false;
  const aligned = alignedPairs(body, text, MAX_DIFF, (i, j) => { if (hidden[i] === 1 && ok[j] !== 1) shown = true; },
    (from, to) => hidden.subarray(from, to).includes(1));
  return shown || (!aligned && bounded);
}

/**
 * The style runs of the composer's text (memory only), one sorted union per style: styles
 * overlap freely, runs of one style never overlap or touch. They follow the text (`shift`): a
 * change loses what it deleted, and an insertion joins a run only strictly inside it (R3).
 *
 * In an edit, a shadow of the edited message's spoilers follows the text the same way (R7,
 * fail-closed; `lostSpoiler` says when a shadow character is not under a spoiler run). Shadow
 * text deleted by anything but a Spoiler toggle-off leaves a gap where it was (fix round 1
 * ruling): a gap follows the text as a zero-width run does, and text inserted at it, in the same
 * change or later, joins the spoiler and the shadow, and a moved gap follows at the end of that
 * text (round 1b), so retyping letter by letter stays hidden; a moved gap ends at the next change
 * anywhere else. A gap left by a deletion is never consumed (round 2: stepwise undo of several
 * deletions there); it ends only on a Spoiler toggle-off at it or with the edit.
 * So retyping, undo, a paste or an IME commit over hidden text keep what comes back hidden. A
 * Spoiler toggle-off is the only way out of the shadow; it also drops the gaps at or inside the
 * selection.
 *
 * At most LIMITS.ranges runs of a style after a toggle-on, LIMITS.ranges + 1 after a toggle-off
 * (one split at the cap stays possible; the send then refuses with tooMany).
 */
export class StyleSpans {
  private runs = new Map<StyleKind, Span[]>();
  private shadow: Span[] = [];
  /**
   * Where an insertion is hidden (sorted, distinct places): `left` where shadow text was deleted
   * (until a toggle-off there), else the end of text inserted at a gap (until a change elsewhere).
   */
  private gaps: Gap[] = [];
  /** Text the user's Spoiler toggle-off uncovered (follows the text, never grows over an insertion; the content check allows it). */
  private freed: Span[] = [];
  /**
   * Sticky (round 5): original hidden text left the shadow other than by the user's toggle-off
   * (a delete, cut or drag, or a toggle-off that dropped a deletion gap), so it may be back.
   */
  private hiddenLeft = false;

  /** Every run, sorted by start, then STYLE_KINDS order. */
  list(): DraftSpan[] {
    const out: DraftSpan[] = [];
    for (const [style, xs] of this.runs) for (const x of xs) out.push({ start: x.start, end: x.end, style });
    return out.sort((a, b) => a.start - b.start || styleOrder(a.style) - styleOrder(b.style));
  }

  /** Every character of [a, b) has `style` (false for an empty selection). */
  isOn(style: StyleKind, a: number, b: number): boolean {
    if (a >= b) return false;
    return (this.runs.get(style) ?? []).some((x) => x.start <= a && b <= x.end);
  }

  /** The styles on for the selection [a, b). */
  active(a: number, b: number): Set<StyleKind> {
    return new Set(STYLE_KINDS.filter((k) => this.isOn(k, a, b)));
  }

  /**
   * Toggle `style` on `value`'s [a, b), snapped outward to code points (Desktop's
   * `toggleForStyle`): removed when the whole selection has it, else set on all of it. False,
   * and nothing changes, for an empty or newline-only selection (R4) or a change that adds a run
   * past the cap (LIMITS.ranges after a toggle-on, LIMITS.ranges + 1 after a toggle-off).
   */
  toggle(style: StyleKind, a: number, b: number, value: string): boolean {
    const clamp = (i: number): number => Math.max(0, Math.min(Number.isFinite(i) ? Math.trunc(i) : 0, value.length));
    let lo = Math.min(clamp(a), clamp(b));
    let hi = Math.max(clamp(a), clamp(b));
    if (lo > 0 && lo < value.length && isLow(value.charCodeAt(lo)) && isHigh(value.charCodeAt(lo - 1))) lo--;
    if (hi > 0 && hi < value.length && isLow(value.charCodeAt(hi)) && isHigh(value.charCodeAt(hi - 1))) hi++;
    if (lo === hi || /^[\r\n]+$/.test(value.slice(lo, hi))) return false;
    const cur = this.runs.get(style) ?? [];
    const off = this.isOn(style, lo, hi);
    const next = off ? cut(cur, lo, hi) : union([...cur, { start: lo, end: hi }]);
    if (next.length > cur.length && next.length > LIMITS.ranges + (off ? 1 : 0)) return false;
    this.put(style, next);
    // Only the user's toggle-off uncovers spoiler text: it leaves the shadow, gaps there go (R7).
    if (off && style === "spoiler") {
      this.shadow = cut(this.shadow, lo, hi);
      if (this.gaps.some((g) => g.left && g.at >= lo && g.at <= hi)) this.hiddenLeft = true;
      this.gaps = this.gaps.filter((g) => g.at < lo || g.at > hi);
      this.freed = union([...this.freed, { start: lo, end: hi }]);
    }
    return true;
  }

  /**
   * The text's [p, oldEnd) was replaced by `inserted` characters: each run, the shadow and the
   * gaps follow (R3). Deleted shadow text leaves a gap at `p`; an insertion at a gap is hidden.
   */
  shift(p: number, oldEnd: number, inserted: number): void {
    const follow = (xs: readonly Span[]): Span[] =>
      union(xs.map((x) => moved(x, p, oldEnd, inserted)).filter((x): x is Span => x !== null));
    const lostShadow = oldEnd > p && this.shadow.some((x) => x.start < oldEnd && p < x.end);
    if (lostShadow) this.hiddenLeft = true;
    const at = (i: number): number => (i <= p ? i : i >= oldEnd ? i - (oldEnd - p) : p);
    // Deletion gaps the deletion swallows are kept inside the gap at `p`, by their offset in the
    // deleted text, so an undo that puts that text back puts them back too (fix round 2).
    const places: Gap[] = [];
    const inner: Inner[] = [];
    for (const g of this.gaps) {
      if (g.at > p && g.at <= oldEnd) {
        if (g.left) inner.push({ o: g.at - p, inner: g.inner });
        continue; // a moved gap there ends (a change not at it)
      }
      places.push({ at: at(g.at), left: g.left, inner: g.inner });
    }
    if (lostShadow || inner.length > 0) places.push({ at: p, left: true, inner });
    const fill = inserted > 0 && places.some((g) => g.at === p);
    for (const [style, xs] of [...this.runs]) this.put(style, follow(xs));
    this.shadow = follow(this.shadow);
    // Freed text never grows over an insertion (final re-review): one inside it splits it; only
    // the clip (`paste`) marks pasted text freed.
    this.freed = union(this.freed.flatMap((x) => {
      const start = at(x.start);
      const end = at(x.end);
      if (start >= end) return [];
      if (start < p && p < end) return [{ start, end: p }, { start: p + inserted, end: end + inserted }];
      return start >= p ? [{ start: start + inserted, end: end + inserted }] : [{ start, end }];
    }));
    if (fill) {
      const hidden = { start: p, end: p + inserted };
      this.put("spoiler", union([...(this.runs.get("spoiler") ?? []), hidden]));
      this.shadow = union([...this.shadow, hidden]);
    }
    // A deletion gap stays (fix round 2: a fill never consumes it), and a fill brings back the
    // gaps it held inside the inserted text; a moved gap filled here moves to the end of the
    // insertion, and one elsewhere ends.
    const next: Gap[] = [];
    for (const g of places) {
      if (!g.left && !(g.at === p && !fill)) continue;
      if (fill && g.at === p && g.left) {
        // Each swallowed gap inside the insertion comes back with its own subtree; those past it
        // stay here, shifted as the deleted text's rest would start after the insertion.
        for (const e of g.inner) if (e.o <= inserted) next.push({ at: p + e.o, left: true, inner: e.inner });
        next.push({ at: p, left: true, inner: g.inner.filter((e) => e.o > inserted).map((e) => ({ o: e.o - inserted, inner: e.inner })) });
      } else {
        next.push({ at: g.at > p ? g.at + inserted : g.at, left: g.left, inner: g.inner });
      }
    }
    if (fill) next.push({ at: p + inserted, left: false, inner: [] });
    const byAt = new Map<number, Gap>();
    for (const g of next) {
      const was = byAt.get(g.at);
      byAt.set(g.at, was ? { at: g.at, left: was.left || g.left, inner: [...was.inner, ...g.inner] } : g);
    }
    this.gaps = [...byAt.values()].sort((a, b) => a.at - b.at);
  }

  /** Start again with `spans` (merged per style) and the spoiler `shadow` (none outside an edit). */
  reset(spans: readonly DraftSpan[] = [], shadow: readonly Span[] = []): void {
    this.runs = new Map();
    for (const k of STYLE_KINDS) this.put(k, union(spans.filter((x) => x.style === k)));
    this.shadow = union(shadow);
    this.gaps = [];
    this.freed = [];
    this.hiddenLeft = false;
  }

  /**
   * Original hidden text may still be in the text: the shadow holds some, or a deletion left a
   * gap where it may come back. False after a full Spoiler toggle-off (round 4).
   */
  holdsHidden(): boolean {
    return this.hiddenLeft || this.shadow.length > 0 || this.gaps.some((g) => g.left);
  }

  /** The shadow's parts within [a, b) (the hidden text a change there deletes). */
  shadowWithin(a: number, b: number): Span[] {
    return this.shadow.flatMap((x) => (x.end <= a || x.start >= b ? [] : [{ start: Math.max(a, x.start), end: Math.min(b, x.end) }]));
  }

  /** Hide `xs`: they join the spoiler and the shadow (text matching original spoiler text, C1). */
  hideAll(xs: readonly Span[]): void {
    const add = xs.filter((x) => x.start < x.end);
    if (add.length === 0) return;
    this.put("spoiler", union([...(this.runs.get("spoiler") ?? []), ...add]));
    this.shadow = union([...this.shadow, ...add]);
  }

  /** The runs and freed text of [a, b), relative to `a` (a cut, copy or drag source). */
  clipOf(a: number, b: number): StyleClip {
    const rel = (xs: readonly Span[]): Span[] => xs.flatMap((x) => {
      const start = Math.max(x.start, a);
      const end = Math.min(x.end, b);
      return start < end ? [{ start: start - a, end: end - a }] : [];
    });
    const spans: DraftSpan[] = [];
    for (const [style, xs] of this.runs) for (const x of rel(xs)) spans.push({ ...x, style });
    return { spans, freed: rel(this.freed) };
  }

  /**
   * Put `clip`'s runs on the text pasted or dropped at `at` (Desktop's editor keeps formats on
   * cut, copy, paste and drag, round 4). Its spoiler runs join the shadow too.
   */
  paste(at: number, clip: StyleClip): void {
    const place = (x: Span): Span => ({ start: x.start + at, end: x.end + at });
    for (const k of STYLE_KINDS) {
      const add = clip.spans.filter((x) => x.style === k).map(place);
      if (add.length > 0) this.put(k, union([...(this.runs.get(k) ?? []), ...add]));
    }
    this.shadow = union([...this.shadow, ...clip.spans.filter((x) => x.style === "spoiler").map(place)]);
    this.freed = union([...this.freed, ...clip.freed.map(place)]);
  }

  /** The text uncovered by the user's Spoiler toggle-offs (as it is now). */
  freedSpans(): DraftSpan[] {
    return this.freed.map((x) => ({ start: x.start, end: x.end, style: "spoiler" as const }));
  }

  /** A shadow character is not under a spoiler run: the edit would uncover it (R7). */
  lostSpoiler(): boolean {
    const sp = this.runs.get("spoiler") ?? [];
    return this.shadow.some((x) => !sp.some((r) => r.start <= x.start && x.end <= r.end));
  }

  private put(style: StyleKind, xs: Span[]): void {
    if (xs.length > 0) this.runs.set(style, xs);
    else this.runs.delete(style);
  }
}

// ---- mentions in the composer (facts 6.3) -----------------------------------------------

/** The placeholder a mention is sent as (Desktop's quill: one U+FFFC per mention). */
export const MENTION_PLACEHOLDER = "\uFFFC";

/**
 * At most this many code points of an edited message's original spoiler text are its pair
 * source (final review C1): the largest text a send may have (an edited body is one). More
 * (only from a view past the core's bound) refuses the edit: fail-closed.
 */
export const LIMITS_SPOILER_SOURCE = LIMITS.sendText;

/** Desktop's trigger before the caret (`quill/mentions/completion.dom.tsx` L37). */
const MENTION_TRIGGER = /(?:^|\W)@([-+\p{L}\p{M}\p{N}]*)$/u;

/** The mention being typed at the end of `before` (the text before the caret): where its "@" is and what follows it. */
export function mentionQuery(before: string): { at: number; query: string } | null {
  const m = MENTION_TRIGGER.exec(before);
  if (!m) return null;
  const query = m[1] ?? "";
  return { at: before.length - query.length - 1, query };
}

/** Lower case without diacritics (Desktop's `removeDiacritics`; Fuse is case-insensitive). */
function fold(s: string): string {
  return s.normalize("NFD").replace(/\p{M}/gu, "").toLocaleLowerCase();
}

/** The word-like segments of `s` (Desktop's member search splits names so, `memberRepository.std.ts` L59-67). */
function words(s: string): string[] {
  const Seg = (Intl as { Segmenter?: typeof Intl.Segmenter }).Segmenter;
  if (Seg) return Array.from(new Seg(undefined, { granularity: "word" }).segment(s), (x) => x).filter((x) => x.isWordLike).map((x) => x.segment);
  return s.split(/[^\p{L}\p{M}\p{N}]+/u).filter((w) => w !== "");
}

/**
 * The members a mention query offers, in the list's order: all for an empty query, else those
 * with a word of the name starting with the query, case and diacritics ignored (Desktop's Fuse
 * search with threshold 0 and location 0 on the name's words).
 */
export function matchMembers(members: readonly MemberView[], query: string): MemberView[] {
  if (query === "") return [...members];
  const q = fold(query);
  return members.filter((m) => words(fold(m.name)).some((w) => w.startsWith(q)));
}

/** A mention in the composer: a picked member's (`handle`) or an edited message's own (`from`). */
interface DraftMention { start: number; end: number; text: string; handle?: string; from?: number }

/** A mention of the edited body as the composer shows it ("@Name", or its U+FFFC without a name). */
export interface EditMention {
  /** Where its text starts in the composer value. */
  at: number;
  text: string;
  /** Its start and length in the body. */
  from: number;
  length: number;
  /** The core lists it to keep (editRanges); else it is plain text from now on (as Desktop's draft). */
  keep: boolean;
}

/** What `Mentions.build` gives for the composer's text. */
export interface BuiltText {
  text: string;
  mentions: MentionOut[];
  /** An edit's kept mentions (empty outside an edit): styles are never kept, they are sent (R7). */
  keep: EditKeep[];
  /**
   * The style runs in `text` (each mention one U+FFFC, covered when its "@" is, R6): one range per
   * maximal run per style, sorted by start, then STYLE_KINDS order (R2). Empty when none.
   */
  styles: StyleOut[];
  /**
   * An edit would uncover text of one of the message's spoilers (R7: the shadow, the content
   * check, and the diff check of fix round 3): it must not be sent.
   */
  lostSpoiler: boolean;
  /** An edit that changes nothing (Desktop's dirty check: trimEnd, the same mentions and styles, no new mention). */
  unchanged: boolean;
  /**
   * More keeps than an edit may send, or more than LIMITS.ranges ranges of a style (only from a
   * view past the core's bound): refused, never cut.
   */
  tooMany: boolean;
}

/**
 * The mentions of the composer's text (memory only): each picked member's "@Name" and where it
 * is. `sync` follows every change of the text: one inside a mention turns it into plain text,
 * one before it moves it (the caret, when known, says where a change was). Its `styles` follow
 * every change too. In an edit (`edit`) it also follows the message's own mentions (by their
 * start in the body) so that `build` can ask the core to keep them, and starts `styles` from the
 * message's style ranges. `build` gives the text to send (each mention one U+FFFC), its new
 * mentions, kept mentions and style ranges with their UTF-16 offsets. Never more than
 * LIMITS.mentions new mentions.
 */
export class Mentions {
  /** The composer's style runs (composer offsets). */
  readonly styles = new StyleSpans();
  private list: DraftMention[] = [];
  private value = "";
  /** The last cut, copied or dragged text with its styles (memory only; never the system clipboard). */
  private clip: { text: string; styles: StyleClip } | null = null;
  /** The edited message's body and its ranges (null outside an edit). */
  private orig: { body: string; ranges: readonly EditRangeView[] } | null = null;

  /** The mentions picked from the member list (an edit's own are not counted). */
  get count(): number {
    return this.list.filter((m) => m.handle !== undefined).length;
  }

  /** The text the mentions and style runs follow (the composer's value as last followed). */
  get text(): string {
    return this.value;
  }

  /** Where each mention's "@Name" is in the composer (for the mirror). */
  mentionSpans(): { start: number; end: number }[] {
    return this.list.map((m) => ({ start: m.start, end: m.end }));
  }

  /** Forget everything; the composer now holds `value` (with no mentions). */
  reset(value = ""): void {
    this.list = [];
    this.styles.reset();
    this.clip = null;
    this.hiddenPairs = new Set();
    this.pairsPast = false;
    this.orig = null;
    this.value = value;
  }

  /**
   * Start an edit: the composer holds `value`, made from `body` with `mentions` shown as their
   * text; `ranges` are the core's editRanges of the body. Each kept mention is followed from now
   * on; the style ranges start `styles`, the spoilers also as its shadow (R7). A style covering a
   * mention's U+FFFC covers its whole "@Name".
   */
  edit(value: string, body: string, ranges: readonly EditRangeView[], mentions: readonly EditMention[]): void {
    this.reset(value);
    this.orig = { body, ranges };
    const grow = mentions.map((m) => ({ from: m.from, length: m.length, by: m.text.length - m.length }));
    const at = (b: number): number => b + grow.filter((g) => g.from + g.length <= b).reduce((n, g) => n + g.by, 0);
    for (const m of mentions) {
      if (m.keep) this.list.push({ start: m.at, end: m.at + m.text.length, text: m.text, from: m.from });
    }
    const spans: DraftSpan[] = [];
    for (const r of ranges) {
      if (r.kind === "mention") continue;
      const start = Math.min(at(r.start), value.length);
      const end = Math.min(at(r.start + r.length), value.length);
      spans.push({ start, end, style: r.kind });
    }
    const hidden = spans.filter((x) => x.style === "spoiler");
    this.styles.reset(spans, hidden);
    this.list.sort((a, b) => a.start - b.start);
    // The pair source (final review C1): the original spoiler runs' text as the composer shows
    // it, taken once here; bounded, fail-closed past the bound.
    let n = 0;
    for (const x of this.styles.shadowWithin(0, value.length)) {
      const cps = Array.from(value.slice(x.start, x.end));
      n += cps.length;
      if (n > LIMITS_SPOILER_SOURCE) {
        this.hiddenPairs = new Set();
        this.pairsPast = true;
        break;
      }
      for (let i = 0; i + 1 < cps.length; i++) this.hiddenPairs.add((cps[i] ?? "") + (cps[i + 1] ?? ""));
    }
  }

  /**
   * The text changed to `next` (one edit). With `caret` (selectionStart after it) an insertion
   * or deletion is placed there: an insertion selected as [caret, selEnd) (undo re-selects the
   * text it restores), else one ending at the caret (typing), else one starting at it (final
   * review M1); else between the common prefix and suffix.
   */
  sync(next: string, caret?: number, selEnd?: number): void {
    const old = this.value;
    if (next === old) return;
    const delta = next.length - old.length;
    let p = -1;
    let oldEnd = -1;
    if (caret !== undefined && caret >= 0 && caret <= next.length) {
      const startsAt = (at: number): boolean => next.slice(0, at) + next.slice(at + delta) === old;
      if (delta > 0 && selEnd === caret + delta && startsAt(caret)) {
        p = caret;
        oldEnd = p;
      } else if (delta > 0 && caret - delta >= 0 && next.slice(0, caret - delta) + next.slice(caret) === old) {
        p = caret - delta;
        oldEnd = p;
      } else if (delta > 0 && caret + delta <= next.length && startsAt(caret)) {
        p = caret;
        oldEnd = p;
      } else if (delta < 0 && next.slice(0, caret) === old.slice(0, caret) && old.slice(caret - delta) === next.slice(caret)) {
        p = caret;
        oldEnd = caret - delta;
      }
    }
    if (p < 0) {
      p = 0;
      const max = Math.min(old.length, next.length);
      while (p < max && old[p] === next[p]) p++;
      let q = 0;
      while (q < max - p && old[old.length - 1 - q] === next[next.length - 1 - q]) q++;
      oldEnd = old.length - q;
    }
    this.shift(p, oldEnd, next);
  }

  /** `value`'s [p, oldEnd) became `next`'s [p, oldEnd + delta): what it touched goes, what follows moves. */
  private shift(p: number, oldEnd: number, next: string): void {
    const delta = next.length - this.value.length;
    const inserted = oldEnd - p + delta;
    this.styles.shift(p, oldEnd, inserted);
    this.inserted = { start: p, end: p + inserted };
    if (!this.holdHide) this.hideRemembered(next, p, p + inserted);
    const move = <T extends { start: number; end: number }>(xs: T[]): T[] => xs.flatMap((m) => {
      if (m.end <= p) return [m];
      if (m.start >= oldEnd) return [{ ...m, start: m.start + delta, end: m.end + delta }];
      return []; // the change touched it: plain text from now on
    });
    this.list = move(this.list);
    this.value = next;
  }

  /**
   * Put `text` in place of `value`'s [at, end) (an emoji from the picker or the completion,
   * facts 6.14): mentions and an edit's kept ranges after it move by its length, one it
   * touches is plain text from then on. The new value and where the caret goes (after `text`).
   */
  replace(value: string, at: number, end: number, text: string): { value: string; caret: number } {
    this.sync(value);
    const a = Math.max(0, Math.min(at, value.length));
    const b = Math.max(a, Math.min(end, value.length));
    const next = value.slice(0, a) + text + value.slice(b);
    // Right before or after a mention it stays (as typing there does); inside it, it goes.
    this.shift(a, b, next);
    return { value: next, caret: a + text.length };
  }

  /**
   * Put member `m` in place of `value`'s [at, end) (the "@query" typed), followed by a space.
   * The new value and where the caret goes; unchanged when LIMITS.mentions are taken.
   */
  insert(value: string, at: number, end: number, m: MemberView): { value: string; caret: number } {
    this.sync(value);
    if (this.count >= LIMITS.mentions) return { value, caret: end };
    const text = "@" + m.name;
    const next = value.slice(0, at) + text + " " + value.slice(end);
    this.sync(next);
    this.list.push({ start: at, end: at + text.length, text, handle: m.handle });
    this.list.sort((a, b) => a.start - b.start);
    return { value: next, caret: at + text.length + 1 };
  }

  /**
   * The edited message's original spoiler text (final review C1): its adjacent code-point pairs,
   * taken when the edit starts (memory only, for this edit; none outside an edit). Never grows.
   */
  private hiddenPairs = new Set<string>();
  /** The original spoiler text is past LIMITS_SPOILER_SOURCE: every edit is refused (fail-closed). */
  private pairsPast = false;
  /** Where the last change put its text in (composer offsets). */
  private inserted: Span = { start: 0, end: 0 };
  /** A paste whose clip is applied after the change: the match waits for the clip's freed text. */
  private holdHide = false;

  /**
   * One change put [a, b) of `next` in (round 5 ruling, final review C1): when it is 2 or more
   * code points (a paste, drop, IME commit, autocorrect or redo; not one key, which the gaps
   * cover), each run of 2 or more of them that equals a part of the original spoiler text is
   * hidden too, except text the user freed by a Spoiler toggle-off. That catches hidden text
   * deleted key by key or in pieces and put back, and a copy without a copy event (X11 PRIMARY).
   */
  private hideRemembered(next: string, a: number, b: number): void {
    if (this.hiddenPairs.size === 0 || b - a < 2) return;
    // Freed characters of [a, b) (a mark per offset; the freed spans are few and sorted).
    const free = new Uint8Array(b - a);
    for (const x of this.styles.freedSpans()) for (let i = Math.max(a, x.start); i < Math.min(b, x.end); i++) free[i - a] = 1;
    const out: Span[] = [];
    let prev = -1; // where the code point before i starts (-1: none)
    for (let i = a; i < b;) {
      const n = (next.codePointAt(i) ?? 0) > 0xffff ? 2 : 1;
      if (prev >= 0 && free[prev - a] === 0 && free[i - a] === 0 && this.hiddenPairs.has(next.slice(prev, i + n))) {
        const last = out[out.length - 1];
        if (last && last.end >= prev) last.end = i + n;
        else out.push({ start: prev, end: i + n });
      }
      prev = i;
      i += n;
    }
    if (out.length > 0) this.styles.hideAll(out);
  }

  /** A cut, copy or drag of `value`'s [a, b): its text and styles are kept for a paste here. */
  keepClip(value: string, a: number, b: number): void {
    this.sync(value);
    const lo = Math.max(0, Math.min(a, b, value.length));
    const hi = Math.min(value.length, Math.max(a, b));
    this.clip = lo < hi ? { text: value.slice(lo, hi), styles: this.styles.clipOf(lo, hi) } : null;
  }

  /**
   * `pasted` (the paste's or drop's own text/plain) went in before `caret` of `value`: when it is
   * the kept clip's text, its styles go with it. False when nothing was applied.
   */
  applyClip(value: string, caret: number, pasted: string): boolean {
    const text = pasted.replace(/\r\n?/g, "\n");
    const c = this.clip;
    if (!c || text !== c.text || caret < text.length || value.slice(caret - text.length, caret) !== text) {
      this.sync(value, caret);
      return false;
    }
    // The clip's styles (its freed text too) go on first, then the match skips freed text.
    const changed = value !== this.value;
    this.holdHide = true;
    try { this.sync(value, caret); } finally { this.holdHide = false; }
    this.styles.paste(caret - text.length, c.styles);
    if (changed) this.hideRemembered(value, this.inserted.start, this.inserted.end);
    return true;
  }

  /**
   * Toggle `style` on `value`'s selection [a, b) (see StyleSpans.toggle), after following the
   * change to `value`. False when nothing changed.
   */
  toggleStyle(value: string, a: number, b: number, style: StyleKind): boolean {
    this.sync(value);
    // A mention is one unit (Desktop's atomic embed, final review I1): a selection reaching into
    // one snaps outward to all of it, so what the toolbar says is what is sent (R6).
    let lo = Math.min(a, b);
    let hi = Math.max(a, b);
    if (lo < hi) {
      for (const m of this.list) {
        if (value.slice(m.start, m.end) !== m.text) continue;
        if (m.start < hi && lo < m.end) {
          lo = Math.min(lo, m.start);
          hi = Math.max(hi, m.end);
        }
      }
    }
    return this.styles.toggle(style, lo, hi, value);
  }

  /** The text to send for `value`, its new mentions, styles and (in an edit) the mentions it keeps. */
  build(value: string): BuiltText {
    this.sync(value);
    let text = "";
    let pos = 0;
    const mentions: MentionOut[] = [];
    const keptAt = new Map<number, number>();
    // Where each composer character goes in `text` (-1: a mention's name after its "@", R6).
    const outAt = new Int32Array(value.length).fill(-1);
    const plain = (from: number, to: number): void => {
      for (let i = from; i < to; i++) outAt[i] = text.length + i - from;
      text += value.slice(from, to);
    };
    for (const m of this.list) {
      if (value.slice(m.start, m.end) !== m.text || m.start < pos) continue;
      plain(pos, m.start);
      if (m.handle !== undefined) mentions.push({ start: text.length, length: 1, member: m.handle });
      else if (m.from !== undefined) keptAt.set(m.from, text.length);
      outAt[m.start] = text.length;
      text += MENTION_PLACEHOLDER;
      pos = m.end;
    }
    plain(pos, value.length);
    const outOf = (i: number): number => (i < value.length ? outAt[i] ?? -1 : -1);
    const styles = coverRanges(text, coverOf(text, this.styles.list(), outOf));
    const styleTooMany = STYLE_KINDS.some((k) => styles.filter((r) => r.style === k).length > LIMITS.ranges);
    const o = this.orig;
    if (!o) return { text, mentions, keep: [], styles, lostSpoiler: false, unchanged: false, tooMany: styleTooMany };
    const keep: EditKeep[] = [...keptAt].sort((x, y) => x[0] - y[0]).map(([from, start]) => ({ start, from }));
    const freed = coverOf(text, this.styles.freedSpans(), outOf).get("spoiler");
    // The shadow (with its gaps) keeps hidden text hidden while it is edited; the content check and
    // the history-free diff check are the guard (fix round 3).
    const lostSpoiler = this.pairsPast || this.styles.lostSpoiler() || spoilerTextShown(o.body, o.ranges, text, styles, freed) ||
      keptSpoilerShown(o.body, o.ranges, text, styles, freed, this.styles.holdsHidden());
    // Desktop's dirty check: the same text (trimEnd), every mention where it was, the same styles
    // (both as per-style unions).
    const was = coverRanges(o.body, coverOf(o.body,
      o.ranges.flatMap((r) => (r.kind === "mention" ? [] : [{ start: r.start, end: r.start + r.length, style: r.kind }])), (i) => i));
    const sameStyles = was.length === styles.length &&
      was.every((r, i) => r.start === styles[i]?.start && r.length === styles[i]?.length && r.style === styles[i]?.style);
    const unchanged = text.trimEnd() === o.body.trimEnd() && mentions.length === 0 && sameStyles &&
      o.ranges.filter((r) => r.kind === "mention").every((r) => keptAt.get(r.start) === r.start);
    return { text, mentions, keep, styles, lostSpoiler, unchanged, tooMany: keep.length > LIMITS.editStarts || styleTooMany };
  }
}

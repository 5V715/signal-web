// SPDX-License-Identifier: AGPL-3.0-only
// Core worker logic, independent of the wasm module so it can be tested with
// a fake core. This compartment alone holds keys, the vault session and
// the network; it renders nothing and only emits WorkerEvents.

import {
  ACTION_ERRORS, ATTACHMENT_SEND_ERRORS, DECLINE_ERRORS, LIMITS, PIN_ERRORS, MAX_RINGS, parseCoreCallRingEnded, parseCoreCallRinging, parseCoreActionAnswer, parseCoreMembers, MAX_ATTACHMENT_BYTES, MAX_CONTENT_TYPE, MAX_PICTURE_BYTES, isSas, isSendRefusal, parseConversation, parseCoreHistoryImported,
  parseCoreHistoryStatus, parseCoreNotificationText, parseCoreEmojiPrefs, parseCoreReactionNotify, parseCoreTyping, NOTIFY_CONTENTS, parseCoreSenderNamesChanged, parseCoreLoadAnswer, parseCoreMediaBacklog, parseCoreMediaLoadStatus, parseMessage,
  parseShellCommand, parseWorkerEvent, rejectedSendBuffer, REMOVE_BUSY_TEXT, REMOVE_REFUSED_TEXT,
  type ActionError, type AttachmentCode, type AttachmentSendError, type AttachmentPurpose, type EmojiPrefs, type MemberView, type MentionOut, type StyleOut, type EditKeep, type CloseReason, type Conversation, type SendState, type Message, type NotifyContent, type ShellCommand, type ThemeMode,
  type DeclineError, type ErrorCode, type PinError, type RingView, type VoiceMeta, type WorkerEvent,
} from "./protocol.js";

/** The JS API of core/src/wasm/mod.rs `Client` (a handle on a vault session). */
export interface CoreClient {
  isLinked(): Promise<boolean>;
  /** `historyDays`: 7, 45 or 365, null = everything (ignored without history). */
  startLinking(deviceName: string, withHistory: boolean, historyDays: number | null, onUrl: (url: string) => void): Promise<void>;
  connect(onEvent: (json: string) => void): Promise<void>;
  conversations(): Promise<string>;
  messages(convId: string, beforeTs: number, limit: number): Promise<string>;
  /**
   * JSON `{"message","syncOk","persistError","notDelivered"}`. A group send refused by C3
   * rejects with exactly "not-member" | "admins-only" | "pending" | "ended". `replyTo`: null
   * or a message id of this chat to quote; `mentions`: null or JSON `[{"start","length",
   * "member"}]`. A bad target rejects with "protocol error: bad reply target", a bad mention
   * with "protocol error: bad mention"; nothing is stored or sent then. `styles`: null or JSON
   * `[{"start","length","style"}]` (a bad one rejects with "bad range").
   */
  sendText(convId: string, text: string, replyTo: string | null, mentions: string | null, styles: string | null): Promise<string>;
  // A rejection that stored a Failed record has `recordId` on its Error (see recordIdOf).
  /**
   * React to `msgId` with `emoji`, or with `remove` take our reaction `emoji` back; JSON
   * `{"status":"sent"|"queued"}`. Rejects with exactly one of ACTION_ERRORS.
   */
  sendReaction(msgId: string, emoji: string, remove: boolean): Promise<string>;
  /**
   * Edit our message `msgId` (`mentions` and `styles` as sendText); resolves and rejects like
   * sendReaction. `styles` null: every spoiler of the target must be kept (the core checks);
   * given, even "[]": the edit's own styles (the renderer's guard checks the spoilers).
   */
  sendEdit(msgId: string, text: string, mentions: string | null, keeps: string | null, styles: string | null): Promise<string>;
  /** Delete our message `msgId` for everyone; resolves and rejects like sendReaction. */
  sendDelete(msgId: string): Promise<string>;
  /** Send a failed edit or delete of `msgId` again; resolves and rejects like sendReaction. */
  retryAction(msgId: string): Promise<string>;
  /** JSON `[{"handle","name"}]`: the group's members a mention can name; rejects for a direct chat. */
  groupMembers(convId: string): Promise<string>;
  /** Resend a group message to the members it did not reach; resolves and rejects like sendText. */
  retryGroupSend(convId: string, messageId: string): Promise<string>;
  /**
   * Send a file; resolves like sendText. The core copies `bytes` and zero-fills them before
   * returning. `onProgress(sent, total)`: encrypted bytes the CDN confirmed. At most one per
   * conversation. Rejects with a fixed string only: a C3 code as sendText, "too-large",
   * "cancelled", "upload in progress", "network", "locked", "identity changed", another of
   * ATTACHMENT_SEND_ERRORS, or "send failed"; optionally with "; the failed message could
   * not be saved". `onStarted(messageId)`: the stored message's id once the send began.
   * `voice`: the shell's voice note's metadata as JSON (`audio/mpeg`, VOICE_MESSAGE), or null.
   */
  sendAttachment(convId: string, bytes: Uint8Array, fileName: string | null, width: number, height: number,
    caption: string | null, retryOf: string | null, onProgress: (sent: number, total: number) => void,
    onStarted: (messageId: string) => void, replyTo: string | null, mentions: string | null,
    styles: string | null, voice: string | null): Promise<string>;
  /** Cancel the running upload of `convId`'s attachment send (it rejects with "cancelled"). */
  cancelAttachmentSend(convId: string): void;
  /**
   * Remove the outgoing failed message `messageId` of `convId`. Rejects with exactly one of
   * "not removable", "upload in progress" (an upload of `convId`, or a retry of that message,
   * runs), "locked" or "remove failed".
   */
  removeFailedMessage(convId: string, messageId: string): Promise<void>;
  lock(): Promise<void>;
  /** The user saw the same code on the phone; rejects before the code was shown. */
  confirmSas(): Promise<void>;
  /**
   * The user cancelled the code comparison; the session closes with "denied" (cancel wins
   * until "active"). Rejects once the session is active or closed (nothing changes).
   */
  cancelPairing(): Promise<void>;
  /**
   * Decrypted attachment `index` of message `msgId`. Rejects with an Error whose message is
   * one of "gone" | "network" | "damaged" | "tooLarge" | "notFound".
   */
  openAttachment(msgId: string, index: number): Promise<{ bytes: Uint8Array; contentType: string }>;
  /** Rejects like openAttachment, or with "capReached". */
  keepAttachment(msgId: string, index: number): Promise<void>;
  unkeepAttachment(msgId: string, index: number): Promise<void>;
  setAutoKeep(convId: string, on: boolean): Promise<void>;
  /** Refresh a group's state if stale: "fetched" | "fresh"; rejects with a fixed string. */
  refreshGroup(convId: string): Promise<string>;
  /**
   * Typing indicators: the open chat's composer has text (`hasText`) or became empty. The
   * core's throttle decides what is sent; resolves also when nothing happens (locked, the
   * setting off, an unknown chat or a message request); rejects on a storage error (reading the
   * setting, the chat or its acceptance). The worker drops a rejection.
   */
  composing(convId: string, hasText: boolean): Promise<void>;
  /**
   * Decline the call ringing in `convId` (facts 12.8). Resolves null; rejects with an Error whose
   * message is exactly one of DECLINE_ERRORS ("no call", "locked", "send failed").
   */
  declineCall(convId: string): Promise<null>;
  /**
   * Pin (`pinned` true) or unpin `convId`, written to the storage service. Resolves null (the
   * pin shows with the core's conversationUpdated); rejects with an Error whose message is
   * exactly one of PIN_ERRORS ("full", "unavailable", "locked", "failed").
   */
  setPinned(convId: string, pinned: boolean): Promise<null>;
  /** The theme choice: "light" or "dark" ("dark" when none was set; anything else reads as dark). */
  getTheme(): Promise<string>;
  /** Store the theme choice in the vault. */
  setTheme(mode: ThemeMode): Promise<void>;
  /** Whether notifications are on (false when none was set). */
  getNotify(): Promise<boolean>;
  /** Store the notifications setting in the vault. */
  setNotify(on: boolean): Promise<void>;
  /** What notifications show: "count", "name" or "message" ("count" when none was set). */
  getNotifyContent(): Promise<string>;
  /** Store what notifications show; rejects for any other string. */
  setNotifyContent(content: NotifyContent): Promise<void>;
  /** The emoji settings: JSON `{"skinTone": null | 0..5, "recents": [parent, ...]}` (parseCoreEmojiPrefs). */
  getEmojiPrefs(): Promise<string>;
  /** An emoji was used: its parent goes first in the recents; answers like getEmojiPrefs. */
  useEmoji(emoji: string): Promise<string>;
  /**
   * Several uses (a JSON array of emoji, applied in order as useEmoji) and the newest skin
   * tone (absent: none) as one write; answers like getEmojiPrefs.
   */
  updateEmoji(uses: string, tone?: number): Promise<string>;
  /** Store the default skin tone (0..5); answers like getEmojiPrefs. */
  setEmojiSkinTone(tone: number): Promise<string>;
  /**
   * The notification's text for message `msgId` (`reaction`: for the newest reaction from
   * someone else to it), by the stored setting: JSON `{"title","body"}`, null for the fixed
   * text, or false when there is nothing to notify for (gone, deleted, ours, no reaction left).
   */
  notificationText(convId: string, msgId: string, reaction: boolean): Promise<string | null | false>;
  /** End the history transfer and delete its state; rejects when locked (or racing a lock). */
  skipHistory(): Promise<void>;
  /** Stop this session's history work, keeping its state for the next unlock. */
  stopHistory(): Promise<void>;
  /** JSON `{"running": bool, "progress": null | {phase, done, total, detail}}` (parseCoreHistoryStatus). */
  historyStatus(): Promise<string>;
  /** Mark the conversation's unread incoming messages read (+ read sync to own devices). */
  markConversationRead(convId: string): Promise<void>;
  /** Cancel the open/keep of an attachment in progress (they reject with "cancelled"). */
  cancelAttachment(msgId: string, index: number): void;
  /** Delete all signal-web data in the vault, then lock; only for exactly "RESET". */
  resetData(confirm: string): Promise<void>;
  /** JSON: the media picker's table or `{"status":"waitingForServerTime"}` (parseCoreMediaBacklog). */
  mediaBacklog(): Promise<string>;
  /** JSON `{"status": ...}` (parseCoreLoadAnswer); rejects for invalid arguments or when locked. */
  loadMedia(days: number, maxBytes: number): Promise<string>;
  /** Delete the media load job (kept media and auto-keep stay). */
  stopMediaLoad(): Promise<void>;
  /** JSON `null` or the running load's progress (parseCoreMediaLoadStatus); rejects for an unreadable job. */
  mediaLoadStatus(): Promise<string>;
  /**
   * The stored pictures of `ids` (at most 50), each id once: `bytes` a fresh copy (not a view
   * into wasm memory) of a JPEG, PNG or WebP, or null. Makes no network call inline; a picture
   * fetched later is reported as the core event `{"type":"pictureUpdated","convId"}`.
   * `queue`: true for the renderer's view (it becomes the core's view set and replaces its
   * fetch queue), false to only serve (the answer to pictureUpdated: view and queue stay).
   * Rejects with a fixed message.
   */
  getPictures(ids: string[], queue: boolean, open: boolean): Promise<Array<{ convId: string; bytes: Uint8Array | null }>>;
  free?(): void;
}

/** Vault session states reported by `Client.pair`. */
export type PairState = "pairing" | "awaitingApproval" | "active" | "closed";

/** Static side of the core module (`Client.pair` and `qrMatrix`). */
export interface CoreModule {
  /**
   * Pair with a vault through the relay. `pageOrigin` is this page's
   * `location.origin`: the vault must have been created for app "signal-web"
   * at it (else "closed" with reason "wrong app"). Resolves at once with the
   * handle; the session runs in the background and reports through the
   * callbacks (`reason` accompanies "closed"). Nothing is persisted in the browser.
   */
  pair(
    relayOrigin: string,
    pageOrigin: string,
    deviceName: string,
    onOffer: (qrText: string) => void,
    onSas: (sas: string) => void,
    onState: (state: PairState, reason?: string) => void,
  ): Promise<CoreClient>;
  qrMatrix(text: string): Promise<{ size: number; modules: Uint8Array }>;
}

/** Device name shown on the phone for the pairing. */
const DEVICE_NAME = "signal-web (browser)";
/** Emoji writes (useEmoji, setSkinTone) waiting at most: a renderer cannot grow the worker's queue. */
const EMOJI_WRITES_MAX = 32;
/**
 * At most one emoji write per this many ms: the uses (and the newest tone) of a window are
 * coalesced into one core write (review M6). Only the newest recents state is kept anyway.
 */
export const EMOJI_WRITE_MS = 250;
/** Uses one coalesced write carries at most (Desktop keeps 32 recents; older ones fall off). */
const EMOJI_USES_MAX = 32;
/** Chats with a notification waiting behind the one being built; past it the oldest goes. */
const NOTIFY_QUEUE_MAX = 32;
/** No skin tone chosen, no recents: before the vault is read, after a lock, for an unreadable record. */
const NO_EMOJI_PREFS: EmojiPrefs = Object.freeze({ t: "emojiPrefs", skinTone: null, recents: [] }) as EmojiPrefs;

export const PAGE_SIZE = 50;

/** At most one attachmentProgress per send in this interval (ms); the last step always crosses. */
export const PROGRESS_INTERVAL_MS = 100;

/** Core close reason text -> the fixed set the UI has text for. */
export function closeReason(reason: string | undefined): CloseReason {
  if (reason === undefined) return "failed";
  if (reason === "locked") return "locked";
  if (reason === "denied") return "denied";
  if (reason === "wrong app") return "wrongApp"; // vault-client CloseReason::WrongApp
  if (reason.startsWith("terminated")) return "terminated";
  return "failed";
}

function errMessage(e: unknown): string {
  const m = e instanceof Error ? e.message : String(e);
  return m.slice(0, LIMITS.message);
}

const ATTACHMENT_CODES: readonly string[] = [
  "gone", "network", "damaged", "tooLarge", "notFound", "capReached", "unavailable", "cancelled",
];

/** A send went out but could not be stored in the vault (fixed text; the core's error never crosses). */
export const NOT_SAVED_LOCALLY = "sent, but could not be saved locally";

/** The note on a failed attachment send whose failed record could not be saved. */
const NOTE_NOT_SAVED = "the failed message could not be saved";

/**
 * The core's fixed texts of a failed text send or group retry that cross as they are
 * (core: send paths' protocol errors). Anything else is mapped to a fixed text.
 */
export const SEND_FAILURE_TEXTS: readonly string[] = [
  "nothing to retry", "message body too long", "empty message", "bad conversation id",
  "group state unavailable", "unknown group", "identity changed", "recipient not found",
  // Another retry of the message, or its removal, runs (retryGroupSend).
  "retry in progress",
  // A reply to a message that cannot be replied to; a malformed, forged or stale mention; a
  // malformed or misplaced style range (one splitting a surrogate pair).
  "bad reply target", "bad mention", "bad range",
];

/**
 * Core rejection of sendReaction / sendEdit / sendDelete / retryAction -> its fixed code:
 * exactly one of ACTION_ERRORS, anything else (a panic, an unknown text) "send failed".
 */
export function actionError(e: unknown): ActionError {
  return fixedCode(e, ACTION_ERRORS, "send failed");
}

/** Core rejection of declineCall -> exactly one of DECLINE_ERRORS (anything else: "send failed"). */
export function declineError(e: unknown): DeclineError {
  return fixedCode(e, DECLINE_ERRORS, "send failed");
}

/** Core rejection of setPinned -> exactly one of PIN_ERRORS (anything else: "failed"). */
export function pinError(e: unknown): PinError {
  return fixedCode(e, PIN_ERRORS, "failed");
}

/** An Error whose message is exactly one of `codes` -> that code; anything else -> `fallback`. */
function fixedCode<T extends string>(e: unknown, codes: readonly T[], fallback: T): T {
  const m = e instanceof Error ? e.message : "";
  return (codes as readonly string[]).includes(m) ? m as T : fallback;
}

/** Keeps as the core reads them (JSON, exactly start and from), or null for none. */
function keepsJson(k: readonly EditKeep[] | undefined): string | null {
  return k === undefined ? null : JSON.stringify(k.map(({ start, from }) => ({ start, from })));
}

/**
 * Styles as the core reads them (JSON, exactly start, length, style), or null when absent. "[]"
 * only for an edit's explicit empty list (the parsers refuse one on sends): the core then leaves
 * the spoiler check to the renderer; absent (null), it keeps its own.
 */
function stylesJson(s: readonly StyleOut[] | undefined): string | null {
  return s === undefined ? null : JSON.stringify(s.map(({ start, length, style }) => ({ start, length, style })));
}

/** The shell's voice note as the core reads it (`parse_voice`: JSON, exactly waveform, durationS), or null. */
function voiceJson(v: VoiceMeta | undefined): string | null {
  return v === undefined ? null : JSON.stringify({ waveform: v.waveform, durationS: v.durationS });
}

/** Mentions as the core reads them (JSON, exactly start, length, member), or null for none. */
function mentionsJson(m: readonly MentionOut[] | undefined): string | null {
  return m === undefined ? null : JSON.stringify(m.map(({ start, length, member }) => ({ start, length, member })));
}


/**
 * Core rejection of removeFailedMessage -> fixed text: REMOVE_BUSY_TEXT for exactly
 * "upload in progress", REMOVE_REFUSED_TEXT for anything else. Nothing of the core's text
 * crosses.
 */
export function removeFailedText(e: unknown): string {
  return e instanceof Error && e.message === "upload in progress" ? REMOVE_BUSY_TEXT : REMOVE_REFUSED_TEXT;
}

/**
 * Core rejection of sendText / retryGroupSend (not a C3 refusal) -> a fixed text: one of
 * SEND_FAILURE_TEXTS, "network error", "locked" or "send failed", with "; " + NOTE_NOT_SAVED
 * when the core could not record the failed message. Nothing of the error's own text
 * (a host, a file name, a storage detail) crosses.
 */
export function sendFailureText(e: unknown): string {
  const m = e instanceof Error ? e.message : "";
  const [full = "", ...notes] = m.split("; ");
  const noted = notes.some((n) => n.startsWith("also failed to record status"));
  const kind = /^(protocol|network|storage) error: /.exec(full);
  const head = kind ? full.slice(kind[0].length) : full;
  let text = "send failed";
  if (kind?.[1] === "network") text = "network error";
  else if (/^authentication rejected \(HTTP \d{3}\)$/.test(full)) text = "locked";
  else if (kind?.[1] === "storage" && (head === "locked" || head === "store wiped (unlinked)")) text = "locked";
  else if (kind?.[1] !== "storage" && head === "not linked") text = "locked";
  else if (kind?.[1] !== "storage" && SEND_FAILURE_TEXTS.includes(head)) text = head;
  return noted ? `${text}; ${NOTE_NOT_SAVED}` : text;
}

/**
 * Core rejection of sendAttachment -> its fixed code and whether the failed record could
 * not be saved. Anything else (a panic, an unknown text) is "send failed".
 */
export function attachmentSendError(e: unknown): { error: AttachmentSendError; notSaved: boolean } {
  const m = e instanceof Error ? e.message : "";
  const [head = "", ...notes] = m.split("; ");
  const error = (ATTACHMENT_SEND_ERRORS as readonly string[]).includes(head) ? head as AttachmentSendError : "send failed";
  return { error, notSaved: notes.includes(NOTE_NOT_SAVED) };
}

/**
 * Core rejection -> attachment error code. Anything else (core text, a panic) never
 * crosses; it is reported as "network", a code the user can retry.
 */
export function attachmentCode(e: unknown): AttachmentCode {
  const m = e instanceof Error ? e.message : undefined;
  return m !== undefined && ATTACHMENT_CODES.includes(m) ? (m as AttachmentCode) : "network";
}

/**
 * The exact bytes of `u` in an ArrayBuffer of their own, safe to transfer.
 * Today the core hands over a JS-owned copy covering its whole buffer, which is
 * transferred as is. Anything else (a view into a larger buffer, a
 * SharedArrayBuffer, possibly wasm memory) is copied into a fresh ArrayBuffer, and
 * the source is never written to: telling wasm memory apart cannot be done
 * reliably, and transferring or zeroing a live slice of the core's heap would
 * corrupt it.
 */
export function ownBuffer(u: Uint8Array): ArrayBuffer {
  const b = u.buffer;
  if (b instanceof ArrayBuffer && u.byteOffset === 0 && u.byteLength === b.byteLength) return b;
  const copy = new Uint8Array(u.byteLength);
  copy.set(u);
  return copy.buffer;
}

/**
 * Zero-fill `u` if it is a Uint8Array that alone covers a plain ArrayBuffer: a fresh copy the
 * core made for us (wasm-bindgen's `Uint8Array::from`). A view into a larger buffer (wasm
 * memory) or a shared one is never written to.
 */
function wipeOwnCopy(u: unknown): void {
  if (!(u instanceof Uint8Array)) return;
  const b = u.buffer;
  if (b instanceof ArrayBuffer && u.byteOffset === 0 && u.byteLength === b.byteLength) u.fill(0);
}

/** Core JSON message -> protocol Message (body capped to the protocol limit). */
/** A tokened text send's held core events (see `textHolds` in startWorker). */
interface TextHold {
  convId: string;
  gen: number;
  text: string;
  /** Newest copy by id, in the order first held. */
  held: Map<string, Message>;
  /** Held ids the core removed meanwhile (never brought back by the answer). */
  removed: Set<string>;
  /** Ids passed on to make room (posted already): a removal of one still counts in `removed`. */
  passed: Set<string>;
}

/** Whether `m` could be the record of a text send of `text`: ours, live, sent or failed, no attachments, that body. */
function couldBeRecord(m: Message, text: string): boolean {
  return m.outgoing && m.deleted !== true && (m.status === "sent" || m.status === "failed") &&
    m.attachments.length === 0 && m.body === text;
}

/**
 * The id of the Failed record a rejected core sendText names (its Error's own data property
 * `recordId`: a message id of 1..LIMITS.id code units), else null. No getter is run.
 */
export function recordIdOf(e: unknown): string | null {
  if (!(e instanceof Error)) return null;
  const d = Object.getOwnPropertyDescriptor(e, "recordId");
  const v: unknown = d && "value" in d ? d.value : undefined;
  return typeof v === "string" && v.length >= 1 && v.length <= LIMITS.id ? v : null;
}

export function toMessage(x: unknown): Message | null {
  if (typeof x === "object" && x !== null && typeof (x as { body?: unknown }).body === "string") {
    const body = (x as { body: string }).body;
    if (body.length > LIMITS.body) x = { ...x, body: body.slice(0, LIMITS.body) };
  }
  return parseMessage(x);
}

/**
 * A core conversation and whether it is hidden (facts 7.3): `hidden` is absent or exactly
 * `true`, and is taken off before the conversation is parsed (its shape is unchanged; the
 * renderer never sees the key). Anything else: null.
 */
function toCoreConversation(x: unknown): { c: Conversation; hidden: boolean } | null {
  if (typeof x !== "object" || x === null || Array.isArray(x)) return null;
  if (!Object.hasOwn(x, "hidden")) {
    const c = toConversation(x);
    return c ? { c, hidden: false } : null;
  }
  const { hidden, ...rest } = x as { hidden?: unknown };
  if (hidden !== true) return null;
  const c = toConversation(rest);
  return c ? { c, hidden: true } : null;
}

function toConversation(x: unknown): Conversation | null {
  if (typeof x === "object" && x !== null && typeof (x as { title?: unknown }).title === "string") {
    const title = (x as { title: string }).title;
    if (title.length > LIMITS.title) x = { ...x, title: title.slice(0, LIMITS.title) };
  }
  return parseConversation(x);
}

function parseJson(json: string): unknown {
  try {
    return JSON.parse(json);
  } catch {
    return null;
  }
}

/** Row-major Uint8Array (1 = dark) -> boolean[][]. */
export function qrRows(size: number, modules: Uint8Array): boolean[][] {
  if (!Number.isInteger(size) || size <= 0 || modules.length !== size * size) throw new Error("bad QR matrix");
  const rows: boolean[][] = [];
  for (let r = 0; r < size; r++) rows.push(Array.from(modules.subarray(r * size, (r + 1) * size), (v) => v !== 0));
  return rows;
}

/**
 * Start the worker state machine. Returns the handler for raw incoming
 * messages (validated with parseShellCommand; invalid ones are dropped).
 */
/** A wasm trap (unreachable, out of bounds, stack overflow...): the instance is poisoned. */
export function isTrap(e: unknown): boolean {
  return typeof WebAssembly !== "undefined" && e instanceof WebAssembly.RuntimeError;
}

/**
 * `c` with every method call watched for wasm traps (thrown, or a rejected promise): each is
 * passed to `onTrap` and then thrown on unchanged, so every caller handles it as before. The
 * worker's own catches turn core errors into fixed UI errors; a trap must also reach the
 * shell (worker.ts rethrows it as an uncaught error: the shell's "coreFailed").
 */
export function guardTraps<T extends object>(c: T, onTrap: (e: unknown) => void): T {
  const seen = (e: unknown): never => {
    if (isTrap(e)) onTrap(e);
    throw e;
  };
  return new Proxy(c, {
    get(target, key) {
      const v: unknown = Reflect.get(target, key, target);
      if (typeof v !== "function") return v;
      return (...args: unknown[]): unknown => {
        let r: unknown;
        try {
          r = (v as (...a: unknown[]) => unknown).apply(target, args);
        } catch (e) {
          return seen(e);
        }
        if (r instanceof Promise) return r.catch(seen);
        return r;
      };
    },
  });
}

export function startWorker(core: CoreModule, relayUrl: string, pageOrigin: string,
  postRaw: (e: WorkerEvent, transfer?: Transferable[]) => void, onTrap: (e: unknown) => void = () => {}):
  (data: unknown) => Promise<void> {
  // Each trap once, whichever catch sees it first (see guardTraps).
  const reported = new WeakSet<object>();
  const trapped = (e: unknown): void => {
    if (!isTrap(e) || reported.has(e as object)) return;
    reported.add(e as object);
    onTrap(e);
  };
  // The module-level calls (pair, qrMatrix) are watched for traps too, like the client's.
  core = guardTraps(core, trapped);
  // Validate our own output too: the shell would drop it anyway.
  const post = (e: WorkerEvent): void => {
    // Conversation updates still pending go first: nothing overtakes them.
    flushConversations();
    const ok = parseWorkerEvent(e);
    if (!ok) {
      // Our own picture copy that failed the check does not stay here (never expected).
      if (e.t === "picture" && e.bytes instanceof ArrayBuffer) new Uint8Array(e.bytes).fill(0);
      return;
    }
    // Attachment and picture bytes are moved, never copied (postMessage transfer list).
    if (ok.t === "attachment") postRaw(ok, [ok.bytes]);
    else if (ok.t === "picture" && ok.bytes) postRaw(ok, [ok.bytes]);
    else postRaw(ok);
  };
  const fail = (where: "link" | "send" | "core", e: unknown): void => {
    const message = errMessage(e);
    post({ t: "error", where, code: "failed", message });
  };
  /**
   * A failed send or retry: a C3 refusal as its code (the renderer has the text), else a
   * fixed text (sendFailureText): the core's rejection text never crosses.
   */
  const failSend = (e: unknown): void => {
    const m = e instanceof Error ? e.message : undefined;
    if (m !== undefined && isSendRefusal(m)) post({ t: "error", where: "send", code: m, message: "" });
    else post({ t: "error", where: "send", code: "failed", message: sendFailureText(e) });
  };

  /**
   * When each conversation's attachment send last posted progress (one upload per
   * conversation runs); cleared when its send is done or failed.
   */
  const progressAt = new Map<string, number>();
  /**
   * The shell's voice sends running in this generation (one entry per send, by chat). The
   * shell's strip waits for each one's answer, so a lock or unlink answers them ("locked")
   * before it posts the new state; their late results then post nothing (final review I1).
   */
  const voiceSends = new Set<{ convId: string }>();

  /**
   * Per conversation, the getPictures call whose answer may still post (the latest asked):
   * an older answer resolving later never overtakes a newer one. Cleared with the generation.
   */
  const pictureLatest = new Map<string, number>();
  let pictureSeq = 0;
  /**
   * Chats whose pin or unpin runs in this generation: a second request for one is dropped
   * until the first answers. Cleared with the generation.
   */
  const pinsInFlight = new Set<string>();

  let client: CoreClient | null = null;
  /** The client between `pair()` and "active": the one a code decision goes to. */
  let pairing: CoreClient | null = null;
  let starting = false;
  let lockRequested = false; // lock arrived while pairing was starting: honour it once the handle exists
  let generation = 0; // bumps on lock/unlink: late results of an old client are dropped
  /**
   * Calls (facts 12.8): what rings now, per chat, in ring order (core callRinging until its
   * callRingEnded), at most MAX_RINGS. Memory only; every change posts the full `ringing` list.
   * Cleared with the generation (a lock ends every ring: the list goes empty). `ringSeq`: the
   * last ring's number (RingView.seq, final review M3): it counts the rings taken this session,
   * never a call id or anything of one (the core's event has none), and restarts with it.
   */
  const rings = new Map<string, RingView>();
  let ringSeq = 0;
  const postRings = (): void => { post({ t: "ringing", calls: [...rings.values()] }); };
  /** A new generation: everything of the old session's sends is forgotten. Returns it. */
  const bumpGeneration = (): number => {
    if (rings.size > 0) {
      rings.clear();
      postRings();
    }
    ringSeq = 0;
    for (const v of voiceSends) post({ t: "attachmentSendFailed", convId: v.convId, error: "locked", notSaved: false });
    voiceSends.clear();
    progressAt.clear();
    pictureLatest.clear();
    pinsInFlight.clear();
    textHolds.clear(); // held core events of the old session's text sends go with them
    // The old session's notification texts are dropped; one hanging never holds up the next.
    notifyQueue = [];
    notifyRunning = false;
    contentWrite = Promise.resolve(true);
    // The old session's text sends (even one that never answers) hold up nothing now.
    textSends.clear();
    return ++generation;
  };
  /**
   * The text send with a token that runs now (sends are serialized: at most one). The core's
   * messageAdded of a message that could be its record (ours, live, sent or failed, no
   * attachments, the sent text as body) is held until its answer, by id, and so is every
   * later event of a held id (the newest copy replaces the held one), so its stored message
   * reaches the renderer only with the answer. At most LIMITS.pendingTexts are held: the
   * oldest is passed on to make room (`passed`). A held or passed message the core removes
   * meanwhile is never brought back by the answer (`removed`). Dropped with the session (bumpGeneration).
   */
  /** The running tokened text send's hold, per chat (one send runs per chat at a time). */
  const textHolds = new Map<string, TextHold>();
  // Generation whose client is linking (null: none). A link abandoned by
  // lock/unlink belongs to an old generation and never blocks a new one.
  let linkingGen: number | null = null;

  /** The conversation the shell last opened, in generation `gen` (its messages reload after an import batch). */
  let openConv: { id: string; gen: number } | null = null;
  // The name reload of the open chat: at most one in flight; events meanwhile only set `dirty`.
  let namesReload: { open: { id: string; gen: number }; dirty: boolean } | null = null;

  /** The theme choice of the open session, as last reported (dark when none). */
  let themeSetting: ThemeMode = "dark";
  /** Bumped by every setTheme: a read that started before one is stale. */
  let themeWrites = 0;
  /** The notifications setting of the open session, as last reported (off when none). */
  let notifySetting = false;
  /** Bumped by every setNotify: a read that started before one is stale. */
  let notifyWrites = 0;
  /** What notifications show in the open session, as last reported ("count" when none). */
  let notifyContent: NotifyContent = "count";
  /** Bumped by every setNotifyContent: a read that started before one is stale. */
  let notifyContentWrites = 0;
  /**
   * The latest setNotifyContent (false: it could not be stored). Switching on waits for it, so
   * notifications are never on with the content the bell just replaced.
   */
  let contentWrite: Promise<boolean> = Promise.resolve(true);
  /** The emoji settings of the open session, as last reported (none until read). */
  let emojiPrefs: EmojiPrefs = NO_EMOJI_PREFS;
  /** Bumped by every emoji write: a read that started before one is stale. */
  let emojiWrites = 0;
  /** The emoji writes waiting for the next core write (one window's, coalesced). */
  let emojiBatch: { c: CoreClient; gen: number; uses: string[]; tone: number | null; done: (() => void)[] } | null = null;
  /** The next core write is due (EMOJI_WRITE_MS after the last one). */
  let emojiTimer: ReturnType<typeof setTimeout> | null = null;
  /** A core write of this session runs (one at a time: each reads what the one before wrote). */
  let emojiRunning = false;
  /** When the last core write started (Date.now()). */
  let emojiLastAt = Number.NEGATIVE_INFINITY;
  /** A session ended: its waiting emoji writes are dropped, and one that never answers holds up nothing. */
  const resetEmojiWrites = (): void => {
    if (emojiTimer !== null) clearTimeout(emojiTimer);
    emojiTimer = null;
    const b = emojiBatch;
    emojiBatch = null;
    for (const d of b?.done ?? []) d();
    emojiRunning = false;
    emojiLastAt = Number.NEGATIVE_INFINITY;
  };
  /**
   * Notifications waiting behind the one being built, in arrival order, at most one per chat
   * (the newest: the notifier shows only the latest per window, as Desktop's single
   * `notificationData`), so a burst costs a bounded number of builds. Per chat, not one slot:
   * the shell skips the open, visible chat, which the worker cannot see.
   */
  let notifyQueue: { convId: string; msgId: string; reaction: boolean }[] = [];
  /** A runner of this generation is posting `notifyQueue` (a fixed text waits behind it). */
  let notifyRunning = false;

  let rejectPair: ((e: Error) => void) | null = null;
  let abortReason: CloseReason = "locked"; // reported when a start-up abort (lock / bad SAS) wins

  /** Back to the pair screen: the UI drops everything it showed, then explains why. */
  const postClosed = (reason: CloseReason): void => {
    post({ t: "state", state: "pair" });
    post({ t: "pairState", state: "closed", reason });
  };

  /** End the vault session of `c` from our side (lock, unlinked) and report it. */
  async function dropClient(c: CoreClient, reason: CloseReason): Promise<void> {
    // Every path that drops a client: the shell clears the screen and arms its grace now.
    post({ t: "locking" });
    if (client === c) client = null;
    themeSetting = "dark";
    notifySetting = false;
    notifyContent = "count";
    emojiPrefs = NO_EMOJI_PREFS;
    // A write of the ended session (even one that never answers) holds up nothing now.
    resetEmojiWrites();
    if (pairing === c) pairing = null;
    bumpGeneration();
    linkingGen = null;
    rejectPair?.(new Error(reason)); // settle a pending pair handler
    rejectPair = null;
    await lockThenReport(c, reason);
  }

  /**
   * Lock `c` (the vault's goodbye, the loop's end, the keys forgotten), then report the pair
   * screen. Only once lock() succeeded: if it failed (a wasm trap) the keys may still be in
   * this worker's memory, so "lockFailed" asks the shell to terminate the worker instead of
   * showing a locked screen over them. The shell also terminates a lock that takes longer
   * than its grace (the session then ends with the connection).
   */
  async function lockThenReport(c: CoreClient, reason: CloseReason): Promise<void> {
    let ok = true;
    try {
      await c.lock();
    } catch {
      ok = false;
    }
    try {
      c.free?.();
    } catch {
      // A poisoned instance: the shell's terminate frees it.
    }
    if (ok) postClosed(reason);
    else post({ t: "lockFailed" });
  }

  /** Protocol error while pairing: close the session (the handle may not exist yet). */
  const closeBy = (c: CoreClient | undefined, gen: number, reason: CloseReason): void => {
    if (gen !== generation) return;
    if (c && client === c) void dropClient(c, reason);
    else { lockRequested = true; abortReason = reason; }
  };

  /**
   * A page of `convId`. `opened`: the answer to openConversation (append, marked `first`, and
   * posted even when empty or unreadable: it ends the chat's "Loading..."); else an older page
   * (posted only when it has messages) or a reload.
   */
  const postMessages = (convId: string, raw: unknown, append: boolean, opened = false): void => {
    if (!Array.isArray(raw) && !opened) return;
    const items: Message[] = [];
    for (const x of Array.isArray(raw) ? raw : []) {
      const m = toMessage(x);
      if (m && m.convId === convId) items.push(m);
    }
    if (opened) {
      for (let i = 0; i < Math.max(items.length, 1); i += LIMITS.messages) {
        post({ t: "messages", convId, items: items.slice(i, i + LIMITS.messages), append: true, first: true });
      }
      return;
    }
    for (let i = 0; i < items.length; i += LIMITS.messages) {
      post({ t: "messages", convId, items: items.slice(i, i + LIMITS.messages), append });
    }
  };

  /**
   * conversationUpdated events not posted yet: the latest state per conversation id,
   * of generation `pendingGen`. Posted together as one "conversations" message (so
   * the renderer rebuilds its list once, e.g. once per import batch, whose updates
   * the core emits back to back) before anything else is posted and at the latest in
   * a microtask: nothing is lost or reordered against the other posts.
   */
  let pendingConvs = new Map<string, Conversation>();
  let pendingGen = 0;
  /**
   * Chats whose "conversationRemoved" was posted in generation `removedGen` and that were not
   * listed since: a hidden chat's later updates (auto-keep, a read) post nothing more. Bounded
   * by the conversations the core has.
   */
  let removedConvs = new Set<string>();
  let removedGen = 0;
  const removedOf = (gen: number): Set<string> => {
    if (removedGen !== gen) { removedGen = gen; removedConvs = new Set(); }
    return removedConvs;
  };
  /**
   * Chats posted to the renderer in generation `postedGen` (a "conversations" event): only
   * these get a "conversationRemoved" (no ids beyond those it was given; one hidden at load
   * was never listed). Bounded by the conversations the core has.
   */
  let postedConvs = new Set<string>();
  let postedGen = 0;
  const postedOf = (gen: number): Set<string> => {
    if (postedGen !== gen) { postedGen = gen; postedConvs = new Set(); }
    return postedConvs;
  };
  /** Chat `id` is in the current generation's list: posted to the renderer and not removed since. */
  const listed = (id: string): boolean => postedOf(generation).has(id) && !removedOf(generation).has(id);
  let flushQueued = false;
  /**
   * List loads awaiting the core's list, each with the chats posted (`updated`, as shown) or
   * hidden (`removed`) meanwhile: newer than the list's copies, which never undo them (a pin
   * from the sync, a deletion on the phone). A group's waiting state reposted meanwhile
   * (`sendStates`, [`repostSendState`]) overrides the list copy's waiting state only: the rest of
   * that repost is an older copy. Bounded by the conversations the core has, and each dropped
   * when its load ends.
   */
  type ListLoad = {
    gen: number; updated: Map<string, Conversation>; removed: Set<string>; sendStates: Map<string, SendState>;
  };
  const listLoads = new Set<ListLoad>();

  /**
   * Group chats as last posted (generation `groupsGen`), and those whose last refresh
   * failed: a group with no stored state ("loading") shows "unavailable" while its refresh
   * failed, until the next refresh starts or a state arrives.
   */
  let groupConvs = new Map<string, Conversation>();
  let refreshFailed = new Set<string>();
  let groupsGen = 0;
  const groupsOf = (gen: number): void => {
    if (groupsGen === gen) return;
    groupsGen = gen;
    groupConvs = new Map();
    refreshFailed = new Set();
  };
  /** `c` as the renderer sees it (the worker's "unavailable"), remembered if a group. */
  const shown = (gen: number, c: Conversation): Conversation => {
    if (c.kind !== "group") return c;
    groupsOf(gen);
    if (c.sendState !== "loading" && c.sendState !== "unavailable") refreshFailed.delete(c.id);
    const out: Conversation = c.sendState === "loading" && refreshFailed.has(c.id) ? { ...c, sendState: "unavailable" } : c;
    groupConvs.delete(c.id); // re-insert: bounded by the conversations the core has
    groupConvs.set(c.id, out);
    return out;
  };
  const waiting = (c: Conversation): boolean => c.sendState === "loading" || c.sendState === "unavailable";
  /** Post group `id` again with `sendState` if it is shown waiting for its state. */
  const repostWaiting = (gen: number, id: string): void => {
    groupsOf(gen);
    const c = groupConvs.get(id);
    if (!c || !waiting(c)) return;
    const next = shown(gen, { ...c, sendState: "loading" });
    if (next.sendState !== c.sendState) repostSendState(gen, next);
  };

  const flushConversations = (): void => {
    if (pendingConvs.size === 0) return;
    const items = [...pendingConvs.values()];
    const gen = pendingGen;
    pendingConvs = new Map();
    if (gen !== generation) return; // a locked session's updates are dropped
    const posted = postedOf(gen);
    for (const c of items) posted.add(c.id);
    for (let i = 0; i < items.length; i += LIMITS.conversations) {
      post({ t: "conversations", items: items.slice(i, i + LIMITS.conversations) });
    }
  };

  const queueConversation = (gen: number, c: Conversation): void => {
    for (const load of listLoads) {
      if (load.gen !== gen) continue;
      load.removed.delete(c.id);
      load.updated.set(c.id, c);
      load.sendStates.delete(c.id);
    }
    queuePost(gen, c);
  };

  /**
   * Post group `c` (`groupConvs`' copy with a new waiting `sendState`, as shown) again. A list
   * load running meanwhile records only that state (final review 6): `c`'s other fields may be
   * older than the list's. An update posted meanwhile takes it instead.
   */
  const repostSendState = (gen: number, c: Conversation): void => {
    const sendState = c.sendState;
    for (const load of listLoads) {
      if (sendState === undefined || load.gen !== gen || load.removed.has(c.id)) continue;
      const newer = load.updated.get(c.id);
      if (newer) load.updated.set(c.id, { ...newer, sendState });
      else load.sendStates.set(c.id, sendState);
    }
    queuePost(gen, c);
  };

  const queuePost = (gen: number, c: Conversation): void => {
    if (pendingGen !== gen) pendingConvs = new Map();
    pendingGen = gen;
    pendingConvs.set(c.id, c);
    if (flushQueued) return;
    flushQueued = true;
    queueMicrotask(() => {
      flushQueued = false;
      flushConversations();
    });
  };

  /**
   * The core hid chat `id` (deleted on the phone; facts 7.3): its pending
   * update goes, the others are posted first, then "conversationRemoved" (only for a chat
   * posted in this generation). Its queued
   * notifications are dropped, and a held text send's messages of it count as removed (the
   * wipe took them; never brought back by the send's answer).
   */
  const removeConversation = (gen: number, id: string): void => {
    for (const load of listLoads) {
      if (load.gen !== gen) continue;
      load.updated.delete(id);
      load.sendStates.delete(id);
      load.removed.add(id);
    }
    const removed = removedOf(gen);
    if (removed.has(id)) return; // posted already, not listed since
    removed.add(id);
    if (pendingGen === gen) pendingConvs.delete(id);
    flushConversations();
    groupsOf(gen);
    groupConvs.delete(id);
    refreshFailed.delete(id);
    dropQueuedNotifyOf(id);
    const hold = textHolds.get(id);
    if (hold !== undefined && hold.gen === gen) {
      for (const held of hold.held.keys()) hold.removed.add(held);
      for (const passed of hold.passed) hold.removed.add(passed);
      hold.held.clear();
    }
    if (postedOf(gen).has(id)) post({ t: "conversationRemoved", convId: id });
  };

  const onCoreEvent = (gen: number) => (json: string): void => {
    if (gen !== generation) return;
    const e = parseJson(json) as { type?: unknown; [k: string]: unknown } | null;
    if (!e || typeof e !== "object") return;
    if (e.type === "conversationUpdated") {
      const got = toCoreConversation(e.conversation);
      if (!got) return;
      if (got.hidden) removeConversation(gen, got.c.id);
      else {
        removedOf(gen).delete(got.c.id); // listed again
        queueConversation(gen, shown(gen, got.c));
      }
      return;
    }
    // Any other event (historyImported ends an import batch) posts the pending updates.
    flushConversations();
    switch (e.type) {
      case "messageAdded":
      case "messageUpdated": {
        const m = toMessage(e.message);
        if (!m) return;
        const hold = textHolds.get(m.convId);
        if (hold !== undefined && hold.gen === generation) {
          // A later event of a held message: the newest copy is the one held.
          if (hold.held.has(m.id)) { hold.held.set(m.id, m); return; }
          if (e.type === "messageAdded" && couldBeRecord(m, hold.text)) {
            if (hold.held.size >= LIMITS.pendingTexts) {
              const [oldId, old] = hold.held.entries().next().value as [string, Message];
              hold.held.delete(oldId);
              hold.passed.add(oldId);
              post({ t: "messages", convId: old.convId, items: [old], append: true });
            }
            hold.held.set(m.id, m);
            return;
          }
        }
        // Deleted for everyone: a notification still waiting for it is dropped.
        if (m.deleted === true) dropQueuedNotify(m.convId, m.id);
        if (e.type === "messageUpdated") post({ t: "messages", convId: m.convId, items: [m], append: true, update: true });
        else post({ t: "messages", convId: m.convId, items: [m], append: true });
        // A newly stored incoming message (the core emits messageAdded only from store_message:
        // live receives, deduped, and our own sends; the history import emits none). The
        // shell's notifier needs nothing else; updates (keep, edit, receipts) never count.
        // A message that arrives already deleted for everyone (a tombstone) never notifies.
        // Nor does a call line (facts 12.8; Desktop's saveCallHistory notifies nothing): the
        // ring has its own notification, and at the "count" level nothing would ask the core.
        if (e.type === "messageAdded" && m.outgoing === false && m.deleted !== true && m.call === undefined) {
          postIncoming(m.convId, m.id, false);
        }
        return;
      }
      case "callRinging": {
        // Strict: no call id ever passes. A ring in a chat that rings already replaces it in
        // place, under a new number (so the chat's ring changed, even when it looks the same);
        // past MAX_RINGS chats a new one is dropped (its end then changes nothing).
        const r = parseCoreCallRinging(e);
        if (r === null || (!rings.has(r.convId) && rings.size >= MAX_RINGS)) return;
        rings.set(r.convId, { ...r, seq: ++ringSeq });
        postRings();
        return;
      }
      case "callRingEnded": {
        const convId = parseCoreCallRingEnded(e);
        if (convId !== null && rings.delete(convId)) postRings();
        return;
      }
      case "reactionNotify": {
        // Someone else added a reaction to our message (facts 5.11; the core emits it after
        // the commit, never for a removal, our own, a sync or the history import): the same
        // content-free incoming post as a new message, so the shell's notifier shows its one
        // fixed notification under the same setting, visibility and rate window.
        const r = parseCoreReactionNotify(e);
        if (r !== null) postIncoming(r.convId, r.messageId, true);
        return;
      }
      case "typing": {
        // Typing indicators (facts 11): shown only, never an incoming post (no notification,
        // badge or unread change). Strict: anything malformed is dropped. A late event of a
        // locked session never gets here (the generation check above).
        const ty = parseCoreTyping(e);
        if (ty !== null) post({ t: "typing", ...ty });
        return;
      }
      case "identityChanged":
        if (typeof e.convId === "string") post({ t: "identityChanged", convId: e.convId });
        return;
      case "keepCapReached":
        post({ t: "keepCapReached" });
        return;
      case "historyProgress":
        // Fixed fields only; the parser drops anything else.
        post((!Object.hasOwn(e, "older")
          ? { t: "historyProgress", phase: e.phase, done: e.done, total: e.total, detail: e.detail }
          : { t: "historyProgress", phase: e.phase, done: e.done, total: e.total, detail: e.detail, older: e.older }) as WorkerEvent);
        return;
      case "messageRemoved": {
        // A held message removed meanwhile (its timer ran out, a removal): dropped, never
        // brought back by its send's answer. The removal still goes on (harmless for ids
        // nobody holds).
        const hold = typeof e.convId === "string" ? textHolds.get(e.convId) : undefined;
        if (hold !== undefined && hold.gen === generation && typeof e.messageId === "string" &&
          (hold.held.delete(e.messageId) || hold.passed.has(e.messageId))) hold.removed.add(e.messageId);
        // A notification still waiting for it (a fixed text behind a build) is dropped.
        if (typeof e.convId === "string" && typeof e.messageId === "string") dropQueuedNotify(e.convId, e.messageId);
        post({ t: "messageRemoved", convId: e.convId, messageId: e.messageId } as WorkerEvent);
        return;
      }
      // Fixed fields only (the parser drops anything else); messagesDone is not shown.
      case "mediaBackfillProgress":
        post({ t: "mediaBackfill", done: e.conversationsDone, total: e.conversationsTotal } as WorkerEvent);
        return;
      case "mediaLoadProgress":
        post({ t: "mediaLoadProgress", done: e.done, total: e.total, bytesDone: e.bytesDone,
          bytesTotal: e.bytesTotal, failed: e.failed } as WorkerEvent);
        return;
      case "mediaLoadDone":
        post({ t: "mediaLoadDone", kept: e.kept, failed: e.failed } as WorkerEvent);
        return;
      case "historyImported": {
        // An import batch changed these conversations (each also came as
        // conversationUpdated): reload the open one's latest page.
        const ids = parseCoreHistoryImported(e);
        const open = openConv;
        const c = client;
        if (!ids || !c || !open || open.gen !== gen || !ids.includes(open.id)) return;
        void reloadOpen(c, gen, open.id);
        return;
      }
      case "senderNamesChanged": {
        // A contact's name changed while this group is open: reload its latest page.
        const id = parseCoreSenderNamesChanged(e);
        const open = openConv;
        const c = client;
        if (id === null || !c || !open || open.gen !== gen || open.id !== id) return;
        if (namesReload && namesReload.open === open) {
          namesReload.dirty = true;
          return;
        }
        const job = { open, dirty: false };
        namesReload = job;
        void (async () => {
          try {
            for (;;) {
              await reloadOpen(c, gen, open.id);
              // Another event came meanwhile: once more, only while this chat is still open.
              if (!job.dirty || namesReload !== job || openConv !== open || open.gen !== generation) return;
              job.dirty = false;
            }
          } finally {
            if (namesReload === job) namesReload = null;
          }
        })();
        return;
      }
      case "pictureUpdated": {
        // A background fetch changed a stored picture: its bytes (or null) come from
        // getPictures, never through the event channel (P1).
        const c = client;
        const keys = Reflect.ownKeys(e);
        const id = e.convId;
        if (!c || keys.length !== 2 || !keys.includes("convId") || typeof id !== "string" || id.length < 1 ||
          id.length > LIMITS.id) return;
        // Serve only: the core's view set and fetch queue stay (C1).
        void postPictures(c, gen, [id], false, false);
        return;
      }
      case "unlinked": {
        // The core wiped the local store.
        const c = client;
        post({ t: "unlinked" });
        if (c) void dropClient(c, "locked"); // closes the vault session
        return;
      }
      default:
        return; // decryptionError and future events: nothing to show in M1
    }
  };

  /**
   * The stored pictures of `ids` as "picture" updates, each in a fresh buffer of exactly its
   * length (transferred); the core's copies are zero-filled. Only answers naming an asked id,
   * once each, in generation `gen`. An id without a picture, and a refused entry (malformed,
   * oversize) of an asked id, post null, on every path: a removed or changed picture never
   * stays shown (a removal can race the pictureUpdated answer; a null for an id that shows
   * nothing changes nothing in the renderer). Only the latest call for an id may post for it.
   * `queue` is passed to the core: true for the renderer's request (its view), false for the
   * pictureUpdated answer; `open` (ids[0] is the open chat) is passed with it, false when
   * serving. A rejection posts nothing (fixed text only, and the initial stays).
   */
  async function postPictures(
    c: CoreClient, gen: number, ids: string[], queue: boolean, open: boolean,
  ): Promise<void> {
    const seq = ++pictureSeq;
    for (const id of ids) pictureLatest.set(id, seq);
    let raw: unknown;
    try {
      raw = await c.getPictures(ids, queue, open);
    } catch {
      raw = null;
    }
    const wanted = new Set(ids);
    try {
      if (Array.isArray(raw)) postPictureAnswer(raw, gen, seq, wanted);
    } finally {
      // Answered (or not): this call no longer holds its ids.
      for (const id of ids) if (pictureLatest.get(id) === seq) pictureLatest.delete(id);
    }
  }

  function postPictureAnswer(raw: unknown[], gen: number, seq: number, wanted: Set<string>): void {
    for (let i = 0; i < raw.length; i++) {
      const d = Object.getOwnPropertyDescriptor(raw, i);
      const x: unknown = d && "value" in d ? d.value : undefined;
      if (typeof x !== "object" || x === null) continue;
      const cd = Object.getOwnPropertyDescriptor(x, "convId");
      const bd = Object.getOwnPropertyDescriptor(x, "bytes");
      const convId: unknown = cd && "value" in cd ? cd.value : undefined;
      const b: unknown = bd && "value" in bd ? bd.value : undefined;
      const ok = gen === generation && typeof convId === "string" && pictureLatest.get(convId) === seq &&
        wanted.delete(convId);
      if (ok && b === null) {
        post({ t: "picture", convId, bytes: null });
        continue;
      }
      if (ok && b instanceof Uint8Array && b.byteLength >= 1 && b.byteLength <= MAX_PICTURE_BYTES) {
        const copy = new Uint8Array(b.byteLength);
        copy.set(b);
        wipeOwnCopy(b);
        post({ t: "picture", convId, bytes: copy.buffer });
        continue;
      }
      // Not asked for, a repeat, stale, malformed, oversize or of a closed session: dropped.
      wipeOwnCopy(b);
      // A refused entry of an asked id: back to the initial.
      if (ok) post({ t: "picture", convId, bytes: null });
    }
  }

  /**
   * The latest page of the open conversation `convId` again, merged into the view as
   * older history (no scroll jump, not taken as new messages to mark read).
   */
  async function reloadOpen(c: CoreClient, gen: number, convId: string): Promise<void> {
    try {
      const raw = parseJson(await c.messages(convId, Number.NaN, PAGE_SIZE));
      if (gen === generation && openConv?.id === convId) postMessages(convId, raw, false);
    } catch (e) {
      if (gen === generation) fail("core", e);
    }
  }

  /**
   * No history transfer runs although the last phase says one was past the wait
   * (downloading, checking or importing): it ended unfinished, its state kept for
   * the next unlock. An unreadable status counts as not halted.
   */
  async function historyHalted(c: CoreClient): Promise<boolean> {
    try {
      const s = parseCoreHistoryStatus(parseJson(await c.historyStatus()));
      return s !== null && !s.running &&
        (s.phase === "downloading" || s.phase === "verifying" || s.phase === "importing");
    } catch {
      return false;
    }
  }

  /**
   * The media load job of this session, if any, as progress (shown with Stop); a job
   * whose progress cannot be read is "unreadable" (still shown with Stop, which deletes
   * it). Returns whether a job exists.
   */
  async function postMediaLoadStatus(c: CoreClient, gen: number): Promise<boolean> {
    let p: ReturnType<typeof parseCoreMediaLoadStatus>;
    try {
      p = parseCoreMediaLoadStatus(parseJson(await c.mediaLoadStatus()));
    } catch {
      p = null;
    }
    if (gen !== generation) return false;
    if (p === "none") return false;
    if (p === null) post({ t: "mediaLoadState", state: "unreadable" });
    else post(p);
    return true;
  }

  /**
   * The list's copy `c` with a waiting state reposted during its load (`sendState`): only a copy
   * that is itself waiting takes it (a state the list has is never undone).
   */
  const withSendState = (c: Conversation, sendState: SendState | undefined): Conversation =>
    sendState !== undefined && waiting(c) ? { ...c, sendState } : c;

  async function loadConversations(c: CoreClient, gen: number): Promise<void> {
    const load: ListLoad = { gen, updated: new Map(), removed: new Set(), sendStates: new Map() };
    listLoads.add(load);
    let raw: unknown;
    try {
      raw = parseJson(await c.conversations());
    } finally {
      listLoads.delete(load);
    }
    if (gen !== generation) return;
    // Not a list (never, from the core): an empty one, so the load still ends. A chat hidden
    // meanwhile stays out (not listed, so not pinnable); one posted meanwhile keeps that copy.
    // One posted meanwhile that the list lacks is left to that post.
    const items = (Array.isArray(raw) ? raw : []).map(toConversation)
      .filter((x): x is Conversation => x !== null && !load.removed.has(x.id))
      .map((c) => load.updated.get(c.id) ?? shown(gen, withSendState(c, load.sendStates.get(c.id))));
    for (const c of items) { removedOf(gen).delete(c.id); postedOf(gen).add(c.id); } // listed
    // The last chunk (the only one when empty) is marked: it ends the list's "Loading...".
    for (let i = 0; i < Math.max(items.length, 1); i += LIMITS.conversations) {
      const chunk = items.slice(i, i + LIMITS.conversations);
      post(i + LIMITS.conversations >= items.length
        ? { t: "conversations", items: chunk, complete: true }
        : { t: "conversations", items: chunk });
    }
  }

  /**
   * Read the session's theme choice (missing, unreadable or anything but "light": dark,
   * e.g. an earlier build's "system") into `themeSetting`,
   * unless a setTheme started meanwhile (its result wins). Before the screen is posted,
   * so that the screen and its theme arrive back to back.
   */
  async function loadTheme(c: CoreClient): Promise<void> {
    const writes = themeWrites;
    let setting: ThemeMode = "dark";
    try {
      if (await c.getTheme() === "light") setting = "light";
    } catch {
      // An unreadable record: dark.
    }
    if (writes === themeWrites) themeSetting = setting;
  }

  /**
   * Read the session's notifications setting (missing, unreadable or anything but
   * `true`: off) into `notifySetting`, unless a setNotify started meanwhile (its
   * result wins). Before the screen is posted, like the theme.
   */
  async function loadNotify(c: CoreClient): Promise<void> {
    const writes = notifyWrites;
    let on = false;
    try {
      on = (await c.getNotify()) === true;
    } catch {
      // An unreadable record: off.
    }
    if (writes === notifyWrites) notifySetting = on;
    const contentWrites = notifyContentWrites;
    let content: NotifyContent = "count";
    try {
      const v = await c.getNotifyContent();
      if ((NOTIFY_CONTENTS as readonly unknown[]).includes(v)) content = v as NotifyContent;
    } catch {
      // An unreadable record: the default.
    }
    if (contentWrites === notifyContentWrites) notifyContent = content;
    const emojiWritesAtRead = emojiWrites;
    let prefs: EmojiPrefs = NO_EMOJI_PREFS;
    try {
      prefs = parseCoreEmojiPrefs(await c.getEmojiPrefs()) ?? NO_EMOJI_PREFS;
    } catch {
      // An unreadable record: none (the next write starts afresh).
    }
    if (emojiWritesAtRead === emojiWrites) emojiPrefs = prefs;
  }

  /**
   * An emoji write: `use` an emoji, or set the default skin `tone`. The writes of a window
   * are coalesced (uses in order, each once, at most EMOJI_USES_MAX; the newest tone) into
   * one core write at most every EMOJI_WRITE_MS, after the one before it; the core answers
   * the new settings, which are reported. A failure reports the error and the settings as
   * they were. Resolves once its write ended (or at once past EMOJI_WRITES_MAX waiting).
   */
  function emojiWrite(use: string | null, tone: number | null): Promise<void> {
    const c = client;
    if (!c) return Promise.resolve();
    emojiWrites++;
    if (emojiBatch === null || emojiBatch.c !== c || emojiBatch.gen !== generation) {
      emojiBatch = { c, gen: generation, uses: [], tone: null, done: [] };
    }
    const b = emojiBatch;
    if (use !== null) {
      b.uses = b.uses.filter((x) => x !== use);
      b.uses.push(use);
      if (b.uses.length > EMOJI_USES_MAX) b.uses.shift();
    }
    if (tone !== null) b.tone = tone;
    scheduleEmoji();
    if (b.done.length >= EMOJI_WRITES_MAX) return Promise.resolve();
    return new Promise((res) => { b.done.push(res); });
  }

  /** The next coalesced write, EMOJI_WRITE_MS after the last one began (none while one runs). */
  function scheduleEmoji(): void {
    if (emojiTimer !== null || emojiRunning || emojiBatch === null) return;
    emojiTimer = setTimeout(flushEmoji, Math.max(0, emojiLastAt + EMOJI_WRITE_MS - Date.now()));
  }

  function flushEmoji(): void {
    emojiTimer = null;
    const b = emojiBatch;
    if (b === null || emojiRunning) return;
    emojiBatch = null;
    emojiRunning = true;
    emojiLastAt = Date.now();
    const gen = b.gen;
    void (async () => {
      try {
        if (gen !== generation || client !== b.c) return;
        try {
          const p = parseCoreEmojiPrefs(await b.c.updateEmoji(JSON.stringify(b.uses), b.tone ?? undefined));
          if (gen !== generation) return;
          if (p) emojiPrefs = p;
        } catch (e) {
          if (gen !== generation) return;
          fail("core", e);
        }
        post(emojiPrefs);
      } finally {
        for (const d of b.done) d();
        if (gen === generation) {
          emojiRunning = false;
          scheduleEmoji();
        }
      }
    })();
  }

  /**
   * The shell's notifier input for message `msgId` of `convId` (ours for a reaction). With
   * notifications off or the default setting, the fixed text (nothing is built that the
   * shell would not show); else the core's text (facts 6.13), asked one at a time, in order,
   * and dropped if the session ended meanwhile. Any failure or bad answer: the fixed text.
   * While one is built, later ones wait in `notifyQueue` (the newest per chat).
   */
  function postIncoming(convId: string, msgId: string, reaction: boolean): void {
    // The fixed text goes at once unless a text is still being built: then it waits its turn,
    // so notifications never go out of order.
    if (!notifyRunning && !asksText()) {
      post({ t: "incoming", convId, msgId });
      return;
    }
    notifyQueue = notifyQueue.filter((q) => q.convId !== convId);
    notifyQueue.push({ convId, msgId, reaction });
    if (notifyQueue.length > NOTIFY_QUEUE_MAX) notifyQueue.shift();
    if (!notifyRunning) void runNotifyQueue(generation);
  }

  /** A message was removed or deleted: its notification, if still queued, never goes out. */
  function dropQueuedNotify(convId: string, msgId: string): void {
    notifyQueue = notifyQueue.filter((q) => !(q.convId === convId && q.msgId === msgId));
  }

  /** A chat left the list: none of its queued notifications goes out. */
  function dropQueuedNotifyOf(convId: string): void {
    notifyQueue = notifyQueue.filter((q) => q.convId !== convId);
  }

  /** Whether a notification's text is asked of the core now (on, a setting with more than the count). */
  const asksText = (): boolean => notifySetting && notifyContent !== "count" && client !== null;

  /** Post `notifyQueue` in order, building each text as the setting is when its turn comes. */
  async function runNotifyQueue(gen: number): Promise<void> {
    notifyRunning = true;
    for (;;) {
      if (gen !== generation) return; // bumpGeneration reset the queue and the flag
      const item = notifyQueue.shift();
      if (item === undefined) break;
      const c = client;
      let text: { title: string; body: string } | null = null;
      if (asksText() && c) {
        let answer: unknown = null;
        try {
          answer = await c.notificationText(item.convId, item.msgId, item.reaction);
        } catch {
          // Locked meanwhile, or the core failed: the fixed text (or nothing, below).
        }
        if (gen !== generation) return;
        // Nothing to notify for (deleted or gone meanwhile): no notification at all.
        if (answer === false) continue;
        text = parseCoreNotificationText(answer);
      }
      post(text ? { t: "incoming", convId: item.convId, msgId: item.msgId, title: text.title, body: text.body } :
        { t: "incoming", convId: item.convId, msgId: item.msgId });
    }
    notifyRunning = false;
  }

  /** An unlocked screen and the settings in force, back to back. */
  const postUnlocked = (state: "link" | "chats"): void => {
    post({ t: "state", state });
    post({ t: "themeSetting", setting: themeSetting });
    post({ t: "notifySetting", on: notifySetting });
    post({ t: "notifyContent", content: notifyContent });
    post(emojiPrefs);
  };

  async function goOnline(c: CoreClient, gen: number): Promise<void> {
    await loadTheme(c);
    await loadNotify(c);
    if (gen !== generation) return;
    postUnlocked("chats");
    post({ t: "connection", state: "connecting" });
    try {
      await c.connect(onCoreEvent(gen));
      if (gen === generation) post({ t: "connection", state: "online" });
    } catch (e) {
      if (gen !== generation) return;
      post({ t: "connection", state: "offline" });
      fail("core", e);
    }
    try {
      await loadConversations(c, gen);
    } catch (e) {
      if (gen === generation) {
        // The load ended all the same: the list stops saying "Loading...".
        post({ t: "conversations", items: [], complete: true });
        fail("core", e);
      }
    }
    // A media load still running from an earlier session resumes: show it.
    if (gen === generation) await postMediaLoadStatus(c, gen);
  }

  async function openAttachment(c: CoreClient, gen: number, msgId: string, index: number,
    purpose: AttachmentPurpose, seq: number): Promise<void> {
    let code: AttachmentCode;
    try {
      const r = await c.openAttachment(msgId, index) as unknown as { bytes?: unknown; contentType?: unknown } | null;
      if (gen !== generation) return;
      if (!r || !(r.bytes instanceof Uint8Array) || typeof r.contentType !== "string") {
        code = "damaged";
      } else if (r.bytes.byteLength > MAX_ATTACHMENT_BYTES) {
        code = "tooLarge";
      } else {
        const contentType = r.contentType.length <= MAX_CONTENT_TYPE ? r.contentType : "application/octet-stream";
        post({ t: "attachment", msgId, index, contentType, bytes: ownBuffer(r.bytes), purpose, seq });
        return;
      }
    } catch (e) {
      if (gen !== generation) return;
      code = attachmentCode(e);
    }
    post({ t: "attachmentError", msgId, index, code, purpose, seq });
  }

  /** The text sends' queues, per chat: each waits for the one before it in its chat (settled either way). */
  const textSends = new Map<string, Promise<void>>();

  /**
   * Send one text. With a token, exactly one textSendDone (carrying its stored message) or
   * textSendFailed (in place of the error) answers it; the token goes nowhere else.
   */
  async function sendText(cmd: Extract<ShellCommand, { t: "sendText" }>, c: CoreClient | null, gen: number): Promise<void> {
    const token = cmd.token;
    const failed = (code: ErrorCode, message: string): void => {
      if (token !== undefined) post({ t: "textSendFailed", convId: cmd.convId, token, code, message });
    };
    // The session it came in ended while it waited: never sent in another one.
    if (gen !== generation) return;
    if (!c) { failed("failed", "locked"); return; }
    const hold: TextHold | null = token !== undefined ?
      { convId: cmd.convId, gen, text: cmd.text, held: new Map(), removed: new Set(), passed: new Set() } : null;
    if (hold) textHolds.set(cmd.convId, hold);
    /** The held messages (newest copies) but `except`, posted as the core's events (session still current). */
    const release = (except: (m: Message) => boolean): void => {
      if (hold && textHolds.get(cmd.convId) === hold) textHolds.delete(cmd.convId);
      if (!hold || gen !== generation) return;
      // As additions, not `update: true`: none of them reached the renderer or the shell yet
      // (their messageAdded was held), and both drop an update of a message they do not hold.
      for (const m of hold.held.values()) if (!except(m)) post({ t: "messages", convId: m.convId, items: [m], append: true });
      hold.held.clear();
    };
    try {
      const out = parseJson(await c.sendText(cmd.convId, cmd.text, cmd.replyTo ?? null, mentionsJson(cmd.mentions),
        stylesJson(cmd.styles))) as
        { message?: unknown; persistError?: unknown } | null;
      if (gen !== generation) { release(() => true); return; }
      const m = out ? toMessage(out.message) : null;
      const notSaved = out !== null && typeof out.persistError === "string" && out.persistError !== "";
      if (token === undefined) {
        if (m) post({ t: "messages", convId: m.convId, items: [m], append: true });
        if (notSaved) fail("send", NOT_SAVED_LOCALLY);
        return;
      }
      if (m && m.convId === cmd.convId && m.outgoing && m.deleted !== true) {
        // Sent: the stored message comes with the answer only, as its newest held copy if one
        // came after the core's answer was made.
        const newest = hold?.held.get(m.id) ?? m;
        const removed = hold?.removed.has(m.id) === true;
        release((x) => x.id === m.id);
        if (notSaved) fail("send", NOT_SAVED_LOCALLY);
        // Removed meanwhile: the bubble only goes (the message is gone).
        if (removed) post({ t: "textSendDone", convId: cmd.convId, token });
        else if (newest.deleted !== true) post({ t: "textSendDone", convId: cmd.convId, token, message: newest });
        else {
          // Deleted meanwhile: the bubble goes, then its tombstone as the core's event.
          post({ t: "textSendDone", convId: cmd.convId, token });
          post({ t: "messages", convId: newest.convId, items: [newest], append: true });
        }
      } else {
        // An answer that cannot be read: the bubble goes first, then the held events.
        if (notSaved) fail("send", NOT_SAVED_LOCALLY);
        post({ t: "textSendDone", convId: cmd.convId, token });
        if (m) post({ t: "messages", convId: m.convId, items: [m], append: true });
        release(() => false);
      }
    } catch (e) {
      if (gen !== generation) { release(() => true); return; }
      if (token === undefined) { failSend(e); return; }
      const code = e instanceof Error ? e.message : undefined;
      if (code !== undefined && isSendRefusal(code)) {
        release(() => false);
        failed(code, "");
        return;
      }
      // A recorded failure: the core emitted the Failed record while it ran and names it
      // (recordId); it replaces the bubble with the answer. Matched by that id only.
      const id = recordIdOf(e);
      const held = id === null ? undefined : hold?.held.get(id);
      const record = held && held.outgoing && held.status === "failed" && held.deleted !== true ? held : undefined;
      release((x) => x === record);
      const message = sendFailureText(e);
      if (token === undefined) return;
      if (record) post({ t: "textSendFailed", convId: cmd.convId, token, code: "failed", message, record });
      // Removed meanwhile: nothing of it is shown; the bubble says "Not sent".
      else if (id !== null && hold?.removed.has(id) === true) failed("failed", message);
      // Named but not held (passed on, or not as a record now): it is shown; only the bubble goes.
      else if (id !== null) post({ t: "textSendFailed", convId: cmd.convId, token, code: "failed", message, recordShown: true });
      else failed("failed", message);
    }
  }

  async function handle(cmd: ShellCommand): Promise<void> {
    switch (cmd.t) {
      case "pair": {
        if (client || starting) return;
        starting = true;
        lockRequested = false;
        abortReason = "locked";
        const gen = bumpGeneration();
        let ready!: { res: () => void; rej: (e: Error) => void };
        const active = new Promise<void>((res, rej) => { ready = { res, rej }; });
        rejectPair = ready.rej;
        active.catch(() => {}); // settled before anyone awaits it (lock during start): not unhandled
        let c: CoreClient | undefined;
        try {
          c = guardTraps(await core.pair(
            relayUrl,
            pageOrigin,
            DEVICE_NAME,
            (text) => {
              core.qrMatrix(text).then(
                (q) => { if (gen === generation) post({ t: "pairOffer", size: q.size, modules: qrRows(q.size, q.modules) }); },
                () => { if (gen === generation) closeBy(c, gen, "failed"); },
              );
            },
            (sas) => {
              if (gen !== generation) return;
              if (typeof sas === "string" && isSas(sas)) post({ t: "pairSas", sas });
              else closeBy(c, gen, "failed"); // malformed code: protocol error
            },
            (state, reason) => {
              if (gen !== generation) return;
              if (state === "pairing" || state === "awaitingApproval") post({ t: "pairState", state });
              else if (state === "active") ready.res();
              else if (state === "closed") {
                ready.rej(new Error(reason ?? "closed"));
                if (client === c && c) {
                  // The vault session ended: cache and keys are gone.
                  client = null;
                  themeSetting = "dark";
                  notifySetting = false;
                  notifyContent = "count";
                  emojiPrefs = NO_EMOJI_PREFS;
                  // A write of the ended session (even one that never answers) holds up nothing now.
                  resetEmojiWrites();
                  bumpGeneration();
                  linkingGen = null;
                  // The core is still running this callback: free the handle only once it
                  // returned (freeing it here would re-enter the wasm object). Once: the
                  // client is no longer `client`, so a repeated "closed" lands nowhere.
                  const closed = c;
                  queueMicrotask(() => closed.free?.());
                  postClosed(closeReason(reason));
                }
              }
            },
          ), trapped);
        } catch {
          if (gen === generation) postClosed("failed");
          return;
        } finally {
          starting = false;
        }
        if (gen !== generation) return;
        if (lockRequested) {
          lockRequested = false;
          bumpGeneration();
          await lockThenReport(c, abortReason);
          return;
        }
        client = c;
        pairing = c;
        try {
          await active;
        } catch (e) {
          if (gen === generation) {
            // Denied, cancelled or failed before the vault approved.
            client = null;
            themeSetting = "dark";
            notifySetting = false;
            notifyContent = "count";
            emojiPrefs = NO_EMOJI_PREFS;
            // A write of the ended session (even one that never answers) holds up nothing now.
            resetEmojiWrites();
            bumpGeneration();
            c.free?.();
            postClosed(closeReason(e instanceof Error ? e.message : undefined));
          }
          return;
        } finally {
          if (pairing === c) pairing = null;
        }
        if (gen !== generation) return;
        if (await c.isLinked()) await goOnline(c, gen);
        else if (gen === generation) {
          await loadTheme(c);
          await loadNotify(c);
          if (gen === generation) postUnlocked("link");
        }
        return;
      }
      case "confirmSas":
      case "cancelPairing": {
        // Only for the session still comparing codes (not yet active).
        const c = pairing;
        if (!c) return;
        try {
          await (cmd.t === "confirmSas" ? c.confirmSas() : c.cancelPairing());
        } catch {
          // Refused (no code yet, already cancelled, already active or closed): the
          // session reports its state; nothing to do here.
        }
        return;
      }
      case "startLinking": {
        const c = client;
        if (!c || linkingGen === generation) return;
        const gen = generation;
        linkingGen = gen;
        post({ t: "linkStatus", status: "waiting" });
        try {
          await c.startLinking(cmd.deviceName, cmd.withHistory, cmd.historyDays, (url) => {
            core.qrMatrix(url).then(
              (q) => { if (gen === generation) post({ t: "qr", size: q.size, modules: qrRows(q.size, q.modules) }); },
              (e) => { if (gen === generation) fail("link", e); },
            );
          });
        } catch (e) {
          if (gen === generation) {
            post({ t: "linkStatus", status: "error" });
            fail("link", e);
          }
          return;
        } finally {
          if (linkingGen === gen) linkingGen = null;
        }
        if (gen === generation) await goOnline(c, gen);
        return;
      }
      case "closeConversation":
        // Nothing is open: no reloads for it, and the notifier shows it again (R9).
        openConv = null;
        return;
      case "openConversation":
      case "loadMore": {
        const c = client;
        if (!c) return;
        const gen = generation;
        if (cmd.t === "openConversation") openConv = { id: cmd.convId, gen };
        const before = cmd.t === "loadMore" ? cmd.before : Number.NaN;
        try {
          const raw = parseJson(await c.messages(cmd.convId, before, PAGE_SIZE));
          const opened = cmd.t === "openConversation";
          if (gen === generation) postMessages(cmd.convId, raw, opened, opened);
        } catch (e) {
          if (gen !== generation) return;
          // An open that failed still ends the chat's "Loading..." (before the error, which
          // the chat then shows).
          if (cmd.t === "openConversation") postMessages(cmd.convId, [], true, true);
          fail("core", e);
        }
        return;
      }
      case "sendText": {
        // One at a time per chat, in the order they came: the core stores them in the order
        // typed; a slow send in one chat never holds up another. The session is the one it
        // came in (a lock meanwhile drops it).
        const c = client;
        const gen = generation;
        const run = (textSends.get(cmd.convId) ?? Promise.resolve()).then(() => sendText(cmd, c, gen));
        const tail = run.catch(() => {});
        textSends.set(cmd.convId, tail);
        void tail.then(() => { if (textSends.get(cmd.convId) === tail) textSends.delete(cmd.convId); });
        await run;
        return;
      }
      case "retryGroupSend": {
        const c = client;
        const done = { t: "retryDone", convId: cmd.convId, messageId: cmd.messageId } as const;
        // No session: answer anyway, so the Retry button comes back.
        if (!c) { post(done); return; }
        const gen = generation;
        try {
          const out = parseJson(await c.retryGroupSend(cmd.convId, cmd.messageId)) as
            { message?: unknown; persistError?: unknown } | null;
          if (gen !== generation) return;
          const m = out ? toMessage(out.message) : null;
          if (m && m.convId === cmd.convId) post({ t: "messages", convId: m.convId, items: [m], append: false });
          if (out && typeof out.persistError === "string" && out.persistError) {
            fail("send", NOT_SAVED_LOCALLY);
          }
        } catch (e) {
          if (gen !== generation) return;
          failSend(e);
        }
        post(done);
        return;
      }
      case "sendAttachment": {
        const c = client;
        // The file's buffer is taken out of the command: once the core has its copy (or
        // none will) it is zero-filled and no reference to it stays here, so that it is
        // collected while the send runs (memory rule: the core holds the file meanwhile).
        let bytes: ArrayBuffer | null = cmd.bytes;
        (cmd as { bytes: ArrayBuffer | null }).bytes = null;
        const wipe = (): void => {
          if (bytes) new Uint8Array(bytes).fill(0);
          bytes = null;
        };
        if (!c || !bytes) {
          wipe();
          // The shell's voice note is answered (its strip waits for an answer); the renderer's
          // queue handles a lock itself.
          if (cmd.voice) {
            post({ t: "attachmentSendFailed", convId: cmd.convId, error: c ? "empty attachment" : "locked", notSaved: false });
          }
          return;
        }
        const gen = generation;
        const convId = cmd.convId;
        // Answered by the lock if the generation ends first (bumpGeneration), else below.
        const voiceSend = cmd.voice ? { convId } : null;
        if (voiceSend) voiceSends.add(voiceSend);
        const onProgress = (sent: number, total: number): void => {
          if (gen !== generation) return;
          const now = Date.now();
          const last = progressAt.get(convId);
          if (sent !== total && last !== undefined && now - last < PROGRESS_INTERVAL_MS) return;
          progressAt.set(convId, now);
          post({ t: "attachmentProgress", convId, sent, total });
        };
        // The stored message's id, once per send (before its first progress).
        let started = false;
        const onStarted = (messageId: unknown): void => {
          if (gen !== generation || started || typeof messageId !== "string" || messageId.length < 1 ||
            messageId.length > LIMITS.id) return;
          started = true;
          post({ t: "attachmentSendStarted", convId, messageId });
        };
        let out: { message?: unknown; persistError?: unknown } | null;
        try {
          let pending: Promise<string>;
          try {
            pending = c.sendAttachment(convId, new Uint8Array(bytes), cmd.fileName, cmd.width, cmd.height,
              cmd.caption, cmd.retryOf, onProgress, onStarted, cmd.replyTo ?? null, mentionsJson(cmd.mentions),
              stylesJson(cmd.styles), voiceJson(cmd.voice));
          } finally {
            wipe();
          }
          out = parseJson(await pending) as { message?: unknown; persistError?: unknown } | null;
        } catch (e) {
          if (gen !== generation) return;
          if (voiceSend) voiceSends.delete(voiceSend);
          const f = attachmentSendError(e);
          // A refused second send must not reset the running upload's throttle.
          if (f.error !== "upload in progress") progressAt.delete(convId);
          post({ t: "attachmentSendFailed", convId, error: f.error, notSaved: f.notSaved });
          return;
        }
        if (gen !== generation) return;
        if (voiceSend) voiceSends.delete(voiceSend);
        progressAt.delete(convId);
        const m = out ? toMessage(out.message) : null;
        if (m) post({ t: "messages", convId: m.convId, items: [m], append: true });
        // The core's storage text never crosses: only whether it could not be saved.
        const notSaved = !!out && typeof out.persistError === "string" && out.persistError !== "";
        post({ t: "attachmentSendDone", convId, notSaved });
        return;
      }
      case "react":
      case "edit":
      case "delete":
      case "retry": {
        const c = client;
        const { t: action, convId, msgId } = cmd;
        // No session: answered anyway, so the renderer's action does not stay pending.
        if (!c) {
          post({ t: "actionFailed", action, convId, msgId, error: "locked" });
          return;
        }
        const gen = generation;
        let raw: string;
        try {
          raw = await (cmd.t === "react" ? c.sendReaction(msgId, cmd.emoji, cmd.remove)
            : cmd.t === "edit" ? c.sendEdit(msgId, cmd.text, mentionsJson(cmd.mentions), keepsJson(cmd.keep), stylesJson(cmd.styles))
            : cmd.t === "delete" ? c.sendDelete(msgId)
            : c.retryAction(msgId));
        } catch (e) {
          if (gen === generation) post({ t: "actionFailed", action, convId, msgId, error: actionError(e) });
          return;
        }
        if (gen !== generation) return;
        // The core took the action (its local effect comes as "messageUpdated"); an answer
        // that cannot be read is never taken as "sent".
        const status = parseCoreActionAnswer(parseJson(raw)) ?? "queued";
        post({ t: "actionDone", action, convId, msgId, status });
        return;
      }
      case "members": {
        const c = client;
        const gen = generation;
        let items: MemberView[] | null = null;
        try {
          if (c) items = parseCoreMembers(parseJson(await c.groupMembers(cmd.convId)));
        } catch {
          // No list (a direct chat, no group state) or a failure: answered as failed below.
        }
        // A failure carries no items: the shell keeps the chat's handles from the last answer.
        if (gen === generation) post(items === null ? { t: "members", convId: cmd.convId, failed: true } : { t: "members", convId: cmd.convId, items });
        return;
      }
      case "cancelAttachmentSend": {
        const c = client;
        if (!c) return;
        try {
          c.cancelAttachmentSend(cmd.convId);
        } catch {
          // Nothing ran: nothing to cancel.
        }
        return;
      }
      case "removeFailedMessage": {
        const c = client;
        // No session: answered anyway, so the renderer's Remove does not stay pending.
        if (!c) {
          post({ t: "error", where: "remove", code: "failed", message: REMOVE_REFUSED_TEXT });
          return;
        }
        const gen = generation;
        try {
          // Success: "messageRemoved" and "conversationUpdated" come from the core.
          await c.removeFailedMessage(cmd.convId, cmd.messageId);
        } catch (e) {
          if (gen === generation) post({ t: "error", where: "remove", code: "failed", message: removeFailedText(e) });
        }
        return;
      }
      case "openAttachment": {
        const c = client;
        // No session: answer anyway, so the shell's in-flight slot is released.
        if (!c) post({ t: "attachmentError", msgId: cmd.msgId, index: cmd.index, code: "network", purpose: cmd.purpose, seq: cmd.seq });
        else await openAttachment(c, generation, cmd.msgId, cmd.index, cmd.purpose, cmd.seq);
        return;
      }
      case "keepAttachment":
      case "unkeepAttachment": {
        // Always answered (keepDone, after a failure's error), so the shell's in-flight
        // count goes down; an old session's answer is dropped (the shell forgot it).
        const c = client;
        const done = { t: "keepDone", msgId: cmd.msgId, index: cmd.index } as const;
        if (!c) {
          post({ t: "attachmentError", msgId: cmd.msgId, index: cmd.index, code: "network" });
          post(done);
          return;
        }
        const gen = generation;
        try {
          await (cmd.t === "keepAttachment" ? c.keepAttachment(cmd.msgId, cmd.index) : c.unkeepAttachment(cmd.msgId, cmd.index));
        } catch (e) {
          if (gen === generation) post({ t: "attachmentError", msgId: cmd.msgId, index: cmd.index, code: attachmentCode(e) });
        }
        if (gen === generation) post(done);
        return;
      }
      case "setAutoKeep": {
        const c = client;
        if (!c) return;
        const gen = generation;
        try {
          await c.setAutoKeep(cmd.convId, cmd.on);
        } catch (e) {
          if (gen === generation) fail("core", e);
        }
        return;
      }
      case "setTheme": {
        const c = client;
        if (!c) return;
        const gen = generation;
        themeWrites++;
        try {
          await c.setTheme(cmd.mode);
          if (gen !== generation) return;
          themeSetting = cmd.mode;
        } catch (e) {
          if (gen !== generation) return;
          fail("core", e);
        }
        post({ t: "themeSetting", setting: themeSetting });
        return;
      }
      case "setNotify": {
        const c = client;
        if (!c) return;
        const gen = generation;
        const nth = ++notifyWrites;
        try {
          // Off is never held back.
          if (cmd.on) {
            const stored = await contentWrite;
            // A later setNotify (off) wins over this waiting one.
            if (gen !== generation || nth !== notifyWrites) return;
            if (!stored) {
              // Fail closed: on already (the shell may show off) is switched off.
              if (notifySetting) {
                notifySetting = false;
                await c.setNotify(false);
                if (gen !== generation || nth !== notifyWrites) return;
              }
              post({ t: "notifySetting", on: false });
              return;
            }
          }
          await c.setNotify(cmd.on);
          // Superseded: the later setNotify reports.
          if (gen !== generation || nth !== notifyWrites) return;
          notifySetting = cmd.on;
        } catch (e) {
          if (gen !== generation) return;
          fail("core", e);
        }
        post({ t: "notifySetting", on: notifySetting });
        return;
      }
      case "setNotifyContent": {
        const c = client;
        if (!c) return;
        const gen = generation;
        notifyContentWrites++;
        // Called at once; a synchronous throw (a wasm trap) becomes a rejection.
        const write = new Promise<void>((res, rej) => { c.setNotifyContent(cmd.content).then(res, rej); });
        contentWrite = write.then(() => true, () => false);
        try {
          await write;
          if (gen !== generation) return;
          notifyContent = cmd.content;
        } catch (e) {
          if (gen !== generation) return;
          fail("core", e);
        }
        post({ t: "notifyContent", content: notifyContent });
        return;
      }
      case "useEmoji": {
        const emoji = cmd.emoji;
        await emojiWrite(emoji, null);
        return;
      }
      case "setSkinTone": {
        const tone = cmd.tone;
        await emojiWrite(null, tone);
        return;
      }
      case "skipHistory":
      case "stopHistory": {
        const c = client;
        const action = cmd.t === "skipHistory" ? "skip" : "stop";
        if (!c) {
          post({ t: "historyAction", action, ok: false });
          return;
        }
        const gen = generation;
        let ok = true;
        try {
          // A skip can race a lock and fail: the UI shows that, it never assumes success.
          await (cmd.t === "skipHistory" ? c.skipHistory() : c.stopHistory());
        } catch {
          ok = false;
        }
        // A skip refused after it ended the wait (the download had just begun) also
        // ended this session's transfer: its last phase is stale. Ask the core.
        const halted = !ok && cmd.t === "skipHistory" && await historyHalted(c);
        if (gen !== generation) return;
        post({ t: "historyAction", action, ok });
        if (halted) post({ t: "historyHalted" });
        return;
      }
      case "composing": {
        // Only for the chat the shell opened in this session; the core owns every timer and send.
        const c = client;
        const open = openConv;
        if (!c || !open || open.id !== cmd.convId || open.gen !== generation) return;
        await c.composing(cmd.convId, cmd.hasText).catch(() => {});
        return;
      }
      case "declineCall": {
        // The shell lets only a ringing chat's Decline through; the core checks again (no call:
        // "no call"). Success shows as the ring's end (callRingEnded); a failure is a fixed code.
        const c = client;
        const { convId } = cmd;
        if (!c) {
          post({ t: "declineFailed", convId, code: "locked" });
          return;
        }
        const gen = generation;
        try {
          await c.declineCall(convId);
        } catch (e) {
          if (gen === generation) post({ t: "declineFailed", convId, code: declineError(e) });
        }
        return;
      }
      case "pinChat":
      case "unpinChat": {
        // The shell lets only a known chat through; the core checks the id and the limit.
        // Success shows as the core's conversationUpdated; a failure is a fixed code. Either
        // answer of this session also ends the renderer's wait: a resolved one with a fixed
        // pinDone (no pin state), as that update may not come (the removed open chat's is
        // dropped; an unchanged account sends none).
        const c = client;
        const { convId } = cmd;
        const pinned = cmd.t === "pinChat";
        if (!c) {
          post({ t: "pinFailed", convId, pinned, code: "locked" });
          return;
        }
        // Only a chat of the current list is pinned (one removed on the phone is not); any
        // known chat may be unpinned, as the account may still hold its pin.
        if (pinned && !listed(convId)) {
          post({ t: "pinFailed", convId, pinned, code: "failed" });
          return;
        }
        if (pinsInFlight.has(convId)) return;
        const gen = generation;
        pinsInFlight.add(convId);
        try {
          await c.setPinned(convId, pinned);
          if (gen === generation) post({ t: "pinDone", convId });
        } catch (e) {
          if (gen === generation) post({ t: "pinFailed", convId, pinned, code: pinError(e) });
        } finally {
          if (gen === generation) pinsInFlight.delete(convId);
        }
        return;
      }
      case "markRead": {
        const c = client;
        if (!c) return;
        // Best effort: the next open or message tries again.
        await c.markConversationRead(cmd.convId).catch(() => {});
        return;
      }
      case "refreshGroup": {
        const c = client;
        if (!c) return;
        // A fetched state arrives as "conversationUpdated". A failure (no server time
        // yet, offline) shows a group without a stored state as "unavailable" (with a
        // Retry); the next open, message or send tries again too.
        const gen = generation;
        groupsOf(gen);
        refreshFailed.delete(cmd.convId);
        repostWaiting(gen, cmd.convId); // "Loading group…" while it runs
        let ok = true;
        await c.refreshGroup(cmd.convId).catch(() => { ok = false; });
        if (ok || gen !== generation) return;
        refreshFailed.add(cmd.convId);
        const cur = groupConvs.get(cmd.convId);
        if (cur?.sendState === "loading") repostSendState(gen, shown(gen, cur));
        return;
      }
      case "cancelAttachment": {
        const c = client;
        if (!c) return;
        try {
          c.cancelAttachment(cmd.msgId, cmd.index);
        } catch {
          // Nothing ran: nothing to cancel.
        }
        return;
      }
      case "mediaBacklog": {
        const c = client;
        if (!c) {
          post({ t: "mediaBacklog", status: "failed" });
          return;
        }
        const gen = generation;
        let table: ReturnType<typeof parseCoreMediaBacklog>;
        try {
          table = parseCoreMediaBacklog(parseJson(await c.mediaBacklog()));
        } catch {
          table = null;
        }
        if (gen !== generation) return;
        post(table ?? { t: "mediaBacklog", status: "failed" });
        return;
      }
      case "loadMedia": {
        const c = client;
        if (!c) {
          post({ t: "mediaLoadState", state: "failed" });
          return;
        }
        const gen = generation;
        let answer: ReturnType<typeof parseCoreLoadAnswer>;
        try {
          answer = parseCoreLoadAnswer(parseJson(await c.loadMedia(cmd.days, cmd.maxBytes)));
        } catch {
          answer = null;
        }
        if (gen !== generation) return;
        // A job exists: its progress (or "unreadable") first, so the UI shows it with Stop.
        if (answer === "alreadyRunning") await postMediaLoadStatus(c, gen);
        if (gen !== generation) return;
        post({ t: "mediaLoadState", state: answer ?? "failed" });
        return;
      }
      case "stopMediaLoad": {
        const c = client;
        if (!c) {
          post({ t: "mediaLoadState", state: "stopFailed" });
          return;
        }
        const gen = generation;
        let ok = true;
        try {
          await c.stopMediaLoad();
        } catch {
          ok = false;
        }
        if (gen === generation) post({ t: "mediaLoadState", state: ok ? "stopped" : "stopFailed" });
        return;
      }
      case "pictures": {
        const c = client;
        if (!c) return;
        // An empty view too: the core then forgets its view set and fetch queue (M3).
        await postPictures(c, generation, cmd.ids, true, cmd.open);
        return;
      }
      case "resetData": {
        const c = client;
        if (!c) return;
        const gen = generation;
        let ok = true;
        try {
          await c.resetData(cmd.confirm);
        } catch {
          ok = false;
        }
        // The core locked the session (its vault session may already have
        // reported "closed"): the outcome, then back to the pair screen.
        // The session ended meanwhile (a lock): the outcome still goes to the shell, which
        // asked for it, marked late so it ends nothing of a newer session.
        if (gen !== generation) {
          post({ t: "reset", ok, late: true });
          return;
        }
        post({ t: "reset", ok });
        if (client === c) await dropClient(c, "locked");
        return;
      }
      case "lock": {
        if (starting) lockRequested = true;
        const c = client;
        if (!c) return;
        await dropClient(c, "locked");
        return;
      }
    }
  }

  // Nothing is stored in the browser: start at the pair screen and pair at once.
  post({ t: "state", state: "pair" });
  void handle({ t: "pair" });

  return async (data: unknown) => {
    const cmd = parseShellCommand(data);
    if (cmd) {
      // The raw message is not held while the command runs (a file send's buffer must
      // be collectable once the core has its copy).
      data = undefined;
      await handle(cmd);
    } else {
      // A refused file send: its plaintext does not stay here either.
      const refused = rejectedSendBuffer(data);
      if (refused) new Uint8Array(refused).fill(0);
    }
  };
}

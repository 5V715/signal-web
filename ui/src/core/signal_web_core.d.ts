// SPDX-License-Identifier: AGPL-3.0-only
// Hand-written types for the wasm-pack output (`wasm-pack build core --target web`)
// as consumed by worker.ts. The real module is core/pkg/signal_web_core.js and is
// placed next to the built worker as ./core/signal_web_core.js (+ _bg.wasm) by the
// bundle step. Source of truth: core/src/wasm/mod.rs.

export default function init(moduleOrPath?: unknown): Promise<unknown>;

export class Client {
  private constructor();
  /**
   * Pair with a vault through the relay (`relayOrigin`: the relay's origin, ws(s):// or
   * http(s)://). `pageOrigin`: the page's `location.origin`; the vault must have been
   * created for app "signal-web" at it, else "closed" with reason "wrong app" before the
   * phone asks anything. Resolves at once with the handle; the session runs in the background:
   * onOffer gets the QR text for the phone, onSas the 6-digit code to compare, onState
   * "pairing" | "awaitingApproval" | "active" and finally "closed" with a reason (cache
   * and buffered writes are gone). "active" needs both the vault's approval and the
   * user's confirmSas() (either order); cancelPairing() ends it with reason "denied".
   * Nothing is persisted in the browser.
   */
  static pair(
    relayOrigin: string,
    pageOrigin: string,
    deviceName: string,
    onOffer: (qrText: string) => void,
    onSas: (sas: string) => void,
    onState: (state: "pairing" | "awaitingApproval" | "active" | "closed", reason?: string) => void,
  ): Promise<Client>;
  /** The user saw the same code on the phone ("Codes match"). Rejects before onSas. */
  confirmSas(): Promise<void>;
  /**
   * The user cancelled the code comparison; the session closes with "denied" (cancel wins
   * until "active"). Rejects once the session is active or closed.
   */
  cancelPairing(): Promise<void>;
  isLinked(): Promise<boolean>;
  /**
   * Link as a secondary device; onUrl gets the QR URL. With `withHistory` the QR offers the
   * phone's history transfer ("backup5"); it then runs inside connect() and emits
   * `{"type":"historyProgress","phase","done","total","detail"}` events: phase "waiting" |
   * "downloading" | "verifying" | "importing" | "done" | "failed"; detail null or one of
   * "no_history" | "relink" | "expired" | "unverified" | "too_large" | "partial". A "done"
   * event also has `"older"` (chat items of any kind sent before the window, not imported, not
   * in total) when that count is > 0. `windowDays`: how much history to import, null or
   * undefined = everything, else a number that is exactly 7, 45 or 365 (no rounding); anything
   * else, a string such as "45" included, rejects before linking starts.
   */
  startLinking(
    deviceName: string,
    withHistory: boolean,
    windowDays: number | null | undefined,
    onUrl: (url: string) => void,
  ): Promise<void>;
  /**
   * JSON `{"running": boolean, "progress": null | {"phase", "done", "total", "detail"}}`:
   * whether a history transfer runs and its last progress in this session ("progress" of a
   * "done" step also has "older" when > 0, as in historyProgress).
   */
  historyStatus(): Promise<string>;
  /** End the history transfer and delete its vault state and key; rejects when locked. */
  skipHistory(): Promise<void>;
  /**
   * Stop this session's history transfer, keeping its vault state and key: the next unlock
   * resumes it. Resolves also when none runs; rejects when locked.
   */
  stopHistory(): Promise<void>;
  /**
   * Cancel the open and keep of attachment `index` of `msgId` in progress (they reject with
   * "cancelled"; an open caches nothing, a keep deletes what it wrote). No-op when none runs.
   */
  cancelAttachment(msgId: string, index: number): void;
  /**
   * Start the connection loop; `onEvent(json)` gets every event. Among them
   * `{"type":"reactionNotify","convId","messageId"}` (no emoji, name or reactor; `messageId` is
   * our message, for notificationText): someone
   * else added a reaction to our outgoing message in `convId`, after the commit that stored it
   * and after its "messageUpdated" (facts 5.11; never for a removal, our own, a sync transcript
   * or the history import).
   */
  connect(onEvent: (json: string) => void): Promise<void>;
  /**
   * The user saw conversation `convId`: its unread incoming messages are marked read (one
   * vault commit; "messageUpdated"/"conversationUpdated" events follow) and a read sync goes
   * to our own devices; with the account's read receipt setting on, read receipts to the
   * senders are queued in the same commit (the vault's retry queue sends them). Resolves also
   * when nothing was unread.
   */
  markConversationRead(convId: string): Promise<void>;
  /**
   * The user is composing in chat `convId`; `hasText`: the draft is not empty. Resolves
   * `undefined`, also when locked, not linked, with the typing setting off, for a chat the core
   * does not have or a message request (nothing happens then); rejects on a storage error
   * (reading the setting, the chat or its acceptance).
   */
  composing(convId: string, hasText: boolean): Promise<void>;
  /**
   * The user declined the call ringing in chat `convId` (core `Client::decline_call`): a hangup
   * to the caller, or for a group ring a declined ring response to our own devices, as a linked
   * Desktop. Resolves `null` (the ring ends with a "callRingEnded" event); rejects with an
   * Error whose message is exactly "no call", "locked" or "send failed", never an id or name.
   */
  declineCall(convId: string): Promise<null>;
  /**
   * Pin (`pinned` true) or unpin chat `convId` (core `Client::set_pinned`): written to the
   * storage service, so the phone and every linked device follow. Resolves `null` once saved
   * (the pin shows with a "conversationUpdated" event); rejects with an Error whose message is
   * exactly "full", "unavailable", "locked" or "failed", never an id or name.
   */
  setPinned(convId: string, pinned: boolean): Promise<null>;
  /**
   * Delete all signal-web data from the vault, then lock. Only proceeds when `confirm` is
   * exactly "RESET"; rejects otherwise (nothing changes) or when the wipe failed (locked anyway).
   */
  resetData(confirm: string): Promise<void>;
  conversations(): Promise<string>;
  messages(convId: string, beforeTs: number, limit: number): Promise<string>;
  /**
   * Send a text: JSON `{"message","syncOk","persistError","notDelivered"}` (`notDelivered`:
   * a count for a group, null for a direct chat; no member ids). A group send refused by the
   * stored group state rejects with an Error whose message is exactly "not-member" |
   * "admins-only" | "pending" | "ended"; other failures keep their own text.
   * `replyTo`: null/absent, or the id of a message of this chat (from its view) to quote;
   * `mentions`: null/absent, or JSON `[{"start","length","member"}]` (UTF-16 offset of a
   * U+FFFC placeholder, `length` 1, `member` a handle from groupMembers). A bad target
   * rejects with "bad reply target", a malformed, forged or stale mention with "bad mention";
   * nothing is stored or sent then. A send that stored a `Failed` record (and emitted it)
   * rejects with an Error that also has `recordId` (string): that record's message id, the
   * same opaque id its message view carries; the message text stays the fixed one.
   * `styles`: null/absent, or JSON `[{"start","length","style"}]` (UTF-16 offsets; `style` one
   * of "bold", "italic", "spoiler", "strikethrough", "monospace"); a malformed or misplaced one
   * rejects with "bad range" before anything is stored or sent.
   */
  sendText(convId: string, text: string, replyTo?: string | null, mentions?: string | null, styles?: string | null): Promise<string>;
  /**
   * React to message `msgId` (from a view) with `emoji` (one of Desktop's), or with `remove`
   * take our reaction `emoji` back. Applied locally at once ("messageUpdated"), then sent:
   * JSON `{"status":"sent"|"queued"}` ("queued": the vault's retry queue sends it, for up to
   * 24 h). Rejects with an Error whose message is exactly one of "bad target" | "not own
   * message" | "too old" | "too many edits" | "not editable" | "note to self" | "bad emoji" |
   * "no reaction" | "send queue full" | "not sent" | "nothing to retry" | "group ended" |
   * "not a member" | "pending" | "bad mention" | "empty message" | "message body too long" |
   * "bad range" | "locked" | "send failed"; nothing is stored or sent then.
   */
  sendReaction(msgId: string, emoji: string, remove: boolean): Promise<string>;
  /**
   * Edit our message `msgId` to `text` (`mentions` as sendText). `keeps`: JSON
   * `[{"start","from"}]` of ranges of the newest version kept at `start` of the new text (the
   * core copies its own range at `from`; "bad range" when it does not fit). `styles`: as
   * sendText, the edit's own style ranges in the new text (a kept style also among them is taken
   * once); given, even "[]", the target's spoilers need not be kept (the UI's guard decides);
   * null/absent, every spoiler must be kept as before. Applied locally at once, then sent;
   * resolves and rejects like sendReaction.
   */
  sendEdit(msgId: string, text: string, mentions?: string | null, keeps?: string | null, styles?: string | null): Promise<string>;
  /**
   * Delete our message `msgId` for everyone: wiped locally at once and committed, then sent.
   * Resolves and rejects like sendReaction.
   */
  sendDelete(msgId: string): Promise<string>;
  /**
   * Send a failed action on `msgId` again: an edit that gave up ("Retry Send", the same edit)
   * or a delete that gave up ("Retry Delete for Everyone", within 24 h). Resolves and rejects
   * like sendReaction ("nothing to retry" for anything else).
   */
  retryAction(msgId: string): Promise<string>;
  /**
   * The members of group `convId` a mention can name: JSON `[{"handle","name"}]` (our full
   * fellow members, sorted by name; `handle` is opaque, 32 lowercase hex characters, valid
   * for this session and this group only, never an id). Rejects with "no member list" for a
   * direct chat or a group without stored state.
   */
  groupMembers(convId: string): Promise<string>;
  /**
   * Resend group message `messageId` of `convId` to the members it did not reach. Resolves
   * and rejects like sendText ("nothing to retry" when nothing is left to resend; "retry in
   * progress" while another retry of the message, or its removeFailedMessage, runs).
   */
  retryGroupSend(convId: string, messageId: string): Promise<string>;
  /**
   * Send a file to `convId` with `caption` as the message text: the core sniffs its type
   * (the caller's is never trusted), encrypts, uploads and sends it, then keeps its own copy.
   * `bytes` (1 to 102,224,512 bytes: the largest file whose encrypted size fits the 100 MiB
   * upload cap) is copied into wiped memory and zero-filled before this returns, whatever
   * the outcome. `fileName`: null or the name (dropped for images and videos); `width` /
   * `height`: integers 0..65535 (0: unknown). `retryOf`: a failed direct message to send
   * again (group messages whose upload succeeded: retryGroupSend). `onProgress(sent, total)`:
   * encrypted bytes of the blob's size that left the relay socket's send buffer (`total`
   * only once the CDN confirmed the upload). `onStarted(messageId)`: called once with the
   * stored message's id when the send has passed its checks (a new message: after its
   * "Not sent" record is committed, before the first upload byte; `retryOf`: that id); never
   * when the send is refused first. A throw of either callback is ignored. At most one
   * upload per conversation (cancelAttachmentSend cancels it while it uploads). Resolves like sendText ("message" is
   * null when the message was delivered but its disappearing timer removed it meanwhile); rejects with an
   * Error whose message is a fixed string only: a C3 code as sendText, "too-large",
   * "cancelled", "upload in progress", "network", "locked", "identity changed", another of
   * ATTACHMENT_SEND_ERRORS (protocol.ts), or "send failed"; optionally followed by
   * "; the failed message could not be saved". `replyTo` / `mentions` / `styles`: as sendText,
   * over the caption (ignored with `retryOf`, which resends the stored quote and ranges); a bad
   * one rejects with "bad reply target" / "bad mention" / "bad range" before anything is stored
   * or uploaded. `voice`: null/absent, or a voice note from the shell as JSON
   * `{"waveform":[u8…],"durationS":number}` (at most 1024 bytes, at most 100 waveform bytes,
   * 0 < durationS <= 3601), parsed before the bytes are used: the bytes must be MP3, with no
   * file name, caption, mentions or styles; it goes as Desktop sends one ("audio/mpeg", flag
   * VOICE_MESSAGE, waveform and duration). Anything else rejects with "bad voice note" before
   * anything is stored or uploaded (with `retryOf` a well-formed one is not used: a retry
   * resends the stored waveform and duration).
   */
  sendAttachment(convId: string, bytes: Uint8Array, fileName: string | null, width: number, height: number,
    caption: string | null, retryOf: string | null, onProgress: (sent: number, total: number) => void,
    onStarted: (messageId: string) => void, replyTo?: string | null, mentions?: string | null,
    styles?: string | null, voice?: string | null): Promise<string>;
  /**
   * Cancel the running sendAttachment upload of `convId`: it rejects with "cancelled",
   * nothing is sent and the message is stored failed. Acts only during the upload: once the
   * upload finished the send completes and a cancel is ignored. No-op when none runs.
   */
  cancelAttachmentSend(convId: string): void;
  /**
   * Remove the outgoing failed message `messageId` of `convId` and what hangs off it;
   * "messageRemoved" then "conversationUpdated" follow. No network. Rejects with an Error
   * whose message is exactly one of "not removable" (missing, incoming or not failed) |
   * "upload in progress" (an upload of `convId` runs, or a retry of that message runs) |
   * "locked" | "remove failed".
   */
  removeFailedMessage(convId: string, messageId: string): Promise<void>;
  /**
   * Decrypt attachment `index` of message `msgId` (downloaded on demand, cached in memory).
   * `bytes` is a fresh copy owned by the caller. Rejects with an Error whose message is
   * exactly one of "gone" | "network" | "damaged" | "tooLarge" | "notFound" | "unavailable"
   * (transferred history without its media) | "cancelled" (cancelAttachment).
   */
  openAttachment(msgId: string, index: number): Promise<{ bytes: Uint8Array; contentType: string }>;
  /**
   * Keep attachment `index` of message `msgId` in the vault (decrypted, chunked; read back
   * by openAttachment without the CDN). Resolves once complete (or if already kept); a
   * "messageUpdated" event follows with `kept: true`. Rejects with an Error whose message is
   * exactly one of "gone" | "network" | "damaged" | "tooLarge" | "notFound" | "capReached" |
   * "unavailable" | "cancelled".
   */
  keepAttachment(msgId: string, index: number): Promise<void>;
  /** Delete the kept copy ("messageUpdated" with `kept: false`). Rejects like keepAttachment. */
  unkeepAttachment(msgId: string, index: number): Promise<void>;
  /**
   * "Keep media automatically" for conversation `convId` ("conversationUpdated" follows).
   * Incoming attachments are then kept in the background while connected; when the kept
   * media reach their cap, the event `{"type":"keepCapReached"}` is emitted once per
   * session. Rejects like keepAttachment ("notFound": no such conversation).
   */
  setAutoKeep(convId: string, on: boolean): Promise<void>;
  /**
   * The UI opened group chat `convId`: refresh its group state from the storage service
   * when missing or stale (one fetch in flight per group). Resolves "fetched" (a
   * "conversationUpdated" event carries the new title and timer) or "fresh". Rejects with
   * an Error whose message is a fixed string only (no ids, titles or keys).
   */
  refreshGroup(convId: string): Promise<string>;
  /**
   * The stored pictures of conversations `ids` (at most 50; the first is the open chat, then
   * the list rows in order), each id once: `bytes` a fresh copy of a JPEG, PNG or WebP, or
   * null (show the initial). Missing and stale pictures are fetched in the background while
   * connected (rate-limited); a changed one is reported as the event
   * `{"type":"pictureUpdated","convId"}`. `queue`: true for the renderer's view (it becomes
   * the remembered view set and replaces the fetch queue; an empty list clears both), false to
   * only serve (the answer to pictureUpdated: view and queue stay). `open`: ids[0] is the open
   * chat (kept with the view set); only then are an open group's senders queued. Rejects with
   * a fixed message only (no ids, paths or keys).
   */
  getPictures(ids: string[], queue: boolean, open: boolean): Promise<Array<{ convId: string; bytes: Uint8Array | null }>>;
  /**
   * The media picker's table, as JSON: `{"status":"waitingForServerTime"}` (no fresh Signal
   * server time yet; ask again once connected) or `{"status":"ready","days":[{"daysBack",
   * "count","bytes"}],"remainingCapBytes","maxDays","damaged"}` (one entry per day, daysBack
   * 1..maxDays in order, not cumulative). Runs the one-time media index backfill first,
   * emitting `{"type":"mediaBackfillProgress","conversationsDone","conversationsTotal",
   * "messagesDone"}`. Rejects when locked or not linked.
   */
  mediaBacklog(): Promise<string>;
  /**
   * Start loading the last `days` days (1..45) of history media, newest first, at most
   * `maxBytes` (never past the kept media cap). Resolves with JSON `{"status":
   * "waitingForServerTime" | "alreadyRunning" | "nothingToLoad"}` (nothing written) or
   * `{"status":"started","total","bytesTotal"}`. Then `{"type":"mediaLoadProgress","done",
   * "total","bytesDone","bytesTotal","failed"}` per attachment and finally
   * `{"type":"mediaLoadDone","kept","failed"}`. Rejects unless days is an integer in 1..45
   * and maxBytes a finite non-negative integer, or when locked.
   */
  loadMedia(days: number, maxBytes: number): Promise<string>;
  /** Stop the media load (its job is deleted; kept media and auto-keep stay). */
  stopMediaLoad(): Promise<void>;
  /**
   * JSON `null` or `{"done","total","bytesDone","bytesTotal","failed"}` of the media load in
   * progress (it resumes after a reload).
   */
  mediaLoadStatus(): Promise<string>;
  /** The theme choice ("dark" when none was set or an earlier build stored "system"). */
  getTheme(): Promise<"light" | "dark">;
  /** Store the theme choice in the vault; rejects for any other string or when locked. */
  setTheme(mode: "light" | "dark"): Promise<void>;
  /** Whether notifications are on (false when none was set); rejects when locked or the record is unreadable. */
  getNotify(): Promise<boolean>;
  /** Store the notifications setting in the vault; rejects when locked. */
  setNotify(on: boolean): Promise<void>;
  /** What notifications show: "count" (when none was set), "name" or "message"; rejects when locked or unreadable. */
  getNotifyContent(): Promise<string>;
  /** Store what notifications show; rejects for any other string or when locked. */
  setNotifyContent(content: string): Promise<void>;
  /** The emoji settings: JSON `{"skinTone": null | 0..5, "recents": [parent, ...]}`; rejects when locked or unreadable. */
  getEmojiPrefs(): Promise<string>;
  /** An emoji was used: its parent goes first in the recents; answers like getEmojiPrefs. Rejects for a non-emoji or when locked. */
  useEmoji(emoji: string): Promise<string>;
  /**
   * Several uses (a JSON array of emoji, applied in order as useEmoji) and the newest skin tone
   * (absent: none) as one write; answers like getEmojiPrefs. Rejects for no change, more than 32
   * uses, any non-emoji or tone, or when locked.
   */
  updateEmoji(uses: string, tone?: number): Promise<string>;
  /** Store the default skin tone (0..5); answers like getEmojiPrefs. Rejects for any other number or when locked. */
  setEmojiSkinTone(tone: number): Promise<string>;
  /**
   * The notification's text for message `msgId` of `convId` (`reaction`: for the newest
   * reaction from someone else to it) by the stored setting: JSON `{"title","body"}`, null
   * for the fixed text, or false when there is nothing to notify for (gone, deleted, ours, no
   * reaction left). Rejects when locked.
   */
  notificationText(convId: string, msgId: string, reaction: boolean): Promise<string | null | false>;
  lock(): Promise<void>;
  free(): void;
}

export function qrMatrix(text: string): Promise<{ size: number; modules: Uint8Array }>;

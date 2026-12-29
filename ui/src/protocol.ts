// SPDX-License-Identifier: AGPL-3.0-only
// The typed message set between the three compartments, and its validators.
//
//   renderer --RendererAction--> shell --ShellCommand--> worker
//   renderer <--ViewUpdate------ shell <--WorkerEvent--- worker
//
// Every message crossing a compartment boundary goes through a parse*
// function first. Parsers return a fresh object holding only known fields
// (or null): nothing else of the input survives, inherited properties are
// ignored. This file is inlined into the renderer, so it must stay
// dependency-free, but for the generated emoji table (emoji-set.ts, static data).

import { SKIN_TONES, isTableEmoji, parentOf, type SkinTone } from "./emoji-set.js";

export type Screen = "pair" | "link" | "chats" | "otherTab" | "integrityAlert";
export type CoreState = "pair" | "link" | "chats";
/**
 * Why a vault session ended; the renderer shows fixed text per reason (core text is never forwarded).
 * "wrongApp": the vault was created for another app or page origin and refused the session.
 */
export type CloseReason = "terminated" | "denied" | "locked" | "failed" | "wrongApp";
/** Pairing progress reported by the worker ("active" is `state: chats|link`). */
export type PairProgress = "pairing" | "awaitingApproval";
export type MessageStatus = "received" | "sent" | "delivered" | "read" | "failed";
/**
 * A theme: the stored choice and the theme in effect (dark when none is stored, before
 * unlock and after lock). An earlier build's stored "system" reads as dark in the core.
 */
export type ThemeMode = "light" | "dark";

/**
 * The layout the shell computed from its top window's media queries (ui/src/nav.ts):
 * single-pane phone, two-pane tablet, or desktop (today's layout).
 */
export type Layout = "phone" | "tablet" | "desktop";
export const LAYOUTS: readonly Layout[] = Object.freeze(["phone", "tablet", "desktop"] as const);
/** The levels the renderer opens over the chat list, lowest first (rank = index). */
export type NavLevel = "chat" | "viewer" | "sheet";
export const NAV_LEVELS: readonly NavLevel[] = Object.freeze(["chat", "viewer", "sheet"] as const);
/** What a user back can land on: the chat list, or a level. */
const NAV_TOPS: readonly ("list" | NavLevel)[] = Object.freeze(["list", ...NAV_LEVELS]);

/**
 * What a notification shows (facts 6.13): Desktop's stored `NotificationSetting` values
 * (`services/notifications.dom.ts` L125-130): "count" No name or content (the default),
 * "name" Name only, "message" Name, content, and actions.
 */
export type NotifyContent = "count" | "name" | "message";
export const NOTIFY_CONTENTS: readonly NotifyContent[] = Object.freeze(["count", "name", "message"] as const);

/**
 * Whether a group chat may send (core `SendState`, constraint C3). "unavailable" is the
 * worker's: the group state could not be fetched and none is stored.
 */
export type SendState = "ok" | "loading" | "unavailable" | "not-member" | "admins-only" | "pending" | "ended";
/** The C3 refusals of a group send (the core's fixed codes). */
export type SendRefusal = "not-member" | "admins-only" | "pending" | "ended";

/** Mirrors core/src/model.rs `Conversation` (JSON, camelCase). */
export interface Conversation {
  id: string;
  kind: "direct" | "group";
  title: string;
  lastTs: number;
  unread: number;
  /** Keep this conversation's media automatically. */
  autoKeep: boolean;
  /** Groups only (always set for them): whether the composer may send. */
  sendState?: SendState;
  /**
   * Direct chats only, present only as `true`: our own conversation, shown as Desktop's
   * "Note to Self" (facts 6.16) with the notepad avatar, never under its id or our name.
   */
  noteToSelf?: true;
  /**
   * Any kind, present only for a pinned chat: its index (an integer from 0 to
   * MAX_PINNED - 1) in the pins the phone set (facts 7.8), for the "Pinned" group. A
   * pinned chat with no messages yet is listed as an empty placeholder, shaped as any.
   */
  pinned?: number;
}

/** The core's bound on pinned chats (core `MAX_PINNED`): an index is below it. */
export const MAX_PINNED = 32;

/**
 * Typing indicators (facts 11): the shell runs Desktop's draft path on the renderer's reports: a
 * report settles after COMPOSING_DEBOUNCE_MS without another (`debounce(saveDraft, 100)`), and a
 * settled "has text" is forwarded at most once per COMPOSING_MS with a trailing call
 * (`throttle(bumpTyping, 300)`, lodash's); the renderer keeps at most MAX_TYPERS_PER_CHAT typers
 * in each of at most MAX_TYPING_CHATS chats (a new one past that is dropped).
 */
export const COMPOSING_DEBOUNCE_MS = 100;
export const COMPOSING_MS = 300;
export const MAX_TYPERS_PER_CHAT = 32;
export const MAX_TYPING_CHATS = 64;

/** A typer: a lowercase canonical ACI UUID (the core's service id string of an ACI). */
const TYPER_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Mirrors core/src/model.rs `AttachmentView` (JSON, camelCase): preview metadata
 * only; the attachment key, digest and CDN location never leave the core.
 */
export interface AttachmentView {
  /** Position in the message's attachment list. */
  index: number;
  contentType: string;
  fileName: string | null;
  size: number;
  width: number;
  height: number;
  blurHash: string | null;
  caption: string | null;
  /** The decrypted bytes are kept in the vault. */
  kept: boolean;
  /**
   * A voice message (flag VOICE_MESSAGE, or legacy audio without a file name); only ever
   * `true`. The flag can sit on any type: the player is chosen by `isAudioType`, never by this.
   */
  voice?: true;
  /** The sender's audio waveform: 1..LIMITS.waveform integers 0 (silence) .. 255 (loudest). */
  waveform?: number[];
  /** The sender's audio duration in milliseconds, an integer 0..LIMITS.durationMs. */
  durationMs?: number;
}

/**
 * Desktop's audio test (`MIME.isAudio`, ts/types/MIME.std.ts L51-52; `isAudio`,
 * ts/util/Attachment.std.ts L190-197): an `audio/` type that does not end with `aiff`.
 * Parameters and case are ignored, as `imageType` does; an empty subtype is no audio type.
 */
export function isAudioType(ct: string): boolean {
  const base = (ct.split(";")[0] ?? "").trim().toLowerCase();
  return base.startsWith("audio/") && base.length > "audio/".length && !base.endsWith("aiff");
}

/** Mirrors core/src/model.rs `MessageView` (JSON, camelCase). */
export interface Message {
  id: string;
  convId: string;
  sender: string;
  ts: number;
  body: string;
  outgoing: boolean;
  status: MessageStatus;
  attachments: AttachmentView[];
  /**
   * Outgoing group messages only, both or neither: how many members did not get it, and
   * the display names of the first LIMITS.notDeliveredNames of them (never ids;
   * "Unknown member" without a name). The rest is shown as a count.
   */
  notDelivered?: number;
  notDeliveredNames?: string[];
  /**
   * Incoming messages of group conversations only: the sender's display name (never an id;
   * "Unknown member" without one), 1..LIMITS.memberName code units. Shown as text.
   */
  senderName?: string;
  /**
   * Our own attachment message whose own copy is not in the vault: "full" (the kept media
   * cap was reached; nothing was evicted) or "noCopy" (no local copy). Absent otherwise.
   */
  notKept?: NotKept;
  /** The message was edited (present only as `true`); never together with `deleted`. */
  edited?: true;
  /**
   * The message was deleted for everyone (present only as `true`): `body` is "" and there are
   * no attachments.
   */
  deleted?: true;
  /**
   * Mention and spoiler ranges of `body` (UTF-16 offsets into the unmodified body), sorted by
   * start (ties: the longer first), never empty when present; never on a deleted message.
   */
  ranges?: RangeView[];
  /** The quote box of a reply; never on a deleted message. */
  quote?: QuoteView;
  /** The reactions as the core groups and orders them; absent when none; never on a deleted message. */
  reactions?: ReactionsView;
  /**
   * Our delete for everyone of this tombstone gave up (present only as `true`, only with
   * `deleted` on our own message): the menu offers "Retry Delete for Everyone" (a "retry").
   */
  deleteFailed?: true;
  /**
   * Our newest edit of this message gave up (present only as `true`, only with `edited` on our
   * own live message): the edit shows "Not sent" with "Retry Send" (a "retry").
   */
  editFailed?: true;
  /**
   * Our own live message only (present only as `true`; core `MessageView`): it takes a
   * reaction (this device's send reached somebody). An incoming live message always does.
   */
  canReact?: true;
  /**
   * Our own live message passes every rule of an edit but the 24 h window, which the
   * renderer applies from `ts` (live, a body, fewer than 10 edits, reached somebody).
   */
  canEdit?: true;
  /**
   * Our own live message passes every rule of a delete for everyone but the 24 h window
   * (from `ts`): live, not in Note to Self, reached somebody.
   */
  canDelete?: true;
  /** Only with `canEdit`, in Note to Self (present only as `true`): no 24 h window (Desktop's canEditMessage). */
  editAnyTime?: true;
  /**
   * Only with `canEdit`: where the newest body's stored ranges are and their kinds (offsets and
   * kinds only, never an id or a name), so an edit can keep them (`EditKeep`). A mention is
   * listed only for a member still in the group.
   */
  editRanges?: EditRangeView[];
  /**
   * A call-history line (core `CallView`, facts 12): fixed fields only, never a call id or an
   * ACI. With it the message is a line, not a bubble: `body` is "", no attachments, quote,
   * ranges or reactions, never deleted, edited or ours (`outgoing` false: the direction is
   * `call.incoming`, never the sender), status "read". It takes no action of any kind.
   */
  call?: CallView;
}

/** Every `CallView` status (core `CallViewStatus`, camelCase). */
export const CALL_STATUSES = ["pending", "accepted", "missed", "declined", "ringing", "started", "joined"] as const;
export type CallStatus = typeof CALL_STATUSES[number];
/** What a direct line may be (core `call_line_valid`); a group line is anything but pending. */
export const DIRECT_CALL_STATUSES: readonly CallStatus[] = Object.freeze(["pending", "accepted", "missed", "declined"] as const);

/**
 * Mirrors core/src/model.rs `CallView` (JSON, camelCase): a call line's kind, direction and
 * status. `creatorName`: an incoming group line's creator, by display name (1..LIMITS.memberName),
 * only there and only when known.
 */
export interface CallView {
  group: boolean;
  video: boolean;
  incoming: boolean;
  status: CallStatus;
  creatorName?: string;
}

/** The ring kinds (core `RingView.kind`). */
export const RING_KINDS = ["audio", "video", "group"] as const;
export type RingKind = typeof RING_KINDS[number];
/** Rings the worker keeps and a `ringing` list carries (at most; one per chat). */
export const MAX_RINGS = 16;
/** The other members a group ring names (Desktop `IncomingCallBar` names the first two). */
export const MAX_RING_NAMES = 2;

/**
 * A ringing call as the core reports it (core `Event::CallRinging`, facts 12): the chat and what
 * the bar shows, never a call id, ring id or ACI. Direct rings carry only `kind`; a group ring
 * (only) carries the ringer's name, the first MAX_RING_NAMES other members' names and how many
 * other members there are (`others.length` is min(MAX_RING_NAMES, othersCount)).
 */
export interface CoreRing {
  convId: string;
  kind: RingKind;
  ringerName?: string;
  others?: string[];
  othersCount?: number;
}

/**
 * A ring of a `ringing` list: the core's ring and `seq`, the worker's own opaque number for it
 * (final review M3): 1, 2, … per session, one per `callRinging` it takes, so a chat's next ring
 * differs from the last even when it looks the same. It counts rings only: never the call id,
 * ring id or anything derived from them. A positive safe integer, unique in a list.
 */
export interface RingView extends CoreRing {
  seq: number;
}

/** The fixed reasons a Decline fails (core `client::DECLINE_ERRORS`). */
export const DECLINE_ERRORS = ["no call", "locked", "send failed"] as const;
export type DeclineError = typeof DECLINE_ERRORS[number];

/**
 * The fixed reasons a pin or unpin fails (core `client::PIN_ERRORS`): "full" (PIN_LIMIT listed
 * pins), "unavailable" (no storage key, manifest or ACCOUNT record, or not connected), "locked"
 * (locked, unlinked or wiped), else "failed".
 */
export const PIN_ERRORS = ["full", "unavailable", "locked", "failed"] as const;
export type PinError = typeof PIN_ERRORS[number];
/** Most listed pins (core `storage_service::write::PIN_LIMIT`; Desktop's getPinnedConversationLimit default). */
export const PIN_LIMIT = 4;

/** A stored range of the newest body (see Message.editRanges). */
export interface EditRangeView {
  start: number;
  length: number;
  kind: EditRangeKind;
}
export const EDIT_RANGE_KINDS = ["mention", "bold", "italic", "spoiler", "strikethrough", "monospace"] as const;
export type EditRangeKind = typeof EDIT_RANGE_KINDS[number];

/**
 * A range an edit keeps: `from` is where one of the target's stored ranges starts in its newest
 * body (an editRanges start), `start` where it goes in the new text. The core copies its own
 * range(s) at `from` (kind, member or style, length), or refuses the edit ("bad range").
 */
export interface EditKeep {
  start: number;
  from: number;
}

/**
 * A mention in a text to send (renderer -> shell -> worker): the UTF-16 offset of its U+FFFC
 * placeholder in that text, length 1, and an opaque member handle from a "members" answer
 * for that chat (never an id; the core resolves it, or refuses the send with "bad mention").
 */
export interface MentionOut {
  start: number;
  length: 1;
  member: string;
}

/** A member a mention can name (a "members" answer): an opaque handle and a display name. */
export interface MemberView {
  /** 32 lowercase hex characters, valid for this session and this chat only; never an id. */
  handle: string;
  /** Display name ("Unknown member" without one), shown as text. */
  name: string;
}

/**
 * The reaction picker's emoji: Desktop's six defaults in order (facts 6.6; core
 * `client::DEFAULT_REACTIONS`). Its "More" opens the emoji picker: a new reaction is any
 * emoji of the core's table (facts 6.14, `isTableEmoji`); a removal names ours.
 */
export const DEFAULT_REACTIONS = ["\u2764\uFE0F", "\u{1F44D}", "\u{1F44E}", "\u{1F602}", "\u{1F62E}", "\u{1F622}"] as const;

/**
 * The stored emoji settings (facts 6.14; core `settings/emoji`): Desktop's
 * `emojiSkinToneDefault` (null until one is chosen: an emoji with skin tones then asks for one)
 * and its recent emoji (parents, most recent first, at most LIMITS.emojiRecents, each once).
 */
export interface EmojiPrefs {
  t: "emojiPrefs";
  skinTone: SkinTone | null;
  recents: string[];
}

/** An action on a shown message: a reaction, an edit, a delete for everyone, a retry of a failed one. */
export type ActionKind = "react" | "edit" | "delete" | "retry";

/**
 * Why an action failed: exactly the core's fixed texts (core `ACTION_ERRORS`). Nothing else
 * crosses; "locked" also when there is no session, "send failed" for anything unknown.
 */
export const ACTION_ERRORS = [
  "bad target", "not own message", "too old", "too many edits", "not editable", "note to self", "bad emoji",
  "no reaction", "send queue full", "not sent", "nothing to retry", "group ended", "not a member", "pending",
  "bad mention", "empty message", "message body too long", "bad range", "locked", "send failed",
] as const;
export type ActionError = typeof ACTION_ERRORS[number];

/**
 * One emoji chip (core `ReactionChip`, facts 5.9): the emoji shown (text), how many reactors it
 * stands for, whether we are one of them and, only for one other person, their display name.
 */
export interface ReactionChip {
  emoji: string;
  count: number;
  mine: boolean;
  /** Exactly when `count` is 1 and not `mine`: the reactor's display name (never an id). */
  name?: string;
}

/** One row of the reactor list (core `ReactionBy`, facts 5.10): `group` indexes `chips`. */
export interface ReactionBy {
  /** "You" for us, a display name, or "Unknown member": never an id. */
  name: string;
  emoji: string;
  group: number;
}

/**
 * Mirrors core/src/model.rs `ReactionsView` (facts 5.9, 5.10). The core groups and orders;
 * the renderer only draws: `chips` in chip order, `by` the "All" tab (newest first), `tabs` the
 * chip indices in the viewer's tab order, `more` the "+N" chip (exactly with more than three
 * chips: then `chips[0..2]` and "+{more.count}" are shown).
 */
export interface ReactionsView {
  chips: ReactionChip[];
  by: ReactionBy[];
  tabs: number[];
  more?: { count: number; mine: boolean };
}

/**
 * Mirrors core/src/model.rs `RangeView`: `start`/`length` in UTF-16 code units of the text it
 * belongs to. A mention carries the member's display name (never an id) and shows as
 * "@" + name over the covered text; a spoiler carries no name and hides the covered text; the
 * four other styles carry no name and format the covered text (Desktop `MessageTextRenderer`).
 */
export type RangeView =
  | { start: number; length: number; kind: "mention"; name: string }
  | { start: number; length: number; kind: "spoiler" }
  | { start: number; length: number; kind: "bold" | "italic" | "strikethrough" | "monospace" };

/** The quoted attachment's label (core `QuoteAttachmentKind`, Desktop's `getTypeLabel`). */
export type QuoteAttachmentKind = "photo" | "video" | "gif" | "voice" | "audio" | "file";

/** Where a quote's original stands (core `QuoteState`): not_found and deleted read alike. */
export type QuoteState = "normal" | "not_found" | "deleted";

/** Mirrors core/src/model.rs `QuoteView` (JSON, camelCase): display data only, never ids of people. */
export interface QuoteView {
  /** The quoted author's display name ("You" for our own, "Unknown member" without one). */
  authorName: string;
  /** The quote's own text ("" for a gift badge), at most LIMITS.quoteText code units. */
  text: string;
  /** Ranges of `text`, as Message.ranges. */
  ranges?: RangeView[];
  attachment?: QuoteAttachmentKind;
  /** Only with attachment "file": its name. */
  fileName?: string;
  /** A gift badge (only `true`): "Donation", no text, no attachment. */
  giftBadge?: true;
  /** The original's message id in this conversation (state "normal" only): the jump target. */
  targetId?: string;
  state: QuoteState;
  /** A private reply: the group's title (shown after the author). */
  groupName?: string;
  /** A private reply whose group is not stored (only `true`): "Unknown group". */
  groupMissing?: true;
}

/** Why our own copy of a sent attachment is not kept (core `NotKept`). */
export type NotKept = "full" | "noCopy";

/**
 * The styles a send can carry (core `Style`, in its order; facts §9). A mention is not one.
 */
export const STYLE_KINDS = ["bold", "italic", "spoiler", "strikethrough", "monospace"] as const;
export type StyleKind = typeof STYLE_KINDS[number];

/**
 * One style range of a text to send, in UTF-16 code units of the sent text (core `StyleIn`):
 * `length` >= 1, inside the text; at most LIMITS.ranges per style; ranges of one style never
 * overlap (they may touch), ranges of different styles may.
 */
export interface StyleOut {
  start: number;
  length: number;
  style: StyleKind;
}

/**
 * A text to send: `replyTo` a message id of this chat from its view (the quote); `mentions`
 * 1..LIMITS.mentions placeholders of `text` (see MentionOut); `styles` 1..STYLE_KINDS.length *
 * LIMITS.ranges style ranges of `text` (see StyleOut). Each absent when unused.
 * `token`: the renderer's pending bubble (TextToken), echoed in exactly one textSendDone or
 * textSendFailed; never passed to the core, stored, sent or logged. Absent: no answer, the
 * failure comes as an "error" (where "send") as before.
 */
export interface SendText {
  t: "sendText";
  convId: string;
  text: string;
  replyTo?: string;
  mentions?: MentionOut[];
  styles?: StyleOut[];
  token?: string;
}

/**
 * The actions on a shown message of the open chat `convId` (renderer -> shell -> worker; the
 * same rules at both hops), each answered with "actionDone" or "actionFailed":
 * - react: `emoji` an emoji of the core's table (facts 6.14), or with `remove` our current emoji (any emoji);
 * - edit: our message to `text` (1..LIMITS.sendText) with optional mentions, keeps and styles
 *   (as SendText's, but `styles` may also be empty: the edit has no styles). Given, even empty,
 *   they are the edit's own styles and the core leaves the spoiler check to the renderer;
 *   absent, every spoiler of the target must be kept;
 * - delete: our message for everyone;
 * - retry: "Retry Send" of a failed edit, "Retry Delete for Everyone" of a failed delete.
 */
export type MessageAction =
  | { t: "react"; convId: string; msgId: string; emoji: string; remove: boolean }
  | { t: "edit"; convId: string; msgId: string; text: string; mentions?: MentionOut[]; keep?: EditKeep[]; styles?: StyleOut[] }
  | { t: "delete"; convId: string; msgId: string }
  | { t: "retry"; convId: string; msgId: string };

export type RendererAction =
  | { t: "openConversation"; id: string }
  /** Phone and tablet back: close whatever chat is open (no id: the shell knows which). */
  | { t: "closeConversation" }
  /**
   * Phone and tablet history (the shell owns it): the renderer opened `level` (navPush) or
   * closed its top level itself (navBack). No ids: only the level.
   */
  | { t: "navPush"; level: NavLevel }
  | { t: "navBack" }
  | SendText
  | MessageAction
  /** The members of the open group a mention can name (answered with a "members" update). */
  | { t: "members"; convId: string }
  | { t: "loadMore"; convId: string; before: number }
  | { t: "openLink"; url: string }
  | { t: "retryPair" }
  /** Compare screen: the phone shows the same code ("Codes match"). */
  | { t: "confirmSas" }
  /** Compare screen: the codes differ or the phone shows none ("Cancel"). */
  | { t: "cancelPairing" }
  /**
   * `withHistory`: the "Transfer message history" choice (absent: on). `historyDays`: the
   * "History to import" window, null = everything (absent: the 45-day default).
   */
  | { t: "startLinking"; deviceName?: string; withHistory?: boolean; historyDays?: HistoryDays }
  /** End the wait for the phone's history and drop the transfer (waiting phase only). */
  | { t: "skipHistory" }
  /** Stop the history work of this session; it continues after the next unlock. */
  | { t: "stopHistory" }
  /** Ask for the reset confirmation (a shell-owned dialog; nothing is deleted yet). */
  | { t: "resetData" }
  /** Ask for the shell's "Load new build" confirmation (CI install, mismatch refusal only; the shell decides). */
  | { t: "loadNewBuild" }
  /** The open conversation was seen (opened, or new messages while it is visible). */
  | { t: "markRead"; convId: string }
  /** Cancel the open/keep of attachment `index` of message `msgId` in progress. */
  | { t: "cancelAttachment"; msgId: string; index: number }
  | { t: "lock" }
  /** Show attachment `index` of message `msgId` (bytes come back as an "attachment" update). */
  | { t: "openAttachment"; msgId: string; index: number }
  | { t: "keepAttachment"; msgId: string; index: number }
  | { t: "unkeepAttachment"; msgId: string; index: number }
  | { t: "setAutoKeep"; convId: string; on: boolean }
  /** A group chat was opened: refresh its group state if stale (once per open). */
  | { t: "refreshGroup"; convId: string }
  /** Resend group message `messageId` to the members it did not reach ("Retry"). */
  | { t: "retryGroupSend"; convId: string; messageId: string }
  /** Save attachment `index` to a file; the shell does the save, the bytes never reach the renderer. */
  | { t: "saveAttachment"; msgId: string; index: number }
  /** Store a theme choice (chats screen); the shell answers with a "theme" update. */
  | { t: "setTheme"; mode: ThemeMode }
  /**
   * The notifications switch (chats screen). On: the shell settles the browser permission
   * first; it answers with "notifySetting" once stored, or "notifyBlocked".
   */
  | { t: "setNotify"; on: boolean }
  /**
   * What notifications show (chats screen): the chosen value only. The shell answers with
   * "notifyContent" once stored.
   */
  | { t: "setNotifyContent"; content: NotifyContent }
  /**
   * An emoji was picked or completed (facts 6.14; Desktop's `onUseEmoji`): its parent goes
   * first in the recents. Any emoji of the table; the shell answers with "emojiPrefs".
   */
  | { t: "useEmoji"; emoji: string }
  /** Store the default skin tone (Desktop's `emojiSkinToneDefault`); answered with "emojiPrefs". */
  | { t: "setSkinTone"; tone: SkinTone }
  /** Ask for the media picker's table (answered with a "mediaBacklog" update). */
  | { t: "mediaBacklog" }
  /** Load the last `days` days of history media, at most `maxBytes` (the core caps it). */
  | { t: "loadMedia"; days: number; maxBytes: number }
  /** Stop the media load (kept media stay). */
  | { t: "stopMediaLoad" }
  /**
   * Send a file to a known conversation (see SendAttachment): `bytes` is transferred, never
   * copied. The shell forwards it on the chats screen only, and zero-fills a refused buffer.
   * One send at a time across all conversations: from forwarding until the worker's
   * attachmentSendDone or attachmentSendFailed for that conversation (or the session ends),
   * another sendAttachment is not forwarded; its buffer is zero-filled and the shell answers
   * `{ t: "attachmentSendFailed", convId, error: "upload in progress", notSaved: false }`
   * with the refused send's convId.
   */
  | SendAttachment
  /** Cancel the running upload of `convId`'s attachment send. */
  | { t: "cancelAttachmentSend"; convId: string }
  /** Remove failed message `messageId` of the open conversation `convId` (a shown message). */
  | { t: "removeFailedMessage"; convId: string; messageId: string }
  /**
   * Voice notes (shell-owned, R3): whether the open chat `convId`'s Send slot is free for the
   * shell's mic button. `show: true`: the composer is empty, with no drafts and no edit, no
   * overlay is open and the chat may send; `replyTo` is the reply a voice note would quote (the
   * shell checks it as any send's). `show: false` also when the chat closes. Never starts,
   * stops or sends anything: only a trusted click on the shell's own controls does.
   */
  | { t: "voiceSlot"; convId: string; show: boolean; replyTo?: string }
  /**
   * Typing indicators: the open chat's raw draft changed and has text (`hasText`; whitespace only
   * counts as empty), or became empty (once): Desktop's saveDraft check (composer.preload
   * L1697-1722 @2ad75a9), compared in the renderer. Exactly {t, convId, hasText}: nothing derived
   * from the text. Only a report: the shell debounces and bounds it, the core decides what is sent.
   */
  | { t: "composing"; convId: string; hasText: boolean }
  /**
   * Calls (facts 12.8): the user declined the call ringing in `convId` (the bar's Decline or
   * Ctrl/Alt+Shift+D). The shell passes it on only for a chat of its last `ringing` list.
   */
  | { t: "declineCall"; convId: string }
  /**
   * Pin or unpin `convId` (written to the storage service; the pin shows once the core's
   * conversation update arrives). The shell passes it on only for a known chat.
   */
  | { t: "pinChat"; convId: string }
  | { t: "unpinChat"; convId: string }
  /** The pictures of the drawn rows plus the open chat (see PicturesRequest). */
  | PicturesRequest;

/**
 * Pictures to show (renderer -> shell -> worker; the same rules at both hops): 0..MAX_PICTURE_IDS
 * conversation ids of 1..LIMITS.id code units, no duplicates. The open chat first, then the
 * list rows top-down. `open`: ids[0] is the open chat (never with no ids); only then does the
 * core queue an open group's senders. Each request replaces the last: the shell forwards only
 * known ids and passes on a "picture" only for an id of the latest request, on the chats screen.
 */
export interface PicturesRequest {
  t: "pictures";
  ids: string[];
  open: boolean;
}

/**
 * A conversation's picture (worker -> shell -> renderer): `bytes` a JPEG, PNG or WebP (the core
 * checked its magic bytes) of 1..MAX_PICTURE_BYTES, transferred at every hop, never copied;
 * null: no picture (show the initial). Display only: it never carries a path, key or URL.
 */
export interface PictureUpdate {
  t: "picture";
  convId: string;
  bytes: ArrayBuffer | null;
}

/** Most conversation ids in one "pictures" request (core `pictures::MAX_IDS`). */
export const MAX_PICTURE_IDS = 50;
/** Largest picture in bytes (core: 512 KiB of stored plaintext per picture). */
export const MAX_PICTURE_BYTES = 524_288;

/**
 * A file to send (renderer -> shell -> worker; the same rules at both hops): `bytes` an
 * ArrayBuffer of 1..MAX_SEND_ATTACHMENT_BYTES, transferred at every hop and zero-filled once
 * the core has its copy (or when the message is refused). `fileName`: null or 1..255 UTF-8
 * bytes; `width`/`height`: integers 0..MAX_DIMENSION (0: unknown); `caption`: null or
 * 1..LIMITS.sendText code units; `retryOf`: null or a failed direct message to send again.
 */
export interface SendAttachment {
  t: "sendAttachment";
  convId: string;
  bytes: ArrayBuffer;
  fileName: string | null;
  width: number;
  height: number;
  caption: string | null;
  retryOf: string | null;
  /** As SendText's, never with `retryOf` (a retry resends the stored quote). */
  replyTo?: string;
  /** Placeholders of `caption` (as SendText's), never with `retryOf` or without a caption. */
  mentions?: MentionOut[];
  /** Style ranges of `caption` (as SendText's), never with `retryOf` or without a caption. */
  styles?: StyleOut[];
}

/**
 * A voice note's metadata (Desktop's `audioWaveform` and `audioDurationSeconds`): at most
 * MAX_VOICE_WAVEFORM levels, each an integer 0..255, and a duration in seconds, finite and
 * `0 < durationS <= MAX_VOICE_SECONDS` (core `parse_voice`).
 */
export interface VoiceMeta { waveform: number[]; durationS: number }
/** Longest voice-note waveform (core `MAX_WAVEFORM`). */
export const MAX_VOICE_WAVEFORM = 100;
/** Longest voice note a send takes, in seconds: Desktop's hour plus the flush (core `MAX_VOICE_SECONDS`). */
export const MAX_VOICE_SECONDS = 3601;

/**
 * The shell's sendAttachment command: a renderer's (SendAttachment), or the shell's own voice
 * note with `voice` (then `fileName`, `caption` and `retryOf` are null, and there are no
 * mentions or styles). `voice` never comes from the renderer (parseRendererAction refuses it).
 */
export interface ShellSendAttachment extends SendAttachment { voice?: VoiceMeta }

/** Why an attachment could not be opened, kept or unkept (the core's error codes). */
export type AttachmentCode =
  | "gone" | "network" | "damaged" | "tooLarge" | "notFound" | "capReached"
  /** Transferred history whose media the archive did not carry. */
  | "unavailable"
  /** The user cancelled the open or keep. */
  | "cancelled";
/** What the shell does with opened bytes: hand them to the renderer, or save them to a file itself. */
export type AttachmentPurpose = "view" | "save";

/** Largest attachment that crosses a compartment boundary (bytes). */
export const MAX_ATTACHMENT_BYTES = 100 * 1024 * 1024;
/**
 * Largest file that may be sent (bytes): the largest plaintext whose encrypted, padded
 * size fits Signal's 100 MiB upload cap (core `MAX_SEND_PLAINTEXT_BYTES`).
 */
export const MAX_SEND_ATTACHMENT_BYTES = 102_224_512;
/** Largest encrypted upload (bytes; core `MAX_UPLOAD_CIPHERTEXT_BYTES`). */
export const MAX_UPLOAD_BYTES = 100 * 1024 * 1024;
/** Longest file name of a file to send (UTF-8 bytes; core `MAX_FILE_NAME_BYTES`). */
export const MAX_FILE_NAME_BYTES = 255;
/**
 * Why an attachment send failed: the core's fixed codes (core `ATTACHMENT_SEND_ERRORS`,
 * plus the wasm layer's "bad dimensions"). Nothing else ever crosses.
 */
export const ATTACHMENT_SEND_ERRORS = [
  "not-member", "admins-only", "pending", "ended", "too-large", "cancelled", "upload in progress",
  "retry in progress", "nothing to retry", "bad conversation id", "message body too long", "empty attachment",
  "bad reply target", "bad mention", "bad range", "bad voice note", "network", "locked", "identity changed",
  "bad dimensions", "send failed",
] as const;
export type AttachmentSendError = typeof ATTACHMENT_SEND_ERRORS[number];
/** Largest pixel width or height of a file to send. */
export const MAX_DIMENSION = 65535;
/** Longest content type (characters). */
export const MAX_CONTENT_TYPE = 255;

/**
 * Decrypted attachment bytes. `bytes` is transferred (postMessage transfer list) at
 * every hop, never structured-cloned.
 */
export interface AttachmentBytes {
  t: "attachment";
  msgId: string;
  index: number;
  contentType: string;
  bytes: ArrayBuffer;
}

/** "remove": a removeFailedMessage was refused (code "failed", one of REMOVE_ERROR_TEXTS). */
export type ErrorWhere = "link" | "send" | "core" | "remove";

/** A failed message could not be removed (any refusal but a busy one). */
export const REMOVE_REFUSED_TEXT = "This message can't be removed.";
/** A failed message could not be removed because an upload of its chat, or a retry of it, runs. */
export const REMOVE_BUSY_TEXT = "This message is busy. Try again in a moment.";
/** The only texts an error where "remove" carries. */
const REMOVE_ERROR_TEXTS: readonly string[] = [REMOVE_REFUSED_TEXT, REMOVE_BUSY_TEXT];

/** Phase of the history transfer (core `HistoryPhase`). */
export type HistoryPhase = "waiting" | "downloading" | "verifying" | "importing" | "done" | "failed";
/** Why the transfer ended without an import (core `HistoryDetail`); null: network or storage. */
export type HistoryDetail = "no_history" | "relink" | "expired" | "unverified" | "too_large" | "partial";
/**
 * History progress. `done`/`total` by phase: waiting 0 / the longest wait (ms);
 * downloading bytes received / 0 (then the size twice); importing and done the
 * messages / messages + items not shown.
 */
export interface HistoryProgress {
  t: "historyProgress";
  phase: HistoryPhase;
  done: number;
  total: number;
  detail: HistoryDetail | null;
  /** "done" only, and only when > 0: messages before the chosen window, not imported. */
  older?: number;
}
/** How many days of history to import; null = everything. */
export type HistoryDays = 7 | 45 | 365 | null;
export const HISTORY_DAYS_DEFAULT = 45 satisfies HistoryDays;
/** "failed": `message` says why; a C3 refusal: fixed text in the renderer (message empty). */
export type ErrorCode = "failed" | SendRefusal;

/** One day of the media picker's table (core `DayBucket`; not cumulative). */
export interface MediaDay {
  /** 1 = the last 24 h by Signal server time, up to `maxDays`. */
  daysBack: number;
  count: number;
  bytes: number;
}

/**
 * The media picker's table (core `media_backlog`): "waiting" while Signal's server time
 * is unknown, "failed" when it could not be read. Only counts and sizes per day: no
 * attachment metadata reaches the renderer.
 */
export type MediaBacklog =
  | { t: "mediaBacklog"; status: "waiting" }
  | { t: "mediaBacklog"; status: "failed" }
  | { t: "mediaBacklog"; status: "ready"; days: MediaDay[]; remainingCapBytes: number; maxDays: number };

/** Progress of the bulk media load (core `mediaLoadProgress`). */
export interface MediaLoadProgress {
  t: "mediaLoadProgress";
  /** Attachments done (kept or failed) of `total`. */
  done: number;
  total: number;
  bytesDone: number;
  bytesTotal: number;
  failed: number;
}

/**
 * The outcome of a media load request or Stop (worker-made, fixed set):
 * "started", "alreadyRunning" (a job exists; its progress was posted first, or
 * "unreadable"), "nothingToLoad", "waiting" (no Signal server time), "failed";
 * "unreadable" (a job exists whose progress cannot be read; Stop deletes it);
 * "stopped" / "stopFailed" (the answer to stopMediaLoad).
 */
export type MediaLoadState =
  | "started" | "alreadyRunning" | "nothingToLoad" | "waiting" | "failed" | "unreadable" | "stopped" | "stopFailed";

export type ViewUpdate =
  | { t: "screen"; screen: Screen }
  | { t: "qr"; size: number; modules: boolean[][] }
  /** The pairing offer for the phone to scan (QR modules; the offer text stays in the worker). */
  | { t: "pairOffer"; size: number; modules: boolean[][] }
  /** Short authentication string: exactly 6 ASCII digits, shown as text. */
  | { t: "pairSas"; sas: string }
  | { t: "pairState"; state: PairProgress }
  | { t: "pairState"; state: "closed"; reason: CloseReason }
  /**
   * Upsert by conversation id. `complete: true` (only ever `true`): the last chunk of the
   * stored list's load after unlock (possibly empty); live updates have no flag. The
   * renderer shows "Loading..." in the list until it arrives.
   */
  | { t: "conversations"; items: Conversation[]; complete?: true }
  /**
   * Upsert by message id into `convId`; `append` = live/new (scroll to end), else older history.
   * Opening a chat is always answered with its newest page, an empty one too, marked
   * `first: true` (only ever `true`, only with `append` and never with `update`): the renderer
   * shows "Loading..." in the chat until it arrives. Live messages and older pages have no flag.
   * `update: true` (only ever `true`): the items changed messages that were already stored
   * (edit, delete, receipt, keep, import refresh). The renderer applies them only to messages
   * it has loaded; an addition has no flag.
   */
  | { t: "messages"; convId: string; items: Message[]; append: boolean; update?: true; first?: true }
  | { t: "linkStatus"; status: "waiting" | "error" }
  | { t: "error"; where: ErrorWhere; code: ErrorCode; message: string }
  | { t: "identityChanged"; convId: string }
  | { t: "connection"; state: "connecting" | "online" | "offline" }
  | { t: "release"; version: number; channel: Channel; signer: string }
  /**
   * An update was refused and this tab keeps the installed build. "mismatch": the
   * service worker recorded a validly signed build from another signer/channel
   * (`channel`/`signer` are the offered build's); "failed": any other install
   * failure (network, storage, verification).
   */
  | ({ t: "buildRefused" } & BuildRefusal)
  /** Shell-issued, fixed-text notice for the current screen (never worker data). */
  | { t: "notice"; notice: Notice }
  /** Bytes to display, only for a message of the conversation the renderer shows. */
  | AttachmentBytes
  | { t: "attachmentError"; msgId: string; index: number; code: AttachmentCode }
  | HistoryProgress
  /** A message was deleted (its disappearing timer ran out). */
  | { t: "messageRemoved"; convId: string; messageId: string }
  /**
   * The chat leaves the list (deleted on the phone; facts 7.3) until a new message
   * brings it back in a "conversations". If it is open, its messages go and it stays open, empty.
   */
  | { t: "conversationRemoved"; convId: string }
  /** The answer to skipHistory / stopHistory: `ok` false means it did not happen. */
  | { t: "historyAction"; action: "skip" | "stop"; ok: boolean }
  /**
   * The history transfer no longer runs in this session although it did not finish
   * (a refused skip ended it after the download had begun); its state is kept and
   * the next unlock resumes it.
   */
  | { t: "historyHalted" }
  /** Automatic keeping stopped: the vault's media cap is reached. */
  | { t: "keepCapReached" }
  /** Shell-issued: the theme in effect. Sent on mount and on every change; never worker data. */
  | { t: "theme"; mode: ThemeMode }
  /**
   * Shell-issued: the layout in effect, posted first on mount and on every change; never
   * worker data. `touch` (a coarse pointer) only with phone or tablet.
   */
  | { t: "layout"; mode: Layout; touch: boolean }
  /** Shell-issued (phone and tablet): a user back landed here; every level above it closes. */
  | { t: "navLevel"; level: "list" | NavLevel }
  /**
   * Shell-issued: the shell's voice-note strip opened (`open`, the renderer is inert) or closed
   * (`idle`); `sent` (only with idle): a voice note went to the worker, so the reply it quoted is
   * done. Nothing of the recording itself ever reaches the renderer.
   */
  | { t: "voiceState"; state: "idle" | "open"; sent: boolean }
  /** Shell-issued: the stored notifications setting of this session (chats screen). */
  | { t: "notifySetting"; on: boolean }
  /** Shell-issued: what notifications show, as stored in this session (chats screen). */
  | { t: "notifyContent"; content: NotifyContent }
  /** Shell-issued: the stored emoji recents and default skin tone of this session (chats screen). */
  | EmojiPrefs
  /** Shell-issued: the browser denied notifications (or has none); the setting stays off. */
  | { t: "notifyBlocked" }
  /** Shell-issued: this browser could not show a notification (e.g. Android); the setting stays off. */
  | { t: "notifyUnsupported" }
  /** Shell-issued: a notification was clicked; open this (known) conversation. */
  | { t: "openChat"; convId: string }
  | MediaBacklog
  /** The one-time media index backfill before the first table: conversations done of total. */
  | { t: "mediaBackfill"; done: number; total: number }
  | MediaLoadProgress
  /** The media load finished: attachments kept and those that could not be loaded. */
  | { t: "mediaLoadDone"; kept: number; failed: number }
  | { t: "mediaLoadState"; state: MediaLoadState }
  /**
   * The text send with `token` (SendText) went out. `message`: its stored message (our own,
   * of `convId`), which comes only here (the worker holds the core's event for it), so the
   * renderer swaps the pending bubble for it in one render; absent when the core's answer
   * could not be read (its event then follows).
   */
  | { t: "textSendDone"; convId: string; token: string; message?: Message }
  /**
   * The text send with `token` was not sent: refused (a C3 code, `message` "") or failed with
   * a fixed text, as an "error" where "send" would carry them (it comes in place of one).
   * `record`: only with code "failed", the `Failed` message the core stored for it (our own,
   * of `convId`), which replaces the pending bubble (it is retried in place). `recordShown`:
   * only with code "failed" and no `record`: the core stored one, but it came as "messages"
   * already (the worker's hold overflowed), so the bubble only goes.
   */
  | { t: "textSendFailed"; convId: string; token: string; code: ErrorCode; message: string; record?: Message; recordShown?: true }
  /** A retryGroupSend finished (its result came as "messages" or "error" first). */
  | { t: "retryDone"; convId: string; messageId: string }
  /**
   * The attachment send of `convId` began: `messageId` is its stored message (a retry: the
   * retried one). Posted once per send, before its first progress; never for a refused send.
   */
  | { t: "attachmentSendStarted"; convId: string; messageId: string }
  /**
   * Upload progress of the attachment send of `convId`: encrypted bytes of `total` that left
   * the relay socket's send buffer (`total` only once the CDN confirmed the upload).
   * Throttled by the worker.
   */
  | { t: "attachmentProgress"; convId: string; sent: number; total: number }
  /**
   * The attachment send of `convId` finished: the message was sent (its result came as
   * "messages"). `notSaved`: sent, but it could not be saved in the vault (the core's error
   * text never crosses).
   */
  | { t: "attachmentSendDone"; convId: string; notSaved: boolean }
  /**
   * The attachment send of `convId` failed with a fixed code; `notSaved`: its failed record
   * could not be saved either.
   * "upload in progress" means this send was refused while another upload for the same
   * convId is still running: treat it as "refused", not as that upload failing.
   */
  | { t: "attachmentSendFailed"; convId: string; error: AttachmentSendError; notSaved: boolean }
  /**
   * Shell-issued, never worker data: this renderer is about to be destroyed (lock, session
   * end, remount). It zero-fills everything it holds for sending (queue, retry copies,
   * drafts and photo originals) before the shell removes it in a later task.
   */
  | { t: "wipe" }
  /**
   * Shell-issued, never worker data: the worker raised an error after the first screen (an
   * uncaught exception, e.g. a wasm trap, or an unreadable message). Shown as Desktop's
   * general error on any screen; nothing is locked or wiped by it.
   */
  | { t: "coreFailed" }
  /** A picture asked for by the renderer's latest "pictures" request (see PictureUpdate). */
  | PictureUpdate
  /**
   * A message action went to the core: applied locally (its result came as "messages"), then
   * "sent", or "queued" (the vault's retry queue sends it, for up to a day).
   */
  | { t: "actionDone"; action: ActionKind; convId: string; msgId: string; status: "sent" | "queued" }
  /** A message action was refused or failed with a fixed code; nothing was stored or sent. */
  | { t: "actionFailed"; action: ActionKind; convId: string; msgId: string; error: ActionError }
  /**
   * The members of group `convId` a mention can name (0..LIMITS.members, unique handles):
   * the answer to "members" (empty for a group of us alone); `failed` (no items) when the
   * core could not list them (no group state, a failure), so the shell keeps the handles it
   * has and the renderer its list.
   */
  | { t: "members"; convId: string; items: MemberView[] }
  | { t: "members"; convId: string; failed: true }
  /**
   * Typing indicators (core `typing`): `sender` (a canonical ACI) started (`on`) or stopped
   * typing in known chat `convId`. Shown only, never notifies; nothing about it is stored.
   */
  | { t: "typing"; convId: string; sender: string; on: boolean }
  /**
   * Calls (facts 12.8): every call ringing now, in ring order (the full list each time, at most
   * MAX_RINGS, one per chat; [] when none rings). Memory only: never stored, never a call id.
   * The shell forwards only known chats, on the chats screen.
   */
  | { t: "ringing"; calls: RingView[] }
  /** The Decline of `convId` failed with a fixed code; the renderer shows its error toast. */
  | { t: "declineFailed"; convId: string; code: DeclineError }
  /** Pinning (`pinned` true) or unpinning `convId` failed with a fixed code; the renderer shows a toast. */
  | { t: "pinFailed"; convId: string; pinned: boolean; code: PinError }
  /**
   * The pin or unpin of `convId` resolved (written, or already so). It only lets the renderer's
   * toggle work again: it carries no pin state and never shows a pin (the core's
   * conversationUpdated does, after the save). Sent because that update may not come: the
   * removed open chat's is dropped, and an unchanged account sends none.
   */
  | { t: "pinDone"; convId: string };

/**
 * "unlinked": the primary removed this device; the local store was wiped.
 * "reset" / "resetFailed": the user's reset deleted the data / could not.
 */
export type Notice = "unlinked" | "reset" | "resetFailed";

/** Who signed the running bundle: the owner (`release`) or CI with a throwaway key (`ci-ephemeral`). */
/** Why an update was refused; see ViewUpdate "buildRefused". */
export type BuildRefusal = { kind: "failed" } | { kind: "mismatch"; channel: Channel; signer: string };
export type Channel = "release" | "ci-ephemeral";

type Forwarded = Extract<ViewUpdate, {
  t: "qr" | "pairOffer" | "pairSas" | "pairState" | "conversations" | "messages" | "linkStatus" | "error" | "identityChanged" | "connection" |
    "attachmentError" | "keepCapReached" | "historyProgress" | "messageRemoved" | "conversationRemoved" | "historyAction" |
    "historyHalted" | "mediaBacklog" | "mediaBackfill" | "mediaLoadProgress" | "mediaLoadDone" | "mediaLoadState" | "retryDone" |
    "attachmentSendStarted" | "attachmentProgress" | "attachmentSendDone" | "attachmentSendFailed" | "picture" |
    "actionDone" | "actionFailed" | "members" | "textSendDone" | "textSendFailed" | "typing" | "ringing" | "declineFailed" |
    "pinFailed" | "pinDone";
}>;

export type WorkerEvent =
  | { t: "state"; state: CoreState }
  | { t: "unlinked" }
  /**
   * The core's lock() failed (a wasm trap): its keys may still be in the worker's memory, so
   * no locked state is reported. The shell terminates the worker and shows the locked view
   * itself. For the shell only; never forwarded to the renderer.
   */
  | { t: "lockFailed" }
  /**
   * The worker is about to lock its client (the user's lock, unlink, reset, or a protocol error
   * while pairing): the shell clears the screen at once and terminates the worker if the pair
   * screen does not follow within its grace. For the shell only; never forwarded.
   */
  | { t: "locking" }
  /** The theme choice of the open vault session (after unlock and after each change): light or dark. */
  | { t: "themeSetting"; setting: ThemeMode }
  /** The notifications setting of the open vault session (after unlock and after each setNotify): on or off, off by default. */
  | { t: "notifySetting"; on: boolean }
  /** What notifications show in the open vault session (after unlock and after each change); "count" by default. */
  | { t: "notifyContent"; content: NotifyContent }
  /** The emoji recents and default skin tone of the open vault session (after unlock and after each change). */
  | EmojiPrefs
  /**
   * A new incoming message was stored in `convId` (core messageAdded, not ours; after its
   * "messages"), or someone else added a reaction to our message there (core reactionNotify,
   * after its "messages" update). `msgId`: that message (ours for a reaction), so a delete
   * takes its notification back. `title`/`body`: the core's notification text by the stored
   * setting (facts 6.13), absent for the fixed text. For the shell's notifier only; never
   * forwarded to the renderer.
   */
  | { t: "incoming"; convId: string; msgId?: string; title?: string; body?: string }
  /**
   * A reset ended the session: `ok` false if the wipe failed (locked anyway). `late`: the
   * session had already ended (a lock) when the reset answered: the outcome only, for the
   * shell that asked for it; it ends nothing.
   */
  | { t: "reset"; ok: boolean; late?: true }
  /**
   * Opened bytes, what they were opened for and the open's `seq` (the shell's request it
   * answers); neither is forwarded to the renderer.
   */
  | (AttachmentBytes & { purpose: AttachmentPurpose; seq: number })
  /**
   * An open's failure, with what it was opened for (a keep's or unkeep's failure is the
   * Forwarded "attachmentError" without a purpose). The purpose is not forwarded.
   */
  | { t: "attachmentError"; msgId: string; index: number; code: AttachmentCode; purpose: AttachmentPurpose; seq: number }
  /**
   * A keepAttachment or unkeepAttachment of the attachment ended (done or failed; a failure's
   * "attachmentError" comes first). For the shell's in-flight count only; never forwarded.
   */
  | { t: "keepDone"; msgId: string; index: number }
  /** The attachment send events (attachmentSendStarted and the rest) come in Forwarded. */
  | Forwarded;

export type ShellCommand =
  | { t: "pair" }
  | { t: "confirmSas" }
  | { t: "cancelPairing" }
  | { t: "startLinking"; deviceName: string; withHistory: boolean; historyDays: HistoryDays }
  | { t: "skipHistory" }
  | { t: "stopHistory" }
  /** Only ever with the exact confirmation text the user typed. */
  | { t: "resetData"; confirm: typeof RESET_CONFIRM }
  | { t: "markRead"; convId: string }
  | { t: "cancelAttachment"; msgId: string; index: number }
  | { t: "openConversation"; convId: string }
  /** The open chat was closed (phone and tablet back): nothing is open any more. */
  | { t: "closeConversation" }
  | { t: "loadMore"; convId: string; before: number }
  /** A text (SendText): `replyTo` a shown message of the chat, mentions with handles the shell got. */
  | SendText
  /** A message action (MessageAction): the message was shown in the open chat. */
  | MessageAction
  /** The open group's members a mention can name; answered with "members". */
  | { t: "members"; convId: string }
  | { t: "lock" }
  /** `seq`: the shell's number for this request, echoed in its answer (the bytes or the tagged error). */
  | { t: "openAttachment"; msgId: string; index: number; purpose: AttachmentPurpose; seq: number }
  | { t: "keepAttachment"; msgId: string; index: number }
  | { t: "unkeepAttachment"; msgId: string; index: number }
  | { t: "setAutoKeep"; convId: string; on: boolean }
  | { t: "refreshGroup"; convId: string }
  | { t: "retryGroupSend"; convId: string; messageId: string }
  | { t: "setTheme"; mode: ThemeMode }
  /** Store the notifications setting (the shell sends it once the browser permission is settled). */
  | { t: "setNotify"; on: boolean }
  /** Store what notifications show. */
  | { t: "setNotifyContent"; content: NotifyContent }
  /** An emoji was used (picker or completion): its parent goes first in the stored recents. */
  | { t: "useEmoji"; emoji: string }
  /** Store the default skin tone. */
  | { t: "setSkinTone"; tone: SkinTone }
  | { t: "mediaBacklog" }
  | { t: "loadMedia"; days: number; maxBytes: number }
  | { t: "stopMediaLoad" }
  /**
   * Send a file (SendAttachment: `bytes` transferred, never copied; zero-filled and no longer
   * referenced by the worker once the core has its copy). With `voice`: the shell's voice note.
   */
  | ShellSendAttachment
  /**
   * Cancel the running upload of conversation `convId`'s attachment send. Acts only during
   * the upload: once it finished the send completes and the cancel is ignored.
   */
  | { t: "cancelAttachmentSend"; convId: string }
  /**
   * Remove failed message `messageId` of `convId`; "messageRemoved" follows. A refusal comes
   * as an "error" with where "remove" and a fixed text (REMOVE_ERROR_TEXTS).
   */
  | { t: "removeFailedMessage"; convId: string; messageId: string }
  /** The stored pictures of known conversations (PicturesRequest); answered with "picture" updates. */
  | PicturesRequest
  /** The open chat's composer has text or became empty (the core's typing throttle decides what is sent). */
  | { t: "composing"; convId: string; hasText: boolean }
  /** Decline the call ringing in `convId` (only one the shell knows rings); a failure answers "declineFailed". */
  | { t: "declineCall"; convId: string }
  /** Pin or unpin `convId` (only a known chat); a failure answers "pinFailed", success a conversation update and "pinDone". */
  | { t: "pinChat"; convId: string }
  | { t: "unpinChat"; convId: string };

/** What the user types to confirm a reset (core `RESET_CONFIRM`). */
export const RESET_CONFIRM = "RESET";

/** The fixed text of a core that could not be loaded (worker.ts, shell-app.ts); never the exception's. */
export const CORE_LOAD_FAILED_TEXT = "could not load the core";

/** Size limits in UTF-16 code units / items. */
export const LIMITS = Object.freeze({
  id: 256,
  /** A notification's title in UTF-16 code units (core `notify::MAX_TITLE_UNITS`). */
  notifyTitle: 1024,
  /** A notification's body in UTF-16 code units (core `notify::MAX_BODY_UNITS`). */
  notifyBody: 4096,
  title: 4096,
  body: 1024 * 1024,
  sendText: 64 * 1024,
  url: 4096,
  sas: 6,
  deviceName: 64,
  message: 2048,
  conversations: 10000,
  messages: 1000,
  /** BlurHash characters (the core keeps at most 64; longer ones become null). */
  blurHash: 64,
  /** Attachments per message (the core keeps at most 32). */
  attachments: 32,
  /** An audio waveform's bytes (core `MAX_WAVEFORM`, Desktop's 100). */
  waveform: 100,
  /** An audio duration in milliseconds (core: at most 86 400 s). */
  durationMs: 86_400_000,
  qrMin: 21,
  qrMax: 177,
  /** Days of the media picker (core `MEDIA_WINDOW_DAYS`: Signal's CDN window). */
  mediaDays: 45,
  /** Not-delivered members of a message (core `MAX_LIST_ENTRIES`). */
  notDelivered: 1001,
  /** Not-delivered member names a message carries (core `MAX_NOT_DELIVERED_NAMES`). */
  notDeliveredNames: 50,
  /** A member name in UTF-16 code units (the core keeps 256 chars). */
  memberName: 512,
  /** Ranges per kind of one text (core `MAX_RANGES`, Desktop's `MAX_PER_TYPE`). */
  ranges: 250,
  /** A quote's text in UTF-16 code units (core `MAX_QUOTE_TEXT`: 2048 bytes). */
  quoteText: 2048,
  /** A quoted attachment's file name in UTF-16 code units (the core keeps 256 bytes). */
  quoteFileName: 256,
  /** Reactions (reactors) of one message (core `MAX_REACTIONS` = `MAX_LIST_ENTRIES`). */
  reactions: 1001,
  /** A reaction emoji in UTF-16 code units (core `MAX_EMOJI_BYTES`: 64 bytes). */
  emoji: 64,
  /** Mentions of one text to send (core `MAX_RANGES`). */
  mentions: 250,
  /** Distinct range starts of a body an edit may keep (core `model::MAX_EDIT_STARTS`); editRanges list at most six kinds at each. */
  editStarts: 250,
  /** Members of one "members" answer (core `MAX_LIST_ENTRIES`: a group's member bound). */
  members: 1001,
  /** Text sends with a token in flight (renderer and shell): a renderer cannot grow either's memory. */
  pendingTexts: 32,
  /** Recent emoji kept (Desktop's reducer and `getRecentEmojis(32)`; core `MAX_EMOJI_RECENTS`). */
  emojiRecents: 32,
});

const MAX_TS = Number.MAX_SAFE_INTEGER;

type Rec = Record<string, unknown>;

function rec(x: unknown): Rec | null {
  if (typeof x !== "object" || x === null || Array.isArray(x)) return null;
  return x as Rec;
}

/** Own data property only (no prototype lookups, no getters). */
function own(o: Rec, k: string): unknown {
  const d = Object.getOwnPropertyDescriptor(o, k);
  return d && "value" in d ? d.value : undefined;
}

function str(o: Rec, k: string, max: number, min = 1): string | null {
  const v = own(o, k);
  return typeof v === "string" && v.length >= min && v.length <= max ? v : null;
}

function ts(o: Rec, k: string): number | null {
  const v = own(o, k);
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= MAX_TS ? v : null;
}

function bool(o: Rec, k: string): boolean | null {
  const v = own(o, k);
  return typeof v === "boolean" ? v : null;
}

/** A string up to `max` code units, or null (Rust `Option<String>`); undefined if invalid. */
function strOrNull(o: Rec, k: string, max: number): string | null | undefined {
  const v = own(o, k);
  if (v === null) return null;
  return typeof v === "string" && v.length <= max ? v : undefined;
}

/**
 * `blurHash`: a string of at most LIMITS.blurHash characters (counted as the core
 * counts them); a longer one becomes null (no preview); undefined if not a string or null.
 */
function blurHashOrNull(o: Rec): string | null | undefined {
  const v = own(o, "blurHash");
  if (v === null) return null;
  if (typeof v !== "string") return undefined;
  // Two UTF-16 units per character at most: a longer string cannot fit.
  if (v.length > 2 * LIMITS.blurHash || Array.from(v).length > LIMITS.blurHash) return null;
  return v;
}

function oneOf<T extends string>(o: Rec, k: string, allowed: readonly T[]): T | null {
  const v = own(o, k);
  return typeof v === "string" && (allowed as readonly string[]).includes(v) ? (v as T) : null;
}

function tag(x: unknown): [Rec, string] | null {
  const o = rec(x);
  if (!o) return null;
  const t = own(o, "t");
  return typeof t === "string" ? [o, t] : null;
}

function list<T>(o: Rec, k: string, max: number, item: (x: unknown) => T | null): T[] | null {
  const v = own(o, k);
  if (!Array.isArray(v) || v.length > max) return null;
  const out: T[] = [];
  for (const x of v) {
    const p = item(x);
    if (p === null) return null;
    out.push(p);
  }
  return out;
}

const SCREENS = ["pair", "link", "chats", "otherTab", "integrityAlert"] as const;
const CORE_STATES = ["pair", "link", "chats"] as const;
const CLOSE_REASONS = ["terminated", "denied", "locked", "failed", "wrongApp"] as const;
const PAIR_PROGRESS = ["pairing", "awaitingApproval"] as const;
const STATUSES = ["received", "sent", "delivered", "read", "failed"] as const;
const WHERES = ["link", "send", "core", "remove"] as const;
const SEND_REFUSALS = ["not-member", "admins-only", "pending", "ended"] as const;
const CODES = ["failed", ...SEND_REFUSALS] as const;
const SEND_STATES = ["ok", "loading", "unavailable", "not-member", "admins-only", "pending", "ended"] as const;

/** Whether `code` is a C3 refusal of a group send. */
export function isSendRefusal(code: string): code is SendRefusal {
  return (SEND_REFUSALS as readonly string[]).includes(code);
}
const NOTICES = ["unlinked", "reset", "resetFailed"] as const;
const CHANNELS = ["release", "ci-ephemeral"] as const;
const ATTACHMENT_CODES = [
  "gone", "network", "damaged", "tooLarge", "notFound", "capReached", "unavailable", "cancelled",
] as const;
const HISTORY_PHASES = ["waiting", "downloading", "verifying", "importing", "done", "failed"] as const;
const HISTORY_DETAILS = ["no_history", "relink", "expired", "unverified", "too_large", "partial"] as const;
const HISTORY_ACTIONS = ["skip", "stop"] as const;
const VOICE_STATES = ["idle", "open"] as const;
const MEDIA_LOAD_STATES = [
  "started", "alreadyRunning", "nothingToLoad", "waiting", "failed", "unreadable", "stopped", "stopFailed",
] as const;

/**
 * Strict shape check for the messages added with the history import: the own keys
 * of `o` are "t", every key of `keys` and any of `optional`; nothing else, no
 * symbols, no accessors.
 */
function exactKeys(o: Rec, keys: readonly string[], optional: readonly string[] = []): boolean {
  const own = Reflect.ownKeys(o);
  const allowed = (k: string): boolean => k === "t" || keys.includes(k) || optional.includes(k);
  if (!own.every((k) => typeof k === "string" && allowed(k) &&
    "value" in (Object.getOwnPropertyDescriptor(o, k) as PropertyDescriptor))) return false;
  return keys.every((k) => own.includes(k)) && own.includes("t");
}

function parseHistoryProgress(o: Rec): HistoryProgress | null {
  if (!exactKeys(o, ["phase", "done", "total", "detail"], ["older"])) return null;
  const phase = oneOf(o, "phase", HISTORY_PHASES);
  const done = ts(o, "done");
  const total = ts(o, "total");
  const d = own(o, "detail");
  const detail = d === null ? null : oneOf(o, "detail", HISTORY_DETAILS);
  if (phase === null || done === null || total === null || (d !== null && detail === null)) return null;
  const out: HistoryProgress = { t: "historyProgress", phase, done, total, detail };
  if (Reflect.ownKeys(o).includes("older")) {
    // Only on "done" and only > 0 (the core leaves it out otherwise).
    const older = own(o, "older");
    if (phase !== "done" || typeof older !== "number" || !Number.isSafeInteger(older) || older <= 0) return null;
    out.older = older;
  }
  return out;
}

/** Exactly 7, 45, 365 or null (everything); undefined for anything else. */
function historyDays(o: Rec, k: string): HistoryDays | undefined {
  const v = own(o, k);
  return v === null || v === 7 || v === 45 || v === 365 ? v : undefined;
}
/**
 * Strict shape check for core JSON (no "t"): the own keys of `o` are exactly `keys`,
 * all data properties, no symbols.
 */
function coreKeys(o: Rec, keys: readonly string[]): boolean {
  const own = Reflect.ownKeys(o);
  return own.length === keys.length && keys.every((k) => own.includes(k)) &&
    own.every((k) => typeof k === "string" && "value" in (Object.getOwnPropertyDescriptor(o, k) as PropertyDescriptor));
}

/** The media load arguments: `days` an integer 1..LIMITS.mediaDays, `maxBytes` a safe integer >= 0. */
function loadArgs(o: Rec): { days: number; maxBytes: number } | null {
  const days = ts(o, "days");
  const maxBytes = ts(o, "maxBytes");
  if (days === null || maxBytes === null || days < 1 || days > LIMITS.mediaDays) return null;
  return { days, maxBytes };
}

/** One table row at position `i`: exactly daysBack (= i + 1), count, bytes, as safe integers. */
function parseMediaDay(x: unknown, i: number): MediaDay | null {
  const o = rec(x);
  if (!o || !coreKeys(o, ["daysBack", "count", "bytes"])) return null;
  const daysBack = ts(o, "daysBack");
  const count = ts(o, "count");
  const bytes = ts(o, "bytes");
  if (daysBack !== i + 1 || count === null || bytes === null) return null;
  return { daysBack, count, bytes };
}

/** `days` of `o`: exactly `maxDays` (1..LIMITS.mediaDays) rows, daysBack 1..maxDays in order. */
function mediaDays(o: Rec, maxDays: number): MediaDay[] | null {
  const v = own(o, "days");
  if (!Array.isArray(v) || maxDays < 1 || maxDays > LIMITS.mediaDays || v.length !== maxDays) return null;
  const out: MediaDay[] = [];
  for (let i = 0; i < v.length; i++) {
    const d = Object.getOwnPropertyDescriptor(v, i);
    const row = parseMediaDay(d && "value" in d ? d.value : undefined, i);
    if (row === null) return null;
    out.push(row);
  }
  return out;
}

function parseMediaBacklog(o: Rec): MediaBacklog | null {
  const status = own(o, "status");
  if (status === "waiting" || status === "failed") {
    if (!exactKeys(o, ["status"])) return null;
    return status === "waiting" ? { t: "mediaBacklog", status } : { t: "mediaBacklog", status };
  }
  if (status !== "ready" || !exactKeys(o, ["status", "days", "remainingCapBytes", "maxDays"])) return null;
  const maxDays = ts(o, "maxDays");
  const remainingCapBytes = ts(o, "remainingCapBytes");
  if (maxDays === null || remainingCapBytes === null) return null;
  const days = mediaDays(o, maxDays);
  return days ? { t: "mediaBacklog", status, days, remainingCapBytes, maxDays } : null;
}

function parseMediaLoadProgress(o: Rec): MediaLoadProgress | null {
  if (!exactKeys(o, ["done", "total", "bytesDone", "bytesTotal", "failed"])) return null;
  const done = ts(o, "done");
  const total = ts(o, "total");
  const bytesDone = ts(o, "bytesDone");
  const bytesTotal = ts(o, "bytesTotal");
  const failed = ts(o, "failed");
  if (done === null || total === null || bytesDone === null || bytesTotal === null || failed === null ||
    done > total) return null;
  return { t: "mediaLoadProgress", done, total, bytesDone, bytesTotal, failed };
}

const PURPOSES = ["view", "save"] as const;
const THEME_MODES = ["light", "dark"] as const;

/** `msgId` and `index` (an integer below LIMITS.attachments) of an attachment reference. */
function attRef(o: Rec): { msgId: string; index: number } | null {
  const msgId = str(o, "msgId", LIMITS.id);
  const index = ts(o, "index");
  if (msgId === null || index === null || index >= LIMITS.attachments) return null;
  return { msgId, index };
}

// Brand check: throws unless the receiver is a real (non-shared) ArrayBuffer.
const abByteLength = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength")!.get!;

/** Own `bytes` field: an ArrayBuffer of `min` to `max` bytes (default: up to MAX_ATTACHMENT_BYTES), or null. */
function buffer(o: Rec, k: string, max = MAX_ATTACHMENT_BYTES, min = 0): ArrayBuffer | null {
  const v = own(o, k);
  if (typeof v !== "object" || v === null) return null;
  let n: number;
  try {
    n = abByteLength.call(v) as number;
  } catch {
    return null;
  }
  return n >= min && n <= max ? (v as ArrayBuffer) : null;
}

/** UTF-8 length of `s` (a lone surrogate counts as U+FFFD, as the core decodes it). */
function utf8Length(s: string): number {
  let n = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0) as number;
    n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
  }
  return n;
}

// The sendAttachment field rules, shared by the parser below and the renderer's send
// queue (which refuses what the shell would refuse, so no send is dropped unanswered).

/** A real (non-shared) ArrayBuffer of 1..MAX_SEND_ATTACHMENT_BYTES (brand-checked; no getter runs). */
export function isSendBuffer(v: unknown): v is ArrayBuffer {
  if (typeof v !== "object" || v === null) return false;
  try {
    const n = abByteLength.call(v) as number;
    return n >= 1 && n <= MAX_SEND_ATTACHMENT_BYTES;
  } catch {
    return false;
  }
}

/** An integer pixel size 0..MAX_DIMENSION (0: unknown). */
export function isSendDimension(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= MAX_DIMENSION;
}

/** null, or a file name of 1..MAX_FILE_NAME_BYTES UTF-8 bytes. */
export function isSendFileName(v: unknown): v is string | null {
  if (v === null) return true;
  return typeof v === "string" && v.length >= 1 && v.length <= 4 * MAX_FILE_NAME_BYTES && utf8Length(v) <= MAX_FILE_NAME_BYTES;
}

/** null, or a caption of 1..LIMITS.sendText code units. */
export function isSendCaption(v: unknown): v is string | null {
  return v === null || (typeof v === "string" && v.length >= 1 && v.length <= LIMITS.sendText);
}

/** The intrinsic, brand-checking `buffer` getters of typed arrays and DataView. */
const taBuffer = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype) as object, "buffer")!.get!;
const dvBuffer = Object.getOwnPropertyDescriptor(DataView.prototype, "buffer")!.get!;

/**
 * The ArrayBuffer under a real typed array or DataView `v`, through the intrinsic getters
 * only (an own or inherited "buffer" of `v` is never read); null for anything else,
 * including a view of a SharedArrayBuffer.
 */
function viewBuffer(v: unknown): ArrayBuffer | null {
  if (typeof v !== "object" || v === null) return null;
  for (const get of [taBuffer, dvBuffer]) {
    try {
      const b: unknown = get.call(v);
      abByteLength.call(b); // brand check: a real ArrayBuffer (throws for a shared one)
      return b as ArrayBuffer;
    } catch {
      // Not this kind of view.
    }
  }
  return null;
}

/**
 * The bytes of a message whose own "t" is "sendAttachment" that was refused (by a parser, or
 * by the shell's checks): its own "bytes" data property (no getter is called) if it is a real
 * ArrayBuffer, or the real ArrayBuffer under a typed array or DataView there, so the shell or
 * the worker can zero-fill it; null otherwise.
 */
export function rejectedSendBuffer(x: unknown): ArrayBuffer | null {
  const o = rec(x);
  if (!o || own(o, "t") !== "sendAttachment") return null;
  return buffer(o, "bytes", Number.MAX_SAFE_INTEGER) ?? viewBuffer(own(o, "bytes"));
}

/** A member handle: exactly 32 lowercase hex characters (core `members`). */
const HANDLE = /^[0-9a-f]{32}$/;

/**
 * A pending text's token (SendText `token`): exactly 32 lowercase hex characters, the renderer's
 * own random choice (128 bits); opaque to the shell and the worker, which only echo it.
 */
export const TEXT_TOKEN = /^[0-9a-f]{32}$/;

/** Own `k` of `o` as our own live message of `convId` (a text send's answer), else null. */
function ownMessageOf(o: Rec, k: string, convId: string): Message | null {
  const m = parseMessage(own(o, k));
  return m && m.convId === convId && m.outgoing && m.deleted !== true ? m : null;
}

/** Own `token` of `o`: undefined when absent, null when not a TEXT_TOKEN. */
function tokenOf(o: Rec): string | null | undefined {
  if (!Reflect.ownKeys(o).includes("token")) return undefined;
  const v = own(o, "token");
  return typeof v === "string" && TEXT_TOKEN.test(v) ? v : null;
}

/**
 * Own `mentions` of `o` for `text` (see MentionOut): undefined when absent; null when invalid
 * (not 1..LIMITS.mentions entries of exactly start, length 1 and a handle, a start that is not
 * a U+FFFC of `text`, a start used twice, or no text); else fresh entries.
 */
function mentionsOf(o: Rec, text: string | null): MentionOut[] | null | undefined {
  if (!Reflect.ownKeys(o).includes("mentions")) return undefined;
  const v = own(o, "mentions");
  if (!Array.isArray(v) || v.length < 1 || v.length > LIMITS.mentions || text === null) return null;
  const seen = new Set<number>();
  const out: MentionOut[] = [];
  for (let i = 0; i < v.length; i++) {
    const d = Object.getOwnPropertyDescriptor(v, i);
    const m = rec(d && "value" in d ? d.value : undefined);
    if (!m || !shapeKeys(m, ["start", "length", "member"])) return null;
    const start = ts(m, "start");
    const member = own(m, "member");
    if (start === null || own(m, "length") !== 1 || typeof member !== "string" || !HANDLE.test(member) ||
      start >= text.length || text.charCodeAt(start) !== 0xfffc || seen.has(start)) return null;
    seen.add(start);
    out.push({ start, length: 1, member });
  }
  return out;
}

/**
 * Own `styles` of `o` for `text` (see StyleOut): undefined when absent; null when invalid (not
 * 1..STYLE_KINDS.length * LIMITS.ranges entries, or 0.. with `allowEmpty` (an edit), of exactly
 * start, length and style; a length below 1, a range past the end of `text`, more than
 * LIMITS.ranges of one style, two ranges of one style that overlap, or no text); else fresh
 * entries.
 */
function stylesOf(o: Rec, text: string | null, allowEmpty = false): StyleOut[] | null | undefined {
  if (!Reflect.ownKeys(o).includes("styles")) return undefined;
  const v = own(o, "styles");
  if (!Array.isArray(v) || v.length < (allowEmpty ? 0 : 1) || v.length > STYLE_KINDS.length * LIMITS.ranges || text === null) return null;
  const out: StyleOut[] = [];
  for (let i = 0; i < v.length; i++) {
    const d = Object.getOwnPropertyDescriptor(v, i);
    const r = rec(d && "value" in d ? d.value : undefined);
    if (!r || !shapeKeys(r, ["start", "length", "style"])) return null;
    const start = ts(r, "start");
    const length = ts(r, "length");
    const style = oneOf(r, "style", STYLE_KINDS);
    if (start === null || length === null || style === null || length < 1 || start + length > text.length) return null;
    out.push({ start, length, style });
  }
  for (const k of STYLE_KINDS) {
    const of = out.filter((r) => r.style === k).sort((a, b) => a.start - b.start);
    if (of.length > LIMITS.ranges) return null;
    let end = 0;
    for (const r of of) {
      if (r.start < end) return null;
      end = r.start + r.length;
    }
  }
  return out;
}

/**
 * Own `keep` of an edit of `text` (see EditKeep): undefined when absent; null when invalid (not
 * 1..LIMITS.ranges entries of exactly start and from, non-negative integers below 2^32, a start
 * outside `text`, a start or a from used twice); else fresh entries.
 */
function keepsOf(o: Rec, text: string | null): EditKeep[] | null | undefined {
  if (!Reflect.ownKeys(o).includes("keep")) return undefined;
  const v = own(o, "keep");
  if (!Array.isArray(v) || v.length < 1 || v.length > LIMITS.ranges || text === null) return null;
  const starts = new Set<number>();
  const froms = new Set<number>();
  const out: EditKeep[] = [];
  for (let i = 0; i < v.length; i++) {
    const d = Object.getOwnPropertyDescriptor(v, i);
    const k = rec(d && "value" in d ? d.value : undefined);
    if (!k || !shapeKeys(k, ["start", "from"])) return null;
    const start = ts(k, "start");
    const from = ts(k, "from");
    if (start === null || from === null || from > 0xffffffff || start >= text.length || starts.has(start) || froms.has(from)) return null;
    starts.add(start);
    froms.add(from);
    out.push({ start, from });
  }
  return out;
}

/** A message's editRanges for `body`, strictly (see EditRangeView); null when invalid. */
function editRangesOf(v: unknown, body: string): EditRangeView[] | null {
  // The core's bound exactly: at most LIMITS.editStarts distinct starts, six kinds at each.
  if (!Array.isArray(v) || v.length < 1 || v.length > EDIT_RANGE_KINDS.length * LIMITS.editStarts) return null;
  const out: EditRangeView[] = [];
  const starts = new Set<number>();
  for (let i = 0; i < v.length; i++) {
    const d = Object.getOwnPropertyDescriptor(v, i);
    const r = rec(d && "value" in d ? d.value : undefined);
    if (!r || !shapeKeys(r, ["start", "length", "kind"])) return null;
    const start = ts(r, "start");
    const length = ts(r, "length");
    const kind = oneOf(r, "kind", EDIT_RANGE_KINDS);
    if (start === null || length === null || kind === null || length < 1 || start + length > body.length) return null;
    starts.add(start);
    if (starts.size > LIMITS.editStarts) return null;
    out.push({ start, length, kind });
  }
  return out;
}

/** Own `replyTo` of `o`: undefined when absent, null when not a message id of 1..LIMITS.id. */
function replyOf(o: Rec): string | null | undefined {
  if (!Reflect.ownKeys(o).includes("replyTo")) return undefined;
  return str(o, "replyTo", LIMITS.id);
}

/** The sendText action or command, strictly (see SendText). */
function parseSendText(o: Rec): SendText | null {
  if (!exactKeys(o, ["convId", "text"], ["replyTo", "mentions", "styles", "token"])) return null;
  const convId = str(o, "convId", LIMITS.id);
  const text = str(o, "text", LIMITS.sendText);
  const replyTo = replyOf(o);
  const mentions = mentionsOf(o, text);
  const styles = stylesOf(o, text);
  const token = tokenOf(o);
  if (convId === null || text === null || replyTo === null || mentions === null || styles === null || token === null) return null;
  const out: SendText = { t: "sendText", convId, text };
  if (replyTo !== undefined) out.replyTo = replyTo;
  if (mentions !== undefined) out.mentions = mentions;
  if (styles !== undefined) out.styles = styles;
  if (token !== undefined) out.token = token;
  return out;
}

/** A message action (see MessageAction) or "members", strictly; null for anything else. */
function parseMessageAction(o: Rec, t: string): MessageAction | { t: "members"; convId: string } | null {
  const convId = str(o, "convId", LIMITS.id);
  if (convId === null) return null;
  if (t === "members") return exactKeys(o, ["convId"]) ? { t, convId } : null;
  const msgId = str(o, "msgId", LIMITS.id);
  if (msgId === null) return null;
  switch (t) {
    case "react": {
      if (!exactKeys(o, ["convId", "msgId", "emoji", "remove"])) return null;
      const emoji = emojiOf(o, "emoji");
      const remove = bool(o, "remove");
      if (emoji === null || remove === null) return null;
      // A new reaction is an emoji of the core's table (the six or the picker's "More"); a
      // removal names ours (the core checks it is ours, and the table again).
      if (!remove && !isTableEmoji(emoji)) return null;
      return { t, convId, msgId, emoji, remove };
    }
    case "edit": {
      if (!exactKeys(o, ["convId", "msgId", "text"], ["mentions", "keep", "styles"])) return null;
      const text = str(o, "text", LIMITS.sendText);
      const mentions = mentionsOf(o, text);
      const keep = keepsOf(o, text);
      // An empty list is the edit's own "no styles" (see MessageAction).
      const styles = stylesOf(o, text, true);
      if (text === null || mentions === null || keep === null || styles === null) return null;
      const out: Extract<MessageAction, { t: "edit" }> = { t, convId, msgId, text };
      if (mentions !== undefined) out.mentions = mentions;
      if (keep !== undefined) out.keep = keep;
      if (styles !== undefined) out.styles = styles;
      return out;
    }
    case "delete":
    case "retry":
      return exactKeys(o, ["convId", "msgId"]) ? { t, convId, msgId } : null;
    default:
      return null;
  }
}

/** One member of a "members" answer or of the core's groupMembers JSON: exactly handle and name. */
function parseMember(x: unknown): MemberView | null {
  const o = rec(x);
  if (!o || !shapeKeys(o, ["handle", "name"])) return null;
  const handle = own(o, "handle");
  const name = str(o, "name", LIMITS.memberName);
  return typeof handle === "string" && HANDLE.test(handle) && name !== null ? { handle, name } : null;
}

/** 0..LIMITS.members members with unique handles, or null. */
function membersOf(v: unknown): MemberView[] | null {
  if (!Array.isArray(v) || v.length > LIMITS.members) return null;
  const out: MemberView[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < v.length; i++) {
    const d = Object.getOwnPropertyDescriptor(v, i);
    const m = parseMember(d && "value" in d ? d.value : undefined);
    if (m === null || seen.has(m.handle)) return null;
    seen.add(m.handle);
    out.push(m);
  }
  return out;
}

/**
 * Core `groupMembers()` JSON, strictly: an array of 0..LIMITS.members objects of exactly
 * "handle" (32 lowercase hex) and "name" (1..LIMITS.memberName), unique handles. Anything
 * else: null. Fresh objects.
 */
export function parseCoreMembers(x: unknown): MemberView[] | null {
  return membersOf(x);
}

/**
 * Core `sendReaction` / `sendEdit` / `sendDelete` / `retryAction` JSON, strictly: exactly
 * {"status": "sent" | "queued"}. Anything else: null.
 */
export function parseCoreActionAnswer(x: unknown): "sent" | "queued" | null {
  const o = rec(x);
  if (!o || !coreKeys(o, ["status"])) return null;
  const status = own(o, "status");
  return status === "sent" || status === "queued" ? status : null;
}

const ACTION_KINDS = ["react", "edit", "delete", "retry"] as const;

/**
 * A voice note's metadata (see VoiceMeta), strictly: exactly `waveform` (a real array of at most
 * MAX_VOICE_WAVEFORM integers 0..255, own data properties) and `durationS`.
 */
export function isVoiceMeta(v: unknown): v is VoiceMeta {
  const o = rec(v);
  if (!o || !shapeKeys(o, ["waveform", "durationS"])) return false;
  const w = own(o, "waveform");
  const d = own(o, "durationS");
  if (!Array.isArray(w) || w.length > MAX_VOICE_WAVEFORM || typeof d !== "number" || !Number.isFinite(d) ||
    d <= 0 || d > MAX_VOICE_SECONDS) return false;
  for (let i = 0; i < w.length; i++) {
    const e = Object.getOwnPropertyDescriptor(w, i);
    const x: unknown = e && "value" in e ? e.value : undefined;
    if (typeof x !== "number" || !Number.isInteger(x) || x < 0 || x > 255) return false;
  }
  return true;
}

/**
 * The sendAttachment action (`voice` false: the renderer's, which never has `voice`) or the
 * shell's command (`voice` true: it may carry the shell's voice note), strictly.
 */
function parseSendAttachment(o: Rec, voiceOk = false): ShellSendAttachment | null {
  if (!exactKeys(o, ["convId", "bytes", "fileName", "width", "height", "caption", "retryOf"],
    voiceOk ? ["replyTo", "mentions", "styles", "voice"] : ["replyTo", "mentions", "styles"])) return null;
  const convId = str(o, "convId", LIMITS.id);
  const bytes = own(o, "bytes");
  const width = own(o, "width");
  const height = own(o, "height");
  const fileName = own(o, "fileName");
  const caption = own(o, "caption");
  const rawRetry = own(o, "retryOf");
  const retryOf = rawRetry === null ? null : str(o, "retryOf", LIMITS.id);
  if (convId === null || !isSendBuffer(bytes) || !isSendDimension(width) || !isSendDimension(height) ||
    !isSendFileName(fileName) || !isSendCaption(caption) || (rawRetry !== null && retryOf === null)) return null;
  const replyTo = replyOf(o);
  const mentions = mentionsOf(o, caption);
  const styles = stylesOf(o, caption);
  // A retry resends the stored quote and ranges: none may come with it.
  if (replyTo === null || mentions === null || styles === null ||
    (retryOf !== null && (replyTo !== undefined || mentions !== undefined || styles !== undefined))) return null;
  const out: ShellSendAttachment = { t: "sendAttachment", convId, bytes, fileName, width, height, caption, retryOf };
  if (replyTo !== undefined) out.replyTo = replyTo;
  if (mentions !== undefined) out.mentions = mentions;
  if (styles !== undefined) out.styles = styles;
  if (Reflect.ownKeys(o).includes("voice")) {
    // The shell's recording only: no file name, caption, retry, mentions or styles (core `parse_voice`).
    const v = own(o, "voice");
    if (!isVoiceMeta(v) || fileName !== null || caption !== null || retryOf !== null || mentions !== undefined ||
      styles !== undefined) return null;
    out.voice = { waveform: [...v.waveform], durationS: v.durationS };
  }
  return out;
}

/** The attachment fields shared by the worker event and the view update. */
function parseAttachmentBytes(o: Rec): AttachmentBytes | null {
  const ref = attRef(o);
  const contentType = str(o, "contentType", MAX_CONTENT_TYPE, 0);
  const bytes = buffer(o, "bytes");
  if (ref === null || contentType === null || bytes === null) return null;
  return { t: "attachment", msgId: ref.msgId, index: ref.index, contentType, bytes };
}

/** The pictures request, strictly (see PicturesRequest); array items as own data properties only. */
function parsePictures(o: Rec): PicturesRequest | null {
  if (!exactKeys(o, ["ids", "open"])) return null;
  const open = bool(o, "open");
  if (open === null) return null;
  const v = own(o, "ids");
  if (!Array.isArray(v) || v.length > MAX_PICTURE_IDS) return null;
  const ids: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < v.length; i++) {
    const d = Object.getOwnPropertyDescriptor(v, i);
    const id: unknown = d && "value" in d ? d.value : undefined;
    if (typeof id !== "string" || id.length < 1 || id.length > LIMITS.id || seen.has(id)) return null;
    seen.add(id);
    ids.push(id);
  }
  if (open && ids.length === 0) return null;
  return { t: "pictures", ids, open };
}

/** The picture update, strictly (see PictureUpdate): `bytes` null or a brand-checked ArrayBuffer. */
function parsePicture(o: Rec): PictureUpdate | null {
  if (!exactKeys(o, ["convId", "bytes"])) return null;
  const convId = str(o, "convId", LIMITS.id);
  if (convId === null) return null;
  if (own(o, "bytes") === null) return { t: "picture", convId, bytes: null };
  const bytes = buffer(o, "bytes", MAX_PICTURE_BYTES, 1);
  return bytes ? { t: "picture", convId, bytes } : null;
}

/** A signer fingerprint: 64 lowercase hex characters (SHA-256 of the release key). */
function hex64(o: Rec, k: string): string | null {
  const v = o[k];
  return typeof v === "string" && /^[0-9a-f]{64}$/.test(v) ? v : null;
}

/**
 * Strict shape check without "t" (core JSON and the types built from it): the own keys
 * of `o` are every key of `keys` and any of `optional`, all data properties, no symbols.
 */
function shapeKeys(o: Rec, keys: readonly string[], optional: readonly string[] = []): boolean {
  const own = Reflect.ownKeys(o);
  return own.every((k) => typeof k === "string" && (keys.includes(k) || optional.includes(k)) &&
    "value" in (Object.getOwnPropertyDescriptor(o, k) as PropertyDescriptor)) &&
    keys.every((k) => own.includes(k));
}

const CONVERSATION_KEYS = ["id", "kind", "title", "lastTs", "unread", "autoKeep"] as const;
/** `expireTimerS`: the core's timer (not shown; dropped here). */
const CONVERSATION_OPTIONAL = ["expireTimerS", "sendState", "noteToSelf", "pinned"] as const;
const MESSAGE_KEYS = ["id", "convId", "sender", "ts", "body", "outgoing", "status", "attachments"] as const;
const MESSAGE_OPTIONAL = [
  "notDelivered", "notDeliveredNames", "notKept", "senderName", "edited", "deleted", "ranges", "quote", "reactions",
  "deleteFailed", "editFailed", "canReact", "canEdit", "canDelete", "editAnyTime", "editRanges", "call",
] as const;
/** What a call line may carry besides MESSAGE_KEYS and `call` (a group line's sender name). */
const CALL_LINE_OPTIONAL = ["senderName", "call"] as const;
/** Every `RangeView` kind (core `RangeKind`). */
export const RANGE_KINDS = ["mention", "spoiler", "bold", "italic", "strikethrough", "monospace"] as const;
const QUOTE_KEYS = ["authorName", "text", "state"] as const;
const QUOTE_OPTIONAL = ["ranges", "attachment", "fileName", "giftBadge", "targetId", "groupName", "groupMissing"] as const;
const QUOTE_ATTACHMENTS = ["photo", "video", "gif", "voice", "audio", "file"] as const;
const QUOTE_STATES = ["normal", "not_found", "deleted"] as const;

/** One range's shape: a mention with a name of 1..LIMITS.memberName, a style without one. */
function parseRange(x: unknown): RangeView | null {
  const o = rec(x);
  if (!o) return null;
  const kind = oneOf(o, "kind", RANGE_KINDS);
  if (kind === null || !shapeKeys(o, kind === "mention" ? ["start", "length", "kind", "name"] : ["start", "length", "kind"])) {
    return null;
  }
  const start = ts(o, "start");
  const length = ts(o, "length");
  if (start === null || length === null) return null;
  if (kind !== "mention") return { start, length, kind };
  const name = str(o, "name", LIMITS.memberName);
  return name === null ? null : { start, length, kind, name };
}

const isLow = (s: string, i: number): boolean => {
  const c = s.charCodeAt(i);
  return c >= 0xdc00 && c <= 0xdfff;
};
/** Offset `i` falls between the two halves of a surrogate pair. */
const splitsPair = (s: string, i: number): boolean => i > 0 && i < s.length && isLow(s, i) &&
  s.charCodeAt(i - 1) >= 0xd800 && s.charCodeAt(i - 1) <= 0xdbff;

/**
 * The ranges of `text` as they are shown (facts 4.7, as the core's `valid_ranges`): styles
 * (spoiler, bold, italic, strikethrough, monospace) clamped to the text (a spoiler never failing
 * open; widened over a split surrogate pair) and dropped only when empty; mentions dropped when
 * empty, out of range or splitting a surrogate pair; sorted by start, ties the longer first, then
 * list order; a mention overlapping an earlier kept one is dropped; overlapping ranges of one style
 * merge into their union (stricter than Desktop: covered text is never shown uncovered; touching
 * ones stay apart). Ranges of different kinds may overlap each other.
 */
export function validRanges(text: string, ranges: readonly RangeView[]): RangeView[] {
  const len = text.length;
  const fixed: RangeView[] = [];
  for (const r of ranges) {
    if (r.kind === "mention") {
      const end = r.start + r.length;
      if (r.length === 0 || r.start >= len || end > len || splitsPair(text, r.start) || splitsPair(text, end)) continue;
      fixed.push({ start: r.start, length: r.length, kind: "mention", name: r.name });
    } else {
      let start = Math.min(r.start, len);
      let end = Math.min(r.start + r.length, len);
      if (end <= start) continue;
      if (splitsPair(text, start)) start -= 1;
      if (splitsPair(text, end)) end += 1;
      fixed.push({ start, length: end - start, kind: r.kind });
    }
  }
  // Array.prototype.sort is stable: equal keys keep list order.
  fixed.sort((a, b) => a.start - b.start || b.length - a.length);
  let mentionEnd = 0;
  // The last kept range of each style.
  const lastOf = new Map<RangeView["kind"], RangeView>();
  const out: RangeView[] = [];
  for (const r of fixed) {
    const end = r.start + r.length;
    if (r.kind === "mention") {
      if (r.start < mentionEnd) continue;
      mentionEnd = end;
    } else {
      const last = lastOf.get(r.kind);
      if (last !== undefined && r.start < last.start + last.length) {
        // Overlapping ranges of one style: their union.
        last.length = Math.max(last.length, end - last.start);
        continue;
      }
      lastOf.set(r.kind, r);
    }
    out.push(r);
  }
  return out;
}

/**
 * The `ranges` key of `o` for `text`: undefined when absent; null when malformed (not a
 * non-empty list of at most LIMITS.ranges per kind of valid shapes); else the valid ones
 * (possibly none).
 */
function rangesOf(o: Rec, text: string): RangeView[] | null | undefined {
  if (!Reflect.ownKeys(o).includes("ranges")) return undefined;
  const list_ = list(o, "ranges", RANGE_KINDS.length * LIMITS.ranges, parseRange);
  if (list_ === null || list_.length === 0) return null;
  for (const k of RANGE_KINDS) if (list_.filter((r) => r.kind === k).length > LIMITS.ranges) return null;
  return validRanges(text, list_);
}

/**
 * Strict quote shape (core `QuoteView`): fileName only with attachment "file"; a gift badge
 * has no text, attachment or ranges; targetId only for state "normal" and never on a private
 * reply; groupName and groupMissing exclude each other; flags only as `true`.
 */
function parseQuote(x: unknown): QuoteView | null {
  const o = rec(x);
  if (!o || !shapeKeys(o, QUOTE_KEYS, QUOTE_OPTIONAL)) return null;
  const keys = Reflect.ownKeys(o);
  const has = (k: string): boolean => keys.includes(k);
  const authorName = str(o, "authorName", LIMITS.memberName);
  const text = str(o, "text", LIMITS.quoteText, 0);
  const state = oneOf(o, "state", QUOTE_STATES);
  if (authorName === null || text === null || state === null) return null;
  const q: QuoteView = { authorName, text, state };
  const ranges = rangesOf(o, text);
  if (ranges === null) return null;
  if (ranges && ranges.length > 0) q.ranges = ranges;
  if (has("attachment")) {
    const a = oneOf(o, "attachment", QUOTE_ATTACHMENTS);
    if (a === null) return null;
    q.attachment = a;
  }
  if (has("fileName")) {
    const f = str(o, "fileName", LIMITS.quoteFileName);
    if (f === null || q.attachment !== "file") return null;
    q.fileName = f;
  }
  if (has("giftBadge")) {
    if (own(o, "giftBadge") !== true || text !== "" || has("attachment") || has("ranges")) return null;
    q.giftBadge = true;
  }
  if (has("groupName")) {
    const g = str(o, "groupName", LIMITS.title, 0);
    if (g === null) return null;
    q.groupName = g;
  }
  if (has("groupMissing")) {
    if (own(o, "groupMissing") !== true || has("groupName")) return null;
    q.groupMissing = true;
  }
  if (has("targetId")) {
    const t = str(o, "targetId", LIMITS.id);
    if (t === null || state !== "normal" || has("groupName") || has("groupMissing")) return null;
    q.targetId = t;
  }
  return q;
}
const NOT_KEPT = ["full", "noCopy"] as const;

/**
 * A reaction emoji: 1..LIMITS.emoji code units with no control, whitespace, line or bidi
 * character (none of Desktop's table has one; the core checks the table, facts 5.2).
 */
const EMOJI_BAD = /[\p{Cc}\p{Zs}\p{Zl}\p{Zp}\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/u;
function emojiOf(o: Rec, k: string): string | null {
  const e = str(o, k, LIMITS.emoji);
  return e !== null && !EMOJI_BAD.test(e) ? e : null;
}

/** A skin tone 0..5 (SKIN_TONES), else null. */
function skinToneOf(v: unknown): SkinTone | null {
  return (SKIN_TONES as readonly unknown[]).includes(v) ? (v as SkinTone) : null;
}

/** An "emojiPrefs" (EmojiPrefs), strictly: a tone or null, recents parents of the table, each once. */
function parseEmojiPrefs(o: Rec): EmojiPrefs | null {
  return exactKeys(o, ["skinTone", "recents"]) ? emojiPrefsOf(o) : null;
}

/** The fields of an EmojiPrefs (its keys already checked). */
function emojiPrefsOf(o: Rec): EmojiPrefs | null {
  const tone = own(o, "skinTone");
  const skinTone = tone === null ? null : skinToneOf(tone);
  if (tone !== null && skinTone === null) return null;
  const list = own(o, "recents");
  if (!Array.isArray(list) || list.length > LIMITS.emojiRecents) return null;
  const recents: string[] = [];
  for (const e of list) {
    if (typeof e !== "string" || !isTableEmoji(e) || parentOf(e) !== e || recents.includes(e)) return null;
    recents.push(e);
  }
  return { t: "emojiPrefs", skinTone, recents };
}

/** A count 1..LIMITS.reactions. */
function countOf(o: Rec, k: string): number | null {
  const n = ts(o, k);
  return n !== null && n >= 1 && n <= LIMITS.reactions ? n : null;
}

function parseChip(x: unknown): ReactionChip | null {
  const o = rec(x);
  if (!o || !shapeKeys(o, ["emoji", "count", "mine"], ["name"])) return null;
  const emoji = emojiOf(o, "emoji");
  const count = countOf(o, "count");
  const mine = bool(o, "mine");
  if (emoji === null || count === null || mine === null) return null;
  // The name is there exactly for one other person (core `ReactionChip.name`).
  const named = Reflect.ownKeys(o).includes("name");
  if (named !== (count === 1 && !mine)) return null;
  if (!named) return { emoji, count, mine };
  const name = str(o, "name", LIMITS.memberName);
  return name === null ? null : { emoji, count, mine, name };
}

function parseReactionBy(x: unknown): ReactionBy | null {
  const o = rec(x);
  if (!o || !shapeKeys(o, ["name", "emoji", "group"])) return null;
  const name = str(o, "name", LIMITS.memberName);
  const emoji = emojiOf(o, "emoji");
  const group = ts(o, "group");
  if (name === null || emoji === null || group === null) return null;
  return { name, emoji, group };
}

/**
 * Strict reactions (core `ReactionsView`): at least one chip and at most LIMITS.reactions
 * rows; every `group` indexes `chips` and each chip has exactly `count` rows (so the counts
 * add up to the rows); `tabs` is a permutation of the chip indices; `more` exactly with more
 * than three chips, standing for `chips[2..]`. Only checked here, never computed: the
 * renderer draws what the core sent.
 */
function parseReactions(x: unknown): ReactionsView | null {
  const o = rec(x);
  if (!o || !shapeKeys(o, ["chips", "by", "tabs"], ["more"])) return null;
  const chips = list(o, "chips", LIMITS.reactions, parseChip);
  const by = list(o, "by", LIMITS.reactions, parseReactionBy);
  const tabs = list(o, "tabs", LIMITS.reactions, (v) => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null));
  if (chips === null || by === null || tabs === null || chips.length === 0) return null;
  const rows = new Array<number>(chips.length).fill(0);
  for (const b of by) {
    if (b.group >= chips.length) return null;
    rows[b.group] = (rows[b.group] ?? 0) + 1;
  }
  if (chips.some((c, i) => rows[i] !== c.count)) return null;
  if (tabs.length !== chips.length || new Set(tabs).size !== tabs.length || tabs.some((t) => t >= chips.length)) return null;
  const r: ReactionsView = { chips, by, tabs };
  const hasMore = Reflect.ownKeys(o).includes("more");
  if (hasMore !== chips.length > 3) return null;
  if (hasMore) {
    const m = rec(own(o, "more"));
    if (!m || !shapeKeys(m, ["count", "mine"])) return null;
    const count = countOf(m, "count");
    const mine = bool(m, "mine");
    const rest = chips.slice(2);
    if (count === null || mine === null || count !== rest.reduce((s, c) => s + c.count, 0) ||
      mine !== rest.some((c) => c.mine)) return null;
    r.more = { count, mine };
  }
  return r;
}

/**
 * Strict: exactly the known keys. A group carries a sendState, a direct chat none;
 * expireTimerS (null or a count) is accepted and dropped. noteToSelf: absent or exactly
 * true, on a direct chat only (facts 6.16). pinned: absent or an own data property
 * holding an integer from 0 to MAX_PINNED - 1 (not -0), on any kind (facts 7.8).
 */
export function parseConversation(x: unknown): Conversation | null {
  const o = rec(x);
  if (!o || !shapeKeys(o, CONVERSATION_KEYS, CONVERSATION_OPTIONAL)) return null;
  const keys = Reflect.ownKeys(o);
  if (keys.includes("expireTimerS") && own(o, "expireTimerS") !== null && ts(o, "expireTimerS") === null) return null;
  const id = str(o, "id", LIMITS.id);
  const kind = oneOf(o, "kind", ["direct", "group"] as const);
  const title = str(o, "title", LIMITS.title, 0);
  const lastTs = ts(o, "lastTs");
  const unread = ts(o, "unread");
  const autoKeep = bool(o, "autoKeep");
  if (id === null || kind === null || title === null || lastTs === null || unread === null ||
    autoKeep === null) return null;
  const pin = pinnedOf(o);
  if (pin === null) return null;
  const pinned = pin === undefined ? {} : { pinned: pin };
  if (kind === "direct") {
    if (keys.includes("sendState")) return null;
    if (!keys.includes("noteToSelf")) return { id, kind, title, lastTs, unread, autoKeep, ...pinned };
    return own(o, "noteToSelf") === true
      ? { id, kind, title, lastTs, unread, autoKeep, noteToSelf: true, ...pinned }
      : null;
  }
  if (keys.includes("noteToSelf")) return null;
  const sendState = oneOf(o, "sendState", SEND_STATES);
  return sendState ? { id, kind, title, lastTs, unread, autoKeep, sendState, ...pinned } : null;
}

/** A conversation's pin index: undefined when absent, null when not a valid index. */
function pinnedOf(o: Rec): number | null | undefined {
  if (!Reflect.ownKeys(o).includes("pinned")) return undefined;
  const v = own(o, "pinned");
  return typeof v === "number" && Number.isInteger(v) && v >= 0 && v < MAX_PINNED && !Object.is(v, -0)
    ? v
    : null;
}

/**
 * A message's not-delivered fields: both absent (undefined), or `notDelivered` an integer
 * 1..LIMITS.notDelivered on an outgoing message with exactly min(notDelivered,
 * LIMITS.notDeliveredNames) names of 1..LIMITS.memberName code units. Anything else: null.
 */
function notDeliveredOf(o: Rec, outgoing: boolean): { n: number; names: string[] } | undefined | null {
  const keys = Reflect.ownKeys(o);
  const hasN = keys.includes("notDelivered");
  if (hasN !== keys.includes("notDeliveredNames")) return null;
  if (!hasN) return undefined;
  const n = ts(o, "notDelivered");
  if (!outgoing || n === null || n < 1 || n > LIMITS.notDelivered) return null;
  const names = list(o, "notDeliveredNames", LIMITS.notDeliveredNames, (v) =>
    typeof v === "string" && v.length >= 1 && v.length <= LIMITS.memberName ? v : null);
  if (names === null || names.length !== Math.min(n, LIMITS.notDeliveredNames)) return null;
  return { n, names };
}

export function parseAttachmentView(x: unknown): AttachmentView | null {
  const o = rec(x);
  if (!o) return null;
  const index = ts(o, "index");
  const contentType = str(o, "contentType", LIMITS.title, 0);
  const fileName = strOrNull(o, "fileName", LIMITS.title);
  const size = ts(o, "size");
  const width = ts(o, "width");
  const height = ts(o, "height");
  const blurHash = blurHashOrNull(o);
  const caption = strOrNull(o, "caption", LIMITS.title);
  const kept = bool(o, "kept");
  if (index === null || contentType === null || fileName === undefined || size === null || width === null ||
    height === null || blurHash === undefined || caption === undefined || kept === null) return null;
  const v: AttachmentView = { index, contentType, fileName, size, width, height, blurHash, caption, kept };
  // The audio fields (core Task 1): each absent, or exactly as the core bounds it.
  const keys = Reflect.ownKeys(o);
  if (keys.includes("voice")) {
    if (own(o, "voice") !== true) return null;
    v.voice = true;
  }
  if (keys.includes("waveform")) {
    const w = list(o, "waveform", LIMITS.waveform, (x) =>
      typeof x === "number" && Number.isInteger(x) && x >= 0 && x <= 255 ? x : null);
    if (w === null || w.length === 0) return null;
    v.waveform = w;
  }
  if (keys.includes("durationMs")) {
    const d = own(o, "durationMs");
    if (typeof d !== "number" || !Number.isInteger(d) || d < 0 || d > LIMITS.durationMs) return null;
    v.durationMs = d;
  }
  return v;
}

/** Strict: exactly the known keys (the not-delivered pair only as notDeliveredOf allows). */
export function parseMessage(x: unknown): Message | null {
  const o = rec(x);
  if (!o || !shapeKeys(o, MESSAGE_KEYS, MESSAGE_OPTIONAL)) return null;
  const id = str(o, "id", LIMITS.id);
  const convId = str(o, "convId", LIMITS.id);
  const sender = str(o, "sender", LIMITS.id, 0);
  const t = ts(o, "ts");
  const body = str(o, "body", LIMITS.body, 0);
  const outgoing = bool(o, "outgoing");
  const status = oneOf(o, "status", STATUSES);
  const attachments = list(o, "attachments", LIMITS.attachments, parseAttachmentView);
  if (id === null || convId === null || sender === null || t === null || body === null ||
    outgoing === null || status === null || attachments === null) return null;
  const nd = notDeliveredOf(o, outgoing);
  if (nd === null) return null;
  const m: Message = { id, convId, sender, ts: t, body, outgoing, status, attachments };
  if (nd) {
    m.notDelivered = nd.n;
    m.notDeliveredNames = nd.names;
  }
  if (Reflect.ownKeys(o).includes("senderName")) {
    // Only on an incoming message of a group, 1..LIMITS.memberName code units.
    const name = own(o, "senderName");
    if (outgoing || !convId.startsWith("g:") || typeof name !== "string" || name.length < 1 ||
      name.length > LIMITS.memberName) return null;
    m.senderName = name;
  }
  if (Reflect.ownKeys(o).includes("notKept")) {
    // Exactly one of its two reasons, and only on our own messages.
    const notKept = oneOf(o, "notKept", NOT_KEPT);
    if (notKept === null || !outgoing) return null;
    m.notKept = notKept;
  }
  const keys = Reflect.ownKeys(o);
  // Each flag only as `true`, never `false`; a tombstone is empty and never edited.
  if (keys.includes("edited")) {
    if (own(o, "edited") !== true) return null;
    m.edited = true;
  }
  if (keys.includes("deleted")) {
    // A tombstone never keeps a quote, ranges or reactions either (core record invariant).
    if (own(o, "deleted") !== true || body !== "" || attachments.length > 0 || m.edited ||
      keys.includes("ranges") || keys.includes("quote") || keys.includes("reactions")) return null;
    m.deleted = true;
  }
  const ranges = rangesOf(o, body);
  if (ranges === null) return null;
  if (ranges && ranges.length > 0) m.ranges = ranges;
  if (keys.includes("quote")) {
    const q = parseQuote(own(o, "quote"));
    if (q === null) return null;
    m.quote = q;
  }
  if (keys.includes("reactions")) {
    const r = parseReactions(own(o, "reactions"));
    if (r === null) return null;
    m.reactions = r;
  }
  // The failed-action flags: only `true`, only on our own tombstone / our own edited live message.
  if (keys.includes("deleteFailed")) {
    if (own(o, "deleteFailed") !== true || !outgoing || !m.deleted) return null;
    m.deleteFailed = true;
  }
  if (keys.includes("editFailed")) {
    if (own(o, "editFailed") !== true || !outgoing || !m.edited || m.deleted) return null;
    m.editFailed = true;
  }
  // What our own live message takes (the core's rules but the clock): only `true`, never on a tombstone.
  for (const k of ["canReact", "canEdit", "canDelete"] as const) {
    if (!keys.includes(k)) continue;
    if (own(o, k) !== true || !outgoing || m.deleted) return null;
    m[k] = true;
  }
  if (keys.includes("editAnyTime")) {
    if (own(o, "editAnyTime") !== true || m.canEdit !== true) return null;
    m.editAnyTime = true;
  }
  if (keys.includes("editRanges")) {
    const r = editRangesOf(own(o, "editRanges"), body);
    if (r === null || m.canEdit !== true) return null;
    m.editRanges = r;
  }
  if (keys.includes("call")) {
    // A line is nothing but its call (core `call_line_valid`): no body, attachments, quote,
    // ranges, reactions or flags, never ours or deleted, stored as read.
    const call = parseCallView(own(o, "call"));
    if (call === null || !shapeKeys(o, MESSAGE_KEYS, CALL_LINE_OPTIONAL) || body !== "" || attachments.length > 0 ||
      outgoing || status !== "read" || call.group !== convId.startsWith("g:")) return null;
    m.call = call;
  }
  return m;
}

/**
 * A call line's `CallView`, strictly: exactly `group`, `video`, `incoming` and `status` (a
 * direct line only pending, accepted, missed or declined; a group line never pending), and
 * `creatorName` (1..LIMITS.memberName) only on an incoming group line.
 */
export function parseCallView(x: unknown): CallView | null {
  const o = rec(x);
  if (!o || !shapeKeys(o, ["group", "video", "incoming", "status"], ["creatorName"])) return null;
  const group = bool(o, "group");
  const video = bool(o, "video");
  const incoming = bool(o, "incoming");
  const status = oneOf(o, "status", CALL_STATUSES);
  if (group === null || video === null || incoming === null || status === null) return null;
  if (group ? status === "pending" : !DIRECT_CALL_STATUSES.includes(status)) return null;
  const v: CallView = { group, video, incoming, status };
  if (Reflect.ownKeys(o).includes("creatorName")) {
    const name = str(o, "creatorName", LIMITS.memberName);
    if (name === null || !group || !incoming) return null;
    v.creatorName = name;
  }
  return v;
}

/** A member name as a ring names it: 1..LIMITS.memberName code units. */
function ringName(x: unknown): string | null {
  return typeof x === "string" && x.length >= 1 && x.length <= LIMITS.memberName ? x : null;
}

/**
 * A ring as the UI sees it, strictly: exactly `convId`, `kind` and `seq` (1..MAX_SAFE_INTEGER)
 * for "audio" or "video"; for "group" also `ringerName`, `others` (exactly
 * min(MAX_RING_NAMES, othersCount) names) and `othersCount` (an integer 0..LIMITS.notDelivered,
 * a group's member bound).
 */
export function parseRingView(x: unknown): RingView | null {
  const o = rec(x);
  if (!o) return null;
  const convId = str(o, "convId", LIMITS.id);
  const kind = oneOf(o, "kind", RING_KINDS);
  const seq = own(o, "seq");
  if (convId === null || kind === null || typeof seq !== "number" || !Number.isSafeInteger(seq) || seq < 1) return null;
  if (kind !== "group") return shapeKeys(o, ["convId", "kind", "seq"]) ? { convId, kind, seq } : null;
  if (!shapeKeys(o, ["convId", "kind", "ringerName", "others", "othersCount", "seq"])) return null;
  const g = groupRingOf(convId, own(o, "ringerName"), own(o, "others"), own(o, "othersCount"));
  return g ? { ...g, seq } : null;
}

/** A group ring's names and count, checked as parseRingView says. */
function groupRingOf(convId: string, ringer: unknown, others: unknown, count: unknown): CoreRing | null {
  const ringerName = ringName(ringer);
  if (ringerName === null || !Array.isArray(others) || typeof count !== "number" || !Number.isSafeInteger(count) ||
    count < 0 || count > LIMITS.notDelivered || others.length !== Math.min(MAX_RING_NAMES, count)) return null;
  const names: string[] = [];
  for (const n of others) {
    const s = ringName(n);
    if (s === null) return null;
    names.push(s);
  }
  return { convId, kind: "group", ringerName, others: names, othersCount: count };
}

/** A `ringing` list: at most MAX_RINGS rings, one per chat, each `seq` once. */
function ringsOf(x: unknown): RingView[] | null {
  if (!Array.isArray(x) || x.length > MAX_RINGS) return null;
  const out: RingView[] = [];
  const seen = new Set<string>();
  const seqs = new Set<number>();
  for (const r of x) {
    const v = parseRingView(r);
    if (v === null || seen.has(v.convId) || seqs.has(v.seq)) return null;
    seen.add(v.convId);
    seqs.add(v.seq);
    out.push(v);
  }
  return out;
}

/**
 * The core's `callRinging` event (facts 12), as the worker reads it: exactly `type`, `convId`
 * and `ring` (exactly `kind`, `ringerName`, `others`, `othersCount`): a direct ring with
 * `ringerName` null, no others and a count of 0; a group ring as parseRingView. Anything
 * else (a call id, a `seq`, an extra key): null. The worker numbers it (RingView.seq).
 */
export function parseCoreCallRinging(x: unknown): CoreRing | null {
  const o = rec(x);
  if (!o || !onlyKeys(o, ["type", "convId", "ring"]) || own(o, "type") !== "callRinging") return null;
  const convId = str(o, "convId", LIMITS.id);
  const r = rec(own(o, "ring"));
  if (convId === null || !r || !onlyKeys(r, ["kind", "ringerName", "others", "othersCount"])) return null;
  const kind = oneOf(r, "kind", RING_KINDS);
  const ringer = own(r, "ringerName");
  const others = own(r, "others");
  const count = own(r, "othersCount");
  if (kind === null) return null;
  if (kind !== "group") {
    return ringer === null && Array.isArray(others) && others.length === 0 && count === 0 ? { convId, kind } : null;
  }
  return groupRingOf(convId, ringer, others, count);
}

/** The core's `callRingEnded` event: exactly `type` and `convId`; its chat, or null. */
export function parseCoreCallRingEnded(x: unknown): string | null {
  const o = rec(x);
  if (!o || !onlyKeys(o, ["type", "convId"]) || own(o, "type") !== "callRingEnded") return null;
  return str(o, "convId", LIMITS.id);
}

/** `declineCall`, the renderer's action and the shell's command alike: exactly "t" and `convId`. */
function declineOf(o: Rec): { t: "declineCall"; convId: string } | null {
  if (!exactKeys(o, ["convId"])) return null;
  const convId = str(o, "convId", LIMITS.id);
  return convId ? { t: "declineCall", convId } : null;
}

/** `pinChat` / `unpinChat`, the renderer's action and the shell's command alike: exactly "t" and `convId`. */
function pinOf(o: Rec, t: "pinChat" | "unpinChat"): { t: "pinChat" | "unpinChat"; convId: string } | null {
  if (!exactKeys(o, ["convId"])) return null;
  const convId = str(o, "convId", LIMITS.id);
  return convId ? { t, convId } : null;
}

/** Exactly 6 ASCII digits (no other digits, no whitespace, no trailing newline). */
export function isSas(v: string): boolean {
  return v.length === LIMITS.sas && /^[0-9]+$/.test(v);
}

function parseModules(o: Rec): { size: number; modules: boolean[][] } | null {
  const size = ts(o, "size");
  if (size === null || size < LIMITS.qrMin || size > LIMITS.qrMax) return null;
  const rows = list(o, "modules", size, (r) => {
    if (!Array.isArray(r) || r.length !== size) return null;
    const row: boolean[] = [];
    for (const c of r) {
      if (typeof c !== "boolean") return null;
      row.push(c);
    }
    return row;
  });
  return rows && rows.length === size ? { size, modules: rows } : null;
}

/** The subset of ViewUpdate the worker may produce (forwarded by the shell). */
function parseForwarded(o: Rec, t: string): Forwarded | null {
  switch (t) {
    case "qr": {
      const q = parseModules(o);
      return q ? { t, size: q.size, modules: q.modules } : null;
    }
    case "pairOffer": {
      const q = parseModules(o);
      return q ? { t, size: q.size, modules: q.modules } : null;
    }
    case "pairSas": {
      const v = own(o, "sas");
      return typeof v === "string" && isSas(v) ? { t, sas: v } : null;
    }
    case "pairState": {
      const state = own(o, "state");
      if (state === "closed") {
        const reason = oneOf(o, "reason", CLOSE_REASONS);
        return reason ? { t, state, reason } : null;
      }
      const progress = oneOf(o, "state", PAIR_PROGRESS);
      return progress ? { t, state: progress } : null;
    }
    case "conversations": {
      const items = list(o, "items", LIMITS.conversations, parseConversation);
      if (!items) return null;
      // Absent, or exactly `true`.
      const complete = own(o, "complete");
      if (complete === undefined) return { t, items };
      return complete === true ? { t, items, complete } : null;
    }
    case "messages": {
      const convId = str(o, "convId", LIMITS.id);
      const append = bool(o, "append");
      const items = list(o, "items", LIMITS.messages, parseMessage);
      if (convId === null || append === null || items === null) return null;
      if (items.some((m) => m.convId !== convId)) return null;
      // Each absent, or exactly `true`; `first` only on an addition.
      const update = own(o, "update");
      const first = own(o, "first");
      if (first !== undefined) {
        return first === true && append && update === undefined ? { t, convId, items, append, first } : null;
      }
      if (update === undefined) return { t, convId, items, append };
      if (update !== true) return null;
      return { t, convId, items, append, update };
    }
    case "linkStatus": {
      const status = oneOf(o, "status", ["waiting", "error"] as const);
      return status ? { t, status } : null;
    }
    case "error": {
      // Strict: a C3 refusal code only for a send, and with no text (the renderer has it).
      if (!exactKeys(o, ["where", "code", "message"])) return null;
      const where = oneOf(o, "where", WHERES);
      const code = oneOf(o, "code", CODES);
      const message = str(o, "message", LIMITS.message, 0);
      if (!where || !code || message === null) return null;
      if (isSendRefusal(code) && (where !== "send" || message !== "")) return null;
      // A removal refusal: code "failed" and one of the fixed texts only.
      if (where === "remove" && (code !== "failed" || !REMOVE_ERROR_TEXTS.includes(message))) return null;
      return { t, where, code, message };
    }
    case "identityChanged": {
      const convId = str(o, "convId", LIMITS.id);
      return convId ? { t, convId } : null;
    }
    case "connection": {
      const state = oneOf(o, "state", ["connecting", "online", "offline"] as const);
      return state ? { t, state } : null;
    }
    case "attachmentError": {
      const ref = attRef(o);
      const code = oneOf(o, "code", ATTACHMENT_CODES);
      return ref && code ? { t, msgId: ref.msgId, index: ref.index, code } : null;
    }
    case "keepCapReached":
      return { t };
    case "historyProgress":
      return parseHistoryProgress(o);
    case "messageRemoved": {
      if (!exactKeys(o, ["convId", "messageId"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      const messageId = str(o, "messageId", LIMITS.id);
      return convId && messageId ? { t, convId, messageId } : null;
    }
    case "conversationRemoved": {
      if (!exactKeys(o, ["convId"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      return convId ? { t, convId } : null;
    }
    case "historyAction": {
      if (!exactKeys(o, ["action", "ok"])) return null;
      const action = oneOf(o, "action", HISTORY_ACTIONS);
      const ok = bool(o, "ok");
      return action && ok !== null ? { t, action, ok } : null;
    }
    case "historyHalted":
      return exactKeys(o, []) ? { t } : null;
    case "mediaBacklog":
      return parseMediaBacklog(o);
    case "mediaBackfill": {
      if (!exactKeys(o, ["done", "total"])) return null;
      const done = ts(o, "done");
      const total = ts(o, "total");
      return done !== null && total !== null ? { t, done, total } : null;
    }
    case "mediaLoadProgress":
      return parseMediaLoadProgress(o);
    case "mediaLoadDone": {
      if (!exactKeys(o, ["kept", "failed"])) return null;
      const kept = ts(o, "kept");
      const failed = ts(o, "failed");
      return kept !== null && failed !== null ? { t, kept, failed } : null;
    }
    case "mediaLoadState": {
      if (!exactKeys(o, ["state"])) return null;
      const state = oneOf(o, "state", MEDIA_LOAD_STATES);
      return state ? { t, state } : null;
    }
    case "textSendDone": {
      if (!exactKeys(o, ["convId", "token"], ["message"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      const token = tokenOf(o);
      if (!convId || !token) return null;
      if (!Reflect.ownKeys(o).includes("message")) return { t, convId, token };
      const message = ownMessageOf(o, "message", convId);
      return message ? { t, convId, token, message } : null;
    }
    case "textSendFailed": {
      // The rules of an "error" where "send": a C3 refusal code with no text, else "failed".
      if (!exactKeys(o, ["convId", "token", "code", "message"], ["record", "recordShown"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      const token = tokenOf(o);
      const code = oneOf(o, "code", CODES);
      const message = str(o, "message", LIMITS.message, 0);
      if (!convId || !token || !code || message === null) return null;
      if (isSendRefusal(code) ? message !== "" : message === "") return null;
      if (Reflect.ownKeys(o).includes("recordShown")) {
        if (own(o, "recordShown") !== true || code !== "failed" || Reflect.ownKeys(o).includes("record")) return null;
        return { t, convId, token, code, message, recordShown: true };
      }
      if (!Reflect.ownKeys(o).includes("record")) return { t, convId, token, code, message };
      const record = ownMessageOf(o, "record", convId);
      if (!record || code !== "failed" || record.status !== "failed") return null;
      return { t, convId, token, code, message, record };
    }
    case "retryDone": {
      const r = retryRef(o);
      return r ? { t, ...r } : null;
    }
    case "attachmentSendStarted": {
      if (!exactKeys(o, ["convId", "messageId"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      const messageId = str(o, "messageId", LIMITS.id);
      return convId && messageId ? { t, convId, messageId } : null;
    }
    case "attachmentProgress": {
      if (!exactKeys(o, ["convId", "sent", "total"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      const sent = ts(o, "sent");
      const total = ts(o, "total");
      if (convId === null || sent === null || total === null || total < 1 || total > MAX_UPLOAD_BYTES ||
        sent > total) return null;
      return { t, convId, sent, total };
    }
    case "attachmentSendDone": {
      if (!exactKeys(o, ["convId", "notSaved"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      const notSaved = bool(o, "notSaved");
      return convId && notSaved !== null ? { t, convId, notSaved } : null;
    }
    case "attachmentSendFailed": {
      if (!exactKeys(o, ["convId", "error", "notSaved"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      const error = oneOf(o, "error", ATTACHMENT_SEND_ERRORS);
      const notSaved = bool(o, "notSaved");
      return convId && error && notSaved !== null ? { t, convId, error, notSaved } : null;
    }
    case "picture":
      return parsePicture(o);
    case "actionDone":
    case "actionFailed": {
      const last = t === "actionDone" ? "status" : "error";
      if (!exactKeys(o, ["action", "convId", "msgId", last])) return null;
      const action = oneOf(o, "action", ACTION_KINDS);
      const convId = str(o, "convId", LIMITS.id);
      const msgId = str(o, "msgId", LIMITS.id);
      if (action === null || convId === null || msgId === null) return null;
      if (t === "actionDone") {
        const status = oneOf(o, "status", ["sent", "queued"] as const);
        return status ? { t, action, convId, msgId, status } : null;
      }
      const error = oneOf(o, "error", ACTION_ERRORS);
      return error ? { t, action, convId, msgId, error } : null;
    }
    case "members": {
      const convId = str(o, "convId", LIMITS.id);
      // A failed listing: exactly `failed: true` and no items (the shell keeps its handles).
      if (exactKeys(o, ["convId", "failed"])) return convId !== null && own(o, "failed") === true ? { t, convId, failed: true } : null;
      if (!exactKeys(o, ["convId", "items"])) return null;
      const items = membersOf(own(o, "items"));
      return convId !== null && items !== null ? { t, convId, items } : null;
    }
    case "typing": {
      if (!exactKeys(o, ["convId", "sender", "on"])) return null;
      const v = typingOf(o);
      return v ? { t, ...v } : null;
    }
    case "ringing": {
      if (!exactKeys(o, ["calls"])) return null;
      const calls = ringsOf(own(o, "calls"));
      return calls ? { t, calls } : null;
    }
    case "declineFailed": {
      if (!exactKeys(o, ["convId", "code"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      const code = oneOf(o, "code", DECLINE_ERRORS);
      return convId && code ? { t, convId, code } : null;
    }
    case "pinFailed": {
      if (!exactKeys(o, ["convId", "pinned", "code"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      const pinned = bool(o, "pinned");
      const code = oneOf(o, "code", PIN_ERRORS);
      return convId && pinned !== null && code ? { t, convId, pinned, code } : null;
    }
    case "pinDone": {
      if (!exactKeys(o, ["convId"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      return convId ? { t, convId } : null;
    }
    default:
      return null;
  }
}

/** `convId` (1..LIMITS.id), `sender` (a lowercase canonical ACI UUID) and `on` (a boolean), own data properties. */
function typingOf(o: Rec): { convId: string; sender: string; on: boolean } | null {
  const convId = str(o, "convId", LIMITS.id);
  const sender = own(o, "sender");
  const on = bool(o, "on");
  return convId !== null && typeof sender === "string" && TYPER_ID.test(sender) && on !== null ? { convId, sender, on } : null;
}

/**
 * `composing`, the renderer's report and the shell's command to the worker alike: exactly "t",
 * `convId` (1..LIMITS.id) and `hasText` (a boolean), own data properties only.
 */
function composingOf(o: Rec): { t: "composing"; convId: string; hasText: boolean } | null {
  if (!exactKeys(o, ["convId", "hasText"])) return null;
  const convId = str(o, "convId", LIMITS.id);
  const hasText = bool(o, "hasText");
  return convId !== null && hasText !== null ? { t: "composing", convId, hasText } : null;
}

/**
 * The core's `typing` event (facts 11.1), as the worker reads it: exactly `type`, `convId`,
 * `sender` and `on`, all own data properties; `convId` 1..LIMITS.id code units, `sender` a
 * lowercase canonical UUID, `on` a boolean. Anything else: null.
 */
export function parseCoreTyping(x: unknown): { convId: string; sender: string; on: boolean } | null {
  const o = rec(x);
  if (!o || !onlyKeys(o, ["type", "convId", "sender", "on"]) || own(o, "type") !== "typing") return null;
  return typingOf(o);
}

/** Exactly "t", `convId` and `messageId` (both 1..LIMITS.id code units). */
function retryRef(o: Rec): { convId: string; messageId: string } | null {
  if (!exactKeys(o, ["convId", "messageId"])) return null;
  const convId = str(o, "convId", LIMITS.id);
  const messageId = str(o, "messageId", LIMITS.id);
  return convId && messageId ? { convId, messageId } : null;
}

/** renderer -> shell. Anything else is dropped (null). */
export function parseRendererAction(x: unknown): RendererAction | null {
  const tg = tag(x);
  if (!tg) return null;
  const [o, t] = tg;
  switch (t) {
    case "openConversation": {
      const id = str(o, "id", LIMITS.id);
      return id ? { t, id } : null;
    }
    case "closeConversation":
    case "navBack":
      return exactKeys(o, []) ? { t } : null;
    case "navPush": {
      if (!exactKeys(o, ["level"])) return null;
      const level = oneOf(o, "level", NAV_LEVELS);
      return level ? { t, level } : null;
    }
    case "sendText":
      return parseSendText(o);
    case "react":
    case "edit":
    case "delete":
    case "retry":
    case "members":
      return parseMessageAction(o, t);
    case "loadMore": {
      const convId = str(o, "convId", LIMITS.id);
      const before = ts(o, "before");
      return convId && before !== null ? { t, convId, before } : null;
    }
    case "openLink": {
      const url = str(o, "url", LIMITS.url);
      return url ? { t, url } : null;
    }
    case "retryPair":
    case "confirmSas":
    case "cancelPairing":
      return { t };
    case "startLinking": {
      if (!exactKeys(o, [], ["deviceName", "withHistory", "historyDays"])) return null;
      const raw = own(o, "deviceName");
      const h = own(o, "withHistory");
      if (h !== undefined && typeof h !== "boolean") return null;
      const out: { t: "startLinking"; deviceName?: string; withHistory?: boolean; historyDays?: HistoryDays } = { t };
      if (Reflect.ownKeys(o).includes("historyDays")) {
        const days = historyDays(o, "historyDays");
        if (days === undefined) return null;
        out.historyDays = days;
      }
      if (raw !== undefined) {
        const deviceName = str(o, "deviceName", LIMITS.deviceName);
        if (!deviceName) return null;
        out.deviceName = deviceName;
      }
      if (typeof h === "boolean") out.withHistory = h;
      return out;
    }
    case "lock":
      return { t };
    case "skipHistory":
    case "stopHistory":
    case "resetData":
    case "loadNewBuild":
      return exactKeys(o, []) ? { t } : null;
    case "markRead": {
      if (!exactKeys(o, ["convId"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      return convId ? { t, convId } : null;
    }
    case "cancelAttachment": {
      if (!exactKeys(o, ["msgId", "index"])) return null;
      const ref = attRef(o);
      return ref ? { t, msgId: ref.msgId, index: ref.index } : null;
    }
    case "openAttachment":
    case "keepAttachment":
    case "unkeepAttachment":
    case "saveAttachment": {
      const ref = attRef(o);
      return ref ? { t, msgId: ref.msgId, index: ref.index } : null;
    }
    case "setAutoKeep": {
      const convId = str(o, "convId", LIMITS.id);
      const on = bool(o, "on");
      return convId && on !== null ? { t, convId, on } : null;
    }
    case "refreshGroup": {
      if (!exactKeys(o, ["convId"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      return convId ? { t, convId } : null;
    }
    case "retryGroupSend": {
      const r = retryRef(o);
      return r ? { t, ...r } : null;
    }
    case "setTheme": {
      const mode = oneOf(o, "mode", THEME_MODES);
      return mode ? { t, mode } : null;
    }
    case "setNotify": {
      if (!exactKeys(o, ["on"])) return null;
      const on = bool(o, "on");
      return on === null ? null : { t, on };
    }
    case "setNotifyContent": {
      if (!exactKeys(o, ["content"])) return null;
      const content = oneOf(o, "content", NOTIFY_CONTENTS);
      return content ? { t, content } : null;
    }
    case "useEmoji": {
      if (!exactKeys(o, ["emoji"])) return null;
      const emoji = emojiOf(o, "emoji");
      return emoji !== null && isTableEmoji(emoji) ? { t, emoji } : null;
    }
    case "setSkinTone": {
      if (!exactKeys(o, ["tone"])) return null;
      const tone = skinToneOf(own(o, "tone"));
      return tone === null ? null : { t, tone };
    }
    case "mediaBacklog":
    case "stopMediaLoad":
      return exactKeys(o, []) ? { t } : null;
    case "loadMedia": {
      if (!exactKeys(o, ["days", "maxBytes"])) return null;
      const a = loadArgs(o);
      return a ? { t, days: a.days, maxBytes: a.maxBytes } : null;
    }
    case "voiceSlot": {
      if (!exactKeys(o, ["convId", "show"], ["replyTo"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      const show = bool(o, "show");
      const replyTo = replyOf(o);
      if (convId === null || show === null || replyTo === null) return null;
      return replyTo === undefined ? { t, convId, show } : { t, convId, show, replyTo };
    }
    case "sendAttachment":
      return parseSendAttachment(o);
    case "cancelAttachmentSend": {
      if (!exactKeys(o, ["convId"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      return convId ? { t, convId } : null;
    }
    case "removeFailedMessage": {
      const r = retryRef(o);
      return r ? { t, ...r } : null;
    }
    case "pictures":
      return parsePictures(o);
    case "composing":
      return composingOf(o);
    case "declineCall":
      return declineOf(o);
    case "pinChat":
    case "unpinChat":
      return pinOf(o, t);
    default:
      return null;
  }
}

/** worker -> shell. Anything else is dropped (null). */
/**
 * The core's `historyImported` event (an import batch committed and changed these
 * conversations), as the worker reads it: exactly `type` and `convIds` (own data
 * properties), 1..LIMITS.messages ids of 1..LIMITS.id code units each. Anything
 * else: null. It never crosses to the shell.
 */
export function parseCoreHistoryImported(x: unknown): string[] | null {
  const o = rec(x);
  if (!o) return null;
  const keys = Reflect.ownKeys(o);
  if (keys.length !== 2 || !keys.includes("type") || !keys.includes("convIds")) return null;
  if (own(o, "type") !== "historyImported") return null;
  const ids = own(o, "convIds");
  if (!Array.isArray(ids) || ids.length < 1 || ids.length > LIMITS.messages) return null;
  const out: string[] = [];
  for (let i = 0; i < ids.length; i++) {
    const d = Object.getOwnPropertyDescriptor(ids, i);
    const v: unknown = d && "value" in d ? d.value : undefined;
    if (typeof v !== "string" || v.length < 1 || v.length > LIMITS.id) return null;
    out.push(v);
  }
  return out;
}

/**
 * The core's `senderNamesChanged` event (a contact's name changed while this group is the
 * open chat), as the worker reads it: exactly `type` and `convId` (own data properties), the
 * id of 1..LIMITS.id code units. Anything else: null. It never crosses to the shell.
 */
export function parseCoreSenderNamesChanged(x: unknown): string | null {
  const o = rec(x);
  if (!o) return null;
  const keys = Reflect.ownKeys(o);
  if (keys.length !== 2 || !keys.includes("type") || !keys.includes("convId")) return null;
  if (own(o, "type") !== "senderNamesChanged") return null;
  const id = own(o, "convId");
  return typeof id === "string" && id.length >= 1 && id.length <= LIMITS.id ? id : null;
}

/**
 * The core's `reactionNotify` event (someone else added a reaction to our message in this
 * conversation; after the commit that stored it), as the worker reads it: exactly `type`,
 * `convId` and `messageId` (own data properties, our message), each id of 1..LIMITS.id code
 * units. Anything else: null. It never crosses to the shell; the worker posts `incoming` for it.
 */
export function parseCoreReactionNotify(x: unknown): { convId: string; messageId: string } | null {
  const o = rec(x);
  if (!o || !onlyKeys(o, ["type", "convId", "messageId"])) return null;
  if (own(o, "type") !== "reactionNotify") return null;
  const convId = str(o, "convId", LIMITS.id);
  const messageId = str(o, "messageId", LIMITS.id);
  return convId && messageId ? { convId, messageId } : null;
}

/**
 * The core's `notificationText` answer (JSON `{"title","body"}`, or null for the fixed
 * text), strictly: exactly own data properties `title` (1..LIMITS.notifyTitle code units)
 * and `body` (0..LIMITS.notifyBody). Anything else: null (the fixed text). Worker only.
 */
export function parseCoreNotificationText(x: unknown): { title: string; body: string } | null {
  if (typeof x !== "string") return null;
  const o = rec(parseJsonSafe(x));
  if (!o || !onlyKeys(o, ["title", "body"])) return null;
  const title = str(o, "title", LIMITS.notifyTitle);
  const body = str(o, "body", LIMITS.notifyBody, 0);
  return title !== null && body !== null ? { title, body } : null;
}

/** The core's emoji settings (`getEmojiPrefs`, `useEmoji`, `setEmojiSkinTone`: JSON `{skinTone, recents}`), strictly. */
export function parseCoreEmojiPrefs(x: unknown): EmojiPrefs | null {
  if (typeof x !== "string") return null;
  const o = rec(parseJsonSafe(x));
  return o && onlyKeys(o, ["skinTone", "recents"]) ? emojiPrefsOf(o) : null;
}

/** Exactly these own data properties (a core object: no `t`). */
function onlyKeys(o: Rec, keys: readonly string[]): boolean {
  const own = Reflect.ownKeys(o);
  return own.length === keys.length && keys.every((k) => own.includes(k) &&
    "value" in (Object.getOwnPropertyDescriptor(o, k) as PropertyDescriptor));
}

function parseJsonSafe(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}

/**
 * Core `historyStatus()` JSON, strictly: exactly own data properties "running" (a
 * boolean) and "progress" (null, or exactly "phase", "done", "total", "detail" and, on
 * "done" only, an "older" count > 0, as in historyProgress). Returns whether a transfer
 * runs and the last phase (null: none yet); anything else: null. It never crosses to the shell.
 */
export function parseCoreHistoryStatus(x: unknown): { running: boolean; phase: HistoryPhase | null } | null {
  const o = rec(x);
  if (!o) return null;
  const keys = Reflect.ownKeys(o);
  if (keys.length !== 2 || !keys.includes("running") || !keys.includes("progress")) return null;
  if (!keys.every((k) => "value" in (Object.getOwnPropertyDescriptor(o, k) as PropertyDescriptor))) return null;
  const running = bool(o, "running");
  if (running === null) return null;
  const raw = own(o, "progress");
  if (raw === null) return { running, phase: null };
  const p = rec(raw);
  if (!p) return null;
  const pk = Reflect.ownKeys(p);
  const fields = pk.includes("older") ? ["phase", "done", "total", "detail", "older"] : ["phase", "done", "total", "detail"];
  if (pk.length !== fields.length || !fields.every((k) => pk.includes(k))) return null;
  if (!fields.every((k) => "value" in (Object.getOwnPropertyDescriptor(p, k) as PropertyDescriptor))) return null;
  const copy: Rec = { t: "historyProgress" };
  for (const k of fields) copy[k] = own(p, k);
  const progress = parseHistoryProgress(copy);
  return progress ? { running, phase: progress.phase } : null;
}

export function parseWorkerEvent(x: unknown): WorkerEvent | null {
  const tg = tag(x);
  if (!tg) return null;
  const [o, t] = tg;
  if (t === "state") {
    const state = oneOf(o, "state", CORE_STATES);
    return state ? { t, state } : null;
  }
  if (t === "unlinked") return { t };
  if (t === "lockFailed" || t === "locking") return exactKeys(o, []) ? { t } : null;
  if (t === "themeSetting") {
    const setting = oneOf(o, "setting", THEME_MODES);
    return setting ? { t, setting } : null;
  }
  if (t === "notifySetting") {
    if (!exactKeys(o, ["on"])) return null;
    const on = bool(o, "on");
    return on === null ? null : { t, on };
  }
  if (t === "notifyContent") {
    if (!exactKeys(o, ["content"])) return null;
    const content = oneOf(o, "content", NOTIFY_CONTENTS);
    return content ? { t, content } : null;
  }
  if (t === "emojiPrefs") return parseEmojiPrefs(o);
  if (t === "incoming") {
    const convId = str(o, "convId", LIMITS.id);
    if (!convId) return null;
    if (exactKeys(o, ["convId"])) return { t, convId };
    const msgId = str(o, "msgId", LIMITS.id);
    if (!msgId) return null;
    if (exactKeys(o, ["convId", "msgId"])) return { t, convId, msgId };
    if (!exactKeys(o, ["convId", "msgId", "title", "body"])) return null;
    const title = str(o, "title", LIMITS.notifyTitle);
    const body = str(o, "body", LIMITS.notifyBody, 0);
    return title !== null && body !== null ? { t, convId, msgId, title, body } : null;
  }
  if (t === "reset") {
    if (!exactKeys(o, ["ok"], ["late"])) return null;
    const ok = bool(o, "ok");
    if (ok === null) return null;
    if (!Reflect.ownKeys(o).includes("late")) return { t, ok };
    return own(o, "late") === true ? { t, ok, late: true } : null;
  }
  if (t === "attachment") {
    if (!exactKeys(o, ["msgId", "index", "contentType", "bytes", "purpose", "seq"])) return null;
    const a = parseAttachmentBytes(o);
    const purpose = oneOf(o, "purpose", PURPOSES);
    const seq = ts(o, "seq");
    return a && purpose && seq !== null ? { ...a, purpose, seq } : null;
  }
  if (t === "attachmentError" && Object.prototype.hasOwnProperty.call(o, "purpose")) {
    if (!exactKeys(o, ["msgId", "index", "code", "purpose", "seq"])) return null;
    const ref = attRef(o);
    const code = oneOf(o, "code", ATTACHMENT_CODES);
    const purpose = oneOf(o, "purpose", PURPOSES);
    const seq = ts(o, "seq");
    return ref && code && purpose && seq !== null ? { t, msgId: ref.msgId, index: ref.index, code, purpose, seq } : null;
  }
  if (t === "keepDone") {
    if (!exactKeys(o, ["msgId", "index"])) return null;
    const ref = attRef(o);
    return ref ? { t, msgId: ref.msgId, index: ref.index } : null;
  }
  return parseForwarded(o, t);
}

/** shell -> renderer. Anything else is dropped (null). */
export function parseViewUpdate(x: unknown): ViewUpdate | null {
  const tg = tag(x);
  if (!tg) return null;
  const [o, t] = tg;
  if (t === "screen") {
    const screen = oneOf(o, "screen", SCREENS);
    return screen ? { t, screen } : null;
  }
  if (t === "release") {
    const version = ts(o, "version");
    const channel = oneOf(o, "channel", CHANNELS);
    const signer = hex64(o, "signer");
    return version !== null && channel && signer ? { t, version, channel, signer } : null;
  }
  if (t === "buildRefused") {
    if (o.kind === "failed") return { t, kind: "failed" };
    const channel = oneOf(o, "channel", CHANNELS);
    const signer = hex64(o, "signer");
    return o.kind === "mismatch" && channel && signer ? { t, kind: "mismatch", channel, signer } : null;
  }
  if (t === "notice") {
    const notice = oneOf(o, "notice", NOTICES);
    return notice ? { t, notice } : null;
  }
  if (t === "theme") {
    const mode = oneOf(o, "mode", THEME_MODES);
    return mode ? { t, mode } : null;
  }
  if (t === "wipe" || t === "notifyBlocked" || t === "notifyUnsupported" || t === "coreFailed") return exactKeys(o, []) ? { t } : null;
  if (t === "layout") {
    if (!exactKeys(o, ["mode", "touch"])) return null;
    const mode = oneOf(o, "mode", LAYOUTS);
    const touch = bool(o, "touch");
    // Desktop is never touch (nav.ts layoutOf).
    return mode && touch !== null && !(mode === "desktop" && touch) ? { t, mode, touch } : null;
  }
  if (t === "navLevel") {
    if (!exactKeys(o, ["level"])) return null;
    const level = oneOf(o, "level", NAV_TOPS);
    return level ? { t, level } : null;
  }
  if (t === "notifySetting") {
    if (!exactKeys(o, ["on"])) return null;
    const on = bool(o, "on");
    return on === null ? null : { t, on };
  }
  if (t === "notifyContent") {
    if (!exactKeys(o, ["content"])) return null;
    const content = oneOf(o, "content", NOTIFY_CONTENTS);
    return content ? { t, content } : null;
  }
  if (t === "emojiPrefs") return parseEmojiPrefs(o);
  if (t === "openChat") {
    if (!exactKeys(o, ["convId"])) return null;
    const convId = str(o, "convId", LIMITS.id);
    return convId ? { t, convId } : null;
  }
  if (t === "voiceState") {
    if (!exactKeys(o, ["state", "sent"])) return null;
    const state = oneOf(o, "state", VOICE_STATES);
    const sent = bool(o, "sent");
    // Sent only as the strip closes.
    return state && sent !== null && !(sent && state !== "idle") ? { t, state, sent } : null;
  }
  if (t === "attachment") return parseAttachmentBytes(o);
  return parseForwarded(o, t);
}

/** shell -> worker. Anything else is dropped (null). */
export function parseShellCommand(x: unknown): ShellCommand | null {
  const tg = tag(x);
  if (!tg) return null;
  const [o, t] = tg;
  switch (t) {
    case "pair":
    case "confirmSas":
    case "cancelPairing":
      return { t };
    case "startLinking": {
      if (!exactKeys(o, ["deviceName", "withHistory", "historyDays"])) return null;
      const deviceName = str(o, "deviceName", LIMITS.deviceName);
      const withHistory = bool(o, "withHistory");
      const days = historyDays(o, "historyDays");
      return deviceName && withHistory !== null && days !== undefined ? { t, deviceName, withHistory, historyDays: days } : null;
    }
    case "skipHistory":
    case "stopHistory":
      return exactKeys(o, []) ? { t } : null;
    case "resetData":
      // Only the exact confirmation; the core checks it once more.
      return exactKeys(o, ["confirm"]) && own(o, "confirm") === RESET_CONFIRM ? { t, confirm: RESET_CONFIRM } : null;
    case "markRead": {
      if (!exactKeys(o, ["convId"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      return convId ? { t, convId } : null;
    }
    case "cancelAttachment": {
      if (!exactKeys(o, ["msgId", "index"])) return null;
      const ref = attRef(o);
      return ref ? { t, msgId: ref.msgId, index: ref.index } : null;
    }
    case "openConversation": {
      const convId = str(o, "convId", LIMITS.id);
      return convId ? { t, convId } : null;
    }
    case "closeConversation":
      return exactKeys(o, []) ? { t } : null;
    case "loadMore": {
      const convId = str(o, "convId", LIMITS.id);
      const before = ts(o, "before");
      return convId && before !== null ? { t, convId, before } : null;
    }
    case "sendText":
      return parseSendText(o);
    case "react":
    case "edit":
    case "delete":
    case "retry":
    case "members":
      return parseMessageAction(o, t);
    case "lock":
      return { t };
    case "openAttachment": {
      if (!exactKeys(o, ["msgId", "index", "purpose", "seq"])) return null;
      const ref = attRef(o);
      const purpose = oneOf(o, "purpose", PURPOSES);
      const seq = ts(o, "seq");
      return ref && purpose && seq !== null ? { t, msgId: ref.msgId, index: ref.index, purpose, seq } : null;
    }
    case "keepAttachment":
    case "unkeepAttachment": {
      const ref = attRef(o);
      return ref ? { t, msgId: ref.msgId, index: ref.index } : null;
    }
    case "setAutoKeep": {
      const convId = str(o, "convId", LIMITS.id);
      const on = bool(o, "on");
      return convId && on !== null ? { t, convId, on } : null;
    }
    case "refreshGroup": {
      if (!exactKeys(o, ["convId"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      return convId ? { t, convId } : null;
    }
    case "retryGroupSend": {
      const r = retryRef(o);
      return r ? { t, ...r } : null;
    }
    case "setTheme": {
      const mode = oneOf(o, "mode", THEME_MODES);
      return mode ? { t, mode } : null;
    }
    case "setNotify": {
      if (!exactKeys(o, ["on"])) return null;
      const on = bool(o, "on");
      return on === null ? null : { t, on };
    }
    case "setNotifyContent": {
      if (!exactKeys(o, ["content"])) return null;
      const content = oneOf(o, "content", NOTIFY_CONTENTS);
      return content ? { t, content } : null;
    }
    case "useEmoji": {
      if (!exactKeys(o, ["emoji"])) return null;
      const emoji = emojiOf(o, "emoji");
      return emoji !== null && isTableEmoji(emoji) ? { t, emoji } : null;
    }
    case "setSkinTone": {
      if (!exactKeys(o, ["tone"])) return null;
      const tone = skinToneOf(own(o, "tone"));
      return tone === null ? null : { t, tone };
    }
    case "mediaBacklog":
    case "stopMediaLoad":
      return exactKeys(o, []) ? { t } : null;
    case "loadMedia": {
      if (!exactKeys(o, ["days", "maxBytes"])) return null;
      const a = loadArgs(o);
      return a ? { t, days: a.days, maxBytes: a.maxBytes } : null;
    }
    case "sendAttachment":
      return parseSendAttachment(o, true);
    case "cancelAttachmentSend": {
      if (!exactKeys(o, ["convId"])) return null;
      const convId = str(o, "convId", LIMITS.id);
      return convId ? { t, convId } : null;
    }
    case "removeFailedMessage": {
      const r = retryRef(o);
      return r ? { t, ...r } : null;
    }
    case "pictures":
      return parsePictures(o);
    case "composing":
      return composingOf(o);
    case "declineCall":
      return declineOf(o);
    case "pinChat":
    case "unpinChat":
      return pinOf(o, t);
    default:
      return null;
  }
}

/**
 * Core `mediaBacklog()` JSON, strictly: exactly {"status":"waitingForServerTime"}, or
 * exactly "status" ("ready"), "days", "remainingCapBytes", "maxDays" and "damaged" (a
 * count, dropped here), days as in the "mediaBacklog" update. Anything else: null.
 */
export function parseCoreMediaBacklog(x: unknown): MediaBacklog | null {
  const o = rec(x);
  if (!o) return null;
  const status = own(o, "status");
  if (status === "waitingForServerTime") return coreKeys(o, ["status"]) ? { t: "mediaBacklog", status: "waiting" } : null;
  if (status !== "ready" || !coreKeys(o, ["status", "days", "remainingCapBytes", "maxDays", "damaged"])) return null;
  const maxDays = ts(o, "maxDays");
  const remainingCapBytes = ts(o, "remainingCapBytes");
  if (maxDays === null || remainingCapBytes === null || ts(o, "damaged") === null) return null;
  const days = mediaDays(o, maxDays);
  return days ? { t: "mediaBacklog", status: "ready", days, remainingCapBytes, maxDays } : null;
}

/**
 * Core `loadMedia()` JSON, strictly: exactly {"status"} for "waitingForServerTime",
 * "alreadyRunning" and "nothingToLoad", or exactly "status" ("started"), "total" and
 * "bytesTotal". Returns the status as a MediaLoadState; anything else: null.
 */
export function parseCoreLoadAnswer(x: unknown): "started" | "alreadyRunning" | "nothingToLoad" | "waiting" | null {
  const o = rec(x);
  if (!o) return null;
  const status = own(o, "status");
  if (status === "started") {
    return coreKeys(o, ["status", "total", "bytesTotal"]) && ts(o, "total") !== null && ts(o, "bytesTotal") !== null
      ? "started" : null;
  }
  if (!coreKeys(o, ["status"])) return null;
  if (status === "waitingForServerTime") return "waiting";
  return status === "alreadyRunning" || status === "nothingToLoad" ? status : null;
}

/**
 * Core `mediaLoadStatus()` JSON, strictly: `null` (no job: returns "none") or exactly
 * "done", "total", "bytesDone", "bytesTotal", "failed" as in mediaLoadProgress.
 * Anything else: null.
 */
export function parseCoreMediaLoadStatus(x: unknown): MediaLoadProgress | "none" | null {
  if (x === null) return "none";
  const o = rec(x);
  if (!o || !coreKeys(o, ["done", "total", "bytesDone", "bytesTotal", "failed"])) return null;
  const copy: Rec = { t: "mediaLoadProgress" };
  for (const k of ["done", "total", "bytesDone", "bytesTotal", "failed"]) copy[k] = own(o, k);
  return parseMediaLoadProgress(copy);
}

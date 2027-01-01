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
import { SKIN_TONES, isTableEmoji, parentOf } from "./emoji-set.js";
export const LAYOUTS = Object.freeze(["phone", "tablet", "desktop"]);
export const NAV_LEVELS = Object.freeze(["chat", "viewer", "sheet"]);
/** What a user back can land on: the chat list, or a level. */
const NAV_TOPS = Object.freeze(["list", ...NAV_LEVELS]);
export const NOTIFY_CONTENTS = Object.freeze(["count", "name", "message"]);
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
 * Desktop's audio test (`MIME.isAudio`, ts/types/MIME.std.ts L51-52; `isAudio`,
 * ts/util/Attachment.std.ts L190-197): an `audio/` type that does not end with `aiff`.
 * Parameters and case are ignored, as `imageType` does; an empty subtype is no audio type.
 */
export function isAudioType(ct) {
    const base = (ct.split(";")[0] ?? "").trim().toLowerCase();
    return base.startsWith("audio/") && base.length > "audio/".length && !base.endsWith("aiff");
}
/** Every `CallView` status (core `CallViewStatus`, camelCase). */
export const CALL_STATUSES = ["pending", "accepted", "missed", "declined", "ringing", "started", "joined"];
/** What a direct line may be (core `call_line_valid`); a group line is anything but pending. */
export const DIRECT_CALL_STATUSES = Object.freeze(["pending", "accepted", "missed", "declined"]);
/** The ring kinds (core `RingView.kind`). */
export const RING_KINDS = ["audio", "video", "group"];
/** Rings the worker keeps and a `ringing` list carries (at most; one per chat). */
export const MAX_RINGS = 16;
/** The other members a group ring names (Desktop `IncomingCallBar` names the first two). */
export const MAX_RING_NAMES = 2;
/** The fixed reasons a Decline fails (core `client::DECLINE_ERRORS`). */
export const DECLINE_ERRORS = ["no call", "locked", "send failed"];
/**
 * The fixed reasons a pin or unpin fails (core `client::PIN_ERRORS`): "full" (PIN_LIMIT listed
 * pins), "unavailable" (no storage key, manifest or ACCOUNT record, or not connected), "locked"
 * (locked, unlinked or wiped), else "failed".
 */
export const PIN_ERRORS = ["full", "unavailable", "locked", "failed"];
/** Most listed pins (core `storage_service::write::PIN_LIMIT`; Desktop's getPinnedConversationLimit default). */
export const PIN_LIMIT = 4;
export const EDIT_RANGE_KINDS = ["mention", "bold", "italic", "spoiler", "strikethrough", "monospace"];
/**
 * The reaction picker's emoji: Desktop's six defaults in order (facts 6.6; core
 * `client::DEFAULT_REACTIONS`). Its "More" opens the emoji picker: a new reaction is any
 * emoji of the core's table (facts 6.14, `isTableEmoji`); a removal names ours.
 */
export const DEFAULT_REACTIONS = ["\u2764\uFE0F", "\u{1F44D}", "\u{1F44E}", "\u{1F602}", "\u{1F62E}", "\u{1F622}"];
/**
 * Why an action failed: exactly the core's fixed texts (core `ACTION_ERRORS`). Nothing else
 * crosses; "locked" also when there is no session, "send failed" for anything unknown.
 */
export const ACTION_ERRORS = [
    "bad target", "not own message", "too old", "too many edits", "not editable", "note to self", "bad emoji",
    "no reaction", "send queue full", "not sent", "nothing to retry", "group ended", "not a member", "pending",
    "bad mention", "empty message", "message body too long", "bad range", "locked", "send failed",
];
/**
 * The styles a send can carry (core `Style`, in its order; facts §9). A mention is not one.
 */
export const STYLE_KINDS = ["bold", "italic", "spoiler", "strikethrough", "monospace"];
/** Most conversation ids in one "pictures" request (core `pictures::MAX_IDS`). */
export const MAX_PICTURE_IDS = 50;
/** Largest picture in bytes (core: 512 KiB of stored plaintext per picture). */
export const MAX_PICTURE_BYTES = 524_288;
/** Longest voice-note waveform (core `MAX_WAVEFORM`). */
export const MAX_VOICE_WAVEFORM = 100;
/** Longest voice note a send takes, in seconds: Desktop's hour plus the flush (core `MAX_VOICE_SECONDS`). */
export const MAX_VOICE_SECONDS = 3601;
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
];
/** Largest pixel width or height of a file to send. */
export const MAX_DIMENSION = 65535;
/** Longest content type (characters). */
export const MAX_CONTENT_TYPE = 255;
/** A failed message could not be removed (any refusal but a busy one). */
export const REMOVE_REFUSED_TEXT = "This message can't be removed.";
/** A failed message could not be removed because an upload of its chat, or a retry of it, runs. */
export const REMOVE_BUSY_TEXT = "This message is busy. Try again in a moment.";
/** The only texts an error where "remove" carries. */
const REMOVE_ERROR_TEXTS = [REMOVE_REFUSED_TEXT, REMOVE_BUSY_TEXT];
export const HISTORY_DAYS_DEFAULT = 45;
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
function rec(x) {
    if (typeof x !== "object" || x === null || Array.isArray(x))
        return null;
    return x;
}
/** Own data property only (no prototype lookups, no getters). */
function own(o, k) {
    const d = Object.getOwnPropertyDescriptor(o, k);
    return d && "value" in d ? d.value : undefined;
}
function str(o, k, max, min = 1) {
    const v = own(o, k);
    return typeof v === "string" && v.length >= min && v.length <= max ? v : null;
}
function ts(o, k) {
    const v = own(o, k);
    return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= MAX_TS ? v : null;
}
function bool(o, k) {
    const v = own(o, k);
    return typeof v === "boolean" ? v : null;
}
/** A string up to `max` code units, or null (Rust `Option<String>`); undefined if invalid. */
function strOrNull(o, k, max) {
    const v = own(o, k);
    if (v === null)
        return null;
    return typeof v === "string" && v.length <= max ? v : undefined;
}
/**
 * `blurHash`: a string of at most LIMITS.blurHash characters (counted as the core
 * counts them); a longer one becomes null (no preview); undefined if not a string or null.
 */
function blurHashOrNull(o) {
    const v = own(o, "blurHash");
    if (v === null)
        return null;
    if (typeof v !== "string")
        return undefined;
    // Two UTF-16 units per character at most: a longer string cannot fit.
    if (v.length > 2 * LIMITS.blurHash || Array.from(v).length > LIMITS.blurHash)
        return null;
    return v;
}
function oneOf(o, k, allowed) {
    const v = own(o, k);
    return typeof v === "string" && allowed.includes(v) ? v : null;
}
function tag(x) {
    const o = rec(x);
    if (!o)
        return null;
    const t = own(o, "t");
    return typeof t === "string" ? [o, t] : null;
}
function list(o, k, max, item) {
    const v = own(o, k);
    if (!Array.isArray(v) || v.length > max)
        return null;
    const out = [];
    for (const x of v) {
        const p = item(x);
        if (p === null)
            return null;
        out.push(p);
    }
    return out;
}
const SCREENS = ["pair", "link", "chats", "otherTab", "integrityAlert"];
const CORE_STATES = ["pair", "link", "chats"];
const CLOSE_REASONS = ["terminated", "denied", "locked", "failed", "wrongApp"];
const PAIR_PROGRESS = ["pairing", "awaitingApproval"];
const STATUSES = ["received", "sent", "delivered", "read", "failed"];
const WHERES = ["link", "send", "core", "remove"];
const SEND_REFUSALS = ["not-member", "admins-only", "pending", "ended"];
const CODES = ["failed", ...SEND_REFUSALS];
const SEND_STATES = ["ok", "loading", "unavailable", "not-member", "admins-only", "pending", "ended"];
/** Whether `code` is a C3 refusal of a group send. */
export function isSendRefusal(code) {
    return SEND_REFUSALS.includes(code);
}
const NOTICES = ["unlinked", "reset", "resetFailed"];
const CHANNELS = ["release", "ci-ephemeral"];
const ATTACHMENT_CODES = [
    "gone", "network", "damaged", "tooLarge", "notFound", "capReached", "unavailable", "cancelled",
];
const HISTORY_PHASES = ["waiting", "downloading", "verifying", "importing", "done", "failed"];
const HISTORY_DETAILS = ["no_history", "relink", "expired", "unverified", "too_large", "partial"];
const HISTORY_ACTIONS = ["skip", "stop"];
const VOICE_STATES = ["idle", "open"];
const MEDIA_LOAD_STATES = [
    "started", "alreadyRunning", "nothingToLoad", "waiting", "failed", "unreadable", "stopped", "stopFailed",
];
/**
 * Strict shape check for the messages added with the history import: the own keys
 * of `o` are "t", every key of `keys` and any of `optional`; nothing else, no
 * symbols, no accessors.
 */
function exactKeys(o, keys, optional = []) {
    const own = Reflect.ownKeys(o);
    const allowed = (k) => k === "t" || keys.includes(k) || optional.includes(k);
    if (!own.every((k) => typeof k === "string" && allowed(k) &&
        "value" in Object.getOwnPropertyDescriptor(o, k)))
        return false;
    return keys.every((k) => own.includes(k)) && own.includes("t");
}
function parseHistoryProgress(o) {
    if (!exactKeys(o, ["phase", "done", "total", "detail"], ["older"]))
        return null;
    const phase = oneOf(o, "phase", HISTORY_PHASES);
    const done = ts(o, "done");
    const total = ts(o, "total");
    const d = own(o, "detail");
    const detail = d === null ? null : oneOf(o, "detail", HISTORY_DETAILS);
    if (phase === null || done === null || total === null || (d !== null && detail === null))
        return null;
    const out = { t: "historyProgress", phase, done, total, detail };
    if (Reflect.ownKeys(o).includes("older")) {
        // Only on "done" and only > 0 (the core leaves it out otherwise).
        const older = own(o, "older");
        if (phase !== "done" || typeof older !== "number" || !Number.isSafeInteger(older) || older <= 0)
            return null;
        out.older = older;
    }
    return out;
}
/** Exactly 7, 45, 365 or null (everything); undefined for anything else. */
function historyDays(o, k) {
    const v = own(o, k);
    return v === null || v === 7 || v === 45 || v === 365 ? v : undefined;
}
/**
 * Strict shape check for core JSON (no "t"): the own keys of `o` are exactly `keys`,
 * all data properties, no symbols.
 */
function coreKeys(o, keys) {
    const own = Reflect.ownKeys(o);
    return own.length === keys.length && keys.every((k) => own.includes(k)) &&
        own.every((k) => typeof k === "string" && "value" in Object.getOwnPropertyDescriptor(o, k));
}
/** The media load arguments: `days` an integer 1..LIMITS.mediaDays, `maxBytes` a safe integer >= 0. */
function loadArgs(o) {
    const days = ts(o, "days");
    const maxBytes = ts(o, "maxBytes");
    if (days === null || maxBytes === null || days < 1 || days > LIMITS.mediaDays)
        return null;
    return { days, maxBytes };
}
/** One table row at position `i`: exactly daysBack (= i + 1), count, bytes, as safe integers. */
function parseMediaDay(x, i) {
    const o = rec(x);
    if (!o || !coreKeys(o, ["daysBack", "count", "bytes"]))
        return null;
    const daysBack = ts(o, "daysBack");
    const count = ts(o, "count");
    const bytes = ts(o, "bytes");
    if (daysBack !== i + 1 || count === null || bytes === null)
        return null;
    return { daysBack, count, bytes };
}
/** `days` of `o`: exactly `maxDays` (1..LIMITS.mediaDays) rows, daysBack 1..maxDays in order. */
function mediaDays(o, maxDays) {
    const v = own(o, "days");
    if (!Array.isArray(v) || maxDays < 1 || maxDays > LIMITS.mediaDays || v.length !== maxDays)
        return null;
    const out = [];
    for (let i = 0; i < v.length; i++) {
        const d = Object.getOwnPropertyDescriptor(v, i);
        const row = parseMediaDay(d && "value" in d ? d.value : undefined, i);
        if (row === null)
            return null;
        out.push(row);
    }
    return out;
}
function parseMediaBacklog(o) {
    const status = own(o, "status");
    if (status === "waiting" || status === "failed") {
        if (!exactKeys(o, ["status"]))
            return null;
        return status === "waiting" ? { t: "mediaBacklog", status } : { t: "mediaBacklog", status };
    }
    if (status !== "ready" || !exactKeys(o, ["status", "days", "remainingCapBytes", "maxDays"]))
        return null;
    const maxDays = ts(o, "maxDays");
    const remainingCapBytes = ts(o, "remainingCapBytes");
    if (maxDays === null || remainingCapBytes === null)
        return null;
    const days = mediaDays(o, maxDays);
    return days ? { t: "mediaBacklog", status, days, remainingCapBytes, maxDays } : null;
}
function parseMediaLoadProgress(o) {
    if (!exactKeys(o, ["done", "total", "bytesDone", "bytesTotal", "failed"]))
        return null;
    const done = ts(o, "done");
    const total = ts(o, "total");
    const bytesDone = ts(o, "bytesDone");
    const bytesTotal = ts(o, "bytesTotal");
    const failed = ts(o, "failed");
    if (done === null || total === null || bytesDone === null || bytesTotal === null || failed === null ||
        done > total)
        return null;
    return { t: "mediaLoadProgress", done, total, bytesDone, bytesTotal, failed };
}
const PURPOSES = ["view", "save"];
const THEME_MODES = ["light", "dark"];
/** `msgId` and `index` (an integer below LIMITS.attachments) of an attachment reference. */
function attRef(o) {
    const msgId = str(o, "msgId", LIMITS.id);
    const index = ts(o, "index");
    if (msgId === null || index === null || index >= LIMITS.attachments)
        return null;
    return { msgId, index };
}
// Brand check: throws unless the receiver is a real (non-shared) ArrayBuffer.
const abByteLength = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get;
/** Own `bytes` field: an ArrayBuffer of `min` to `max` bytes (default: up to MAX_ATTACHMENT_BYTES), or null. */
function buffer(o, k, max = MAX_ATTACHMENT_BYTES, min = 0) {
    const v = own(o, k);
    if (typeof v !== "object" || v === null)
        return null;
    let n;
    try {
        n = abByteLength.call(v);
    }
    catch {
        return null;
    }
    return n >= min && n <= max ? v : null;
}
/** UTF-8 length of `s` (a lone surrogate counts as U+FFFD, as the core decodes it). */
function utf8Length(s) {
    let n = 0;
    for (const ch of s) {
        const c = ch.codePointAt(0);
        n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    }
    return n;
}
// The sendAttachment field rules, shared by the parser below and the renderer's send
// queue (which refuses what the shell would refuse, so no send is dropped unanswered).
/** A real (non-shared) ArrayBuffer of 1..MAX_SEND_ATTACHMENT_BYTES (brand-checked; no getter runs). */
export function isSendBuffer(v) {
    if (typeof v !== "object" || v === null)
        return false;
    try {
        const n = abByteLength.call(v);
        return n >= 1 && n <= MAX_SEND_ATTACHMENT_BYTES;
    }
    catch {
        return false;
    }
}
/** An integer pixel size 0..MAX_DIMENSION (0: unknown). */
export function isSendDimension(v) {
    return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= MAX_DIMENSION;
}
/** null, or a file name of 1..MAX_FILE_NAME_BYTES UTF-8 bytes. */
export function isSendFileName(v) {
    if (v === null)
        return true;
    return typeof v === "string" && v.length >= 1 && v.length <= 4 * MAX_FILE_NAME_BYTES && utf8Length(v) <= MAX_FILE_NAME_BYTES;
}
/** null, or a caption of 1..LIMITS.sendText code units. */
export function isSendCaption(v) {
    return v === null || (typeof v === "string" && v.length >= 1 && v.length <= LIMITS.sendText);
}
/** The intrinsic, brand-checking `buffer` getters of typed arrays and DataView. */
const taBuffer = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "buffer").get;
const dvBuffer = Object.getOwnPropertyDescriptor(DataView.prototype, "buffer").get;
/**
 * The ArrayBuffer under a real typed array or DataView `v`, through the intrinsic getters
 * only (an own or inherited "buffer" of `v` is never read); null for anything else,
 * including a view of a SharedArrayBuffer.
 */
function viewBuffer(v) {
    if (typeof v !== "object" || v === null)
        return null;
    for (const get of [taBuffer, dvBuffer]) {
        try {
            const b = get.call(v);
            abByteLength.call(b); // brand check: a real ArrayBuffer (throws for a shared one)
            return b;
        }
        catch {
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
export function rejectedSendBuffer(x) {
    const o = rec(x);
    if (!o || own(o, "t") !== "sendAttachment")
        return null;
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
function ownMessageOf(o, k, convId) {
    const m = parseMessage(own(o, k));
    return m && m.convId === convId && m.outgoing && m.deleted !== true ? m : null;
}
/** Own `token` of `o`: undefined when absent, null when not a TEXT_TOKEN. */
function tokenOf(o) {
    if (!Reflect.ownKeys(o).includes("token"))
        return undefined;
    const v = own(o, "token");
    return typeof v === "string" && TEXT_TOKEN.test(v) ? v : null;
}
/**
 * Own `mentions` of `o` for `text` (see MentionOut): undefined when absent; null when invalid
 * (not 1..LIMITS.mentions entries of exactly start, length 1 and a handle, a start that is not
 * a U+FFFC of `text`, a start used twice, or no text); else fresh entries.
 */
function mentionsOf(o, text) {
    if (!Reflect.ownKeys(o).includes("mentions"))
        return undefined;
    const v = own(o, "mentions");
    if (!Array.isArray(v) || v.length < 1 || v.length > LIMITS.mentions || text === null)
        return null;
    const seen = new Set();
    const out = [];
    for (let i = 0; i < v.length; i++) {
        const d = Object.getOwnPropertyDescriptor(v, i);
        const m = rec(d && "value" in d ? d.value : undefined);
        if (!m || !shapeKeys(m, ["start", "length", "member"]))
            return null;
        const start = ts(m, "start");
        const member = own(m, "member");
        if (start === null || own(m, "length") !== 1 || typeof member !== "string" || !HANDLE.test(member) ||
            start >= text.length || text.charCodeAt(start) !== 0xfffc || seen.has(start))
            return null;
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
function stylesOf(o, text, allowEmpty = false) {
    if (!Reflect.ownKeys(o).includes("styles"))
        return undefined;
    const v = own(o, "styles");
    if (!Array.isArray(v) || v.length < (allowEmpty ? 0 : 1) || v.length > STYLE_KINDS.length * LIMITS.ranges || text === null)
        return null;
    const out = [];
    for (let i = 0; i < v.length; i++) {
        const d = Object.getOwnPropertyDescriptor(v, i);
        const r = rec(d && "value" in d ? d.value : undefined);
        if (!r || !shapeKeys(r, ["start", "length", "style"]))
            return null;
        const start = ts(r, "start");
        const length = ts(r, "length");
        const style = oneOf(r, "style", STYLE_KINDS);
        if (start === null || length === null || style === null || length < 1 || start + length > text.length)
            return null;
        out.push({ start, length, style });
    }
    for (const k of STYLE_KINDS) {
        const of = out.filter((r) => r.style === k).sort((a, b) => a.start - b.start);
        if (of.length > LIMITS.ranges)
            return null;
        let end = 0;
        for (const r of of) {
            if (r.start < end)
                return null;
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
function keepsOf(o, text) {
    if (!Reflect.ownKeys(o).includes("keep"))
        return undefined;
    const v = own(o, "keep");
    if (!Array.isArray(v) || v.length < 1 || v.length > LIMITS.ranges || text === null)
        return null;
    const starts = new Set();
    const froms = new Set();
    const out = [];
    for (let i = 0; i < v.length; i++) {
        const d = Object.getOwnPropertyDescriptor(v, i);
        const k = rec(d && "value" in d ? d.value : undefined);
        if (!k || !shapeKeys(k, ["start", "from"]))
            return null;
        const start = ts(k, "start");
        const from = ts(k, "from");
        if (start === null || from === null || from > 0xffffffff || start >= text.length || starts.has(start) || froms.has(from))
            return null;
        starts.add(start);
        froms.add(from);
        out.push({ start, from });
    }
    return out;
}
/** A message's editRanges for `body`, strictly (see EditRangeView); null when invalid. */
function editRangesOf(v, body) {
    // The core's bound exactly: at most LIMITS.editStarts distinct starts, six kinds at each.
    if (!Array.isArray(v) || v.length < 1 || v.length > EDIT_RANGE_KINDS.length * LIMITS.editStarts)
        return null;
    const out = [];
    const starts = new Set();
    for (let i = 0; i < v.length; i++) {
        const d = Object.getOwnPropertyDescriptor(v, i);
        const r = rec(d && "value" in d ? d.value : undefined);
        if (!r || !shapeKeys(r, ["start", "length", "kind"]))
            return null;
        const start = ts(r, "start");
        const length = ts(r, "length");
        const kind = oneOf(r, "kind", EDIT_RANGE_KINDS);
        if (start === null || length === null || kind === null || length < 1 || start + length > body.length)
            return null;
        starts.add(start);
        if (starts.size > LIMITS.editStarts)
            return null;
        out.push({ start, length, kind });
    }
    return out;
}
/** Own `replyTo` of `o`: undefined when absent, null when not a message id of 1..LIMITS.id. */
function replyOf(o) {
    if (!Reflect.ownKeys(o).includes("replyTo"))
        return undefined;
    return str(o, "replyTo", LIMITS.id);
}
/** The sendText action or command, strictly (see SendText). */
function parseSendText(o) {
    if (!exactKeys(o, ["convId", "text"], ["replyTo", "mentions", "styles", "token"]))
        return null;
    const convId = str(o, "convId", LIMITS.id);
    const text = str(o, "text", LIMITS.sendText);
    const replyTo = replyOf(o);
    const mentions = mentionsOf(o, text);
    const styles = stylesOf(o, text);
    const token = tokenOf(o);
    if (convId === null || text === null || replyTo === null || mentions === null || styles === null || token === null)
        return null;
    const out = { t: "sendText", convId, text };
    if (replyTo !== undefined)
        out.replyTo = replyTo;
    if (mentions !== undefined)
        out.mentions = mentions;
    if (styles !== undefined)
        out.styles = styles;
    if (token !== undefined)
        out.token = token;
    return out;
}
/** A message action (see MessageAction) or "members", strictly; null for anything else. */
function parseMessageAction(o, t) {
    const convId = str(o, "convId", LIMITS.id);
    if (convId === null)
        return null;
    if (t === "members")
        return exactKeys(o, ["convId"]) ? { t, convId } : null;
    const msgId = str(o, "msgId", LIMITS.id);
    if (msgId === null)
        return null;
    switch (t) {
        case "react": {
            if (!exactKeys(o, ["convId", "msgId", "emoji", "remove"]))
                return null;
            const emoji = emojiOf(o, "emoji");
            const remove = bool(o, "remove");
            if (emoji === null || remove === null)
                return null;
            // A new reaction is an emoji of the core's table (the six or the picker's "More"); a
            // removal names ours (the core checks it is ours, and the table again).
            if (!remove && !isTableEmoji(emoji))
                return null;
            return { t, convId, msgId, emoji, remove };
        }
        case "edit": {
            if (!exactKeys(o, ["convId", "msgId", "text"], ["mentions", "keep", "styles"]))
                return null;
            const text = str(o, "text", LIMITS.sendText);
            const mentions = mentionsOf(o, text);
            const keep = keepsOf(o, text);
            // An empty list is the edit's own "no styles" (see MessageAction).
            const styles = stylesOf(o, text, true);
            if (text === null || mentions === null || keep === null || styles === null)
                return null;
            const out = { t, convId, msgId, text };
            if (mentions !== undefined)
                out.mentions = mentions;
            if (keep !== undefined)
                out.keep = keep;
            if (styles !== undefined)
                out.styles = styles;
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
function parseMember(x) {
    const o = rec(x);
    if (!o || !shapeKeys(o, ["handle", "name"]))
        return null;
    const handle = own(o, "handle");
    const name = str(o, "name", LIMITS.memberName);
    return typeof handle === "string" && HANDLE.test(handle) && name !== null ? { handle, name } : null;
}
/** 0..LIMITS.members members with unique handles, or null. */
function membersOf(v) {
    if (!Array.isArray(v) || v.length > LIMITS.members)
        return null;
    const out = [];
    const seen = new Set();
    for (let i = 0; i < v.length; i++) {
        const d = Object.getOwnPropertyDescriptor(v, i);
        const m = parseMember(d && "value" in d ? d.value : undefined);
        if (m === null || seen.has(m.handle))
            return null;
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
export function parseCoreMembers(x) {
    return membersOf(x);
}
/**
 * Core `sendReaction` / `sendEdit` / `sendDelete` / `retryAction` JSON, strictly: exactly
 * {"status": "sent" | "queued"}. Anything else: null.
 */
export function parseCoreActionAnswer(x) {
    const o = rec(x);
    if (!o || !coreKeys(o, ["status"]))
        return null;
    const status = own(o, "status");
    return status === "sent" || status === "queued" ? status : null;
}
const ACTION_KINDS = ["react", "edit", "delete", "retry"];
/**
 * A voice note's metadata (see VoiceMeta), strictly: exactly `waveform` (a real array of at most
 * MAX_VOICE_WAVEFORM integers 0..255, own data properties) and `durationS`.
 */
export function isVoiceMeta(v) {
    const o = rec(v);
    if (!o || !shapeKeys(o, ["waveform", "durationS"]))
        return false;
    const w = own(o, "waveform");
    const d = own(o, "durationS");
    if (!Array.isArray(w) || w.length > MAX_VOICE_WAVEFORM || typeof d !== "number" || !Number.isFinite(d) ||
        d <= 0 || d > MAX_VOICE_SECONDS)
        return false;
    for (let i = 0; i < w.length; i++) {
        const e = Object.getOwnPropertyDescriptor(w, i);
        const x = e && "value" in e ? e.value : undefined;
        if (typeof x !== "number" || !Number.isInteger(x) || x < 0 || x > 255)
            return false;
    }
    return true;
}
/**
 * The sendAttachment action (`voice` false: the renderer's, which never has `voice`) or the
 * shell's command (`voice` true: it may carry the shell's voice note), strictly.
 */
function parseSendAttachment(o, voiceOk = false) {
    if (!exactKeys(o, ["convId", "bytes", "fileName", "width", "height", "caption", "retryOf"], voiceOk ? ["replyTo", "mentions", "styles", "voice"] : ["replyTo", "mentions", "styles"]))
        return null;
    const convId = str(o, "convId", LIMITS.id);
    const bytes = own(o, "bytes");
    const width = own(o, "width");
    const height = own(o, "height");
    const fileName = own(o, "fileName");
    const caption = own(o, "caption");
    const rawRetry = own(o, "retryOf");
    const retryOf = rawRetry === null ? null : str(o, "retryOf", LIMITS.id);
    if (convId === null || !isSendBuffer(bytes) || !isSendDimension(width) || !isSendDimension(height) ||
        !isSendFileName(fileName) || !isSendCaption(caption) || (rawRetry !== null && retryOf === null))
        return null;
    const replyTo = replyOf(o);
    const mentions = mentionsOf(o, caption);
    const styles = stylesOf(o, caption);
    // A retry resends the stored quote and ranges: none may come with it.
    if (replyTo === null || mentions === null || styles === null ||
        (retryOf !== null && (replyTo !== undefined || mentions !== undefined || styles !== undefined)))
        return null;
    const out = { t: "sendAttachment", convId, bytes, fileName, width, height, caption, retryOf };
    if (replyTo !== undefined)
        out.replyTo = replyTo;
    if (mentions !== undefined)
        out.mentions = mentions;
    if (styles !== undefined)
        out.styles = styles;
    if (Reflect.ownKeys(o).includes("voice")) {
        // The shell's recording only: no file name, caption, retry, mentions or styles (core `parse_voice`).
        const v = own(o, "voice");
        if (!isVoiceMeta(v) || fileName !== null || caption !== null || retryOf !== null || mentions !== undefined ||
            styles !== undefined)
            return null;
        out.voice = { waveform: [...v.waveform], durationS: v.durationS };
    }
    return out;
}
/** The attachment fields shared by the worker event and the view update. */
function parseAttachmentBytes(o) {
    const ref = attRef(o);
    const contentType = str(o, "contentType", MAX_CONTENT_TYPE, 0);
    const bytes = buffer(o, "bytes");
    if (ref === null || contentType === null || bytes === null)
        return null;
    return { t: "attachment", msgId: ref.msgId, index: ref.index, contentType, bytes };
}
/** The pictures request, strictly (see PicturesRequest); array items as own data properties only. */
function parsePictures(o) {
    if (!exactKeys(o, ["ids", "open"]))
        return null;
    const open = bool(o, "open");
    if (open === null)
        return null;
    const v = own(o, "ids");
    if (!Array.isArray(v) || v.length > MAX_PICTURE_IDS)
        return null;
    const ids = [];
    const seen = new Set();
    for (let i = 0; i < v.length; i++) {
        const d = Object.getOwnPropertyDescriptor(v, i);
        const id = d && "value" in d ? d.value : undefined;
        if (typeof id !== "string" || id.length < 1 || id.length > LIMITS.id || seen.has(id))
            return null;
        seen.add(id);
        ids.push(id);
    }
    if (open && ids.length === 0)
        return null;
    return { t: "pictures", ids, open };
}
/** The picture update, strictly (see PictureUpdate): `bytes` null or a brand-checked ArrayBuffer. */
function parsePicture(o) {
    if (!exactKeys(o, ["convId", "bytes"]))
        return null;
    const convId = str(o, "convId", LIMITS.id);
    if (convId === null)
        return null;
    if (own(o, "bytes") === null)
        return { t: "picture", convId, bytes: null };
    const bytes = buffer(o, "bytes", MAX_PICTURE_BYTES, 1);
    return bytes ? { t: "picture", convId, bytes } : null;
}
/** A signer fingerprint: 64 lowercase hex characters (SHA-256 of the release key). */
function hex64(o, k) {
    const v = o[k];
    return typeof v === "string" && /^[0-9a-f]{64}$/.test(v) ? v : null;
}
/**
 * Strict shape check without "t" (core JSON and the types built from it): the own keys
 * of `o` are every key of `keys` and any of `optional`, all data properties, no symbols.
 */
function shapeKeys(o, keys, optional = []) {
    const own = Reflect.ownKeys(o);
    return own.every((k) => typeof k === "string" && (keys.includes(k) || optional.includes(k)) &&
        "value" in Object.getOwnPropertyDescriptor(o, k)) &&
        keys.every((k) => own.includes(k));
}
const CONVERSATION_KEYS = ["id", "kind", "title", "lastTs", "unread", "autoKeep"];
/** `expireTimerS`: the core's timer (not shown; dropped here). */
const CONVERSATION_OPTIONAL = ["expireTimerS", "sendState", "noteToSelf", "pinned"];
const MESSAGE_KEYS = ["id", "convId", "sender", "ts", "body", "outgoing", "status", "attachments"];
const MESSAGE_OPTIONAL = [
    "notDelivered", "notDeliveredNames", "notKept", "senderName", "edited", "deleted", "ranges", "quote", "reactions",
    "deleteFailed", "editFailed", "canReact", "canEdit", "canDelete", "editAnyTime", "editRanges", "call",
];
/** What a call line may carry besides MESSAGE_KEYS and `call` (a group line's sender name). */
const CALL_LINE_OPTIONAL = ["senderName", "call"];
/** Every `RangeView` kind (core `RangeKind`). */
export const RANGE_KINDS = ["mention", "spoiler", "bold", "italic", "strikethrough", "monospace"];
const QUOTE_KEYS = ["authorName", "text", "state"];
const QUOTE_OPTIONAL = ["ranges", "attachment", "fileName", "giftBadge", "targetId", "groupName", "groupMissing"];
const QUOTE_ATTACHMENTS = ["photo", "video", "gif", "voice", "audio", "file"];
const QUOTE_STATES = ["normal", "not_found", "deleted"];
/** One range's shape: a mention with a name of 1..LIMITS.memberName, a style without one. */
function parseRange(x) {
    const o = rec(x);
    if (!o)
        return null;
    const kind = oneOf(o, "kind", RANGE_KINDS);
    if (kind === null || !shapeKeys(o, kind === "mention" ? ["start", "length", "kind", "name"] : ["start", "length", "kind"])) {
        return null;
    }
    const start = ts(o, "start");
    const length = ts(o, "length");
    if (start === null || length === null)
        return null;
    if (kind !== "mention")
        return { start, length, kind };
    const name = str(o, "name", LIMITS.memberName);
    return name === null ? null : { start, length, kind, name };
}
const isLow = (s, i) => {
    const c = s.charCodeAt(i);
    return c >= 0xdc00 && c <= 0xdfff;
};
/** Offset `i` falls between the two halves of a surrogate pair. */
const splitsPair = (s, i) => i > 0 && i < s.length && isLow(s, i) &&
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
export function validRanges(text, ranges) {
    const len = text.length;
    const fixed = [];
    for (const r of ranges) {
        if (r.kind === "mention") {
            const end = r.start + r.length;
            if (r.length === 0 || r.start >= len || end > len || splitsPair(text, r.start) || splitsPair(text, end))
                continue;
            fixed.push({ start: r.start, length: r.length, kind: "mention", name: r.name });
        }
        else {
            let start = Math.min(r.start, len);
            let end = Math.min(r.start + r.length, len);
            if (end <= start)
                continue;
            if (splitsPair(text, start))
                start -= 1;
            if (splitsPair(text, end))
                end += 1;
            fixed.push({ start, length: end - start, kind: r.kind });
        }
    }
    // Array.prototype.sort is stable: equal keys keep list order.
    fixed.sort((a, b) => a.start - b.start || b.length - a.length);
    let mentionEnd = 0;
    // The last kept range of each style.
    const lastOf = new Map();
    const out = [];
    for (const r of fixed) {
        const end = r.start + r.length;
        if (r.kind === "mention") {
            if (r.start < mentionEnd)
                continue;
            mentionEnd = end;
        }
        else {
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
function rangesOf(o, text) {
    if (!Reflect.ownKeys(o).includes("ranges"))
        return undefined;
    const list_ = list(o, "ranges", RANGE_KINDS.length * LIMITS.ranges, parseRange);
    if (list_ === null || list_.length === 0)
        return null;
    for (const k of RANGE_KINDS)
        if (list_.filter((r) => r.kind === k).length > LIMITS.ranges)
            return null;
    return validRanges(text, list_);
}
/**
 * Strict quote shape (core `QuoteView`): fileName only with attachment "file"; a gift badge
 * has no text, attachment or ranges; targetId only for state "normal" and never on a private
 * reply; groupName and groupMissing exclude each other; flags only as `true`.
 */
function parseQuote(x) {
    const o = rec(x);
    if (!o || !shapeKeys(o, QUOTE_KEYS, QUOTE_OPTIONAL))
        return null;
    const keys = Reflect.ownKeys(o);
    const has = (k) => keys.includes(k);
    const authorName = str(o, "authorName", LIMITS.memberName);
    const text = str(o, "text", LIMITS.quoteText, 0);
    const state = oneOf(o, "state", QUOTE_STATES);
    if (authorName === null || text === null || state === null)
        return null;
    const q = { authorName, text, state };
    const ranges = rangesOf(o, text);
    if (ranges === null)
        return null;
    if (ranges && ranges.length > 0)
        q.ranges = ranges;
    if (has("attachment")) {
        const a = oneOf(o, "attachment", QUOTE_ATTACHMENTS);
        if (a === null)
            return null;
        q.attachment = a;
    }
    if (has("fileName")) {
        const f = str(o, "fileName", LIMITS.quoteFileName);
        if (f === null || q.attachment !== "file")
            return null;
        q.fileName = f;
    }
    if (has("giftBadge")) {
        if (own(o, "giftBadge") !== true || text !== "" || has("attachment") || has("ranges"))
            return null;
        q.giftBadge = true;
    }
    if (has("groupName")) {
        const g = str(o, "groupName", LIMITS.title, 0);
        if (g === null)
            return null;
        q.groupName = g;
    }
    if (has("groupMissing")) {
        if (own(o, "groupMissing") !== true || has("groupName"))
            return null;
        q.groupMissing = true;
    }
    if (has("targetId")) {
        const t = str(o, "targetId", LIMITS.id);
        if (t === null || state !== "normal" || has("groupName") || has("groupMissing"))
            return null;
        q.targetId = t;
    }
    return q;
}
const NOT_KEPT = ["full", "noCopy"];
/**
 * A reaction emoji: 1..LIMITS.emoji code units with no control, whitespace, line or bidi
 * character (none of Desktop's table has one; the core checks the table, facts 5.2).
 */
const EMOJI_BAD = /[\p{Cc}\p{Zs}\p{Zl}\p{Zp}\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/u;
function emojiOf(o, k) {
    const e = str(o, k, LIMITS.emoji);
    return e !== null && !EMOJI_BAD.test(e) ? e : null;
}
/** A skin tone 0..5 (SKIN_TONES), else null. */
function skinToneOf(v) {
    return SKIN_TONES.includes(v) ? v : null;
}
/** An "emojiPrefs" (EmojiPrefs), strictly: a tone or null, recents parents of the table, each once. */
function parseEmojiPrefs(o) {
    return exactKeys(o, ["skinTone", "recents"]) ? emojiPrefsOf(o) : null;
}
/** The fields of an EmojiPrefs (its keys already checked). */
function emojiPrefsOf(o) {
    const tone = own(o, "skinTone");
    const skinTone = tone === null ? null : skinToneOf(tone);
    if (tone !== null && skinTone === null)
        return null;
    const list = own(o, "recents");
    if (!Array.isArray(list) || list.length > LIMITS.emojiRecents)
        return null;
    const recents = [];
    for (const e of list) {
        if (typeof e !== "string" || !isTableEmoji(e) || parentOf(e) !== e || recents.includes(e))
            return null;
        recents.push(e);
    }
    return { t: "emojiPrefs", skinTone, recents };
}
/** A count 1..LIMITS.reactions. */
function countOf(o, k) {
    const n = ts(o, k);
    return n !== null && n >= 1 && n <= LIMITS.reactions ? n : null;
}
function parseChip(x) {
    const o = rec(x);
    if (!o || !shapeKeys(o, ["emoji", "count", "mine"], ["name"]))
        return null;
    const emoji = emojiOf(o, "emoji");
    const count = countOf(o, "count");
    const mine = bool(o, "mine");
    if (emoji === null || count === null || mine === null)
        return null;
    // The name is there exactly for one other person (core `ReactionChip.name`).
    const named = Reflect.ownKeys(o).includes("name");
    if (named !== (count === 1 && !mine))
        return null;
    if (!named)
        return { emoji, count, mine };
    const name = str(o, "name", LIMITS.memberName);
    return name === null ? null : { emoji, count, mine, name };
}
function parseReactionBy(x) {
    const o = rec(x);
    if (!o || !shapeKeys(o, ["name", "emoji", "group"]))
        return null;
    const name = str(o, "name", LIMITS.memberName);
    const emoji = emojiOf(o, "emoji");
    const group = ts(o, "group");
    if (name === null || emoji === null || group === null)
        return null;
    return { name, emoji, group };
}
/**
 * Strict reactions (core `ReactionsView`): at least one chip and at most LIMITS.reactions
 * rows; every `group` indexes `chips` and each chip has exactly `count` rows (so the counts
 * add up to the rows); `tabs` is a permutation of the chip indices; `more` exactly with more
 * than three chips, standing for `chips[2..]`. Only checked here, never computed: the
 * renderer draws what the core sent.
 */
function parseReactions(x) {
    const o = rec(x);
    if (!o || !shapeKeys(o, ["chips", "by", "tabs"], ["more"]))
        return null;
    const chips = list(o, "chips", LIMITS.reactions, parseChip);
    const by = list(o, "by", LIMITS.reactions, parseReactionBy);
    const tabs = list(o, "tabs", LIMITS.reactions, (v) => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null));
    if (chips === null || by === null || tabs === null || chips.length === 0)
        return null;
    const rows = new Array(chips.length).fill(0);
    for (const b of by) {
        if (b.group >= chips.length)
            return null;
        rows[b.group] = (rows[b.group] ?? 0) + 1;
    }
    if (chips.some((c, i) => rows[i] !== c.count))
        return null;
    if (tabs.length !== chips.length || new Set(tabs).size !== tabs.length || tabs.some((t) => t >= chips.length))
        return null;
    const r = { chips, by, tabs };
    const hasMore = Reflect.ownKeys(o).includes("more");
    if (hasMore !== chips.length > 3)
        return null;
    if (hasMore) {
        const m = rec(own(o, "more"));
        if (!m || !shapeKeys(m, ["count", "mine"]))
            return null;
        const count = countOf(m, "count");
        const mine = bool(m, "mine");
        const rest = chips.slice(2);
        if (count === null || mine === null || count !== rest.reduce((s, c) => s + c.count, 0) ||
            mine !== rest.some((c) => c.mine))
            return null;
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
export function parseConversation(x) {
    const o = rec(x);
    if (!o || !shapeKeys(o, CONVERSATION_KEYS, CONVERSATION_OPTIONAL))
        return null;
    const keys = Reflect.ownKeys(o);
    if (keys.includes("expireTimerS") && own(o, "expireTimerS") !== null && ts(o, "expireTimerS") === null)
        return null;
    const id = str(o, "id", LIMITS.id);
    const kind = oneOf(o, "kind", ["direct", "group"]);
    const title = str(o, "title", LIMITS.title, 0);
    const lastTs = ts(o, "lastTs");
    const unread = ts(o, "unread");
    const autoKeep = bool(o, "autoKeep");
    if (id === null || kind === null || title === null || lastTs === null || unread === null ||
        autoKeep === null)
        return null;
    const pin = pinnedOf(o);
    if (pin === null)
        return null;
    const pinned = pin === undefined ? {} : { pinned: pin };
    if (kind === "direct") {
        if (keys.includes("sendState"))
            return null;
        if (!keys.includes("noteToSelf"))
            return { id, kind, title, lastTs, unread, autoKeep, ...pinned };
        return own(o, "noteToSelf") === true
            ? { id, kind, title, lastTs, unread, autoKeep, noteToSelf: true, ...pinned }
            : null;
    }
    if (keys.includes("noteToSelf"))
        return null;
    const sendState = oneOf(o, "sendState", SEND_STATES);
    return sendState ? { id, kind, title, lastTs, unread, autoKeep, sendState, ...pinned } : null;
}
/** A conversation's pin index: undefined when absent, null when not a valid index. */
function pinnedOf(o) {
    if (!Reflect.ownKeys(o).includes("pinned"))
        return undefined;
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
function notDeliveredOf(o, outgoing) {
    const keys = Reflect.ownKeys(o);
    const hasN = keys.includes("notDelivered");
    if (hasN !== keys.includes("notDeliveredNames"))
        return null;
    if (!hasN)
        return undefined;
    const n = ts(o, "notDelivered");
    if (!outgoing || n === null || n < 1 || n > LIMITS.notDelivered)
        return null;
    const names = list(o, "notDeliveredNames", LIMITS.notDeliveredNames, (v) => typeof v === "string" && v.length >= 1 && v.length <= LIMITS.memberName ? v : null);
    if (names === null || names.length !== Math.min(n, LIMITS.notDeliveredNames))
        return null;
    return { n, names };
}
export function parseAttachmentView(x) {
    const o = rec(x);
    if (!o)
        return null;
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
        height === null || blurHash === undefined || caption === undefined || kept === null)
        return null;
    const v = { index, contentType, fileName, size, width, height, blurHash, caption, kept };
    // The audio fields (core Task 1): each absent, or exactly as the core bounds it.
    const keys = Reflect.ownKeys(o);
    if (keys.includes("voice")) {
        if (own(o, "voice") !== true)
            return null;
        v.voice = true;
    }
    if (keys.includes("waveform")) {
        const w = list(o, "waveform", LIMITS.waveform, (x) => typeof x === "number" && Number.isInteger(x) && x >= 0 && x <= 255 ? x : null);
        if (w === null || w.length === 0)
            return null;
        v.waveform = w;
    }
    if (keys.includes("durationMs")) {
        const d = own(o, "durationMs");
        if (typeof d !== "number" || !Number.isInteger(d) || d < 0 || d > LIMITS.durationMs)
            return null;
        v.durationMs = d;
    }
    return v;
}
/** Strict: exactly the known keys (the not-delivered pair only as notDeliveredOf allows). */
export function parseMessage(x) {
    const o = rec(x);
    if (!o || !shapeKeys(o, MESSAGE_KEYS, MESSAGE_OPTIONAL))
        return null;
    const id = str(o, "id", LIMITS.id);
    const convId = str(o, "convId", LIMITS.id);
    const sender = str(o, "sender", LIMITS.id, 0);
    const t = ts(o, "ts");
    const body = str(o, "body", LIMITS.body, 0);
    const outgoing = bool(o, "outgoing");
    const status = oneOf(o, "status", STATUSES);
    const attachments = list(o, "attachments", LIMITS.attachments, parseAttachmentView);
    if (id === null || convId === null || sender === null || t === null || body === null ||
        outgoing === null || status === null || attachments === null)
        return null;
    const nd = notDeliveredOf(o, outgoing);
    if (nd === null)
        return null;
    const m = { id, convId, sender, ts: t, body, outgoing, status, attachments };
    if (nd) {
        m.notDelivered = nd.n;
        m.notDeliveredNames = nd.names;
    }
    if (Reflect.ownKeys(o).includes("senderName")) {
        // Only on an incoming message of a group, 1..LIMITS.memberName code units.
        const name = own(o, "senderName");
        if (outgoing || !convId.startsWith("g:") || typeof name !== "string" || name.length < 1 ||
            name.length > LIMITS.memberName)
            return null;
        m.senderName = name;
    }
    if (Reflect.ownKeys(o).includes("notKept")) {
        // Exactly one of its two reasons, and only on our own messages.
        const notKept = oneOf(o, "notKept", NOT_KEPT);
        if (notKept === null || !outgoing)
            return null;
        m.notKept = notKept;
    }
    const keys = Reflect.ownKeys(o);
    // Each flag only as `true`, never `false`; a tombstone is empty and never edited.
    if (keys.includes("edited")) {
        if (own(o, "edited") !== true)
            return null;
        m.edited = true;
    }
    if (keys.includes("deleted")) {
        // A tombstone never keeps a quote, ranges or reactions either (core record invariant).
        if (own(o, "deleted") !== true || body !== "" || attachments.length > 0 || m.edited ||
            keys.includes("ranges") || keys.includes("quote") || keys.includes("reactions"))
            return null;
        m.deleted = true;
    }
    const ranges = rangesOf(o, body);
    if (ranges === null)
        return null;
    if (ranges && ranges.length > 0)
        m.ranges = ranges;
    if (keys.includes("quote")) {
        const q = parseQuote(own(o, "quote"));
        if (q === null)
            return null;
        m.quote = q;
    }
    if (keys.includes("reactions")) {
        const r = parseReactions(own(o, "reactions"));
        if (r === null)
            return null;
        m.reactions = r;
    }
    // The failed-action flags: only `true`, only on our own tombstone / our own edited live message.
    if (keys.includes("deleteFailed")) {
        if (own(o, "deleteFailed") !== true || !outgoing || !m.deleted)
            return null;
        m.deleteFailed = true;
    }
    if (keys.includes("editFailed")) {
        if (own(o, "editFailed") !== true || !outgoing || !m.edited || m.deleted)
            return null;
        m.editFailed = true;
    }
    // What our own live message takes (the core's rules but the clock): only `true`, never on a tombstone.
    for (const k of ["canReact", "canEdit", "canDelete"]) {
        if (!keys.includes(k))
            continue;
        if (own(o, k) !== true || !outgoing || m.deleted)
            return null;
        m[k] = true;
    }
    if (keys.includes("editAnyTime")) {
        if (own(o, "editAnyTime") !== true || m.canEdit !== true)
            return null;
        m.editAnyTime = true;
    }
    if (keys.includes("editRanges")) {
        const r = editRangesOf(own(o, "editRanges"), body);
        if (r === null || m.canEdit !== true)
            return null;
        m.editRanges = r;
    }
    if (keys.includes("call")) {
        // A line is nothing but its call (core `call_line_valid`): no body, attachments, quote,
        // ranges, reactions or flags, never ours or deleted, stored as read.
        const call = parseCallView(own(o, "call"));
        if (call === null || !shapeKeys(o, MESSAGE_KEYS, CALL_LINE_OPTIONAL) || body !== "" || attachments.length > 0 ||
            outgoing || status !== "read" || call.group !== convId.startsWith("g:"))
            return null;
        m.call = call;
    }
    return m;
}
/**
 * A call line's `CallView`, strictly: exactly `group`, `video`, `incoming` and `status` (a
 * direct line only pending, accepted, missed or declined; a group line never pending), and
 * `creatorName` (1..LIMITS.memberName) only on an incoming group line.
 */
export function parseCallView(x) {
    const o = rec(x);
    if (!o || !shapeKeys(o, ["group", "video", "incoming", "status"], ["creatorName"]))
        return null;
    const group = bool(o, "group");
    const video = bool(o, "video");
    const incoming = bool(o, "incoming");
    const status = oneOf(o, "status", CALL_STATUSES);
    if (group === null || video === null || incoming === null || status === null)
        return null;
    if (group ? status === "pending" : !DIRECT_CALL_STATUSES.includes(status))
        return null;
    const v = { group, video, incoming, status };
    if (Reflect.ownKeys(o).includes("creatorName")) {
        const name = str(o, "creatorName", LIMITS.memberName);
        if (name === null || !group || !incoming)
            return null;
        v.creatorName = name;
    }
    return v;
}
/** A member name as a ring names it: 1..LIMITS.memberName code units. */
function ringName(x) {
    return typeof x === "string" && x.length >= 1 && x.length <= LIMITS.memberName ? x : null;
}
/**
 * A ring as the UI sees it, strictly: exactly `convId`, `kind` and `seq` (1..MAX_SAFE_INTEGER)
 * for "audio" or "video"; for "group" also `ringerName`, `others` (exactly
 * min(MAX_RING_NAMES, othersCount) names) and `othersCount` (an integer 0..LIMITS.notDelivered,
 * a group's member bound).
 */
export function parseRingView(x) {
    const o = rec(x);
    if (!o)
        return null;
    const convId = str(o, "convId", LIMITS.id);
    const kind = oneOf(o, "kind", RING_KINDS);
    const seq = own(o, "seq");
    if (convId === null || kind === null || typeof seq !== "number" || !Number.isSafeInteger(seq) || seq < 1)
        return null;
    if (kind !== "group")
        return shapeKeys(o, ["convId", "kind", "seq"]) ? { convId, kind, seq } : null;
    if (!shapeKeys(o, ["convId", "kind", "ringerName", "others", "othersCount", "seq"]))
        return null;
    const g = groupRingOf(convId, own(o, "ringerName"), own(o, "others"), own(o, "othersCount"));
    return g ? { ...g, seq } : null;
}
/** A group ring's names and count, checked as parseRingView says. */
function groupRingOf(convId, ringer, others, count) {
    const ringerName = ringName(ringer);
    if (ringerName === null || !Array.isArray(others) || typeof count !== "number" || !Number.isSafeInteger(count) ||
        count < 0 || count > LIMITS.notDelivered || others.length !== Math.min(MAX_RING_NAMES, count))
        return null;
    const names = [];
    for (const n of others) {
        const s = ringName(n);
        if (s === null)
            return null;
        names.push(s);
    }
    return { convId, kind: "group", ringerName, others: names, othersCount: count };
}
/** A `ringing` list: at most MAX_RINGS rings, one per chat, each `seq` once. */
function ringsOf(x) {
    if (!Array.isArray(x) || x.length > MAX_RINGS)
        return null;
    const out = [];
    const seen = new Set();
    const seqs = new Set();
    for (const r of x) {
        const v = parseRingView(r);
        if (v === null || seen.has(v.convId) || seqs.has(v.seq))
            return null;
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
export function parseCoreCallRinging(x) {
    const o = rec(x);
    if (!o || !onlyKeys(o, ["type", "convId", "ring"]) || own(o, "type") !== "callRinging")
        return null;
    const convId = str(o, "convId", LIMITS.id);
    const r = rec(own(o, "ring"));
    if (convId === null || !r || !onlyKeys(r, ["kind", "ringerName", "others", "othersCount"]))
        return null;
    const kind = oneOf(r, "kind", RING_KINDS);
    const ringer = own(r, "ringerName");
    const others = own(r, "others");
    const count = own(r, "othersCount");
    if (kind === null)
        return null;
    if (kind !== "group") {
        return ringer === null && Array.isArray(others) && others.length === 0 && count === 0 ? { convId, kind } : null;
    }
    return groupRingOf(convId, ringer, others, count);
}
/** The core's `callRingEnded` event: exactly `type` and `convId`; its chat, or null. */
export function parseCoreCallRingEnded(x) {
    const o = rec(x);
    if (!o || !onlyKeys(o, ["type", "convId"]) || own(o, "type") !== "callRingEnded")
        return null;
    return str(o, "convId", LIMITS.id);
}
/** `declineCall`, the renderer's action and the shell's command alike: exactly "t" and `convId`. */
function declineOf(o) {
    if (!exactKeys(o, ["convId"]))
        return null;
    const convId = str(o, "convId", LIMITS.id);
    return convId ? { t: "declineCall", convId } : null;
}
/** `pinChat` / `unpinChat`, the renderer's action and the shell's command alike: exactly "t" and `convId`. */
function pinOf(o, t) {
    if (!exactKeys(o, ["convId"]))
        return null;
    const convId = str(o, "convId", LIMITS.id);
    return convId ? { t, convId } : null;
}
/** Exactly 6 ASCII digits (no other digits, no whitespace, no trailing newline). */
export function isSas(v) {
    return v.length === LIMITS.sas && /^[0-9]+$/.test(v);
}
function parseModules(o) {
    const size = ts(o, "size");
    if (size === null || size < LIMITS.qrMin || size > LIMITS.qrMax)
        return null;
    const rows = list(o, "modules", size, (r) => {
        if (!Array.isArray(r) || r.length !== size)
            return null;
        const row = [];
        for (const c of r) {
            if (typeof c !== "boolean")
                return null;
            row.push(c);
        }
        return row;
    });
    return rows && rows.length === size ? { size, modules: rows } : null;
}
/** The subset of ViewUpdate the worker may produce (forwarded by the shell). */
function parseForwarded(o, t) {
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
            if (!items)
                return null;
            // Absent, or exactly `true`.
            const complete = own(o, "complete");
            if (complete === undefined)
                return { t, items };
            return complete === true ? { t, items, complete } : null;
        }
        case "messages": {
            const convId = str(o, "convId", LIMITS.id);
            const append = bool(o, "append");
            const items = list(o, "items", LIMITS.messages, parseMessage);
            if (convId === null || append === null || items === null)
                return null;
            if (items.some((m) => m.convId !== convId))
                return null;
            // Each absent, or exactly `true`; `first` only on an addition.
            const update = own(o, "update");
            const first = own(o, "first");
            if (first !== undefined) {
                return first === true && append && update === undefined ? { t, convId, items, append, first } : null;
            }
            if (update === undefined)
                return { t, convId, items, append };
            if (update !== true)
                return null;
            return { t, convId, items, append, update };
        }
        case "linkStatus": {
            const status = oneOf(o, "status", ["waiting", "error"]);
            return status ? { t, status } : null;
        }
        case "error": {
            // Strict: a C3 refusal code only for a send, and with no text (the renderer has it).
            if (!exactKeys(o, ["where", "code", "message"]))
                return null;
            const where = oneOf(o, "where", WHERES);
            const code = oneOf(o, "code", CODES);
            const message = str(o, "message", LIMITS.message, 0);
            if (!where || !code || message === null)
                return null;
            if (isSendRefusal(code) && (where !== "send" || message !== ""))
                return null;
            // A removal refusal: code "failed" and one of the fixed texts only.
            if (where === "remove" && (code !== "failed" || !REMOVE_ERROR_TEXTS.includes(message)))
                return null;
            return { t, where, code, message };
        }
        case "identityChanged": {
            const convId = str(o, "convId", LIMITS.id);
            return convId ? { t, convId } : null;
        }
        case "connection": {
            const state = oneOf(o, "state", ["connecting", "online", "offline"]);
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
            if (!exactKeys(o, ["convId", "messageId"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            const messageId = str(o, "messageId", LIMITS.id);
            return convId && messageId ? { t, convId, messageId } : null;
        }
        case "conversationRemoved": {
            if (!exactKeys(o, ["convId"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            return convId ? { t, convId } : null;
        }
        case "historyAction": {
            if (!exactKeys(o, ["action", "ok"]))
                return null;
            const action = oneOf(o, "action", HISTORY_ACTIONS);
            const ok = bool(o, "ok");
            return action && ok !== null ? { t, action, ok } : null;
        }
        case "historyHalted":
            return exactKeys(o, []) ? { t } : null;
        case "mediaBacklog":
            return parseMediaBacklog(o);
        case "mediaBackfill": {
            if (!exactKeys(o, ["done", "total"]))
                return null;
            const done = ts(o, "done");
            const total = ts(o, "total");
            return done !== null && total !== null ? { t, done, total } : null;
        }
        case "mediaLoadProgress":
            return parseMediaLoadProgress(o);
        case "mediaLoadDone": {
            if (!exactKeys(o, ["kept", "failed"]))
                return null;
            const kept = ts(o, "kept");
            const failed = ts(o, "failed");
            return kept !== null && failed !== null ? { t, kept, failed } : null;
        }
        case "mediaLoadState": {
            if (!exactKeys(o, ["state"]))
                return null;
            const state = oneOf(o, "state", MEDIA_LOAD_STATES);
            return state ? { t, state } : null;
        }
        case "textSendDone": {
            if (!exactKeys(o, ["convId", "token"], ["message"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            const token = tokenOf(o);
            if (!convId || !token)
                return null;
            if (!Reflect.ownKeys(o).includes("message"))
                return { t, convId, token };
            const message = ownMessageOf(o, "message", convId);
            return message ? { t, convId, token, message } : null;
        }
        case "textSendFailed": {
            // The rules of an "error" where "send": a C3 refusal code with no text, else "failed".
            if (!exactKeys(o, ["convId", "token", "code", "message"], ["record", "recordShown"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            const token = tokenOf(o);
            const code = oneOf(o, "code", CODES);
            const message = str(o, "message", LIMITS.message, 0);
            if (!convId || !token || !code || message === null)
                return null;
            if (isSendRefusal(code) ? message !== "" : message === "")
                return null;
            if (Reflect.ownKeys(o).includes("recordShown")) {
                if (own(o, "recordShown") !== true || code !== "failed" || Reflect.ownKeys(o).includes("record"))
                    return null;
                return { t, convId, token, code, message, recordShown: true };
            }
            if (!Reflect.ownKeys(o).includes("record"))
                return { t, convId, token, code, message };
            const record = ownMessageOf(o, "record", convId);
            if (!record || code !== "failed" || record.status !== "failed")
                return null;
            return { t, convId, token, code, message, record };
        }
        case "retryDone": {
            const r = retryRef(o);
            return r ? { t, ...r } : null;
        }
        case "attachmentSendStarted": {
            if (!exactKeys(o, ["convId", "messageId"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            const messageId = str(o, "messageId", LIMITS.id);
            return convId && messageId ? { t, convId, messageId } : null;
        }
        case "attachmentProgress": {
            if (!exactKeys(o, ["convId", "sent", "total"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            const sent = ts(o, "sent");
            const total = ts(o, "total");
            if (convId === null || sent === null || total === null || total < 1 || total > MAX_UPLOAD_BYTES ||
                sent > total)
                return null;
            return { t, convId, sent, total };
        }
        case "attachmentSendDone": {
            if (!exactKeys(o, ["convId", "notSaved"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            const notSaved = bool(o, "notSaved");
            return convId && notSaved !== null ? { t, convId, notSaved } : null;
        }
        case "attachmentSendFailed": {
            if (!exactKeys(o, ["convId", "error", "notSaved"]))
                return null;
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
            if (!exactKeys(o, ["action", "convId", "msgId", last]))
                return null;
            const action = oneOf(o, "action", ACTION_KINDS);
            const convId = str(o, "convId", LIMITS.id);
            const msgId = str(o, "msgId", LIMITS.id);
            if (action === null || convId === null || msgId === null)
                return null;
            if (t === "actionDone") {
                const status = oneOf(o, "status", ["sent", "queued"]);
                return status ? { t, action, convId, msgId, status } : null;
            }
            const error = oneOf(o, "error", ACTION_ERRORS);
            return error ? { t, action, convId, msgId, error } : null;
        }
        case "members": {
            const convId = str(o, "convId", LIMITS.id);
            // A failed listing: exactly `failed: true` and no items (the shell keeps its handles).
            if (exactKeys(o, ["convId", "failed"]))
                return convId !== null && own(o, "failed") === true ? { t, convId, failed: true } : null;
            if (!exactKeys(o, ["convId", "items"]))
                return null;
            const items = membersOf(own(o, "items"));
            return convId !== null && items !== null ? { t, convId, items } : null;
        }
        case "typing": {
            if (!exactKeys(o, ["convId", "sender", "on"]))
                return null;
            const v = typingOf(o);
            return v ? { t, ...v } : null;
        }
        case "ringing": {
            if (!exactKeys(o, ["calls"]))
                return null;
            const calls = ringsOf(own(o, "calls"));
            return calls ? { t, calls } : null;
        }
        case "declineFailed": {
            if (!exactKeys(o, ["convId", "code"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            const code = oneOf(o, "code", DECLINE_ERRORS);
            return convId && code ? { t, convId, code } : null;
        }
        case "pinFailed": {
            if (!exactKeys(o, ["convId", "pinned", "code"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            const pinned = bool(o, "pinned");
            const code = oneOf(o, "code", PIN_ERRORS);
            return convId && pinned !== null && code ? { t, convId, pinned, code } : null;
        }
        case "pinDone": {
            if (!exactKeys(o, ["convId"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            return convId ? { t, convId } : null;
        }
        default:
            return null;
    }
}
/** `convId` (1..LIMITS.id), `sender` (a lowercase canonical ACI UUID) and `on` (a boolean), own data properties. */
function typingOf(o) {
    const convId = str(o, "convId", LIMITS.id);
    const sender = own(o, "sender");
    const on = bool(o, "on");
    return convId !== null && typeof sender === "string" && TYPER_ID.test(sender) && on !== null ? { convId, sender, on } : null;
}
/**
 * `composing`, the renderer's report and the shell's command to the worker alike: exactly "t",
 * `convId` (1..LIMITS.id) and `hasText` (a boolean), own data properties only.
 */
function composingOf(o) {
    if (!exactKeys(o, ["convId", "hasText"]))
        return null;
    const convId = str(o, "convId", LIMITS.id);
    const hasText = bool(o, "hasText");
    return convId !== null && hasText !== null ? { t: "composing", convId, hasText } : null;
}
/**
 * The core's `typing` event (facts 11.1), as the worker reads it: exactly `type`, `convId`,
 * `sender` and `on`, all own data properties; `convId` 1..LIMITS.id code units, `sender` a
 * lowercase canonical UUID, `on` a boolean. Anything else: null.
 */
export function parseCoreTyping(x) {
    const o = rec(x);
    if (!o || !onlyKeys(o, ["type", "convId", "sender", "on"]) || own(o, "type") !== "typing")
        return null;
    return typingOf(o);
}
/** Exactly "t", `convId` and `messageId` (both 1..LIMITS.id code units). */
function retryRef(o) {
    if (!exactKeys(o, ["convId", "messageId"]))
        return null;
    const convId = str(o, "convId", LIMITS.id);
    const messageId = str(o, "messageId", LIMITS.id);
    return convId && messageId ? { convId, messageId } : null;
}
/** renderer -> shell. Anything else is dropped (null). */
export function parseRendererAction(x) {
    const tg = tag(x);
    if (!tg)
        return null;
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
            if (!exactKeys(o, ["level"]))
                return null;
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
            if (!exactKeys(o, [], ["deviceName", "withHistory", "historyDays"]))
                return null;
            const raw = own(o, "deviceName");
            const h = own(o, "withHistory");
            if (h !== undefined && typeof h !== "boolean")
                return null;
            const out = { t };
            if (Reflect.ownKeys(o).includes("historyDays")) {
                const days = historyDays(o, "historyDays");
                if (days === undefined)
                    return null;
                out.historyDays = days;
            }
            if (raw !== undefined) {
                const deviceName = str(o, "deviceName", LIMITS.deviceName);
                if (!deviceName)
                    return null;
                out.deviceName = deviceName;
            }
            if (typeof h === "boolean")
                out.withHistory = h;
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
            if (!exactKeys(o, ["convId"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            return convId ? { t, convId } : null;
        }
        case "cancelAttachment": {
            if (!exactKeys(o, ["msgId", "index"]))
                return null;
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
            if (!exactKeys(o, ["convId"]))
                return null;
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
            if (!exactKeys(o, ["on"]))
                return null;
            const on = bool(o, "on");
            return on === null ? null : { t, on };
        }
        case "setNotifyContent": {
            if (!exactKeys(o, ["content"]))
                return null;
            const content = oneOf(o, "content", NOTIFY_CONTENTS);
            return content ? { t, content } : null;
        }
        case "useEmoji": {
            if (!exactKeys(o, ["emoji"]))
                return null;
            const emoji = emojiOf(o, "emoji");
            return emoji !== null && isTableEmoji(emoji) ? { t, emoji } : null;
        }
        case "setSkinTone": {
            if (!exactKeys(o, ["tone"]))
                return null;
            const tone = skinToneOf(own(o, "tone"));
            return tone === null ? null : { t, tone };
        }
        case "mediaBacklog":
        case "stopMediaLoad":
            return exactKeys(o, []) ? { t } : null;
        case "loadMedia": {
            if (!exactKeys(o, ["days", "maxBytes"]))
                return null;
            const a = loadArgs(o);
            return a ? { t, days: a.days, maxBytes: a.maxBytes } : null;
        }
        case "voiceSlot": {
            if (!exactKeys(o, ["convId", "show"], ["replyTo"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            const show = bool(o, "show");
            const replyTo = replyOf(o);
            if (convId === null || show === null || replyTo === null)
                return null;
            return replyTo === undefined ? { t, convId, show } : { t, convId, show, replyTo };
        }
        case "sendAttachment":
            return parseSendAttachment(o);
        case "cancelAttachmentSend": {
            if (!exactKeys(o, ["convId"]))
                return null;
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
export function parseCoreHistoryImported(x) {
    const o = rec(x);
    if (!o)
        return null;
    const keys = Reflect.ownKeys(o);
    if (keys.length !== 2 || !keys.includes("type") || !keys.includes("convIds"))
        return null;
    if (own(o, "type") !== "historyImported")
        return null;
    const ids = own(o, "convIds");
    if (!Array.isArray(ids) || ids.length < 1 || ids.length > LIMITS.messages)
        return null;
    const out = [];
    for (let i = 0; i < ids.length; i++) {
        const d = Object.getOwnPropertyDescriptor(ids, i);
        const v = d && "value" in d ? d.value : undefined;
        if (typeof v !== "string" || v.length < 1 || v.length > LIMITS.id)
            return null;
        out.push(v);
    }
    return out;
}
/**
 * The core's `senderNamesChanged` event (a contact's name changed while this group is the
 * open chat), as the worker reads it: exactly `type` and `convId` (own data properties), the
 * id of 1..LIMITS.id code units. Anything else: null. It never crosses to the shell.
 */
export function parseCoreSenderNamesChanged(x) {
    const o = rec(x);
    if (!o)
        return null;
    const keys = Reflect.ownKeys(o);
    if (keys.length !== 2 || !keys.includes("type") || !keys.includes("convId"))
        return null;
    if (own(o, "type") !== "senderNamesChanged")
        return null;
    const id = own(o, "convId");
    return typeof id === "string" && id.length >= 1 && id.length <= LIMITS.id ? id : null;
}
/**
 * The core's `reactionNotify` event (someone else added a reaction to our message in this
 * conversation; after the commit that stored it), as the worker reads it: exactly `type`,
 * `convId` and `messageId` (own data properties, our message), each id of 1..LIMITS.id code
 * units. Anything else: null. It never crosses to the shell; the worker posts `incoming` for it.
 */
export function parseCoreReactionNotify(x) {
    const o = rec(x);
    if (!o || !onlyKeys(o, ["type", "convId", "messageId"]))
        return null;
    if (own(o, "type") !== "reactionNotify")
        return null;
    const convId = str(o, "convId", LIMITS.id);
    const messageId = str(o, "messageId", LIMITS.id);
    return convId && messageId ? { convId, messageId } : null;
}
/**
 * The core's `notificationText` answer (JSON `{"title","body"}`, or null for the fixed
 * text), strictly: exactly own data properties `title` (1..LIMITS.notifyTitle code units)
 * and `body` (0..LIMITS.notifyBody). Anything else: null (the fixed text). Worker only.
 */
export function parseCoreNotificationText(x) {
    if (typeof x !== "string")
        return null;
    const o = rec(parseJsonSafe(x));
    if (!o || !onlyKeys(o, ["title", "body"]))
        return null;
    const title = str(o, "title", LIMITS.notifyTitle);
    const body = str(o, "body", LIMITS.notifyBody, 0);
    return title !== null && body !== null ? { title, body } : null;
}
/** The core's emoji settings (`getEmojiPrefs`, `useEmoji`, `setEmojiSkinTone`: JSON `{skinTone, recents}`), strictly. */
export function parseCoreEmojiPrefs(x) {
    if (typeof x !== "string")
        return null;
    const o = rec(parseJsonSafe(x));
    return o && onlyKeys(o, ["skinTone", "recents"]) ? emojiPrefsOf(o) : null;
}
/** Exactly these own data properties (a core object: no `t`). */
function onlyKeys(o, keys) {
    const own = Reflect.ownKeys(o);
    return own.length === keys.length && keys.every((k) => own.includes(k) &&
        "value" in Object.getOwnPropertyDescriptor(o, k));
}
function parseJsonSafe(s) {
    try {
        return JSON.parse(s);
    }
    catch {
        return null;
    }
}
/**
 * Core `historyStatus()` JSON, strictly: exactly own data properties "running" (a
 * boolean) and "progress" (null, or exactly "phase", "done", "total", "detail" and, on
 * "done" only, an "older" count > 0, as in historyProgress). Returns whether a transfer
 * runs and the last phase (null: none yet); anything else: null. It never crosses to the shell.
 */
export function parseCoreHistoryStatus(x) {
    const o = rec(x);
    if (!o)
        return null;
    const keys = Reflect.ownKeys(o);
    if (keys.length !== 2 || !keys.includes("running") || !keys.includes("progress"))
        return null;
    if (!keys.every((k) => "value" in Object.getOwnPropertyDescriptor(o, k)))
        return null;
    const running = bool(o, "running");
    if (running === null)
        return null;
    const raw = own(o, "progress");
    if (raw === null)
        return { running, phase: null };
    const p = rec(raw);
    if (!p)
        return null;
    const pk = Reflect.ownKeys(p);
    const fields = pk.includes("older") ? ["phase", "done", "total", "detail", "older"] : ["phase", "done", "total", "detail"];
    if (pk.length !== fields.length || !fields.every((k) => pk.includes(k)))
        return null;
    if (!fields.every((k) => "value" in Object.getOwnPropertyDescriptor(p, k)))
        return null;
    const copy = { t: "historyProgress" };
    for (const k of fields)
        copy[k] = own(p, k);
    const progress = parseHistoryProgress(copy);
    return progress ? { running, phase: progress.phase } : null;
}
export function parseWorkerEvent(x) {
    const tg = tag(x);
    if (!tg)
        return null;
    const [o, t] = tg;
    if (t === "state") {
        const state = oneOf(o, "state", CORE_STATES);
        return state ? { t, state } : null;
    }
    if (t === "unlinked")
        return { t };
    if (t === "lockFailed" || t === "locking")
        return exactKeys(o, []) ? { t } : null;
    if (t === "themeSetting") {
        const setting = oneOf(o, "setting", THEME_MODES);
        return setting ? { t, setting } : null;
    }
    if (t === "notifySetting") {
        if (!exactKeys(o, ["on"]))
            return null;
        const on = bool(o, "on");
        return on === null ? null : { t, on };
    }
    if (t === "notifyContent") {
        if (!exactKeys(o, ["content"]))
            return null;
        const content = oneOf(o, "content", NOTIFY_CONTENTS);
        return content ? { t, content } : null;
    }
    if (t === "emojiPrefs")
        return parseEmojiPrefs(o);
    if (t === "incoming") {
        const convId = str(o, "convId", LIMITS.id);
        if (!convId)
            return null;
        if (exactKeys(o, ["convId"]))
            return { t, convId };
        const msgId = str(o, "msgId", LIMITS.id);
        if (!msgId)
            return null;
        if (exactKeys(o, ["convId", "msgId"]))
            return { t, convId, msgId };
        if (!exactKeys(o, ["convId", "msgId", "title", "body"]))
            return null;
        const title = str(o, "title", LIMITS.notifyTitle);
        const body = str(o, "body", LIMITS.notifyBody, 0);
        return title !== null && body !== null ? { t, convId, msgId, title, body } : null;
    }
    if (t === "reset") {
        if (!exactKeys(o, ["ok"], ["late"]))
            return null;
        const ok = bool(o, "ok");
        if (ok === null)
            return null;
        if (!Reflect.ownKeys(o).includes("late"))
            return { t, ok };
        return own(o, "late") === true ? { t, ok, late: true } : null;
    }
    if (t === "attachment") {
        if (!exactKeys(o, ["msgId", "index", "contentType", "bytes", "purpose", "seq"]))
            return null;
        const a = parseAttachmentBytes(o);
        const purpose = oneOf(o, "purpose", PURPOSES);
        const seq = ts(o, "seq");
        return a && purpose && seq !== null ? { ...a, purpose, seq } : null;
    }
    if (t === "attachmentError" && Object.prototype.hasOwnProperty.call(o, "purpose")) {
        if (!exactKeys(o, ["msgId", "index", "code", "purpose", "seq"]))
            return null;
        const ref = attRef(o);
        const code = oneOf(o, "code", ATTACHMENT_CODES);
        const purpose = oneOf(o, "purpose", PURPOSES);
        const seq = ts(o, "seq");
        return ref && code && purpose && seq !== null ? { t, msgId: ref.msgId, index: ref.index, code, purpose, seq } : null;
    }
    if (t === "keepDone") {
        if (!exactKeys(o, ["msgId", "index"]))
            return null;
        const ref = attRef(o);
        return ref ? { t, msgId: ref.msgId, index: ref.index } : null;
    }
    return parseForwarded(o, t);
}
/** shell -> renderer. Anything else is dropped (null). */
export function parseViewUpdate(x) {
    const tg = tag(x);
    if (!tg)
        return null;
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
        if (o.kind === "failed")
            return { t, kind: "failed" };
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
    if (t === "wipe" || t === "notifyBlocked" || t === "notifyUnsupported" || t === "coreFailed")
        return exactKeys(o, []) ? { t } : null;
    if (t === "layout") {
        if (!exactKeys(o, ["mode", "touch"]))
            return null;
        const mode = oneOf(o, "mode", LAYOUTS);
        const touch = bool(o, "touch");
        // Desktop is never touch (nav.ts layoutOf).
        return mode && touch !== null && !(mode === "desktop" && touch) ? { t, mode, touch } : null;
    }
    if (t === "navLevel") {
        if (!exactKeys(o, ["level"]))
            return null;
        const level = oneOf(o, "level", NAV_TOPS);
        return level ? { t, level } : null;
    }
    if (t === "notifySetting") {
        if (!exactKeys(o, ["on"]))
            return null;
        const on = bool(o, "on");
        return on === null ? null : { t, on };
    }
    if (t === "notifyContent") {
        if (!exactKeys(o, ["content"]))
            return null;
        const content = oneOf(o, "content", NOTIFY_CONTENTS);
        return content ? { t, content } : null;
    }
    if (t === "emojiPrefs")
        return parseEmojiPrefs(o);
    if (t === "openChat") {
        if (!exactKeys(o, ["convId"]))
            return null;
        const convId = str(o, "convId", LIMITS.id);
        return convId ? { t, convId } : null;
    }
    if (t === "voiceState") {
        if (!exactKeys(o, ["state", "sent"]))
            return null;
        const state = oneOf(o, "state", VOICE_STATES);
        const sent = bool(o, "sent");
        // Sent only as the strip closes.
        return state && sent !== null && !(sent && state !== "idle") ? { t, state, sent } : null;
    }
    if (t === "attachment")
        return parseAttachmentBytes(o);
    return parseForwarded(o, t);
}
/** shell -> worker. Anything else is dropped (null). */
export function parseShellCommand(x) {
    const tg = tag(x);
    if (!tg)
        return null;
    const [o, t] = tg;
    switch (t) {
        case "pair":
        case "confirmSas":
        case "cancelPairing":
            return { t };
        case "startLinking": {
            if (!exactKeys(o, ["deviceName", "withHistory", "historyDays"]))
                return null;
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
            if (!exactKeys(o, ["convId"]))
                return null;
            const convId = str(o, "convId", LIMITS.id);
            return convId ? { t, convId } : null;
        }
        case "cancelAttachment": {
            if (!exactKeys(o, ["msgId", "index"]))
                return null;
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
            if (!exactKeys(o, ["msgId", "index", "purpose", "seq"]))
                return null;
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
            if (!exactKeys(o, ["convId"]))
                return null;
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
            if (!exactKeys(o, ["on"]))
                return null;
            const on = bool(o, "on");
            return on === null ? null : { t, on };
        }
        case "setNotifyContent": {
            if (!exactKeys(o, ["content"]))
                return null;
            const content = oneOf(o, "content", NOTIFY_CONTENTS);
            return content ? { t, content } : null;
        }
        case "useEmoji": {
            if (!exactKeys(o, ["emoji"]))
                return null;
            const emoji = emojiOf(o, "emoji");
            return emoji !== null && isTableEmoji(emoji) ? { t, emoji } : null;
        }
        case "setSkinTone": {
            if (!exactKeys(o, ["tone"]))
                return null;
            const tone = skinToneOf(own(o, "tone"));
            return tone === null ? null : { t, tone };
        }
        case "mediaBacklog":
        case "stopMediaLoad":
            return exactKeys(o, []) ? { t } : null;
        case "loadMedia": {
            if (!exactKeys(o, ["days", "maxBytes"]))
                return null;
            const a = loadArgs(o);
            return a ? { t, days: a.days, maxBytes: a.maxBytes } : null;
        }
        case "sendAttachment":
            return parseSendAttachment(o, true);
        case "cancelAttachmentSend": {
            if (!exactKeys(o, ["convId"]))
                return null;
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
export function parseCoreMediaBacklog(x) {
    const o = rec(x);
    if (!o)
        return null;
    const status = own(o, "status");
    if (status === "waitingForServerTime")
        return coreKeys(o, ["status"]) ? { t: "mediaBacklog", status: "waiting" } : null;
    if (status !== "ready" || !coreKeys(o, ["status", "days", "remainingCapBytes", "maxDays", "damaged"]))
        return null;
    const maxDays = ts(o, "maxDays");
    const remainingCapBytes = ts(o, "remainingCapBytes");
    if (maxDays === null || remainingCapBytes === null || ts(o, "damaged") === null)
        return null;
    const days = mediaDays(o, maxDays);
    return days ? { t: "mediaBacklog", status: "ready", days, remainingCapBytes, maxDays } : null;
}
/**
 * Core `loadMedia()` JSON, strictly: exactly {"status"} for "waitingForServerTime",
 * "alreadyRunning" and "nothingToLoad", or exactly "status" ("started"), "total" and
 * "bytesTotal". Returns the status as a MediaLoadState; anything else: null.
 */
export function parseCoreLoadAnswer(x) {
    const o = rec(x);
    if (!o)
        return null;
    const status = own(o, "status");
    if (status === "started") {
        return coreKeys(o, ["status", "total", "bytesTotal"]) && ts(o, "total") !== null && ts(o, "bytesTotal") !== null
            ? "started" : null;
    }
    if (!coreKeys(o, ["status"]))
        return null;
    if (status === "waitingForServerTime")
        return "waiting";
    return status === "alreadyRunning" || status === "nothingToLoad" ? status : null;
}
/**
 * Core `mediaLoadStatus()` JSON, strictly: `null` (no job: returns "none") or exactly
 * "done", "total", "bytesDone", "bytesTotal", "failed" as in mediaLoadProgress.
 * Anything else: null.
 */
export function parseCoreMediaLoadStatus(x) {
    if (x === null)
        return "none";
    const o = rec(x);
    if (!o || !coreKeys(o, ["done", "total", "bytesDone", "bytesTotal", "failed"]))
        return null;
    const copy = { t: "mediaLoadProgress" };
    for (const k of ["done", "total", "bytesDone", "bytesTotal", "failed"])
        copy[k] = own(o, k);
    return parseMediaLoadProgress(copy);
}

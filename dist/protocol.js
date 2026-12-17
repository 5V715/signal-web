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
// dependency-free.
/** Largest attachment that crosses a compartment boundary (bytes). */
export const MAX_ATTACHMENT_BYTES = 50 * 1024 * 1024;
/** Longest content type (characters). */
export const MAX_CONTENT_TYPE = 255;
export const HISTORY_DAYS_DEFAULT = 45;
/** What the user types to confirm a reset (core `RESET_CONFIRM`). */
export const RESET_CONFIRM = "RESET";
/** Size limits in UTF-16 code units / items. */
export const LIMITS = Object.freeze({
    id: 256,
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
    qrMin: 21,
    qrMax: 177,
    /** Days of the media picker (core `MEDIA_WINDOW_DAYS`: Signal's CDN window). */
    mediaDays: 45,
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
const WHERES = ["link", "send", "core"];
const CODES = ["failed"];
const NOTICES = ["unlinked", "reset", "resetFailed"];
const CHANNELS = ["release", "ci-ephemeral"];
const ATTACHMENT_CODES = [
    "gone", "network", "damaged", "tooLarge", "notFound", "capReached", "unavailable", "cancelled",
];
const HISTORY_PHASES = ["waiting", "downloading", "verifying", "importing", "done", "failed"];
const HISTORY_DETAILS = ["no_history", "relink", "expired", "unverified", "too_large", "partial"];
const HISTORY_ACTIONS = ["skip", "stop"];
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
/** Own `bytes` field: an ArrayBuffer of at most MAX_ATTACHMENT_BYTES, or null. */
function buffer(o, k) {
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
    return n <= MAX_ATTACHMENT_BYTES ? v : null;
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
/** A signer fingerprint: 64 lowercase hex characters (SHA-256 of the release key). */
function hex64(o, k) {
    const v = o[k];
    return typeof v === "string" && /^[0-9a-f]{64}$/.test(v) ? v : null;
}
export function parseConversation(x) {
    const o = rec(x);
    if (!o)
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
    return { id, kind, title, lastTs, unread, autoKeep };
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
    return { index, contentType, fileName, size, width, height, blurHash, caption, kept };
}
export function parseMessage(x) {
    const o = rec(x);
    if (!o)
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
    return { id, convId, sender, ts: t, body, outgoing, status, attachments };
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
            return items ? { t, items } : null;
        }
        case "messages": {
            const convId = str(o, "convId", LIMITS.id);
            const append = bool(o, "append");
            const items = list(o, "items", LIMITS.messages, parseMessage);
            if (convId === null || append === null || items === null)
                return null;
            if (items.some((m) => m.convId !== convId))
                return null;
            return { t, convId, items, append };
        }
        case "linkStatus": {
            const status = oneOf(o, "status", ["waiting", "error"]);
            return status ? { t, status } : null;
        }
        case "error": {
            const where = oneOf(o, "where", WHERES);
            const code = oneOf(o, "code", CODES);
            const message = str(o, "message", LIMITS.message, 0);
            return where && code && message !== null ? { t, where, code, message } : null;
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
        default:
            return null;
    }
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
        case "sendText": {
            const convId = str(o, "convId", LIMITS.id);
            const text = str(o, "text", LIMITS.sendText);
            return convId && text ? { t, convId, text } : null;
        }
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
        case "setTheme": {
            const mode = oneOf(o, "mode", THEME_MODES);
            return mode ? { t, mode } : null;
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
    if (t === "themeSetting") {
        const setting = oneOf(o, "setting", THEME_MODES);
        return setting ? { t, setting } : null;
    }
    if (t === "reset") {
        if (!exactKeys(o, ["ok"]))
            return null;
        const ok = bool(o, "ok");
        return ok === null ? null : { t, ok };
    }
    if (t === "attachment") {
        const a = parseAttachmentBytes(o);
        const purpose = oneOf(o, "purpose", PURPOSES);
        return a && purpose ? { ...a, purpose } : null;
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
        case "loadMore": {
            const convId = str(o, "convId", LIMITS.id);
            const before = ts(o, "before");
            return convId && before !== null ? { t, convId, before } : null;
        }
        case "sendText": {
            const convId = str(o, "convId", LIMITS.id);
            const text = str(o, "text", LIMITS.sendText);
            return convId && text ? { t, convId, text } : null;
        }
        case "lock":
            return { t };
        case "openAttachment": {
            const ref = attRef(o);
            const purpose = oneOf(o, "purpose", PURPOSES);
            return ref && purpose ? { t, msgId: ref.msgId, index: ref.index, purpose } : null;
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
        case "setTheme": {
            const mode = oneOf(o, "mode", THEME_MODES);
            return mode ? { t, mode } : null;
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

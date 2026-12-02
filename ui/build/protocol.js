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
    qrMin: 21,
    qrMax: 177,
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
const NOTICES = ["unlinked"];
const CHANNELS = ["release", "ci-ephemeral"];
export function parseConversation(x) {
    const o = rec(x);
    if (!o)
        return null;
    const id = str(o, "id", LIMITS.id);
    const kind = oneOf(o, "kind", ["direct", "group"]);
    const title = str(o, "title", LIMITS.title, 0);
    const lastTs = ts(o, "lastTs");
    const unread = ts(o, "unread");
    if (id === null || kind === null || title === null || lastTs === null || unread === null)
        return null;
    return { id, kind, title, lastTs, unread };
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
    if (id === null || convId === null || sender === null || t === null || body === null ||
        outgoing === null || status === null)
        return null;
    return { id, convId, sender, ts: t, body, outgoing, status };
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
            const raw = own(o, "deviceName");
            if (raw === undefined)
                return { t };
            const deviceName = str(o, "deviceName", LIMITS.deviceName);
            return deviceName ? { t, deviceName } : null;
        }
        case "lock":
            return { t };
        default:
            return null;
    }
}
/** worker -> shell. Anything else is dropped (null). */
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
        return version !== null && channel ? { t, version, channel } : null;
    }
    if (t === "buildRefused")
        return { t };
    if (t === "notice") {
        const notice = oneOf(o, "notice", NOTICES);
        return notice ? { t, notice } : null;
    }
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
            const deviceName = str(o, "deviceName", LIMITS.deviceName);
            return deviceName ? { t, deviceName } : null;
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
        default:
            return null;
    }
}

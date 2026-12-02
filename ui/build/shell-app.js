// SPDX-License-Identifier: AGPL-3.0-only
// Shell logic (top page). Boots the core worker and the sandboxed renderer,
// routes the typed message set between them and enforces: one connected tab
// (Web Lock), app-code integrity (service worker watcher), confirmation of
// links. It never renders message content; the only untrusted string it
// shows is a link's URL in the confirmation dialog, as text, in punycode.
// Environment access is injected (ShellEnv) so this is testable; shell.ts
// provides the browser implementation.
import { parseRendererAction, parseWorkerEvent, } from "./protocol.js";
/** How long to wait for the worker to confirm a lock before terminating it. */
export const LOCK_GRACE_MS = 2000;
/** The link dialog's "Open" button is disabled this long (no click-through). */
export const LINK_OPEN_DELAY_MS = 500;
/** sendText token bucket: a compromised renderer cannot flood the network. */
export const SEND_RATE_PER_S = 5;
export const SEND_BURST = 5;
/** http(s) URL in serialized (punycode host) form, or null. */
export function confirmableUrl(raw) {
    let u;
    try {
        u = new URL(raw);
    }
    catch {
        return null;
    }
    return u.protocol === "https:" || u.protocol === "http:" ? u : null;
}
export async function startShell(env) {
    const { doc } = env;
    let screen = null;
    let stopped = false; // otherTab / integrityAlert: final
    let worker = null;
    let renderer = null;
    let release = 0;
    let channel = "release";
    let refused = false; // a build from another signer/channel was offered and refused
    let pairClosed = false; // the vault session ended: a retry is allowed
    // A code is on the pair screen and the session is still open: the "Codes
    // match" / "Cancel" decision may be forwarded (the compare screen).
    let comparing = false;
    let shownContent = false; // the current renderer has shown chats/messages
    let unlinkedNotice = false; // explain the next pair screen
    let dialog = null;
    // Conversation ids the worker announced, and the one the renderer opened.
    // Renderer actions naming any other id are dropped, so a compromised
    // renderer cannot send to (or read) an arbitrary service id.
    const known = new Set();
    const groups = new Set(); // M1 cannot send to these
    let openConv = null;
    const now = env.now ?? (() => Date.now());
    let tokens = SEND_BURST;
    let refilledAt = now();
    const takeSendToken = () => {
        const t = now();
        tokens = Math.min(SEND_BURST, tokens + ((t - refilledAt) / 1000) * SEND_RATE_PER_S);
        refilledAt = t;
        if (tokens < 1)
            return false;
        tokens -= 1;
        return true;
    };
    const handle = { get screen() { return screen; } };
    // ---- shell-owned screens (trusted, static text) --------------------------
    function ownScreen(s) {
        screen = s;
        const [title, text] = s === "otherTab"
            ? ["signal-web is open in another tab",
                "Only one tab can be connected at a time. Close this tab and use the other one."]
            : ["App code could not be verified",
                "The app was not served by the verifying service worker, or a service worker update did not match the signed release. Do not pair with your vault. Close all signal-web tabs and report this."];
        const card = doc.createElement("section");
        card.className = "shell-card " + (s === "otherTab" ? "warn" : "danger");
        card.setAttribute("role", "alert");
        const h = doc.createElement("h1");
        h.textContent = title;
        const p = doc.createElement("p");
        p.textContent = text;
        card.append(h, p);
        closeDialog();
        doc.body.replaceChildren(card);
    }
    function stop(s) {
        if (stopped) {
            if (s === "integrityAlert")
                ownScreen(s); // an alert always wins
            return;
        }
        stopped = true;
        renderer?.destroy();
        renderer = null;
        const w = worker;
        if (w) {
            w.post({ t: "lock" });
            const t = setTimeout(() => w.terminate(), LOCK_GRACE_MS);
            terminateOnLocked = () => { clearTimeout(t); w.terminate(); };
        }
        ownScreen(s);
    }
    let terminateOnLocked = null;
    // ---- link confirmation ---------------------------------------------------
    function closeDialog() {
        dialog?.remove();
        dialog = null;
    }
    function confirmLink(raw) {
        if (dialog)
            return; // never swap the URL under the user's cursor
        const u = confirmableUrl(raw);
        if (!u)
            return;
        const href = u.href; // serialized: punycode host, percent-encoded path
        const overlay = doc.createElement("div");
        overlay.className = "overlay";
        const box = doc.createElement("div");
        box.className = "dialog";
        box.setAttribute("role", "dialog");
        box.setAttribute("aria-modal", "true");
        box.setAttribute("aria-labelledby", "link-title");
        const h = doc.createElement("h2");
        h.id = "link-title";
        h.textContent = "Open this link?";
        const note = doc.createElement("p");
        note.textContent = "It was sent in a message. Check where it really goes before opening it.";
        const hostLabel = doc.createElement("p");
        hostLabel.className = "host";
        hostLabel.textContent = "Website: " + u.hostname;
        const full = doc.createElement("p");
        full.className = "url";
        full.textContent = href;
        const row = doc.createElement("div");
        row.className = "actions";
        const cancel = doc.createElement("button");
        cancel.setAttribute("type", "button");
        cancel.className = "cancel";
        cancel.textContent = "Cancel";
        const open = doc.createElement("button");
        open.setAttribute("type", "button");
        open.className = "open";
        open.textContent = "Open in new tab";
        open.disabled = true;
        setTimeout(() => { open.disabled = false; }, LINK_OPEN_DELAY_MS);
        cancel.addEventListener("click", closeDialog);
        open.addEventListener("click", () => {
            if (open.disabled || dialog !== overlay)
                return;
            closeDialog();
            env.openWindow(href);
        });
        overlay.addEventListener("keydown", (e) => { if (e.key === "Escape")
            closeDialog(); });
        row.append(cancel, open);
        box.append(h, note, hostLabel, full, row);
        overlay.appendChild(box);
        doc.body.appendChild(overlay);
        dialog = overlay;
        cancel.focus?.();
    }
    // ---- routing ---------------------------------------------------------------
    function mount() {
        renderer?.destroy();
        renderer = env.mountRenderer(onRendererData);
        shownContent = false;
        renderer.post({ t: "release", version: release, channel });
        if (refused)
            renderer.post({ t: "buildRefused" });
    }
    function toWorker(cmd) {
        worker?.post(cmd);
    }
    function onAction(a) {
        switch (a.t) {
            case "retryPair":
                if (screen === "pair" && pairClosed) {
                    pairClosed = false;
                    toWorker({ t: "pair" });
                }
                return;
            case "confirmSas":
            case "cancelPairing":
                if (screen === "pair" && comparing && !pairClosed) {
                    if (a.t === "cancelPairing")
                        comparing = false;
                    toWorker({ t: a.t });
                }
                return;
            case "startLinking":
                if (screen === "link")
                    toWorker({ t: "startLinking", deviceName: a.deviceName ?? env.deviceName });
                return;
            case "openConversation":
                if (screen !== "chats" || !known.has(a.id))
                    return;
                openConv = a.id;
                toWorker({ t: "openConversation", convId: a.id });
                return;
            case "loadMore":
                if (screen === "chats" && a.convId === openConv)
                    toWorker({ t: "loadMore", convId: a.convId, before: a.before });
                return;
            case "sendText":
                if (screen !== "chats" || a.convId !== openConv || groups.has(a.convId))
                    return;
                if (!takeSendToken()) {
                    renderer?.post({ t: "error", where: "send", code: "failed", message: "sending too fast, message dropped" });
                    return;
                }
                toWorker({ t: "sendText", convId: a.convId, text: a.text });
                return;
            case "lock":
                if (screen === "chats" || screen === "link")
                    toWorker({ t: "lock" });
                return;
            case "openLink":
                if (screen === "chats")
                    confirmLink(a.url);
                return;
        }
    }
    function onRendererData(data) {
        if (stopped)
            return;
        const a = parseRendererAction(data);
        if (a)
            onAction(a);
    }
    function showState(state) {
        // A renderer that displayed message content never gets to show the pair
        // screen: start from a fresh srcdoc document (chat list, messages and
        // drafts are gone with the old one).
        if (state === "pair" && shownContent)
            mount();
        if (state === "pair")
            pairClosed = false;
        comparing = false;
        if (state === "chats" || state === "link")
            shownContent = true;
        if (state !== "chats") {
            closeDialog();
            known.clear();
            groups.clear();
            openConv = null;
        }
        screen = state;
        renderer?.post({ t: "screen", screen: state });
        if (state === "pair" && unlinkedNotice) {
            unlinkedNotice = false;
            renderer?.post({ t: "notice", notice: "unlinked" });
        }
    }
    function onWorker(e) {
        switch (e.t) {
            case "state":
                showState(e.state);
                return;
            case "unlinked":
                shownContent = true; // force a fresh renderer for the next screen
                unlinkedNotice = true;
                known.clear();
                groups.clear();
                openConv = null;
                return;
            case "conversations":
                for (const c of e.items) {
                    known.add(c.id);
                    if (c.kind === "group")
                        groups.add(c.id);
                    else
                        groups.delete(c.id);
                }
                renderer?.post(e);
                return;
            case "pairOffer":
                if (screen === "pair")
                    renderer?.post(e);
                return;
            case "pairSas":
                if (screen !== "pair" || pairClosed)
                    return;
                comparing = true;
                renderer?.post(e);
                return;
            case "pairState":
                if (screen !== "pair")
                    return;
                if (e.state === "closed")
                    pairClosed = true;
                if (e.state !== "awaitingApproval")
                    comparing = false;
                renderer?.post(e);
                return;
            default:
                renderer?.post(e);
        }
    }
    function onWorkerData(data) {
        const e = parseWorkerEvent(data);
        if (!e)
            return;
        if (stopped) {
            if (e.t === "state" && e.state !== "chats" && e.state !== "link")
                terminateOnLocked?.();
            return;
        }
        onWorker(e);
    }
    // ---- boot --------------------------------------------------------------------
    let haveLock;
    try {
        haveLock = await env.acquireLock(() => stop("otherTab"));
    }
    catch {
        haveLock = false;
    }
    if (!haveLock) {
        stopped = true;
        ownScreen("otherTab");
        return handle;
    }
    try {
        const info = await env.checkIntegrity(() => stop("integrityAlert"), () => {
            refused = true;
            renderer?.post({ t: "buildRefused" });
        });
        release = info.version;
        channel = info.channel;
    }
    catch {
        stopped = true;
        ownScreen("integrityAlert");
        return handle;
    }
    if (stopped)
        return handle;
    doc.body.replaceChildren();
    mount();
    worker = env.spawnWorker(onWorkerData);
    return handle;
}

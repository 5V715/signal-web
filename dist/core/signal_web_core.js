/* @ts-self-types="./signal_web_core.d.ts" */

/**
 * The worker's handle to a vault session: `Client.pair`.
 *
 * Call `lock()` before dropping (`free()`) the handle: dropping only signals
 * the session to stop.
 */
export class Client {
    static __wrap(ptr) {
        const obj = Object.create(Client.prototype);
        obj.__wbg_ptr = ptr;
        ClientFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        ClientFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_client_free(ptr, 0);
    }
    /**
     * Cancel the running `sendAttachment` upload of `convId`: it rejects
     * with `cancelled`, nothing is sent and the message is stored
     * `Failed`. Does nothing when none runs.
     * @param {string} conv_id
     */
    cancelAttachmentSend(conv_id) {
        const ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.client_cancelAttachmentSend(this.__wbg_ptr, ptr0, len0);
    }
    /**
     * Cancel the open and keep of attachment `index` of message `msgId` in
     * progress: they reject with `cancelled`, a running download is dropped,
     * an open caches nothing and a keep deletes what it wrote. Does nothing
     * when none runs.
     * @param {string} msg_id
     * @param {number} index
     */
    cancelAttachment(msg_id, index) {
        const val2 = +index;
        const ptr0 = passStringToWasm0(msg_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.client_cancelAttachment(this.__wbg_ptr, ptr0, len0, val2);
    }
    /**
     * The user cancelled the code comparison: the session ends (`"closed"`,
     * reason `"denied"`); cancel wins until `"active"`. Rejects (and changes
     * nothing) once the session is `"active"` (use `lock`) or closed.
     * @returns {Promise<any>}
     */
    cancelPairing() {
        const ret = wasm.client_cancelPairing(this.__wbg_ptr);
        return ret;
    }
    /**
     * The user is composing in chat `convId`; `hasText`: the draft is not
     * empty ([`Client::composing`]). Resolves `undefined`, also when locked,
     * not linked, with the typing setting off, for a chat the core does not
     * have or a message request (nothing happens then); rejects on a
     * storage error (reading the setting, the chat or its acceptance).
     * @param {string} conv_id
     * @param {boolean} has_text
     * @returns {Promise<any>}
     */
    composing(conv_id, has_text) {
        const val2 = +has_text;
        const ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_composing(this.__wbg_ptr, ptr0, len0, val2);
        return ret;
    }
    /**
     * The user confirmed that the phone shows the same code ("Codes match").
     * The session becomes `"active"` only after both this and the vault's
     * approval, in either order. Rejects before the code was shown or after
     * the pairing was cancelled.
     * @returns {Promise<any>}
     */
    confirmSas() {
        const ret = wasm.client_confirmSas(this.__wbg_ptr);
        return ret;
    }
    /**
     * Start the connection loop in the background; `onEvent(json)` gets
     * every event. Among them `{"type":"reactionNotify","convId","messageId"}`
     * (no emoji, name or reactor; `messageId` names our message, for
     * `notificationText`): someone else added a
     * reaction to our outgoing message in `convId`, after the commit that
     * stored it and after its `messageUpdated` (facts 5.11; never for a
     * removal, our own, a sync transcript or the history import).
     * Resolves once started.
     * @param {Function} on_event
     * @returns {Promise<any>}
     */
    connect(on_event) {
        const ret = wasm.client_connect(this.__wbg_ptr, on_event);
        return ret;
    }
    /**
     * JSON array of conversations, newest first.
     * @returns {Promise<any>}
     */
    conversations() {
        const ret = wasm.client_conversations(this.__wbg_ptr);
        return ret;
    }
    /**
     * The user declined the call ringing in chat `convId`
     * ([`Client::decline_call`]: a hangup to the caller, or for a group
     * ring a declined ring response to our own devices, as a linked
     * Desktop). Resolves `null`; rejects with an `Error` whose message is
     * exactly one of `client::DECLINE_ERRORS` (`"no call"`, `"locked"`,
     * `"send failed"`), never an id or name.
     * @param {string} conv_id
     * @returns {Promise<any>}
     */
    declineCall(conv_id) {
        const ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_declineCall(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * The emoji settings (facts 6.14) as JSON `{"skinTone": null | 0..5,
     * "recents": [parent, ...]}` (no tone and no recents when none was
     * set). Rejects when locked or when the stored record is unreadable.
     * @returns {Promise<any>}
     */
    getEmojiPrefs() {
        const ret = wasm.client_getEmojiPrefs(this.__wbg_ptr);
        return ret;
    }
    /**
     * What notifications show: `"count"` (no name or content, when none
     * was set), `"name"` or `"message"` (Desktop's stored values). Rejects
     * when locked or when the stored record is unreadable.
     * @returns {Promise<any>}
     */
    getNotifyContent() {
        const ret = wasm.client_getNotifyContent(this.__wbg_ptr);
        return ret;
    }
    /**
     * Whether notifications are on (`false` when none was set). Rejects when
     * locked or when the stored record is unreadable.
     * @returns {Promise<any>}
     */
    getNotify() {
        const ret = wasm.client_getNotify(this.__wbg_ptr);
        return ret;
    }
    /**
     * The stored pictures of conversations `ids` (an array of at most 50
     * strings; the first is the open chat, then the list rows in order)
     * and `queue` (a boolean: `true` for the renderer's view, which
     * becomes the remembered view set and replaces the fetch queue;
     * `false` to only serve, as for `pictureUpdated`) and `open` (a
     * boolean: `ids[0]` is the open chat; only then are an open group's
     * senders queued): resolves with `[{ convId: string, bytes: Uint8Array | null }]`, each
     * id once, `bytes` a fresh copy of a JPEG, PNG or WebP (`null`: show
     * the initial). Missing and stale pictures are fetched in the
     * background while connected (rate-limited); a changed one is
     * reported as `{"type":"pictureUpdated","convId"}`. Rejects with a
     * fixed message (not an array, a non-string id, a non-boolean flag, too many ids, locked,
     * not linked, storage), never an id, path or key.
     * @param {any} ids
     * @param {any} queue
     * @param {any} open
     * @returns {Promise<any>}
     */
    getPictures(ids, queue, open) {
        const ret = wasm.client_getPictures(this.__wbg_ptr, ids, queue, open);
        return ret;
    }
    /**
     * The theme in effect: resolves with `"light"` or `"dark"` (`"dark"` when
     * none was set or an earlier build stored "system").
     * @returns {Promise<any>}
     */
    getTheme() {
        const ret = wasm.client_getTheme(this.__wbg_ptr);
        return ret;
    }
    /**
     * The members of group `convId` a mention can name: JSON
     * `[{"handle","name"}]` (our full fellow members, sorted by name;
     * `handle` is opaque, 32 hex characters, valid for this session and
     * this group only; never an id). Rejects with `no member list` for a
     * direct chat or a group without stored state.
     * @param {string} conv_id
     * @returns {Promise<any>}
     */
    groupMembers(conv_id) {
        const ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_groupMembers(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * JSON `{"running": bool, "progress": null | {"phase", "done", "total",
     * "detail"}}`: whether a history transfer runs and its last progress in
     * this session ("progress" of a "done" step also has "older" when > 0,
     * as in `historyProgress`).
     * @returns {Promise<any>}
     */
    historyStatus() {
        const ret = wasm.client_historyStatus(this.__wbg_ptr);
        return ret;
    }
    /**
     * @returns {Promise<any>}
     */
    isLinked() {
        const ret = wasm.client_isLinked(this.__wbg_ptr);
        return ret;
    }
    /**
     * Keep attachment `index` of message `msgId` in the vault (downloaded
     * first if needed). Resolves once the copy is complete, or if it already
     * was; emits `messageUpdated` with `kept: true`. Rejects with an `Error`
     * whose message is exactly one of `gone`, `network`, `damaged`,
     * `tooLarge`, `notFound`, `capReached`, `unavailable`, `cancelled`.
     * @param {string} msg_id
     * @param {number} index
     * @returns {Promise<any>}
     */
    keepAttachment(msg_id, index) {
        const val2 = +index;
        const ptr0 = passStringToWasm0(msg_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_keepAttachment(this.__wbg_ptr, ptr0, len0, val2);
        return ret;
    }
    /**
     * Start loading the last `days` days (1..=45) of history media, newest
     * first, at most `maxBytes` (and never past the kept media cap).
     * Resolves with JSON `{"status": "waitingForServerTime" |
     * "alreadyRunning" | "nothingToLoad"}` (nothing written) or
     * `{"status":"started","total","bytesTotal"}`. The connection then
     * emits `{"type":"mediaLoadProgress","done","total","bytesDone",
     * "bytesTotal","failed"}` per attachment and finally
     * `{"type":"mediaLoadDone","kept","failed"}`. Rejects unless `days` is
     * an integer in 1..=45 and `maxBytes` a finite, non-negative integer;
     * rejects when locked or not linked.
     * @param {number} days
     * @param {number} max_bytes
     * @returns {Promise<any>}
     */
    loadMedia(days, max_bytes) {
        const ret = wasm.client_loadMedia(this.__wbg_ptr, days, max_bytes);
        return ret;
    }
    /**
     * End the vault session, disconnect, and drop every key and the cache;
     * pair again to continue.
     * @returns {Promise<any>}
     */
    lock() {
        const ret = wasm.client_lock(this.__wbg_ptr);
        return ret;
    }
    /**
     * The user saw conversation `convId`: mark its unread incoming messages
     * read (one vault commit, events to `connect`'s `onEvent`) and send a
     * read sync to our own devices; with the read receipt setting on, the
     * senders' read receipts are queued in the same commit (sent by the
     * vault-backed retry queue).
     * Resolves also when nothing was unread; rejects when locked or not
     * linked.
     * @param {string} conv_id
     * @returns {Promise<any>}
     */
    markConversationRead(conv_id) {
        const ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_markConversationRead(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * The media picker's table: resolves with JSON, either
     * `{"status":"waitingForServerTime"}` (no fresh Signal server time yet;
     * ask again once connected) or `{"status":"ready","days":[{"daysBack",
     * "count","bytes"}, ...],"remainingCapBytes","maxDays","damaged"}`
     * (`days`: one entry per day, `daysBack` 1..=`maxDays` in order, not
     * cumulative). Runs the one-time media index backfill first, emitting
     * `{"type":"mediaBackfillProgress","conversationsDone",
     * "conversationsTotal","messagesDone"}` events. Rejects when locked or
     * not linked.
     * @returns {Promise<any>}
     */
    mediaBacklog() {
        const ret = wasm.client_mediaBacklog(this.__wbg_ptr);
        return ret;
    }
    /**
     * JSON `null` (no media load) or `{"done","total","bytesDone",
     * "bytesTotal","failed"}` of the media load in progress (it resumes
     * after a reload).
     * @returns {Promise<any>}
     */
    mediaLoadStatus() {
        const ret = wasm.client_mediaLoadStatus(this.__wbg_ptr);
        return ret;
    }
    /**
     * JSON array of up to `limit` messages sent before `beforeTs`, oldest
     * first.
     * @param {string} conv_id
     * @param {number} before_ts
     * @param {number} limit
     * @returns {Promise<any>}
     */
    messages(conv_id, before_ts, limit) {
        const val2 = +before_ts;
        const val3 = +limit;
        const ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_messages(this.__wbg_ptr, ptr0, len0, val2, val3);
        return ret;
    }
    /**
     * The notification for message `msgId` of `convId` (`reaction`: for
     * the newest reaction from someone else to it), by the stored setting,
     * from the vault ([`Client::notification_outcome`]): `{"title","body"}`
     * as JSON, `null` for the fixed text, or `false` when there is nothing
     * to notify for (gone, deleted, ours, or no reaction left). Rejects
     * when locked.
     * @param {string} conv_id
     * @param {string} msg_id
     * @param {boolean} reaction
     * @returns {Promise<any>}
     */
    notificationText(conv_id, msg_id, reaction) {
        const val3 = +reaction;
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(msg_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.client_notificationText(this.__wbg_ptr, ptr0, len0, ptr1, len1, val3);
        return ret;
    }
    /**
     * Decrypt attachment `index` of message `msgId` (fetching it if needed):
     * resolves with `{ bytes: Uint8Array, contentType: string }`, a fresh
     * copy the caller owns. Rejects with an `Error` whose message is exactly
     * one of `gone`, `network`, `damaged`, `tooLarge`, `notFound`,
     * `unavailable` (transferred history without its media), `cancelled`
     * (see `cancelAttachment`).
     * @param {string} msg_id
     * @param {number} index
     * @returns {Promise<any>}
     */
    openAttachment(msg_id, index) {
        const val2 = +index;
        const ptr0 = passStringToWasm0(msg_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_openAttachment(this.__wbg_ptr, ptr0, len0, val2);
        return ret;
    }
    /**
     * Pair with a vault through the relay at `relayOrigin` (an origin such as
     * `https://relay.example`; the mailbox is `{origin}/mailbox/<id>`).
     * `pageOrigin` is the page's `location.origin`: the vault must have been
     * created for app `signal-web` at this origin, otherwise the session ends
     * with `"closed"`, reason `"wrong app"`, before the phone asks anything.
     * Resolves at once with the handle; the session runs in the background:
     * - `onOffer(qrText)`: the text to show as a QR code for the phone,
     * - `onSas(sas)`: the 6-digit code to compare with the phone; the user
     *   answers with [`Self::confirm_sas`] or [`Self::cancel_pairing`],
     * - `onState(state, reason?)`: `"pairing"`, `"awaitingApproval"`,
     *   `"active"` (the store is open), then finally `"closed"` with a reason
     *   (the cache and all buffered writes are gone).
     *
     * Nothing is ever persisted in the browser.
     * @param {string} relay_origin
     * @param {string} page_origin
     * @param {string} device_name
     * @param {Function} on_offer
     * @param {Function} on_sas
     * @param {Function} on_state
     * @returns {Promise<any>}
     */
    static pair(relay_origin, page_origin, device_name, on_offer, on_sas, on_state) {
        let ptr0, len0, ptr1, len1, ptr2, len2;
        try {
            ptr0 = passStringToWasm0(relay_origin, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(page_origin, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
            ptr2 = passStringToWasm0(device_name, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len2 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr2) { wasm.__wbindgen_free(ptr2, len2 * 1, 1); }
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.client_pair(ptr0, len0, ptr1, len1, ptr2, len2, on_offer, on_sas, on_state);
        return ret;
    }
    /**
     * The UI opened group chat `convId`: refresh its group state from the
     * storage service when missing or stale (one fetch in flight per
     * group). Resolves `"fetched"` (also when it awaited a fetch already
     * running) or `"fresh"`; a fetched state is reported as
     * `conversationUpdated`. Rejects with a fixed string only
     * (`client::REFRESH_ERRORS`), never ids, titles or keys.
     * @param {string} conv_id
     * @returns {Promise<any>}
     */
    refreshGroup(conv_id) {
        const ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_refreshGroup(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * Remove the outgoing failed message `messageId` of `convId` and what
     * hangs off it; "messageRemoved" then "conversationUpdated" follow.
     * No network. Rejects with an `Error` whose message is exactly one of
     * `not removable` (missing, incoming or not failed), `upload in
     * progress` (an upload of `convId` runs, or a retry of that message
     * runs), `locked` or `remove failed`.
     * @param {string} conv_id
     * @param {string} message_id
     * @returns {Promise<any>}
     */
    removeFailedMessage(conv_id, message_id) {
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(message_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.client_removeFailedMessage(this.__wbg_ptr, ptr0, len0, ptr1, len1);
        return ret;
    }
    /**
     * Delete all signal-web data from the vault, then lock (the session
     * ends; pair again to link anew). Only proceeds when `confirm` is
     * exactly `"RESET"`; rejects otherwise (nothing changes), or when the
     * wipe failed (the session is locked anyway).
     * @param {string} confirm
     * @returns {Promise<any>}
     */
    resetData(confirm) {
        const ptr0 = passStringToWasm0(confirm, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_resetData(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * Send a failed action on `msgId` again ("Retry Send" of an edit that
     * gave up: the same edit; "Retry Delete for Everyone": a new delete
     * within 24 h). Resolves like `sendReaction`; rejects with exactly
     * one of `ACTION_ERRORS` (`nothing to retry` for anything without a
     * failed edit or delete).
     * @param {string} msg_id
     * @returns {Promise<any>}
     */
    retryAction(msg_id) {
        const ptr0 = passStringToWasm0(msg_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_retryAction(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * Resend group message `messageId` of `convId` to the members it did
     * not reach; resolves and rejects like `sendText` (`nothing to retry`
     * when there is nothing left to resend; `retry in progress` while
     * another retry of the message, or its `removeFailedMessage`, runs).
     * A direct `convId`: our failed text `messageId` is sent again in
     * place (same message and timestamp).
     * @param {string} conv_id
     * @param {string} message_id
     * @returns {Promise<any>}
     */
    retryGroupSend(conv_id, message_id) {
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(message_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.client_retryGroupSend(this.__wbg_ptr, ptr0, len0, ptr1, len1);
        return ret;
    }
    /**
     * Send a file to `convId` (a contact or a group) with `caption` as the
     * message text: the core sniffs its type (the caller's is never
     * trusted), encrypts, uploads and sends it, then keeps its own copy.
     * `bytes` (1 to 102,224,512 bytes: the largest file whose encrypted
     * size fits the 100 MiB upload cap) is copied into wiped memory and
     * the caller's buffer is zero-filled before this returns, whatever
     * the outcome. `fileName`: `null` or the name (dropped for images and
     * videos, cleaned otherwise); `width`/`height`: integers 0..=65535
     * (0: unknown). `replyTo` / `mentions` / `styles`: as `sendText`, the
     * styles over the caption (ignored with `retryOf`: a retry resends the
     * stored quote and ranges; a bad one rejects with `bad reply target` /
     * `bad mention` / `bad range` before anything is stored or uploaded).
     * `voice`: `null`/absent, or a voice note from the shell as JSON
     * `{"waveform":[u8…],"durationS":number}` (`client::parse_voice`,
     * parsed before the bytes are used): the bytes must be MP3 and come
     * with no file name, caption, mentions or styles; it goes with
     * Desktop's flag, waveform and duration. Anything else rejects with
     * `bad voice note` before anything is stored or uploaded (with
     * `retryOf` a well-formed one is not used: a retry resends the stored
     * waveform and duration).
     * `retryOf`: the id of a `Failed` direct message to send again (a
     * group message whose upload succeeded goes through
     * `retryGroupSend`). `onProgress(sent, total)`: encrypted bytes of the
     * blob's size that left the relay socket's send buffer (`total` only
     * once the CDN confirmed the upload). `onStarted(messageId)`: called
     * once with the stored message's id when the send has passed its
     * checks (a new message: after its "Not sent" record is committed,
     * before the first upload byte; `retryOf`: that id); never when the
     * send is refused first. A throw of either callback is ignored. At
     * most one upload per
     * conversation; `cancelAttachmentSend(convId)` cancels it while the
     * upload runs (after the upload the send completes; a cancel then is
     * ignored). Resolves like `sendText` (`message` is `null` when the
     * message was delivered but its disappearing timer removed it during
     * the upload).
     * Rejects with an `Error` whose message is a fixed string only: a C3
     * code as `sendText`, `too-large`, `cancelled`, `upload in progress`,
     * `network`, `locked`, `identity changed`, `bad dimensions`, another
     * of `client::ATTACHMENT_SEND_ERRORS`, or `send failed` (never a URL,
     * a name or a key), optionally with `; the failed message could not be
     * saved`.
     * @param {string} conv_id
     * @param {Uint8Array} bytes
     * @param {string | null | undefined} file_name
     * @param {number} width
     * @param {number} height
     * @param {string | null | undefined} caption
     * @param {string | null | undefined} retry_of
     * @param {Function} on_progress
     * @param {Function} on_started
     * @param {string | null} [reply_to]
     * @param {string | null} [mentions]
     * @param {string | null} [styles]
     * @param {string | null} [voice]
     * @returns {Promise<any>}
     */
    sendAttachment(conv_id, bytes, file_name, width, height, caption, retry_of, on_progress, on_started, reply_to, mentions, styles, voice) {
        const val9 = +width;
        const val10 = +height;
        let ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4, ptr5, len5, ptr6, len6, ptr7, len7;
        try {
            ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = isLikeNone(file_name) ? 0 : passStringToWasm0(file_name, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
            ptr2 = isLikeNone(caption) ? 0 : passStringToWasm0(caption, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len2 = WASM_VECTOR_LEN;
            ptr3 = isLikeNone(retry_of) ? 0 : passStringToWasm0(retry_of, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len3 = WASM_VECTOR_LEN;
            ptr4 = isLikeNone(reply_to) ? 0 : passStringToWasm0(reply_to, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len4 = WASM_VECTOR_LEN;
            ptr5 = isLikeNone(mentions) ? 0 : passStringToWasm0(mentions, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len5 = WASM_VECTOR_LEN;
            ptr6 = isLikeNone(styles) ? 0 : passStringToWasm0(styles, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len6 = WASM_VECTOR_LEN;
            ptr7 = isLikeNone(voice) ? 0 : passStringToWasm0(voice, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len7 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr7) { wasm.__wbindgen_free(ptr7, len7 * 1, 1); }
            if (ptr6) { wasm.__wbindgen_free(ptr6, len6 * 1, 1); }
            if (ptr5) { wasm.__wbindgen_free(ptr5, len5 * 1, 1); }
            if (ptr4) { wasm.__wbindgen_free(ptr4, len4 * 1, 1); }
            if (ptr3) { wasm.__wbindgen_free(ptr3, len3 * 1, 1); }
            if (ptr2) { wasm.__wbindgen_free(ptr2, len2 * 1, 1); }
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.client_sendAttachment(this.__wbg_ptr, ptr0, len0, bytes, ptr1, len1, val9, val10, ptr2, len2, ptr3, len3, on_progress, on_started, ptr4, len4, ptr5, len5, ptr6, len6, ptr7, len7);
        return ret;
    }
    /**
     * Delete our message `msgId` for everyone (wiped locally at once and
     * committed, then sent; `retryAction` retries one that failed).
     * Resolves like `sendReaction`; rejects with exactly one of
     * `ACTION_ERRORS` (`not own message`, `too old`, `note to self`, `not
     * sent`, `bad target`, ...).
     * @param {string} msg_id
     * @returns {Promise<any>}
     */
    sendDelete(msg_id) {
        const ptr0 = passStringToWasm0(msg_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_sendDelete(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * Edit our message `msgId` to `text`; `mentions` as `sendText`;
     * `keeps` (JSON `[{"start", "from"}]` or null) carries ranges of the
     * newest version into the new text (the core copies its own stored
     * range at `from`: kind, ACI or style, length); `styles` as
     * `sendText` (the edit's own style ranges in the new text; a kept
     * style that is also among them is taken once). With `styles` given,
     * even `[]`, the target's spoilers need not be kept (the UI's own
     * guard decides); absent, every spoiler must be kept as before.
     * Applied locally at once, then sent; resolves like `sendReaction`.
     * Rejects with exactly one of `ACTION_ERRORS` (`not own message`,
     * `too old`, `too many edits`, `not editable`, `bad mention`, `bad
     * range`, ...).
     * @param {string} msg_id
     * @param {string} text
     * @param {string | null} [mentions]
     * @param {string | null} [keeps]
     * @param {string | null} [styles]
     * @returns {Promise<any>}
     */
    sendEdit(msg_id, text, mentions, keeps, styles) {
        let ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4;
        try {
            ptr0 = passStringToWasm0(msg_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
            ptr2 = isLikeNone(mentions) ? 0 : passStringToWasm0(mentions, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len2 = WASM_VECTOR_LEN;
            ptr3 = isLikeNone(keeps) ? 0 : passStringToWasm0(keeps, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len3 = WASM_VECTOR_LEN;
            ptr4 = isLikeNone(styles) ? 0 : passStringToWasm0(styles, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len4 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr4) { wasm.__wbindgen_free(ptr4, len4 * 1, 1); }
            if (ptr3) { wasm.__wbindgen_free(ptr3, len3 * 1, 1); }
            if (ptr2) { wasm.__wbindgen_free(ptr2, len2 * 1, 1); }
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.client_sendEdit(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4);
        return ret;
    }
    /**
     * React to message `msgId` (from a view) with `emoji` (one of
     * Desktop's), or with `remove` take our reaction `emoji` back.
     * Applied locally at once ("messageUpdated"), then sent; resolves with
     * `{"status":"sent"|"queued"}` (queued: the vault's retry queue sends
     * it, for up to 24 h). Rejects with an `Error` whose message is
     * exactly one of `ACTION_ERRORS` (`bad target`, `bad emoji`, `no
     * reaction`, `send queue full`, `locked`, `send failed`, ...); nothing
     * is stored or sent then.
     * @param {string} msg_id
     * @param {string} emoji
     * @param {boolean} remove
     * @returns {Promise<any>}
     */
    sendReaction(msg_id, emoji, remove) {
        const val3 = +remove;
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passStringToWasm0(msg_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(emoji, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.client_sendReaction(this.__wbg_ptr, ptr0, len0, ptr1, len1, val3);
        return ret;
    }
    /**
     * Send a text; resolves with `{"message","syncOk","persistError",
     * "notDelivered"}` JSON (`notDelivered`: a count for a group, `null`
     * for a direct conversation; no member ids). A group send refused by
     * C3 rejects with an `Error` whose message is exactly `not-member`,
     * `admins-only`, `pending` or `ended`; other failures keep their text.
     *
     * `replyTo`: `null`/absent, or the id of a message of this
     * conversation (from its view) to quote; `mentions`: `null`/absent,
     * or JSON `[{"start","length","member"}]` (UTF-16 offsets of a U+FFFC
     * placeholder, `length` 1, `member` a handle from `groupMembers`);
     * `styles`: `null`/absent, or JSON `[{"start","length","style"}]`
     * (UTF-16 offsets; `style` one of `bold`, `italic`, `spoiler`,
     * `strikethrough`, `monospace`; `client::parse_styles`).
     * A bad target rejects with `bad reply target`, a malformed, forged or
     * stale mention with `bad mention`, a malformed or misplaced style
     * with `bad range`; nothing is stored or sent then.
     * A send that stored a `Failed` record (and emitted it) rejects with
     * an `Error` that also has `recordId`: that record's message id.
     * @param {string} conv_id
     * @param {string} text
     * @param {string | null} [reply_to]
     * @param {string | null} [mentions]
     * @param {string | null} [styles]
     * @returns {Promise<any>}
     */
    sendText(conv_id, text, reply_to, mentions, styles) {
        let ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4;
        try {
            ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
            ptr2 = isLikeNone(reply_to) ? 0 : passStringToWasm0(reply_to, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len2 = WASM_VECTOR_LEN;
            ptr3 = isLikeNone(mentions) ? 0 : passStringToWasm0(mentions, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len3 = WASM_VECTOR_LEN;
            ptr4 = isLikeNone(styles) ? 0 : passStringToWasm0(styles, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len4 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr4) { wasm.__wbindgen_free(ptr4, len4 * 1, 1); }
            if (ptr3) { wasm.__wbindgen_free(ptr3, len3 * 1, 1); }
            if (ptr2) { wasm.__wbindgen_free(ptr2, len2 * 1, 1); }
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.client_sendText(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4);
        return ret;
    }
    /**
     * Turn "keep media automatically" of conversation `convId` on or off;
     * emits `conversationUpdated`. Rejects like `keepAttachment` (`notFound`
     * for an unknown conversation, `network` if the vault write failed).
     * @param {string} conv_id
     * @param {boolean} on
     * @returns {Promise<any>}
     */
    setAutoKeep(conv_id, on) {
        const val2 = +on;
        const ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_setAutoKeep(this.__wbg_ptr, ptr0, len0, val2);
        return ret;
    }
    /**
     * Store the default skin tone `tone` (0 None .. 5, Desktop's
     * `SKIN_TONE_ORDER`). Answers the new settings as `getEmojiPrefs`
     * does. Rejects for any other number (a JS number is taken as `f64`,
     * so 261 or 5.5 is not wrapped to a tone), or when locked.
     * @param {number} tone
     * @returns {Promise<any>}
     */
    setEmojiSkinTone(tone) {
        const ret = wasm.client_setEmojiSkinTone(this.__wbg_ptr, tone);
        return ret;
    }
    /**
     * Store what notifications show: exactly `"count"`, `"name"` or
     * `"message"`. Rejects for any other string, when locked, or if the
     * vault write failed.
     * @param {string} content
     * @returns {Promise<any>}
     */
    setNotifyContent(content) {
        const ptr0 = passStringToWasm0(content, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_setNotifyContent(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * Store the notifications setting in the vault. Rejects when locked or
     * if the vault write failed.
     * @param {boolean} on
     * @returns {Promise<any>}
     */
    setNotify(on) {
        const ret = wasm.client_setNotify(this.__wbg_ptr, on);
        return ret;
    }
    /**
     * Pin (`pinned` true) or unpin chat `convId` ([`Client::set_pinned`]:
     * the ACCOUNT record's pins written to the storage service, so the
     * phone and every linked device follow). Resolves `null` once saved
     * (a `conversationUpdated` event shows it); rejects with an `Error`
     * whose message is exactly one of `client::PIN_ERRORS` (`"full"`,
     * `"unavailable"`, `"locked"`, `"failed"`), never an id or name.
     * @param {string} conv_id
     * @param {boolean} pinned
     * @returns {Promise<any>}
     */
    setPinned(conv_id, pinned) {
        const val2 = +pinned;
        const ptr0 = passStringToWasm0(conv_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_setPinned(this.__wbg_ptr, ptr0, len0, val2);
        return ret;
    }
    /**
     * Store the theme setting `mode` (`"light"` or `"dark"`) in
     * the vault. Rejects for any other string, when locked, or if the vault
     * write failed.
     * @param {string} mode
     * @returns {Promise<any>}
     */
    setTheme(mode) {
        const ptr0 = passStringToWasm0(mode, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_setTheme(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
    /**
     * End the history transfer and delete its vault state and key.
     * Resolves also when none runs; rejects when locked.
     * @returns {Promise<any>}
     */
    skipHistory() {
        const ret = wasm.client_skipHistory(this.__wbg_ptr);
        return ret;
    }
    /**
     * Link as a secondary device; `onUrl(url)` gets the QR URL. Resolves
     * once linked. With `withHistory` the QR offers the phone's history
     * transfer (`backup5`); it then runs inside `connect` and reports
     * `{"type":"historyProgress",...}` events (see `historyStatus`).
     * `windowDays`: how much history to import, `null`/`undefined` =
     * everything, else a number that is exactly 7, 45 or 365 (no rounding;
     * anything else, NaN or a string such as `"45"` included, rejects
     * before linking starts). Taken as a `JsValue` so that wasm-bindgen
     * does not coerce a non-number to a number.
     * @param {string} device_name
     * @param {boolean} with_history
     * @param {any} window_days
     * @param {Function} on_url
     * @returns {Promise<any>}
     */
    startLinking(device_name, with_history, window_days, on_url) {
        const val2 = +with_history;
        const ptr0 = passStringToWasm0(device_name, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_startLinking(this.__wbg_ptr, ptr0, len0, val2, window_days, on_url);
        return ret;
    }
    /**
     * Stop the history transfer of this session (wait, download,
     * verification or import) and keep its vault state and key: the next
     * unlock resumes it. Resolves also when none runs; rejects when locked.
     * @returns {Promise<any>}
     */
    stopHistory() {
        const ret = wasm.client_stopHistory(this.__wbg_ptr);
        return ret;
    }
    /**
     * Stop the media load: its job is deleted; kept media stay and the
     * auto-keep queue is not touched. Resolves also when none runs.
     * @returns {Promise<any>}
     */
    stopMediaLoad() {
        const ret = wasm.client_stopMediaLoad(this.__wbg_ptr);
        return ret;
    }
    /**
     * Delete the kept copy of attachment `index` of message `msgId`; emits
     * `messageUpdated` with `kept: false`. Rejects like `keepAttachment`.
     * @param {string} msg_id
     * @param {number} index
     * @returns {Promise<any>}
     */
    unkeepAttachment(msg_id, index) {
        const val2 = +index;
        const ptr0 = passStringToWasm0(msg_id, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_unkeepAttachment(this.__wbg_ptr, ptr0, len0, val2);
        return ret;
    }
    /**
     * Several uses (a JSON array of emoji strings, applied in order as
     * `useEmoji` would) and the newest skin tone (`tone`, as
     * `setEmojiSkinTone`; absent for none) as one write
     * ([`Client::update_emoji`]). Answers the new settings as
     * `getEmojiPrefs` does. Rejects for anything else, or when locked.
     * @param {string} uses
     * @param {number | null} [tone]
     * @returns {Promise<any>}
     */
    updateEmoji(uses, tone) {
        const val2 = +(isLikeNone(tone) ? 0 : tone);
        const ptr0 = passStringToWasm0(uses, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_updateEmoji(this.__wbg_ptr, ptr0, len0, !isLikeNone(tone), val2);
        return ret;
    }
    /**
     * An emoji was picked or completed: its parent goes first in the
     * stored recents. Answers the new settings as `getEmojiPrefs` does.
     * Rejects for a string that is not an emoji of the table, or when
     * locked.
     * @param {string} emoji
     * @returns {Promise<any>}
     */
    useEmoji(emoji) {
        const ptr0 = passStringToWasm0(emoji, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.client_useEmoji(this.__wbg_ptr, ptr0, len0);
        return ret;
    }
}
if (Symbol.dispose) Client.prototype[Symbol.dispose] = Client.prototype.free;

/**
 * QR code of `text`: `{ size, modules }`, `modules` a row-major
 * `Uint8Array` of `size * size` entries (1 = dark).
 * @param {string} text
 * @returns {Promise<any>}
 */
export function qrMatrix(text) {
    const ptr0 = passStringToWasm0(text, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.qrMatrix(ptr0, len0);
    return ret;
}
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg___wbindgen_boolean_get_4f1baf9a00be3c74: function(arg0) {
            const v = arg0;
            const ret = typeof(v) === 'boolean' ? v : undefined;
            return isLikeNone(ret) ? 0xFFFFFF : ret ? 1 : 0;
        },
        __wbg___wbindgen_debug_string_f249a2a76caa9a55: function(arg0, arg1) {
            const ret = debugString(arg1);
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 1, len1, true);
            getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_is_function_741ff2bb612836f5: function(arg0) {
            const ret = typeof(arg0) === 'function';
            return ret;
        },
        __wbg___wbindgen_is_null_c22311b1cc228e3a: function(arg0) {
            const ret = arg0 === null;
            return ret;
        },
        __wbg___wbindgen_is_object_8b968c3ab8e96595: function(arg0) {
            const val = arg0;
            const ret = typeof(val) === 'object' && val !== null;
            return ret;
        },
        __wbg___wbindgen_is_string_fc456fee5d3317de: function(arg0) {
            const ret = typeof(arg0) === 'string';
            return ret;
        },
        __wbg___wbindgen_is_undefined_be5b34249ff1fc15: function(arg0) {
            const ret = arg0 === undefined;
            return ret;
        },
        __wbg___wbindgen_number_get_934b640d0889af78: function(arg0, arg1) {
            const obj = arg1;
            const ret = typeof(obj) === 'number' ? obj : undefined;
            getDataViewMemory0().setFloat64((arg0 >>> 0) + 8 * 1, isLikeNone(ret) ? 0 : ret, true);
            getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 0, !isLikeNone(ret), true);
        },
        __wbg___wbindgen_string_get_7ce8eee7fd327545: function(arg0, arg1) {
            const obj = arg1;
            const ret = typeof(obj) === 'string' ? obj : undefined;
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 1, len1, true);
            getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_throw_4c88d8bf264fd984: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbg__wbg_cb_unref_09736879a3f67559: function(arg0) {
            arg0._wbg_cb_unref();
        },
        __wbg_bufferedAmount_1a6499d60a181d57: function(arg0) {
            const ret = arg0.bufferedAmount;
            return ret;
        },
        __wbg_call_a410eb4b59ed5965: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = arg0.call(arg1, arg2);
            return ret;
        }, arguments); },
        __wbg_call_fc92fee6137d452d: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = arg0.call(arg1, arg2, arg3);
            return ret;
        }, arguments); },
        __wbg_client_new: function(arg0) {
            const ret = Client.__wrap(arg0);
            return ret;
        },
        __wbg_close_5ee9c5fe4e8754a4: function() { return handleError(function (arg0) {
            arg0.close();
        }, arguments); },
        __wbg_crypto_23f565a907d30078: function(arg0) {
            const ret = arg0.crypto;
            return ret;
        },
        __wbg_data_c7e5e8500f1bca2f: function(arg0) {
            const ret = arg0.data;
            return ret;
        },
        __wbg_fill_6ab2ffab47cad7ab: function(arg0, arg1, arg2, arg3) {
            const ret = arg0.fill(arg1, arg2 >>> 0, arg3 >>> 0);
            return ret;
        },
        __wbg_getRandomValues_5d8c030b527203a6: function() { return handleError(function (arg0, arg1) {
            globalThis.crypto.getRandomValues(getArrayU8FromWasm0(arg0, arg1));
        }, arguments); },
        __wbg_getRandomValues_d2908e0b99612b91: function() { return handleError(function (arg0, arg1) {
            arg0.getRandomValues(arg1);
        }, arguments); },
        __wbg_get_2080c49015e35254: function() { return handleError(function (arg0, arg1) {
            const ret = Reflect.get(arg0, arg1);
            return ret;
        }, arguments); },
        __wbg_get_unchecked_e6325ad374eff861: function(arg0, arg1) {
            const ret = arg0[arg1 >>> 0];
            return ret;
        },
        __wbg_instanceof_ArrayBuffer_12cdaa4161423e6b: function(arg0) {
            let result;
            try {
                result = arg0 instanceof ArrayBuffer;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_isArray_bcf1376d0d732d08: function(arg0) {
            const ret = Array.isArray(arg0);
            return ret;
        },
        __wbg_length_186163212ffe79c3: function(arg0) {
            const ret = arg0.length;
            return ret;
        },
        __wbg_length_b03a0fabb109b1e9: function(arg0) {
            const ret = arg0.length;
            return ret;
        },
        __wbg_msCrypto_d5f06fad6bf1409b: function(arg0) {
            const ret = arg0.msCrypto;
            return ret;
        },
        __wbg_new_13de428334042d26: function(arg0) {
            const ret = new Uint8Array(arg0);
            return ret;
        },
        __wbg_new_37eb45aaf5eeb820: function() {
            const ret = new Array();
            return ret;
        },
        __wbg_new_787b9fb330d55d78: function(arg0, arg1) {
            const ret = new Error(getStringFromWasm0(arg0, arg1));
            return ret;
        },
        __wbg_new_ba40181b3f24ac80: function(arg0, arg1) {
            try {
                var state0 = {a: arg0, b: arg1};
                var cb0 = (arg0, arg1) => {
                    const a = state0.a;
                    state0.a = 0;
                    try {
                        return wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___js_sys_5fe88731c0586bb4___Function_fn_wasm_bindgen_874d698ae068d7b0___JsValue_____wasm_bindgen_874d698ae068d7b0___sys__Undefined___js_sys_5fe88731c0586bb4___Function_fn_wasm_bindgen_874d698ae068d7b0___JsValue_____wasm_bindgen_874d698ae068d7b0___sys__Undefined_______true_(a, state0.b, arg0, arg1);
                    } finally {
                        state0.a = a;
                    }
                };
                const ret = new Promise(cb0);
                return ret;
            } finally {
                state0.a = 0;
            }
        },
        __wbg_new_cd4348290afae586: function() {
            const ret = new Object();
            return ret;
        },
        __wbg_new_d72daa1c90ded389: function() { return handleError(function (arg0, arg1) {
            const ret = new WebSocket(getStringFromWasm0(arg0, arg1));
            return ret;
        }, arguments); },
        __wbg_new_from_slice_b8daf545a41c6aa0: function(arg0, arg1) {
            const ret = new Uint8Array(getArrayU8FromWasm0(arg0, arg1));
            return ret;
        },
        __wbg_new_typed_e09da9dae6ee5935: function(arg0, arg1) {
            try {
                var state0 = {a: arg0, b: arg1};
                var cb0 = (arg0, arg1) => {
                    const a = state0.a;
                    state0.a = 0;
                    try {
                        return wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___js_sys_5fe88731c0586bb4___Function_fn_wasm_bindgen_874d698ae068d7b0___JsValue_____wasm_bindgen_874d698ae068d7b0___sys__Undefined___js_sys_5fe88731c0586bb4___Function_fn_wasm_bindgen_874d698ae068d7b0___JsValue_____wasm_bindgen_874d698ae068d7b0___sys__Undefined_______true_(a, state0.b, arg0, arg1);
                    } finally {
                        state0.a = a;
                    }
                };
                const ret = new Promise(cb0);
                return ret;
            } finally {
                state0.a = 0;
            }
        },
        __wbg_new_with_length_01b143a7e5dd5a3e: function(arg0) {
            const ret = new Uint8Array(arg0 >>> 0);
            return ret;
        },
        __wbg_node_86166ff8ce1f2002: function(arg0) {
            const ret = arg0.node;
            return ret;
        },
        __wbg_now_463ac581d2fc7ea3: function() {
            const ret = Date.now();
            return ret;
        },
        __wbg_process_91f425a63f58e399: function(arg0) {
            const ret = arg0.process;
            return ret;
        },
        __wbg_prototypesetcall_13162965d1fe7aa3: function(arg0, arg1, arg2) {
            Uint8Array.prototype.set.call(getArrayU8FromWasm0(arg0, arg1), arg2);
        },
        __wbg_push_c9f4893fc209f768: function(arg0, arg1) {
            const ret = arg0.push(arg1);
            return ret;
        },
        __wbg_queueMicrotask_1e8503a8a690f0a3: function(arg0) {
            const ret = arg0.queueMicrotask;
            return ret;
        },
        __wbg_queueMicrotask_4a1a4d8dd332373b: function(arg0) {
            queueMicrotask(arg0);
        },
        __wbg_randomFillSync_34b023059e3363de: function() { return handleError(function (arg0, arg1) {
            arg0.randomFillSync(arg1);
        }, arguments); },
        __wbg_readyState_039bc047141a5f6d: function(arg0) {
            const ret = arg0.readyState;
            return ret;
        },
        __wbg_require_9a7d8cc2e1d275c0: function() { return handleError(function () {
            const ret = module.require;
            return ret;
        }, arguments); },
        __wbg_resolve_dbf78ab4942478b0: function(arg0) {
            const ret = Promise.resolve(arg0);
            return ret;
        },
        __wbg_send_d83d0891cf698779: function() { return handleError(function (arg0, arg1, arg2) {
            arg0.send(getArrayU8FromWasm0(arg1, arg2));
        }, arguments); },
        __wbg_set_2793479888329cb6: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = Reflect.set(arg0, arg1, arg2);
            return ret;
        }, arguments); },
        __wbg_set_binaryType_d5b4dafd0f127fb2: function(arg0, arg1) {
            arg0.binaryType = __wbindgen_enum_BinaryType[arg1];
        },
        __wbg_set_onclose_078935cf8d0fb024: function(arg0, arg1) {
            arg0.onclose = arg1;
        },
        __wbg_set_onerror_f7f089f7f059501c: function(arg0, arg1) {
            arg0.onerror = arg1;
        },
        __wbg_set_onmessage_26abc49cfa5f9ffc: function(arg0, arg1) {
            arg0.onmessage = arg1;
        },
        __wbg_set_onopen_757be120cc7b1ea6: function(arg0, arg1) {
            arg0.onopen = arg1;
        },
        __wbg_static_accessor_GLOBAL_THIS_003ee833af9699fc: function() {
            const ret = typeof globalThis === 'undefined' ? undefined : globalThis;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_GLOBAL_e4293fb22cbe77da: function() {
            const ret = typeof global === 'undefined' ? undefined : global;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_SELF_53bb20457401453d: function() {
            const ret = typeof self === 'undefined' ? undefined : self;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_WINDOW_b5e0810bfecb7feb: function() {
            const ret = typeof window === 'undefined' ? undefined : window;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_subarray_58f388a9247ac0bb: function(arg0, arg1, arg2) {
            const ret = arg0.subarray(arg1 >>> 0, arg2 >>> 0);
            return ret;
        },
        __wbg_then_656f253a5dd7d8ea: function(arg0, arg1, arg2) {
            const ret = arg0.then(arg1, arg2);
            return ret;
        },
        __wbg_then_e3f7f2d365708be8: function(arg0, arg1) {
            const ret = arg0.then(arg1);
            return ret;
        },
        __wbg_versions_6e128a981b0df859: function(arg0) {
            const ret = arg0.versions;
            return ret;
        },
        __wbindgen_generic_0000000000000001: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [Externref], shim_idx: 1433, ret: Result(Unit), inner_ret: Some(Result(Unit)) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___wasm_bindgen_874d698ae068d7b0___JsValue__core_7d5f0a2ba6a62c33___result__Result_____wasm_bindgen_874d698ae068d7b0___JsError___true_);
            return ret;
        },
        __wbindgen_generic_0000000000000002: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("CloseEvent")], shim_idx: 1189, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___web_sys_496151775005b09b___features__gen_CloseEvent__CloseEvent______true_);
            return ret;
        },
        __wbindgen_generic_0000000000000003: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("Event")], shim_idx: 1189, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___web_sys_496151775005b09b___features__gen_CloseEvent__CloseEvent______true__53);
            return ret;
        },
        __wbindgen_generic_0000000000000004: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("MessageEvent")], shim_idx: 1189, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___web_sys_496151775005b09b___features__gen_CloseEvent__CloseEvent______true__54);
            return ret;
        },
        __wbindgen_generic_0000000000000005: function(arg0) {
            // Cast intrinsic for `F64 -> Externref`.
            const ret = arg0;
            return ret;
        },
        __wbindgen_generic_0000000000000006: function(arg0, arg1) {
            // Cast intrinsic for `Ref(Slice(U8)) -> NamedExternref("Uint8Array")`.
            const ret = getArrayU8FromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_generic_0000000000000007: function(arg0, arg1) {
            // Cast intrinsic for `Ref(String) -> Externref`.
            const ret = getStringFromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_init_externref_table: function() {
            const table = wasm.__wbindgen_externrefs;
            table.set(0, undefined);
            table.set(1024, undefined);
            table.set(1025, null);
            table.set(1026, true);
            table.set(1027, false);
        },
    };
    return {
        __proto__: null,
        "./signal_web_core_bg.js": import0,
    };
}

function wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___web_sys_496151775005b09b___features__gen_CloseEvent__CloseEvent______true_(arg0, arg1, arg2) {
    wasm.wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___web_sys_496151775005b09b___features__gen_CloseEvent__CloseEvent______true_(arg0, arg1, arg2);
}

function wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___web_sys_496151775005b09b___features__gen_CloseEvent__CloseEvent______true__53(arg0, arg1, arg2) {
    wasm.wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___web_sys_496151775005b09b___features__gen_CloseEvent__CloseEvent______true__53(arg0, arg1, arg2);
}

function wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___web_sys_496151775005b09b___features__gen_CloseEvent__CloseEvent______true__54(arg0, arg1, arg2) {
    wasm.wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___web_sys_496151775005b09b___features__gen_CloseEvent__CloseEvent______true__54(arg0, arg1, arg2);
}

function wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___wasm_bindgen_874d698ae068d7b0___JsValue__core_7d5f0a2ba6a62c33___result__Result_____wasm_bindgen_874d698ae068d7b0___JsError___true_(arg0, arg1, arg2) {
    const ret = wasm.wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___wasm_bindgen_874d698ae068d7b0___JsValue__core_7d5f0a2ba6a62c33___result__Result_____wasm_bindgen_874d698ae068d7b0___JsError___true_(arg0, arg1, arg2);
    if (ret[1]) {
        throw takeFromExternrefTable0(ret[0]);
    }
}

function wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___js_sys_5fe88731c0586bb4___Function_fn_wasm_bindgen_874d698ae068d7b0___JsValue_____wasm_bindgen_874d698ae068d7b0___sys__Undefined___js_sys_5fe88731c0586bb4___Function_fn_wasm_bindgen_874d698ae068d7b0___JsValue_____wasm_bindgen_874d698ae068d7b0___sys__Undefined_______true_(arg0, arg1, arg2, arg3) {
    wasm.wasm_bindgen_874d698ae068d7b0___convert__closures_____invoke___js_sys_5fe88731c0586bb4___Function_fn_wasm_bindgen_874d698ae068d7b0___JsValue_____wasm_bindgen_874d698ae068d7b0___sys__Undefined___js_sys_5fe88731c0586bb4___Function_fn_wasm_bindgen_874d698ae068d7b0___JsValue_____wasm_bindgen_874d698ae068d7b0___sys__Undefined_______true_(arg0, arg1, arg2, arg3);
}


const __wbindgen_enum_BinaryType = ["blob", "arraybuffer"];
const ClientFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_client_free(ptr, 1));

function addToExternrefTable0(obj) {
    const idx = wasm.__externref_table_alloc();
    wasm.__wbindgen_externrefs.set(idx, obj);
    return idx;
}

const CLOSURE_DTORS = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(state => wasm.__wbindgen_destroy_closure(state.a, state.b));

function debugString(val) {
    switch (typeof val) {
        // primitive types
        case 'number':
        case 'boolean':
        case 'undefined':
        return `${val}`;
        case 'string':
        return JSON.stringify(val);
        case 'bigint':
        return `${val}n`;
        case 'symbol':
        return val.description !== undefined
            ? `Symbol(${val.description})`
            : 'Symbol';
        case 'function':
        return typeof val.name === 'string' && val.name !== ''
            ? `Function(${val.name})`
            : 'Function';
        case 'object': {
            if (val === null) {
                return 'null';
            }
            // objects
            if (Array.isArray(val)) {
                return '[' + Array.from(val, debugString).join(', ') + ']';
            }
            // errors
            if (val instanceof Error) {
                return `${val.name}: ${val.message}\n${val.stack}`;
            }

            const toStringOutput = toString.call(val);
            // Test for built-in
            const className = /\[object ([^\]]+)\]/.exec(toStringOutput)?.[1];

            // Failed to match the standard '[object ClassName]'
            if (className === undefined) {
                return toStringOutput;
            }
            if (className === 'Object') {
                // we're a user defined class or Object
                // JSON.stringify avoids problems with cycles, and is generally much
                // easier than looping through ownProperties of `val`.
                try {
                    return 'Object(' + JSON.stringify(val) + ')';
                } catch (_) {
                    return 'Object';
                }
            }
            // TODO we could test for more things here, like `Set`s and `Map`s.
            return className;
        }
        // Per MDN: 'This list of values is exhaustive.'
        // https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Operators/typeof#description
    }
}

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

let cachedDataViewMemory0 = null;
function getDataViewMemory0() {
    if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
        cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
    }
    return cachedDataViewMemory0;
}

function getStringFromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return decodeText(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function handleError(f, args) {
    try {
        return f.apply(this, args);
    } catch (e) {
        const idx = addToExternrefTable0(e);
        wasm.__wbindgen_exn_store(idx);
    }
}

function isLikeNone(x) {
    return x === undefined || x === null;
}

function makeMutClosure(arg0, arg1, f) {
    const state = { a: arg0, b: arg1, cnt: 1 };
    const real = (...args) => {

        // First up with a closure we increment the internal reference
        // count. This ensures that the Rust closure environment won't
        // be deallocated while we're invoking it.
        state.cnt++;
        const a = state.a;
        state.a = 0;
        try {
            return f(a, state.b, ...args);
        } finally {
            state.a = a;
            real._wbg_cb_unref();
        }
    };
    real._wbg_cb_unref = () => {
        if (--state.cnt === 0) {
            wasm.__wbindgen_destroy_closure(state.a, state.b);
            state.a = 0;
            CLOSURE_DTORS.unregister(state);
        }
    };
    CLOSURE_DTORS.register(real, state, state);
    return real;
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

function takeFromExternrefTable0(idx) {
    const value = wasm.__wbindgen_externrefs.get(idx);
    wasm.__externref_table_dealloc(idx);
    return value;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
cachedTextDecoder.decode();
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(bytes) {
    numBytesDecoded += bytes.length;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
        cachedTextDecoder.decode();
        numBytesDecoded = bytes.length;
    }
    return cachedTextDecoder.decode(bytes);
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

let wasmModule, wasmInstance, wasm;
function __wbg_finalize_init(instance, module) {
    wasmInstance = instance;
    wasm = instance.exports;
    wasmModule = module;
    cachedDataViewMemory0 = null;
    cachedUint8ArrayMemory0 = null;
    wasm.__wbindgen_start();
    return wasm;
}

async function __wbg_load(module, imports) {
    if (typeof Response === 'function' && module instanceof Response) {
        if (!module.ok) {
            throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
        }

        if (typeof WebAssembly.instantiateStreaming === 'function') {
            try {
                return await WebAssembly.instantiateStreaming(module, imports);
            } catch (e) {
                const validResponse = expectedResponseType(module.type);

                if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                    console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                } else { throw e; }
            }
        }

        const bytes = await module.arrayBuffer();
        return await WebAssembly.instantiate(bytes, imports);
    } else {
        const instance = await WebAssembly.instantiate(module, imports);

        if (instance instanceof WebAssembly.Instance) {
            return { instance, module };
        } else {
            return instance;
        }
    }

    function expectedResponseType(type) {
        switch (type) {
            case 'basic': case 'cors': case 'default': return true;
        }
        return false;
    }
}

function initSync(module) {
    if (wasm !== undefined) return wasm;


    if (module !== undefined) {
        if (Object.getPrototypeOf(module) === Object.prototype) {
            ({module} = module)
        } else {
            console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
        }
    }

    const imports = __wbg_get_imports();
    if (!(module instanceof WebAssembly.Module)) {
        module = new WebAssembly.Module(module);
    }
    const instance = new WebAssembly.Instance(module, imports);
    return __wbg_finalize_init(instance, module);
}

let __wbg_init_promise;
async function __wbg_init(module_or_path) {
    if (wasm !== undefined) return wasm;
    if (__wbg_init_promise === undefined) {
        __wbg_init_promise = __wbg_init_once(module_or_path);
        __wbg_init_promise.catch(() => { __wbg_init_promise = undefined; });
    }
    return __wbg_init_promise;
}

async function __wbg_init_once(module_or_path) {

    if (module_or_path !== undefined) {
        if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
            ({module_or_path} = module_or_path)
        } else {
            console.warn('using deprecated parameters for the initialization function; pass a single object instead')
        }
    }

    if (module_or_path === undefined) {
        module_or_path = new URL('signal_web_core_bg.wasm', import.meta.url);
    }
    const imports = __wbg_get_imports();

    if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
        module_or_path = fetch(module_or_path);
    }

    const { instance, module } = await __wbg_load(await module_or_path, imports);

    return __wbg_finalize_init(instance, module);
}

export { initSync, __wbg_init as default };

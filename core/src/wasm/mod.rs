// SPDX-License-Identifier: AGPL-3.0-only

//! JS API of the core, loaded only inside the dedicated core Web Worker.
//!
//! Every export returns a `Promise`; failures reject with a JS `Error`
//! carrying the [`CoreError`] message (which never contains key material),
//! except `openAttachment`, `keepAttachment`, `unkeepAttachment`,
//! `setAutoKeep` and `refreshGroup`, whose `Error` message is only a fixed
//! code or string, `sendText` / `retryGroupSend`, whose C3 refusals are
//! fixed codes, and `sendAttachment`, `removeFailedMessage`,
//! `sendReaction`, `sendEdit`, `sendDelete` and `retryAction`, whose every
//! rejection is a fixed string ([`attachment_send_error_text`],
//! [`remove_failed_error_text`], [`action_error_text`]), and
//! `declineCall` and `setPinned`, which reject only with
//! [`decline_error_text`]'s and [`pin_error_text`]'s fixed strings. `composing`
//! (the renderer's typing report for the open chat) resolves `undefined`
//! and sends nothing itself: the core's typing worker decides every send.
//! Data crosses as JSON strings (see [`crate::client::Client`]).

mod transport;

pub use transport::{WebClock, WsFactory, WsTransport};

use crate::CoreError;
use crate::attachment::MAX_SEND_PLAINTEXT_BYTES;
use crate::client::{
    AttachmentFailure, Client, EventSink, KeepFailure, PairCallbacks, PairState, action_error_text,
    attachment_send_error_text, decline_error_text, parse_keeps, parse_mentions, parse_styles,
    parse_voice, pin_error_text, refresh_error_text, remove_failed_error_text, send_error_code,
};
use crate::groups::refresh::RefreshOutcome;
use crate::model::{NotifyContent, SkinTone, ThemeMode};
use crate::send::OutgoingAttachment;
use crate::store::VaultKv;
use js_sys::{Function, Object, Promise, Reflect, Uint8Array};
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;
use zeroize::Zeroizing;

/// The only store of the browser build: the vault, over the relay mailbox.
type Core = Client<VaultKv, WsFactory, WebClock>;

fn js_err(e: CoreError) -> JsValue {
    js_sys::Error::new(&e.to_string()).into()
}

fn json<T: serde::Serialize>(v: &T) -> Result<JsValue, JsValue> {
    let s = serde_json::to_string(v).map_err(|e| js_err(CoreError::Protocol(e.to_string())))?;
    Ok(JsValue::from_str(&s))
}

/// A failed send or retry: a C3 refusal as its fixed code
/// ([`send_error_code`]), anything else as before ([`js_err`]).
fn send_err(e: CoreError) -> JsValue {
    match send_error_code(&e) {
        Some(code) => js_sys::Error::new(code).into(),
        None => js_err(e),
    }
}

fn keep_err(f: KeepFailure) -> JsValue {
    js_sys::Error::new(f.code()).into()
}

fn callback(f: Function) -> EventSink {
    Rc::new(move |s: String| {
        // A throwing UI callback must not break the core.
        let _ = f.call1(&JsValue::NULL, &JsValue::from_str(&s));
    })
}

fn text_callback(f: Function) -> Rc<dyn Fn(&str)> {
    Rc::new(move |s: &str| {
        let _ = f.call1(&JsValue::NULL, &JsValue::from_str(s));
    })
}

/// The worker's handle to a vault session: `Client.pair`.
///
/// Call `lock()` before dropping (`free()`) the handle: dropping only signals
/// the session to stop.
#[wasm_bindgen(js_name = Client)]
pub struct JsClient {
    core: Core,
}

#[wasm_bindgen(js_class = Client)]
impl JsClient {
    /// Pair with a vault through the relay at `relayOrigin` (an origin such as
    /// `https://relay.example`; the mailbox is `{origin}/mailbox/<id>`).
    /// `pageOrigin` is the page's `location.origin`: the vault must have been
    /// created for app `signal-web` at this origin, otherwise the session ends
    /// with `"closed"`, reason `"wrong app"`, before the phone asks anything.
    /// Resolves at once with the handle; the session runs in the background:
    /// - `onOffer(qrText)`: the text to show as a QR code for the phone,
    /// - `onSas(sas)`: the 6-digit code to compare with the phone; the user
    ///   answers with [`Self::confirm_sas`] or [`Self::cancel_pairing`],
    /// - `onState(state, reason?)`: `"pairing"`, `"awaitingApproval"`,
    ///   `"active"` (the store is open), then finally `"closed"` with a reason
    ///   (the cache and all buffered writes are gone).
    ///
    /// Nothing is ever persisted in the browser.
    pub fn pair(
        relay_origin: String,
        page_origin: String,
        device_name: String,
        on_offer: Function,
        on_sas: Function,
        on_state: Function,
    ) -> Promise {
        future_to_promise(async move {
            let callbacks = PairCallbacks {
                on_offer: text_callback(on_offer),
                on_sas: text_callback(on_sas),
                on_state: Rc::new(move |st: PairState| {
                    let (name, reason) = match st {
                        PairState::Pairing => ("pairing", JsValue::UNDEFINED),
                        PairState::AwaitingApproval => ("awaitingApproval", JsValue::UNDEFINED),
                        PairState::Active => ("active", JsValue::UNDEFINED),
                        PairState::Closed(r) => ("closed", JsValue::from_str(&r)),
                    };
                    let _ = on_state.call2(&JsValue::NULL, &JsValue::from_str(name), &reason);
                }),
            };
            let (core, run) = Core::pair(
                WsFactory::new(&relay_origin),
                vault_client::wasm::WsFactory,
                WebClock,
                &relay_origin,
                &page_origin,
                &device_name,
                callbacks,
            )
            .map_err(js_err)?;
            wasm_bindgen_futures::spawn_local(run);
            Ok(JsClient { core }.into())
        })
    }

    /// The user confirmed that the phone shows the same code ("Codes match").
    /// The session becomes `"active"` only after both this and the vault's
    /// approval, in either order. Rejects before the code was shown or after
    /// the pairing was cancelled.
    #[wasm_bindgen(js_name = confirmSas)]
    pub fn confirm_sas(&self) -> Promise {
        let r = self.core.confirm_sas();
        future_to_promise(async move {
            r.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// The user cancelled the code comparison: the session ends (`"closed"`,
    /// reason `"denied"`); cancel wins until `"active"`. Rejects (and changes
    /// nothing) once the session is `"active"` (use `lock`) or closed.
    #[wasm_bindgen(js_name = cancelPairing)]
    pub fn cancel_pairing(&self) -> Promise {
        let r = self.core.cancel_pairing();
        future_to_promise(async move {
            r.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    #[wasm_bindgen(js_name = isLinked)]
    pub fn is_linked(&self) -> Promise {
        let linked = self.core.is_linked();
        future_to_promise(async move { Ok(JsValue::from_bool(linked)) })
    }

    /// Link as a secondary device; `onUrl(url)` gets the QR URL. Resolves
    /// once linked. With `withHistory` the QR offers the phone's history
    /// transfer (`backup5`); it then runs inside `connect` and reports
    /// `{"type":"historyProgress",...}` events (see `historyStatus`).
    /// `windowDays`: how much history to import, `null`/`undefined` =
    /// everything, else a number that is exactly 7, 45 or 365 (no rounding;
    /// anything else, NaN or a string such as `"45"` included, rejects
    /// before linking starts). Taken as a `JsValue` so that wasm-bindgen
    /// does not coerce a non-number to a number.
    #[wasm_bindgen(js_name = startLinking)]
    pub fn start_linking(
        &self,
        device_name: String,
        with_history: bool,
        window_days: JsValue,
        on_url: Function,
    ) -> Promise {
        use crate::backup::state::{HistoryWindow, JsWindowDays};
        // `as_f64` is `Some` only for a JS number (no coercion).
        let arg = if window_days.is_null() || window_days.is_undefined() {
            JsWindowDays::Absent
        } else if let Some(n) = window_days.as_f64() {
            JsWindowDays::Number(n)
        } else {
            JsWindowDays::Other
        };
        let core = self.core.clone();
        future_to_promise(async move {
            // An exact preset, else a rejection.
            let window_days = HistoryWindow::days_from_js(arg).map_err(js_err)?;
            let cb = |url: &str| {
                let _ = on_url.call1(&JsValue::NULL, &JsValue::from_str(url));
            };
            core.start_linking(&device_name, with_history, window_days, &cb)
                .await
                .map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// JSON `{"running": bool, "progress": null | {"phase", "done", "total",
    /// "detail"}}`: whether a history transfer runs and its last progress in
    /// this session ("progress" of a "done" step also has "older" when > 0,
    /// as in `historyProgress`).
    #[wasm_bindgen(js_name = historyStatus)]
    pub fn history_status(&self) -> Promise {
        let status = self.core.history_status();
        future_to_promise(async move {
            let json = serde_json::to_string(&status)
                .map_err(|e| js_err(CoreError::Protocol(e.to_string())))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// End the history transfer and delete its vault state and key.
    /// Resolves also when none runs; rejects when locked.
    #[wasm_bindgen(js_name = skipHistory)]
    pub fn skip_history(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.skip_history().await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Stop the history transfer of this session (wait, download,
    /// verification or import) and keep its vault state and key: the next
    /// unlock resumes it. Resolves also when none runs; rejects when locked.
    #[wasm_bindgen(js_name = stopHistory)]
    pub fn stop_history(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.stop_history().await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Start the connection loop in the background; `onEvent(json)` gets
    /// every event. Among them `{"type":"reactionNotify","convId","messageId"}`
    /// (no emoji, name or reactor; `messageId` names our message, for
    /// `notificationText`): someone else added a
    /// reaction to our outgoing message in `convId`, after the commit that
    /// stored it and after its `messageUpdated` (facts 5.11; never for a
    /// removal, our own, a sync transcript or the history import).
    /// Resolves once started.
    pub fn connect(&self, on_event: Function) -> Promise {
        let run = self.core.connect(callback(on_event));
        future_to_promise(async move {
            wasm_bindgen_futures::spawn_local(run.map_err(js_err)?);
            Ok(JsValue::UNDEFINED)
        })
    }

    /// JSON array of conversations, newest first.
    pub fn conversations(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let json = core.conversations().await.map_err(js_err)?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// JSON array of up to `limit` messages sent before `beforeTs`, oldest
    /// first.
    pub fn messages(&self, conv_id: String, before_ts: f64, limit: u32) -> Promise {
        let core = self.core.clone();
        // `as` saturates; NaN (no bound given) means "newest".
        let before = if before_ts.is_nan() {
            u64::MAX
        } else {
            before_ts as u64
        };
        future_to_promise(async move {
            let json = core
                .messages(&conv_id, before, limit as usize)
                .await
                .map_err(js_err)?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Send a text; resolves with `{"message","syncOk","persistError",
    /// "notDelivered"}` JSON (`notDelivered`: a count for a group, `null`
    /// for a direct conversation; no member ids). A group send refused by
    /// C3 rejects with an `Error` whose message is exactly `not-member`,
    /// `admins-only`, `pending` or `ended`; other failures keep their text.
    ///
    /// `replyTo`: `null`/absent, or the id of a message of this
    /// conversation (from its view) to quote; `mentions`: `null`/absent,
    /// or JSON `[{"start","length","member"}]` (UTF-16 offsets of a U+FFFC
    /// placeholder, `length` 1, `member` a handle from `groupMembers`);
    /// `styles`: `null`/absent, or JSON `[{"start","length","style"}]`
    /// (UTF-16 offsets; `style` one of `bold`, `italic`, `spoiler`,
    /// `strikethrough`, `monospace`; `client::parse_styles`).
    /// A bad target rejects with `bad reply target`, a malformed, forged or
    /// stale mention with `bad mention`, a malformed or misplaced style
    /// with `bad range`; nothing is stored or sent then.
    /// A send that stored a `Failed` record (and emitted it) rejects with
    /// an `Error` that also has `recordId`: that record's message id.
    #[wasm_bindgen(js_name = sendText)]
    pub fn send_text(
        &self,
        conv_id: String,
        text: String,
        reply_to: Option<String>,
        mentions: Option<String>,
        styles: Option<String>,
    ) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let mentions = match mentions.as_deref() {
                None => vec![],
                Some(j) => parse_mentions(j).map_err(js_err)?,
            };
            let styles = match styles.as_deref() {
                None => vec![],
                Some(j) => parse_styles(j).map_err(js_err)?,
            };
            let json = core
                .send_text_with_record(&conv_id, &text, reply_to.as_deref(), &mentions, &styles)
                .await
                .map_err(|e| {
                    // The fixed text as before; the stored record's id (the same
                    // opaque id its message view carries) in its own field.
                    let err = send_err(e.error);
                    if let Some(id) = e.record_id {
                        let _ = Reflect::set(
                            &err,
                            &JsValue::from_str("recordId"),
                            &JsValue::from_str(&id),
                        );
                    }
                    err
                })?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// React to message `msgId` (from a view) with `emoji` (one of
    /// Desktop's), or with `remove` take our reaction `emoji` back.
    /// Applied locally at once ("messageUpdated"), then sent; resolves with
    /// `{"status":"sent"|"queued"}` (queued: the vault's retry queue sends
    /// it, for up to 24 h). Rejects with an `Error` whose message is
    /// exactly one of `ACTION_ERRORS` (`bad target`, `bad emoji`, `no
    /// reaction`, `send queue full`, `locked`, `send failed`, ...); nothing
    /// is stored or sent then.
    #[wasm_bindgen(js_name = sendReaction)]
    pub fn send_reaction(&self, msg_id: String, emoji: String, remove: bool) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let json = core
                .send_reaction(&msg_id, &emoji, remove)
                .await
                .map_err(|e| JsValue::from(js_sys::Error::new(action_error_text(&e))))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Edit our message `msgId` to `text`; `mentions` as `sendText`;
    /// `keeps` (JSON `[{"start", "from"}]` or null) carries ranges of the
    /// newest version into the new text (the core copies its own stored
    /// range at `from`: kind, ACI or style, length); `styles` as
    /// `sendText` (the edit's own style ranges in the new text; a kept
    /// style that is also among them is taken once). With `styles` given,
    /// even `[]`, the target's spoilers need not be kept (the UI's own
    /// guard decides); absent, every spoiler must be kept as before.
    /// Applied locally at once, then sent; resolves like `sendReaction`.
    /// Rejects with exactly one of `ACTION_ERRORS` (`not own message`,
    /// `too old`, `too many edits`, `not editable`, `bad mention`, `bad
    /// range`, ...).
    #[wasm_bindgen(js_name = sendEdit)]
    pub fn send_edit(
        &self,
        msg_id: String,
        text: String,
        mentions: Option<String>,
        keeps: Option<String>,
        styles: Option<String>,
    ) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let err = |e: CoreError| JsValue::from(js_sys::Error::new(action_error_text(&e)));
            let mentions = match mentions.as_deref() {
                None => vec![],
                Some(j) => parse_mentions(j).map_err(err)?,
            };
            let keeps = match keeps.as_deref() {
                None => vec![],
                Some(j) => parse_keeps(j).map_err(err)?,
            };
            // Absent: the older UI's edit (its spoilers must be kept);
            // present, even `[]`: the edit's own styles.
            let styles = match styles.as_deref() {
                None => None,
                Some(j) => Some(parse_styles(j).map_err(err)?),
            };
            let json = core
                .send_edit_keeping(&msg_id, &text, &mentions, &keeps, styles.as_deref())
                .await
                .map_err(err)?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Delete our message `msgId` for everyone (wiped locally at once and
    /// committed, then sent; `retryAction` retries one that failed).
    /// Resolves like `sendReaction`; rejects with exactly one of
    /// `ACTION_ERRORS` (`not own message`, `too old`, `note to self`, `not
    /// sent`, `bad target`, ...).
    #[wasm_bindgen(js_name = sendDelete)]
    pub fn send_delete(&self, msg_id: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let json = core
                .send_delete(&msg_id)
                .await
                .map_err(|e| JsValue::from(js_sys::Error::new(action_error_text(&e))))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Send a failed action on `msgId` again ("Retry Send" of an edit that
    /// gave up: the same edit; "Retry Delete for Everyone": a new delete
    /// within 24 h). Resolves like `sendReaction`; rejects with exactly
    /// one of `ACTION_ERRORS` (`nothing to retry` for anything without a
    /// failed edit or delete).
    #[wasm_bindgen(js_name = retryAction)]
    pub fn retry_action(&self, msg_id: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let json = core
                .retry_action(&msg_id)
                .await
                .map_err(|e| JsValue::from(js_sys::Error::new(action_error_text(&e))))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// The members of group `convId` a mention can name: JSON
    /// `[{"handle","name"}]` (our full fellow members, sorted by name;
    /// `handle` is opaque, 32 hex characters, valid for this session and
    /// this group only; never an id). Rejects with `no member list` for a
    /// direct chat or a group without stored state.
    #[wasm_bindgen(js_name = groupMembers)]
    pub fn group_members(&self, conv_id: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let json = core.group_members(&conv_id).await.map_err(js_err)?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Resend group message `messageId` of `convId` to the members it did
    /// not reach; resolves and rejects like `sendText` (`nothing to retry`
    /// when there is nothing left to resend; `retry in progress` while
    /// another retry of the message, or its `removeFailedMessage`, runs).
    /// A direct `convId`: our failed text `messageId` is sent again in
    /// place (same message and timestamp).
    #[wasm_bindgen(js_name = retryGroupSend)]
    pub fn retry_group_send(&self, conv_id: String, message_id: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let json = core
                .retry_group_send(&conv_id, &message_id)
                .await
                .map_err(send_err)?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Send a file to `convId` (a contact or a group) with `caption` as the
    /// message text: the core sniffs its type (the caller's is never
    /// trusted), encrypts, uploads and sends it, then keeps its own copy.
    /// `bytes` (1 to 102,224,512 bytes: the largest file whose encrypted
    /// size fits the 100 MiB upload cap) is copied into wiped memory and
    /// the caller's buffer is zero-filled before this returns, whatever
    /// the outcome. `fileName`: `null` or the name (dropped for images and
    /// videos, cleaned otherwise); `width`/`height`: integers 0..=65535
    /// (0: unknown). `replyTo` / `mentions` / `styles`: as `sendText`, the
    /// styles over the caption (ignored with `retryOf`: a retry resends the
    /// stored quote and ranges; a bad one rejects with `bad reply target` /
    /// `bad mention` / `bad range` before anything is stored or uploaded).
    /// `voice`: `null`/absent, or a voice note from the shell as JSON
    /// `{"waveform":[u8…],"durationS":number}` (`client::parse_voice`,
    /// parsed before the bytes are used): the bytes must be MP3 and come
    /// with no file name, caption, mentions or styles; it goes with
    /// Desktop's flag, waveform and duration. Anything else rejects with
    /// `bad voice note` before anything is stored or uploaded (with
    /// `retryOf` a well-formed one is not used: a retry resends the stored
    /// waveform and duration).
    /// `retryOf`: the id of a `Failed` direct message to send again (a
    /// group message whose upload succeeded goes through
    /// `retryGroupSend`). `onProgress(sent, total)`: encrypted bytes of the
    /// blob's size that left the relay socket's send buffer (`total` only
    /// once the CDN confirmed the upload). `onStarted(messageId)`: called
    /// once with the stored message's id when the send has passed its
    /// checks (a new message: after its "Not sent" record is committed,
    /// before the first upload byte; `retryOf`: that id); never when the
    /// send is refused first. A throw of either callback is ignored. At
    /// most one upload per
    /// conversation; `cancelAttachmentSend(convId)` cancels it while the
    /// upload runs (after the upload the send completes; a cancel then is
    /// ignored). Resolves like `sendText` (`message` is `null` when the
    /// message was delivered but its disappearing timer removed it during
    /// the upload).
    /// Rejects with an `Error` whose message is a fixed string only: a C3
    /// code as `sendText`, `too-large`, `cancelled`, `upload in progress`,
    /// `network`, `locked`, `identity changed`, `bad dimensions`, another
    /// of `client::ATTACHMENT_SEND_ERRORS`, or `send failed` (never a URL,
    /// a name or a key), optionally with `; the failed message could not be
    /// saved`.
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = sendAttachment)]
    pub fn send_attachment(
        &self,
        conv_id: String,
        bytes: Uint8Array,
        file_name: Option<String>,
        width: f64,
        height: f64,
        caption: Option<String>,
        retry_of: Option<String>,
        on_progress: Function,
        on_started: Function,
        reply_to: Option<String>,
        mentions: Option<String>,
        styles: Option<String>,
        voice: Option<String>,
    ) -> Promise {
        // Copied and wiped now, before the promise exists.
        let len = bytes.length();
        let plain = (len > 0 && len <= MAX_SEND_PLAINTEXT_BYTES).then(|| {
            let mut v = Zeroizing::new(vec![0u8; len as usize]);
            bytes.copy_to(&mut v[..]);
            v
        });
        bytes.fill(0, 0, len);
        drop(bytes);
        let core = self.core.clone();
        future_to_promise(async move {
            let fail = |t: &str| JsValue::from(js_sys::Error::new(t));
            // Before the bytes are used.
            let voice = match voice.as_deref() {
                None => None,
                Some(j) => Some(parse_voice(j).map_err(|e| fail(&attachment_send_error_text(&e)))?),
            };
            let plain = plain.ok_or_else(|| {
                fail(if len == 0 {
                    "empty attachment"
                } else {
                    "too-large"
                })
            })?;
            let dim = |v: f64| {
                (v.fract() == 0.0 && (0.0..=65535.0).contains(&v))
                    .then_some(v as u32)
                    .ok_or_else(|| fail("bad dimensions"))
            };
            let att = OutgoingAttachment {
                bytes: plain,
                file_name,
                width: dim(width)?,
                height: dim(height)?,
                voice: None,
            };
            let progress = |sent: u64, total: u64| {
                // A throwing UI callback must not break the send.
                let _ = on_progress.call2(
                    &JsValue::NULL,
                    &JsValue::from_f64(sent as f64),
                    &JsValue::from_f64(total as f64),
                );
            };
            let mut started = |id: &str| {
                // A throwing UI callback must not break the send.
                let _ = on_started.call1(&JsValue::NULL, &JsValue::from_str(id));
            };
            let mentions = match mentions.as_deref() {
                None => vec![],
                Some(j) => parse_mentions(j).map_err(|e| fail(&attachment_send_error_text(&e)))?,
            };
            let styles = match styles.as_deref() {
                None => vec![],
                Some(j) => parse_styles(j).map_err(|e| fail(&attachment_send_error_text(&e)))?,
            };
            let json = core
                .send_attachment_json(
                    &conv_id,
                    att,
                    caption.as_deref(),
                    reply_to.as_deref(),
                    &mentions,
                    &styles,
                    voice.as_ref(),
                    retry_of.as_deref(),
                    progress,
                    &mut started,
                )
                .await
                .map_err(|e| fail(&attachment_send_error_text(&e)))?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Cancel the running `sendAttachment` upload of `convId`: it rejects
    /// with `cancelled`, nothing is sent and the message is stored
    /// `Failed`. Does nothing when none runs.
    #[wasm_bindgen(js_name = cancelAttachmentSend)]
    pub fn cancel_attachment_send(&self, conv_id: String) {
        self.core.cancel_attachment_send(&conv_id);
    }

    /// Remove the outgoing failed message `messageId` of `convId` and what
    /// hangs off it; "messageRemoved" then "conversationUpdated" follow.
    /// No network. Rejects with an `Error` whose message is exactly one of
    /// `not removable` (missing, incoming or not failed), `upload in
    /// progress` (an upload of `convId` runs, or a retry of that message
    /// runs), `locked` or `remove failed`.
    #[wasm_bindgen(js_name = removeFailedMessage)]
    pub fn remove_failed_message(&self, conv_id: String, message_id: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.remove_failed_message(&conv_id, &message_id)
                .await
                .map_err(|e| JsValue::from(js_sys::Error::new(remove_failed_error_text(&e))))?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Decrypt attachment `index` of message `msgId` (fetching it if needed):
    /// resolves with `{ bytes: Uint8Array, contentType: string }`, a fresh
    /// copy the caller owns. Rejects with an `Error` whose message is exactly
    /// one of `gone`, `network`, `damaged`, `tooLarge`, `notFound`,
    /// `unavailable` (transferred history without its media), `cancelled`
    /// (see `cancelAttachment`).
    #[wasm_bindgen(js_name = openAttachment)]
    pub fn open_attachment(&self, msg_id: String, index: u32) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let opened = core
                .open_attachment(&msg_id, index)
                .await
                .map_err(|f: AttachmentFailure| JsValue::from(js_sys::Error::new(f.code())))?;
            let o = Object::new();
            Reflect::set(
                &o,
                &JsValue::from_str("bytes"),
                &Uint8Array::from(&opened.bytes[..]),
            )?;
            Reflect::set(
                &o,
                &JsValue::from_str("contentType"),
                &JsValue::from_str(&opened.content_type),
            )?;
            Ok(o.into())
        })
    }

    /// Keep attachment `index` of message `msgId` in the vault (downloaded
    /// first if needed). Resolves once the copy is complete, or if it already
    /// was; emits `messageUpdated` with `kept: true`. Rejects with an `Error`
    /// whose message is exactly one of `gone`, `network`, `damaged`,
    /// `tooLarge`, `notFound`, `capReached`, `unavailable`, `cancelled`.
    #[wasm_bindgen(js_name = keepAttachment)]
    pub fn keep_attachment(&self, msg_id: String, index: u32) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.keep_attachment(&msg_id, index)
                .await
                .map_err(keep_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Cancel the open and keep of attachment `index` of message `msgId` in
    /// progress: they reject with `cancelled`, a running download is dropped,
    /// an open caches nothing and a keep deletes what it wrote. Does nothing
    /// when none runs.
    #[wasm_bindgen(js_name = cancelAttachment)]
    pub fn cancel_attachment(&self, msg_id: String, index: u32) {
        self.core.cancel_attachment(&msg_id, index);
    }

    /// Delete the kept copy of attachment `index` of message `msgId`; emits
    /// `messageUpdated` with `kept: false`. Rejects like `keepAttachment`.
    #[wasm_bindgen(js_name = unkeepAttachment)]
    pub fn unkeep_attachment(&self, msg_id: String, index: u32) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.unkeep_attachment(&msg_id, index)
                .await
                .map_err(keep_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Turn "keep media automatically" of conversation `convId` on or off;
    /// emits `conversationUpdated`. Rejects like `keepAttachment` (`notFound`
    /// for an unknown conversation, `network` if the vault write failed).
    #[wasm_bindgen(js_name = setAutoKeep)]
    pub fn set_auto_keep(&self, conv_id: String, on: bool) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.set_auto_keep(&conv_id, on).await.map_err(keep_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// The UI opened group chat `convId`: refresh its group state from the
    /// storage service when missing or stale (one fetch in flight per
    /// group). Resolves `"fetched"` (also when it awaited a fetch already
    /// running) or `"fresh"`; a fetched state is reported as
    /// `conversationUpdated`. Rejects with a fixed string only
    /// (`client::REFRESH_ERRORS`), never ids, titles or keys.
    #[wasm_bindgen(js_name = refreshGroup)]
    pub fn refresh_group(&self, conv_id: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            match core.refresh_group(&conv_id).await {
                Ok(RefreshOutcome::Fresh) => Ok(JsValue::from_str("fresh")),
                Ok(RefreshOutcome::Fetched | RefreshOutcome::Joined) => {
                    Ok(JsValue::from_str("fetched"))
                }
                Err(e) => Err(js_sys::Error::new(refresh_error_text(&e)).into()),
            }
        })
    }

    /// The stored pictures of conversations `ids` (an array of at most 50
    /// strings; the first is the open chat, then the list rows in order)
    /// and `queue` (a boolean: `true` for the renderer's view, which
    /// becomes the remembered view set and replaces the fetch queue;
    /// `false` to only serve, as for `pictureUpdated`) and `open` (a
    /// boolean: `ids[0]` is the open chat; only then are an open group's
    /// senders queued): resolves with `[{ convId: string, bytes: Uint8Array | null }]`, each
    /// id once, `bytes` a fresh copy of a JPEG, PNG or WebP (`null`: show
    /// the initial). Missing and stale pictures are fetched in the
    /// background while connected (rate-limited); a changed one is
    /// reported as `{"type":"pictureUpdated","convId"}`. Rejects with a
    /// fixed message (not an array, a non-string id, a non-boolean flag, too many ids, locked,
    /// not linked, storage), never an id, path or key.
    #[wasm_bindgen(js_name = getPictures)]
    pub fn get_pictures(&self, ids: JsValue, queue: JsValue, open: JsValue) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let bad = || JsValue::from(js_sys::Error::new("pictures: bad ids"));
            if !js_sys::Array::is_array(&ids) {
                return Err(bad());
            }
            let Some(queue) = queue.as_bool() else {
                return Err(js_sys::Error::new("pictures: bad queue flag").into());
            };
            let Some(open) = open.as_bool() else {
                return Err(js_sys::Error::new("pictures: bad open flag").into());
            };
            let ids: js_sys::Array = ids.unchecked_into();
            let n = ids.length() as usize;
            if n > crate::pictures::MAX_IDS {
                return Err(js_err(CoreError::Protocol("pictures: too many ids".into())));
            }
            let mut list = Vec::with_capacity(n);
            for v in ids.iter() {
                list.push(v.as_string().ok_or_else(bad)?);
            }
            let served = core
                .get_pictures(&list, queue, open)
                .await
                .map_err(js_err)?;
            let out = js_sys::Array::new();
            for (id, bytes) in served {
                let o = Object::new();
                Reflect::set(&o, &JsValue::from_str("convId"), &JsValue::from_str(&id))?;
                let b = match &bytes {
                    // Must stay a copy (never `Uint8Array::view`): the worker zero-fills it.
                    Some(b) => Uint8Array::from(&b[..]).into(),
                    None => JsValue::NULL,
                };
                Reflect::set(&o, &JsValue::from_str("bytes"), &b)?;
                out.push(&o);
            }
            Ok(out.into())
        })
    }

    /// The media picker's table: resolves with JSON, either
    /// `{"status":"waitingForServerTime"}` (no fresh Signal server time yet;
    /// ask again once connected) or `{"status":"ready","days":[{"daysBack",
    /// "count","bytes"}, ...],"remainingCapBytes","maxDays","damaged"}`
    /// (`days`: one entry per day, `daysBack` 1..=`maxDays` in order, not
    /// cumulative). Runs the one-time media index backfill first, emitting
    /// `{"type":"mediaBackfillProgress","conversationsDone",
    /// "conversationsTotal","messagesDone"}` events. Rejects when locked or
    /// not linked.
    #[wasm_bindgen(js_name = mediaBacklog)]
    pub fn media_backlog(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let answer = core.media_backlog().await.map_err(js_err)?;
            json(&answer)
        })
    }

    /// Start loading the last `days` days (1..=45) of history media, newest
    /// first, at most `maxBytes` (and never past the kept media cap).
    /// Resolves with JSON `{"status": "waitingForServerTime" |
    /// "alreadyRunning" | "nothingToLoad"}` (nothing written) or
    /// `{"status":"started","total","bytesTotal"}`. The connection then
    /// emits `{"type":"mediaLoadProgress","done","total","bytesDone",
    /// "bytesTotal","failed"}` per attachment and finally
    /// `{"type":"mediaLoadDone","kept","failed"}`. Rejects unless `days` is
    /// an integer in 1..=45 and `maxBytes` a finite, non-negative integer;
    /// rejects when locked or not linked.
    #[wasm_bindgen(js_name = loadMedia)]
    pub fn load_media(&self, days: f64, max_bytes: f64) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let (days, max_bytes) = crate::media::load_args(days, max_bytes).map_err(js_err)?;
            let answer = core.load_media(days, max_bytes).await.map_err(js_err)?;
            json(&answer)
        })
    }

    /// Stop the media load: its job is deleted; kept media stay and the
    /// auto-keep queue is not touched. Resolves also when none runs.
    #[wasm_bindgen(js_name = stopMediaLoad)]
    pub fn stop_media_load(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.stop_media_load().await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// JSON `null` (no media load) or `{"done","total","bytesDone",
    /// "bytesTotal","failed"}` of the media load in progress (it resumes
    /// after a reload).
    #[wasm_bindgen(js_name = mediaLoadStatus)]
    pub fn media_load_status(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let status = core.media_load_status().await.map_err(js_err)?;
            json(&status)
        })
    }

    /// The theme in effect: resolves with `"light"` or `"dark"` (`"dark"` when
    /// none was set or an earlier build stored "system").
    #[wasm_bindgen(js_name = getTheme)]
    pub fn get_theme(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let mode = core.theme().await.map_err(js_err)?;
            Ok(JsValue::from_str(mode.as_str()))
        })
    }

    /// Store the theme setting `mode` (`"light"` or `"dark"`) in
    /// the vault. Rejects for any other string, when locked, or if the vault
    /// write failed.
    #[wasm_bindgen(js_name = setTheme)]
    pub fn set_theme(&self, mode: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let mode = ThemeMode::parse(&mode)
                .ok_or_else(|| JsValue::from(js_sys::Error::new("unknown theme")))?;
            core.set_theme(mode).await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Whether notifications are on (`false` when none was set). Rejects when
    /// locked or when the stored record is unreadable.
    #[wasm_bindgen(js_name = getNotify)]
    pub fn get_notify(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let on = core.get_notify().await.map_err(js_err)?;
            Ok(JsValue::from_bool(on))
        })
    }

    /// Store the notifications setting in the vault. Rejects when locked or
    /// if the vault write failed.
    #[wasm_bindgen(js_name = setNotify)]
    pub fn set_notify(&self, on: bool) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.set_notify(on).await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// What notifications show: `"count"` (no name or content, when none
    /// was set), `"name"` or `"message"` (Desktop's stored values). Rejects
    /// when locked or when the stored record is unreadable.
    #[wasm_bindgen(js_name = getNotifyContent)]
    pub fn get_notify_content(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let c = core.get_notify_content().await.map_err(js_err)?;
            Ok(JsValue::from_str(c.as_str()))
        })
    }

    /// Store what notifications show: exactly `"count"`, `"name"` or
    /// `"message"`. Rejects for any other string, when locked, or if the
    /// vault write failed.
    #[wasm_bindgen(js_name = setNotifyContent)]
    pub fn set_notify_content(&self, content: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let c = NotifyContent::parse(&content)
                .ok_or_else(|| JsValue::from(js_sys::Error::new("unknown notification content")))?;
            core.set_notify_content(c).await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// The emoji settings (facts 6.14) as JSON `{"skinTone": null | 0..5,
    /// "recents": [parent, ...]}` (no tone and no recents when none was
    /// set). Rejects when locked or when the stored record is unreadable.
    #[wasm_bindgen(js_name = getEmojiPrefs)]
    pub fn get_emoji_prefs(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let p = core.get_emoji_prefs().await.map_err(js_err)?;
            Ok(JsValue::from_str(&p.to_json()))
        })
    }

    /// An emoji was picked or completed: its parent goes first in the
    /// stored recents. Answers the new settings as `getEmojiPrefs` does.
    /// Rejects for a string that is not an emoji of the table, or when
    /// locked.
    #[wasm_bindgen(js_name = useEmoji)]
    pub fn use_emoji(&self, emoji: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let p = core.use_emoji(&emoji).await.map_err(js_err)?;
            Ok(JsValue::from_str(&p.to_json()))
        })
    }

    /// Several uses (a JSON array of emoji strings, applied in order as
    /// `useEmoji` would) and the newest skin tone (`tone`, as
    /// `setEmojiSkinTone`; absent for none) as one write
    /// ([`Client::update_emoji`]). Answers the new settings as
    /// `getEmojiPrefs` does. Rejects for anything else, or when locked.
    #[wasm_bindgen(js_name = updateEmoji)]
    pub fn update_emoji(&self, uses: String, tone: Option<f64>) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let uses: Vec<String> = serde_json::from_str(&uses)
                .map_err(|_| JsValue::from(js_sys::Error::new("bad emoji list")))?;
            let tone = match tone {
                None => None,
                Some(v) => Some(skin_tone_of(v)?),
            };
            let p = core.update_emoji(&uses, tone).await.map_err(js_err)?;
            Ok(JsValue::from_str(&p.to_json()))
        })
    }

    /// Store the default skin tone `tone` (0 None .. 5, Desktop's
    /// `SKIN_TONE_ORDER`). Answers the new settings as `getEmojiPrefs`
    /// does. Rejects for any other number (a JS number is taken as `f64`,
    /// so 261 or 5.5 is not wrapped to a tone), or when locked.
    #[wasm_bindgen(js_name = setEmojiSkinTone)]
    pub fn set_emoji_skin_tone(&self, tone: f64) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let t = skin_tone_of(tone)?;
            let p = core.set_emoji_skin_tone(t).await.map_err(js_err)?;
            Ok(JsValue::from_str(&p.to_json()))
        })
    }

    /// The notification for message `msgId` of `convId` (`reaction`: for
    /// the newest reaction from someone else to it), by the stored setting,
    /// from the vault ([`Client::notification_outcome`]): `{"title","body"}`
    /// as JSON, `null` for the fixed text, or `false` when there is nothing
    /// to notify for (gone, deleted, ours, or no reaction left). Rejects
    /// when locked.
    #[wasm_bindgen(js_name = notificationText)]
    pub fn notification_text(&self, conv_id: String, msg_id: String, reaction: bool) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            match core
                .notification_outcome(&conv_id, &msg_id, reaction)
                .await
                .map_err(js_err)?
            {
                crate::notify::NotifyOutcome::Text(t) => json(&t),
                crate::notify::NotifyOutcome::Fixed => Ok(JsValue::NULL),
                crate::notify::NotifyOutcome::Nothing => Ok(JsValue::from_bool(false)),
            }
        })
    }

    /// The user saw conversation `convId`: mark its unread incoming messages
    /// read (one vault commit, events to `connect`'s `onEvent`) and send a
    /// read sync to our own devices; with the read receipt setting on, the
    /// senders' read receipts are queued in the same commit (sent by the
    /// vault-backed retry queue).
    /// Resolves also when nothing was unread; rejects when locked or not
    /// linked.
    #[wasm_bindgen(js_name = markConversationRead)]
    pub fn mark_conversation_read(&self, conv_id: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.mark_conversation_read(&conv_id)
                .await
                .map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// The user is composing in chat `convId`; `hasText`: the draft is not
    /// empty ([`Client::composing`]). Resolves `undefined`, also when locked,
    /// not linked, with the typing setting off, for a chat the core does not
    /// have or a message request (nothing happens then); rejects on a
    /// storage error (reading the setting, the chat or its acceptance).
    pub fn composing(&self, conv_id: String, has_text: bool) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.composing(&conv_id, has_text).await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// The user declined the call ringing in chat `convId`
    /// ([`Client::decline_call`]: a hangup to the caller, or for a group
    /// ring a declined ring response to our own devices, as a linked
    /// Desktop). Resolves `null`; rejects with an `Error` whose message is
    /// exactly one of `client::DECLINE_ERRORS` (`"no call"`, `"locked"`,
    /// `"send failed"`), never an id or name.
    #[wasm_bindgen(js_name = declineCall)]
    pub fn decline_call(&self, conv_id: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.decline_call(&conv_id)
                .await
                .map_err(|e| JsValue::from(js_sys::Error::new(decline_error_text(&e))))?;
            Ok(JsValue::NULL)
        })
    }

    /// Pin (`pinned` true) or unpin chat `convId` ([`Client::set_pinned`]:
    /// the ACCOUNT record's pins written to the storage service, so the
    /// phone and every linked device follow). Resolves `null` once saved
    /// (a `conversationUpdated` event shows it); rejects with an `Error`
    /// whose message is exactly one of `client::PIN_ERRORS` (`"full"`,
    /// `"unavailable"`, `"locked"`, `"failed"`), never an id or name.
    #[wasm_bindgen(js_name = setPinned)]
    pub fn set_pinned(&self, conv_id: String, pinned: bool) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.set_pinned(&conv_id, pinned)
                .await
                .map_err(|e| JsValue::from(js_sys::Error::new(pin_error_text(&e))))?;
            Ok(JsValue::NULL)
        })
    }

    /// Delete all signal-web data from the vault, then lock (the session
    /// ends; pair again to link anew). Only proceeds when `confirm` is
    /// exactly `"RESET"`; rejects otherwise (nothing changes), or when the
    /// wipe failed (the session is locked anyway).
    #[wasm_bindgen(js_name = resetData)]
    pub fn reset_data(&self, confirm: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.reset_data(&confirm).await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// End the vault session, disconnect, and drop every key and the cache;
    /// pair again to continue.
    pub fn lock(&self) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            core.lock().await;
            Ok(JsValue::UNDEFINED)
        })
    }
}

/// QR code of `text`: `{ size, modules }`, `modules` a row-major
/// `Uint8Array` of `size * size` entries (1 = dark).
#[wasm_bindgen(js_name = qrMatrix)]
pub fn qr_matrix(text: String) -> Promise {
    future_to_promise(async move {
        let (size, modules) = crate::client::qr_matrix(&text).map_err(js_err)?;
        let o = Object::new();
        Reflect::set(&o, &JsValue::from_str("size"), &JsValue::from(size as u32))?;
        Reflect::set(
            &o,
            &JsValue::from_str("modules"),
            &Uint8Array::from(&modules[..]),
        )?;
        Ok(o.into())
    })
}

/// A JS number as a skin tone (0 None .. 5): taken as `f64`, so 261 or 5.5
/// is not wrapped to a tone.
fn skin_tone_of(tone: f64) -> Result<SkinTone, JsValue> {
    (0.0..=5.0)
        .contains(&tone)
        .then_some(tone)
        .filter(|v| v.fract() == 0.0)
        .and_then(|v| SkinTone::from_index(v as u8))
        .ok_or_else(|| JsValue::from(js_sys::Error::new("unknown skin tone")))
}

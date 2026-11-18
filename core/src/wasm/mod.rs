// SPDX-License-Identifier: AGPL-3.0-only

//! JS API of the core, loaded only inside the dedicated core Web Worker.
//!
//! Every export returns a `Promise`; failures reject with a JS `Error`
//! carrying the [`CoreError`] message (which never contains key material).
//! Data crosses as JSON strings (see [`crate::client::Client`]).

mod idb;
mod transport;

pub use idb::IdbBackend;
pub use transport::{WebClock, WsFactory, WsTransport};

use crate::CoreError;
use crate::client::{Client, EventSink};
use js_sys::{Function, Object, Promise, Reflect, Uint8Array};
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;
use zeroize::Zeroizing;

type Core = Client<IdbBackend, WsFactory, WebClock>;

fn js_err(e: CoreError) -> JsValue {
    js_sys::Error::new(&e.to_string()).into()
}

fn callback(f: Function) -> EventSink {
    Rc::new(move |s: String| {
        // A throwing UI callback must not break the core.
        let _ = f.call1(&JsValue::NULL, &JsValue::from_str(&s));
    })
}

/// The worker's handle to the account: `Client.create` / `Client.unlock`.
///
/// Call `lock()` before dropping (`free()`) the handle: dropping only signals
/// the connection loop to stop.
#[wasm_bindgen(js_name = Client)]
pub struct JsClient {
    core: Core,
}

#[wasm_bindgen(js_class = Client)]
impl JsClient {
    /// Create a new encrypted store (fails if one exists).
    pub fn create(relay_url: String, passphrase: String) -> Promise {
        let passphrase = Zeroizing::new(passphrase);
        future_to_promise(async move {
            let core = Core::create(
                IdbBackend,
                WsFactory::new(&relay_url),
                WebClock,
                &passphrase,
            )
            .await
            .map_err(js_err)?;
            Ok(JsClient { core }.into())
        })
    }

    /// Unlock the existing store; rejects with "bad passphrase" on a wrong one.
    pub fn unlock(relay_url: String, passphrase: String) -> Promise {
        let passphrase = Zeroizing::new(passphrase);
        future_to_promise(async move {
            let core = Core::unlock(
                IdbBackend,
                WsFactory::new(&relay_url),
                WebClock,
                &passphrase,
            )
            .await
            .map_err(js_err)?;
            Ok(JsClient { core }.into())
        })
    }

    /// Whether a store exists in IndexedDB.
    #[wasm_bindgen(js_name = isInitialized)]
    pub fn is_initialized() -> Promise {
        future_to_promise(async {
            Core::is_initialized(&IdbBackend)
                .await
                .map(JsValue::from_bool)
                .map_err(js_err)
        })
    }

    #[wasm_bindgen(js_name = isLinked)]
    pub fn is_linked(&self) -> Promise {
        let linked = self.core.is_linked();
        future_to_promise(async move { Ok(JsValue::from_bool(linked)) })
    }

    /// Link as a secondary device; `onUrl(url)` gets the QR URL. Resolves
    /// once linked.
    #[wasm_bindgen(js_name = startLinking)]
    pub fn start_linking(&self, device_name: String, on_url: Function) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let cb = |url: &str| {
                let _ = on_url.call1(&JsValue::NULL, &JsValue::from_str(url));
            };
            core.start_linking(&device_name, &cb)
                .await
                .map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Start the connection loop in the background; `onEvent(json)` gets
    /// every event. Resolves once started.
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

    /// Send a text; resolves with `{"message","syncOk","persistError"}` JSON.
    #[wasm_bindgen(js_name = sendText)]
    pub fn send_text(&self, conv_id: String, text: String) -> Promise {
        let core = self.core.clone();
        future_to_promise(async move {
            let json = core.send_text(&conv_id, &text).await.map_err(js_err)?;
            Ok(JsValue::from_str(&json))
        })
    }

    /// Disconnect and forget all keys; unlock again to continue.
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

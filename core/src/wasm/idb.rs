// SPDX-License-Identifier: AGPL-3.0-only

//! [`KvBackend`] over IndexedDB (`js/idb.js`: database `signal-web`, object
//! store `kv`). Keys and values cross into JS as copied `Uint8Array`s.

use crate::CoreError;
use crate::store::KvBackend;
use async_trait::async_trait;
use js_sys::{Array, Promise, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

#[wasm_bindgen(module = "/js/idb.js")]
extern "C" {
    #[wasm_bindgen(js_name = idbGet)]
    fn idb_get(key: &Uint8Array) -> Promise;
    #[wasm_bindgen(js_name = idbPut)]
    fn idb_put(key: &Uint8Array, value: &Uint8Array) -> Promise;
    #[wasm_bindgen(js_name = idbAdd)]
    fn idb_add(key: &Uint8Array, value: &Uint8Array) -> Promise;
    #[wasm_bindgen(js_name = idbDelete)]
    fn idb_delete(key: &Uint8Array) -> Promise;
    #[wasm_bindgen(js_name = idbScanPrefix)]
    fn idb_scan_prefix(prefix: &Uint8Array) -> Promise;
    #[wasm_bindgen(js_name = idbClear)]
    fn idb_clear() -> Promise;
}

/// Best-effort message of a JS exception (`Error`/`DOMException`).
pub(crate) fn js_message(e: &JsValue) -> String {
    js_sys::Reflect::get(e, &JsValue::from_str("message"))
        .ok()
        .and_then(|m| m.as_string())
        .or_else(|| e.as_string())
        .unwrap_or_else(|| "unknown error".into())
}

async fn call(p: Promise) -> Result<JsValue, CoreError> {
    JsFuture::from(p)
        .await
        .map_err(|e| CoreError::Storage(format!("indexeddb: {}", js_message(&e))))
}

fn bytes(v: &[u8]) -> Uint8Array {
    Uint8Array::from(v)
}

/// Handle to the shared IndexedDB database (the JS side keeps one connection).
#[derive(Clone, Copy, Debug, Default)]
pub struct IdbBackend;

#[async_trait(?Send)]
impl KvBackend for IdbBackend {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        let v = call(idb_get(&bytes(k))).await?;
        if v.is_undefined() || v.is_null() {
            return Ok(None);
        }
        Ok(Some(Uint8Array::new(&v).to_vec()))
    }

    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        call(idb_put(&bytes(k), &bytes(v))).await.map(|_| ())
    }

    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        call(idb_add(&bytes(k), &bytes(v)))
            .await?
            .as_bool()
            .ok_or_else(|| CoreError::Storage("indexeddb: add returned no flag".into()))
    }

    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        call(idb_delete(&bytes(k))).await.map(|_| ())
    }

    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        let v = call(idb_scan_prefix(&bytes(p))).await?;
        Array::from(&v)
            .iter()
            .map(|pair| {
                let pair = Array::from(&pair);
                if pair.length() != 2 {
                    return Err(CoreError::Storage("indexeddb: bad scan entry".into()));
                }
                Ok((
                    Uint8Array::new(&pair.get(0)).to_vec(),
                    Uint8Array::new(&pair.get(1)).to_vec(),
                ))
            })
            .collect()
    }

    async fn clear(&self) -> Result<(), CoreError> {
        call(idb_clear()).await.map(|_| ())
    }
}

// SPDX-License-Identifier: AGPL-3.0-only

//! The pinned zkgroup `ServerPublicParams` of Signal's production service
//! (fact sheet §2.6.1).
//!
//! Group auth credentials (`/v1/certificate/auth/group`) and group send
//! endorsements are verified against these parameters, so they are never
//! taken from the network: the constant is copied verbatim from Signal
//! Desktop `config/production.json` `serverPublicParams` (v8.42.0-alpha.1,
//! commit 2ad75a9d). The parameters are public; they hold no secret.

use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// Signal production `serverPublicParams` (base64, standard alphabet).
pub const SERVER_PUBLIC_PARAMS_B64: &str = "AMhf5ywVwITZMsff/eCyudZx9JDmkkkbV6PInzG4p8x3VqVJSFiMvnvlEKWuRob/1eaIetR31IYeAbm0NdOuHH8Qi+Rexi1wLlpzIo1gstHWBfZzy1+qHRV5A4TqPp15YzBPm0WSggW6PbSn+F4lf57VCnHF7p8SvzAA2ZZJPYJURt8X7bbg+H3i+PEjH9DXItNEqs2sNcug37xZQDLm7X36nOoGPs54XsEGzPdEV+itQNGUFEjY6X9Uv+Acuks7NpyGvCoKxGwgKgE5XyJ+nNKlyHHOLb6N1NuHyBrZrgtY/JYJHRooo5CEqYKBqdFnmbTVGEkCvJKxLnjwKWf+fEPoWeQFj5ObDjcKMZf2Jm2Ae69x+ikU5gBXsRmoF94GXTLfN0/vLt98KDPnxwAQL9j5V1jGOY8jQl6MLxEs56cwXN0dqCnImzVH3TZT1cJ8SW1BRX6qIVxEzjsSGx3yxF3suAilPMqGRp4ffyopjMD1JXiKR2RwLKzizUe5e8XyGOy9fplzhw3jVzTRyUZTRSZKkMLWcQ/gv0E4aONNqs4P+NameAZYOD12qRkxosQQP5uux6B2nRyZ7sAV54DgFyLiRcq1FvwKw2EPQdk4HDoePrO/RNUbyNddnM/mMgj4FW65xCoT1LmjrIjsv/Ggdlx46ueczhMgtBunx1/w8k8V+l8LVZ8gAT6wkU5J+DPQalQguMg12Jzug3q4TbdHiGCmD9EunCwOmsLuLJkz6EcSYXtrlDEnAM+hicw7iergYLLlMXpfTdGxJCWJmP4zqUFeTTmsmhsjGBt7NiEB/9pFFEB3pSbf4iiUukw63Eo8Aqnf4iwob6X1QviCWuc8t0LUlT9vALgh/f2DPVOOmR0RW6bgRvc7DSF20V/omg+YBw==";

/// The decoded [`SERVER_PUBLIC_PARAMS_B64`], decoded once per process.
///
/// Panics if the pinned constant does not decode: that is a build defect,
/// caught by `tests::pinned_params_decode`, never a runtime input.
pub fn server_public_params() -> &'static zkgroup::ServerPublicParams {
    static PARAMS: OnceLock<zkgroup::ServerPublicParams> = OnceLock::new();
    PARAMS.get_or_init(|| {
        let bytes = STANDARD
            .decode(SERVER_PUBLIC_PARAMS_B64)
            .expect("pinned serverPublicParams is base64");
        zkgroup::deserialize(&bytes).expect("pinned serverPublicParams decodes")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_params_decode() {
        let params = server_public_params();
        // The decoded value re-encodes to exactly the pinned bytes (no
        // trailing or ignored input).
        let pinned = STANDARD.decode(SERVER_PUBLIC_PARAMS_B64).expect("base64");
        assert_eq!(zkgroup::serialize(params), pinned);
        // A random signature over a message does not verify.
        let mut sig = [0u8; zkgroup::SIGNATURE_LEN];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut sig);
        assert!(params.verify_signature(b"signal-web", sig).is_err());
        // The same instance every time.
        assert!(std::ptr::eq(params, server_public_params()));
    }
}

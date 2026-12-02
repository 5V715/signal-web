// SPDX-License-Identifier: AGPL-3.0-only
//! Runtime configuration, read from environment variables.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

pub const DEFAULT_ALLOWED_HOSTS: [&str; 5] = [
    "chat.signal.org",
    "cdn.signal.org",
    "cdn2.signal.org",
    "cdn3.signal.org",
    "storage.signal.org",
];

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: IpAddr,
    pub port: u16,
    pub max_tunnels_per_ip: usize,
    pub max_tunnels_total: usize,
    pub idle_timeout: Duration,
    /// Page origins allowed to open `/tunnel` and `/mailbox/<id>`, in canonical
    /// form (`vault_proto::binding::normalize_origin`: lower case, no default
    /// port, no trailing `/`), compared byte for byte with the request's
    /// `Origin`. A tunnel needs a listed `Origin`; a mailbox request without one
    /// (the native vault) is always allowed. Empty (the default) admits no
    /// browser at all. [`Config::from_lookup`] requires at least one
    /// (`RELAY_ALLOWED_ORIGINS`); there is no allow-any mode.
    pub allowed_origins: Vec<String>,
    pub static_dir: PathBuf,
    /// Behind exactly one reverse proxy: count the per-IP limits on the
    /// rightmost `X-Forwarded-For` entry (the one that proxy appended), read
    /// only from loopback or private peers; entries to its left are the
    /// client's and never used. Publish the relay's port only to that proxy.
    pub trust_proxy: bool,
    /// Destination host allowlist (lowercase, exact match).
    pub allowed_hosts: Vec<String>,
    /// The single destination port permitted (443 in production; tests override).
    pub allowed_port: u16,
    /// Disable the SSRF guard (tests only).
    pub allow_private_ips: bool,
    pub max_frame_bytes: usize,
    /// Maximum concurrent HTTP connections (tunnels count separately).
    pub max_connections: usize,
    /// A plain HTTP connection is cut after this long without any read or
    /// write progress (bounds stalled static readers; slow ones that keep
    /// reading are not cut).
    pub static_timeout: Duration,
    /// An unpaired mailbox is closed (4408) after this long.
    pub mailbox_timeout: Duration,
    // Mailboxes also use `idle_timeout`, `allowed_origins`, `trust_proxy` and
    // the tunnel caps (as a separate pool), see [`Config::mailbox_config`].
    /// Maximum simultaneously waiting (unpaired) mailboxes.
    pub max_mailboxes_waiting: usize,
    /// Mailbox frame cap (Noise messages are at most 65535 bytes), bounding
    /// per-mailbox memory to roughly 16 frames per direction.
    pub mailbox_max_frame_bytes: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: IpAddr::from([0, 0, 0, 0]),
            port: 8080,
            max_tunnels_per_ip: 8,
            max_tunnels_total: 64,
            idle_timeout: Duration::from_secs(120),
            allowed_origins: Vec::new(),
            static_dir: PathBuf::from("/srv/signal-web"),
            trust_proxy: false,
            allowed_hosts: DEFAULT_ALLOWED_HOSTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            allowed_port: 443,
            allow_private_ips: false,
            max_frame_bytes: 1024 * 1024,
            max_connections: 256,
            static_timeout: Duration::from_secs(60),
            mailbox_timeout: Duration::from_secs(60),
            max_mailboxes_waiting: 32,
            mailbox_max_frame_bytes: 64 * 1024,
        }
    }
}

/// The required origin allowlist variable.
pub const ALLOWED_ORIGINS_ENV: &str = "RELAY_ALLOWED_ORIGINS";

/// Parses the comma-separated allowlist: every entry must follow the vault
/// app-binding origin rules (https, or http only for localhost, 127.0.0.1 and
/// [::1]; no path, query, fragment or userinfo) and is stored normalized and
/// deduplicated. At least one is required.
fn allowed_origins(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for v in raw.split(',').map(str::trim).filter(|v| !v.is_empty()) {
        let o = vault_proto::binding::normalize_origin(v)
            .map_err(|e| format!("invalid {ALLOWED_ORIGINS_ENV} entry {v:?}: {e}"))?;
        if !out.contains(&o) {
            out.push(o);
        }
    }
    if out.is_empty() {
        return Err(format!(
            "{ALLOWED_ORIGINS_ENV} is required: set it to the page origin(s) this relay \
             serves, comma-separated, e.g. {ALLOWED_ORIGINS_ENV}=https://signal.example.org \
             (https, or http only for localhost, 127.0.0.1 and [::1]); no origin is \
             allowed otherwise"
        ));
    }
    Ok(out)
}

impl Config {
    /// The mounted `vault-mailbox`'s settings, derived from this config (no
    /// extra environment variables). Its connection limits are a pool of their
    /// own with the tunnel caps: `max_tunnels_per_ip` mailboxes per client
    /// address and `max_tunnels_total` in total, on top of the tunnels.
    /// `allowed_origins` applies as for tunnels, except that a request
    /// without `Origin` (the native vault) is always allowed.
    pub fn mailbox_config(&self) -> vault_mailbox::MailboxConfig {
        vault_mailbox::MailboxConfig {
            // Same list; vault-mailbox also admits no browser when it is empty.
            allowed_origins: self.allowed_origins.clone(),
            max_mailboxes_waiting: self.max_mailboxes_waiting,
            mailbox_timeout: self.mailbox_timeout,
            idle_timeout: self.idle_timeout,
            mailbox_max_frame_bytes: self.mailbox_max_frame_bytes,
            max_per_ip: self.max_tunnels_per_ip,
            max_total: self.max_tunnels_total,
            trust_proxy: self.trust_proxy,
            // `serve`-only fields: this relay's accept loop applies its own
            // `max_connections` and `static_timeout`.
            max_connections: self.max_connections,
            static_timeout: self.static_timeout,
        }
    }

    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        fn num<T: std::str::FromStr>(
            get: &impl Fn(&str) -> Option<String>,
            key: &str,
            default: T,
        ) -> Result<T, String> {
            match get(key) {
                None => Ok(default),
                Some(v) => v
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid {key}: {v:?}")),
            }
        }
        let mut c = Self::default();
        c.port = num(&get, "RELAY_PORT", c.port)?;
        c.bind = num(&get, "RELAY_BIND", c.bind)?;
        c.max_tunnels_per_ip = num(&get, "RELAY_MAX_TUNNELS_PER_IP", c.max_tunnels_per_ip)?;
        c.max_tunnels_total = num(&get, "RELAY_MAX_TUNNELS_TOTAL", c.max_tunnels_total)?;
        c.max_connections = num(&get, "RELAY_MAX_CONNECTIONS", c.max_connections)?;
        c.static_timeout = Duration::from_secs(num(&get, "RELAY_STATIC_TIMEOUT_S", 60u64)?);
        c.idle_timeout = Duration::from_secs(num(&get, "RELAY_IDLE_TIMEOUT_S", 120u64)?);
        c.allowed_origins = allowed_origins(get(ALLOWED_ORIGINS_ENV).as_deref().unwrap_or(""))?;
        if let Some(v) = get("RELAY_STATIC_DIR") {
            c.static_dir = PathBuf::from(v);
        }
        if let Some(v) = get("RELAY_TRUST_PROXY") {
            c.trust_proxy = matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_overrides() {
        let only_origin = |k: &str| (k == ALLOWED_ORIGINS_ENV).then(|| "https://a.example".into());
        let c = Config::from_lookup(only_origin).unwrap();
        assert_eq!(c.port, 8080);
        assert_eq!(c.max_tunnels_per_ip, 8);
        assert_eq!(c.max_tunnels_total, 64);
        assert_eq!(c.mailbox_timeout, Duration::from_secs(60));
        assert_eq!(c.max_mailboxes_waiting, c.max_tunnels_total / 2);
        assert_eq!(c.idle_timeout, Duration::from_secs(120));
        assert_eq!(c.allowed_origins, ["https://a.example"]);
        assert!(!c.trust_proxy);
        let c = Config::from_lookup(|k| match k {
            "RELAY_PORT" => Some("9000".into()),
            "RELAY_ALLOWED_ORIGINS" => Some("https://a.example, HTTPS://B.example:443".into()),
            "RELAY_TRUST_PROXY" => Some("true".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(c.port, 9000);
        assert_eq!(
            c.allowed_origins,
            ["https://a.example", "https://b.example"]
        );
        assert!(c.trust_proxy);
        assert!(Config::from_lookup(|_| Some("x".into())).is_err());
    }

    #[test]
    fn allowed_origins_are_required_validated_and_normalized() {
        for v in [None, Some(""), Some(" , ")] {
            let lookup = |k: &str| {
                if k == ALLOWED_ORIGINS_ENV {
                    v.map(String::from)
                } else {
                    None
                }
            };
            let e = Config::from_lookup(lookup).unwrap_err();
            assert!(
                e.contains("RELAY_ALLOWED_ORIGINS is required"),
                "{v:?}: {e}"
            );
        }
        for bad in [
            "*",
            "app.example",
            "http://app.example",
            "https://app.example/x",
        ] {
            let e = allowed_origins(&format!("https://ok.example,{bad}")).unwrap_err();
            assert!(e.contains(&format!("{bad:?}")), "{bad}: {e}");
        }
        assert_eq!(
            allowed_origins("HTTPS://App.Example:443,http://127.0.0.1:5173, https://app.example")
                .unwrap(),
            ["https://app.example", "http://127.0.0.1:5173"]
        );
    }

    #[test]
    fn mailbox_config_follows_relay_config() {
        let c = Config::from_lookup(|k| match k {
            "RELAY_ALLOWED_ORIGINS" => Some("https://a.example".into()),
            "RELAY_TRUST_PROXY" => Some("1".into()),
            "RELAY_MAX_TUNNELS_PER_IP" => Some("3".into()),
            "RELAY_MAX_TUNNELS_TOTAL" => Some("9".into()),
            "RELAY_IDLE_TIMEOUT_S" => Some("7".into()),
            _ => None,
        })
        .unwrap();
        let m = c.mailbox_config();
        assert_eq!(m.allowed_origins, ["https://a.example"]);
        assert!(m.trust_proxy);
        assert_eq!((m.max_per_ip, m.max_total), (3, 9));
        assert_eq!(m.idle_timeout, Duration::from_secs(7));
        assert_eq!(m.mailbox_timeout, Duration::from_secs(60));
        assert_eq!(m.max_mailboxes_waiting, 32);
        assert_eq!(m.mailbox_max_frame_bytes, 64 * 1024);
        // Same defaults as before the split; an empty list admits no browser on
        // either route.
        let d = Config::default().mailbox_config();
        let v = vault_mailbox::MailboxConfig::default();
        assert!(d.allowed_origins.is_empty() && !d.trust_proxy);
        assert_eq!(
            (d.max_per_ip, d.max_total, d.idle_timeout, d.mailbox_timeout),
            (v.max_per_ip, v.max_total, v.idle_timeout, v.mailbox_timeout)
        );
        assert_eq!(
            (d.max_mailboxes_waiting, d.mailbox_max_frame_bytes),
            (v.max_mailboxes_waiting, v.mailbox_max_frame_bytes)
        );
    }
}

# Vault

The vault (encrypted, replicated container, `vaultctl`, and the dev vault
`vault-dev` you pair the browser with) moved to its own repository,
`5V715/vault` (MIT). Its `docs/vault/README.md` covers building, `vaultctl`,
replicas, recovery keys and the laptop test vault, and `docs/integration.md`
the contract an app (here: signal-web) follows. Read both at the commit
signal-web pins (`rev` in `Cargo.toml`).

## A test vault for signal-web

A vault serves one app at one web origin, fixed when it is created.
signal-web pairs as app `signal-web` and declares the page's own origin
(`location.origin` of the page you opened, for example `https://chat.example`
behind your reverse proxy, or `http://localhost:8080` for a local relay):

```sh
# in a checkout of 5V715/vault
cargo build --release -p vault-container --bin vaultctl
cargo build --release -p vault-server --bin vault-dev
target/release/vaultctl --dir ~/vault init --app signal-web --origin https://chat.example
                                  # once; remember the passphrase and the recovery key
target/release/vault-dev serve --dir ~/vault --pair "vault-pair:v1:..."
```

`--origin` is `https://host[:port]` (`http://` only for `localhost`,
`127.0.0.1`, `[::1]`), with no path, and must be exactly the origin in the
browser's address bar (a different port is a different origin). The relay's
`RELAY_ALLOWED_ORIGINS` must list the same origin, or it refuses the page's
tunnels and its vault mailbox (403). Open the app,
read the pairing text from its QR code, run `vault-dev serve` within 60 s,
compare the code in the terminal with the one in the browser, approve with
`y <n>` there and press **Codes match** in the browser. `vaultctl --dir ~/vault
info` prints the app and origin a vault is bound to.

If the app or origin does not match, the vault refuses the session before
asking you anything and the browser shows "This vault belongs to a different
app or address." Create a new vault for the right origin.

**Existing vaults must be recreated.** Containers created before vault v1
(every vault made with signal-web's own `vaultctl` or with vault revisions
before the app binding) have no binding and an older format: they are refused
with `unsupported container format (created before vault v1)`, and their
recovery keys no longer parse. There was no release with real data; create a
new vault with `vaultctl init --app signal-web --origin ...` and link the
browser again.

signal-web depends on the vault as pinned git dependencies on the public
repository; see `docs/RELEASE.md`, "Vault dependency", for how to bump the
pinned commit. To use a deployed signal-web with the vault phone app instead of
this laptop stand-in, see `docs/DEPLOY.md`.

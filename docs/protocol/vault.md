# Vault protocol

The vault protocol (pairing offer, Noise channel, request/response messages,
chunking, relay mailbox) is specified and implemented in the vault repository,
`5V715/vault` (MIT): `docs/protocol/vault.md` there, crates `vault-proto`,
`vault-client` (the browser side signal-web uses), `vault-mailbox` (mounted by
this relay at `/mailbox/<id>`) and `vault-server`.

signal-web pins one commit of it (`rev` in `Cargo.toml`); read the protocol
document at that commit. What signal-web adds on top is described in
`core/src/client.rs` ("Pairing with a vault") and `core/src/store/vault.rs`:
the Signal loop starts only after `Active` and stops before `Closed`, every
state change is committed to the vault before anything derived from it is sent
or acknowledged, and incoming envelopes are acknowledged only after their
commit.

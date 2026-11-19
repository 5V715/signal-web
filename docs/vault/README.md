# Vault

The vault (encrypted, replicated container, `vaultctl`, and the dev vault
`vault-dev` you pair the browser with) moved to its own repository,
`5V715/vault` (MIT). Its `docs/vault/README.md` covers building, `vaultctl`,
replicas, recovery keys and the laptop test vault (`vault-dev serve --dir D
--pair "<qr text>"`).

signal-web depends on it as pinned git dependencies; see `docs/RELEASE.md`,
"Vault dependency", for access (deploy key) and how to bump the pinned commit.

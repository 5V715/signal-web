# Release keys

`release.pub` (32 raw bytes, Ed25519) is the pinned release key. Commit it once:

```
cargo run -p signer -- keygen keys/release   # writes keys/release.key (0600) and keys/release.pub
git add keys/release.pub
```

`scripts/bundle.sh` embeds `release.pub` into `sw.js`. Every browser that installs
the app then accepts only bundles signed with the matching private key.

**Never commit `release.key`** (`.gitignore` and `.dockerignore` exclude `*.key`).
Move it offline (for example to an encrypted USB stick) and keep a backup. If you
lose it, you cannot ship updates to installed clients. If it leaks, anyone who can
serve your origin can push code to your users. Rotating the key needs a new pinned
`sw.js`. Existing installs refuse a build from another signer, whatever its
version (the install is bound to the signer's fingerprint), so every user has to
clear the site's data and pair the vault again (see docs/RELEASE.md). The page
warns about the new signer and tells users not to clear data unless they trust
it, so announce a key change outside the site before you ship it.

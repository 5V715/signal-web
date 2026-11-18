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
`sw.js`, which existing installs treat as an unverified update (see docs/RELEASE.md).

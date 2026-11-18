# signal-web

A browser-based Signal client in the spirit of web.whatsapp.com: it links to an
existing Signal account as a *linked device* (like Signal Desktop), and
everything secret — identity keys, sessions, messages, media — is decrypted and
stored only on the client, encrypted at rest. The code that runs in the browser
is signed by the owner, and the browser refuses builds that are not signed by
the pinned key.

Rust/libsignal core compiled to WASM, TypeScript UI, and a Rust relay shipped as
a multi-arch OCI image (Raspberry Pi).

**Status: under construction.**

License: AGPL-3.0-only.

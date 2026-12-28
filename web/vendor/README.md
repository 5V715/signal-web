# Vendored code

- `noble-ed25519.js`: @noble/ed25519 **2.3.0** (MIT, Paul Miller), unmodified `index.js` from the
  npm tarball `@noble/ed25519@2.3.0`. Used by `verify.mjs` only when WebCrypto lacks Ed25519.
  sha256: `70cebecaaa6a126ced702198706c49d03f2d6f70317342b75e50e8d2d4951fe5`
- `LICENSE-noble-ed25519`: its license text.
- `lame/`: Signal Desktop's `@signalapp/lame` **1.0.0** (`packages/lame` of
  `signalapp/Signal-Desktop` `main` @ `2ad75a9d`, 8.42.0-alpha.1), unmodified: Desktop's own
  emscripten build of the LAME 3.100 MP3 encoder (`-sWASM=0 -sDYNAMIC_EXECUTION=0
  -sENVIRONMENT=worklet`: plain JS, no WebAssembly, no `eval`), around Desktop's `wrapper.c`
  (VBR `vbr_mtrh`, mono). Imported only by the shell's `voice-worklet.js` (voice notes).
  - `lame/index.mjs` (`packages/lame/index.mjs`, AGPL-3.0-only, Signal Messenger, LLC):
    sha256 `95f893d25765e68dc88fe4209efe4796b7373d5b3f6ed178f5df9362b247dad8`
  - `lame/wrapper.mjs` (`packages/lame/wrapper.mjs`; LAME is LGPL-2.0, the wrapper
    AGPL-3.0-only): sha256 `90a0aad263fecc5ff3a53177bfe8c036696dbafdcf00d80288d04e4c6e03768d`
  - `lame/LICENSE` (`packages/lame/LICENSE`, the AGPL-3.0 text) and `lame/acknowledgments.md`
    (`packages/lame/dist/acknowledgments.md`, LAME's LGPL-2.0 text).
  - Sources to rebuild it: `packages/lame/wrapper.c` and `README.md` at that commit (the build
    commands), and LAME 3.100 (`lame-3.100.tar.gz`, lame.sourceforge.io).
  - Checked by `scripts/test/pins.test.mjs` `vendored_lame_matches_its_pinned_hashes`.

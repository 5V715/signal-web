# Releasing and running signal-web

This guide is for the owner. A release has three parts: a **bundle** (`dist/`,
the code browsers run), a **signature** over its manifest (made offline, by you),
and an **OCI image** (relay + signed bundle) for a Raspberry Pi or any Linux host.
CI never holds the signing key. Running the image, its reverse proxy and pairing
it with the vault phone app: [DEPLOY.md](DEPLOY.md).

## 1. One-time setup

```sh
cargo run -p signer -- keygen keys/release   # prints the public key (base64)
git add keys/release.pub && git commit -m "keys: release public key"
```

Move `keys/release.key` offline and keep a backup (see `keys/README.md`). The
public key is compiled into every `sw.js`. Clients installed from it accept only
bundles signed by this key.

Allow GitHub Actions to publish packages: in the repository settings, set
*Actions → General → Workflow permissions* to allow `packages: write`. The
workflow requests it explicitly. The package `ghcr.io/5v715/signal-web` does not
exist yet: the first image push creates it, **private**. Make the package public if the Pi pulls it without logging in
([DEPLOY.md, "Package visibility"](DEPLOY.md#package-visibility)).

The image CI publishes for every push to `main` needs no setup beyond that, but
a branch named `main` must exist: its `publish-image` job runs only for pushes
to `refs/heads/main` of `5V715/signal-web`.

### Protect release tags and `main` (once, in the repository settings)

The release key signs whatever commit a `v*` tag names, so the tag is the trust
anchor. These are repository settings (nothing in the repository changes them).
**Status for `5V715/signal-web`:** `main` is the default branch and is protected,
and the `v*` tag ruleset is in place. The list is kept as the recommendation for
any other fork or deployment of this repository.

- **Ruleset for `refs/tags/v*`** (in place for 5V715/signal-web; *Settings → Rules → Rulesets → New tag
  ruleset*, enforcement *Active*): restrict creations, restrict updates and
  restrict deletions. Bypass: only you. Without it, a collaborator or a stolen
  token can move `v3` to their own commit and CI will build, attest and offer
  that for signing.
- **Signed tags.** Create release tags with `git tag -s v1` (an SSH signing key
  works too; set `gpg.ssh.allowedSignersFile` to your own key so `git tag -v`
  can verify it). `scripts/sign-release.sh` runs `git tag -v` on a signed tag
  and says so when the tag is not signed.
- **Ruleset or branch protection for `main`** (set up for 5V715/signal-web): pull request required, status
  checks required (`rust`, `web`, `ui`, `wasm`, `image-smoke`), no force pushes,
  no deletion. Every push to `main` publishes an image once this is live.
- **Default branch**: `main`, so the README and DEPLOY.md links and the
  `--source-ref refs/heads/main` recipe match what visitors see.
- The **first push to `main`** exercises the image retag and the attestation
  for the first time. Watch that run.

### Vault dependency

signal-web uses the vault crates (`vault-proto`, `vault-client`,
`vault-mailbox`, and in tests `vault-server`, `vault-container`) from the
public repository `5V715/vault` as git dependencies pinned to one exact
commit: `[workspace.dependencies]` in `Cargo.toml` (`rev = "<full hash>"`,
never a branch or tag) and `Cargo.lock`. Cargo fetches them over plain https:
no credential is involved in CI, in the image build or on your machine. Job
`rust` fails unless all five crates name the same 40-character commit in
`Cargo.toml` and `Cargo.lock`.

- **Bump the rev:** push the new commit to `5V715/vault` and wait for its CI.
  Then, in signal-web, replace the `rev` of all five vault crates in
  `Cargo.toml` (one value, the full 40-character hash), run
  `cargo update -p vault-client -p vault-proto -p vault-mailbox -p vault-server -p vault-container`,
  and check that `Cargo.lock` now names the new hash and nothing else changed
  unexpectedly (`git diff Cargo.lock`). Run the gates (`cargo fmt --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, the UI build and tests) and push; CI must be green
  including `wasm` and `image-smoke`.
- **The old deploy key.** While `5V715/vault` was private, CI fetched it with a
  read-only deploy key held in the secret `VAULT_DEPLOY_KEY`. Nothing uses it
  any more: delete the secret (*Settings → Secrets and variables → Actions* in
  `5V715/signal-web`) and the deploy key (*Settings → Deploy keys* in
  `5V715/vault`).

### Pinned build tools

What the owner signs depends on the tools that built it, so they are pinned and
installed by one script, `scripts/install-build-tools.sh`, for both `ci` (job
`wasm`) and `release` (job `dist`): rustc (`RUST_VERSION`), wasm-pack
(`WASM_PACK_VERSION`) and wasm-bindgen-cli (the `wasm-bindgen` version in
`Cargo.lock`), each with `cargo install --locked --version`; protoc is the exact
release in the `setup-protoc` steps; the jobs run on `ubuntu-24.04`, not
`ubuntu-latest`. `scripts/test/pins.test.mjs` fails on an unpinned
`cargo install`, a protoc range or `ubuntu-latest` in `release.yml`. To change a
pin, edit it in a commit; CI must be green first. Ruling: `clang` comes from the
`ubuntu-24.04` apt archive, not pinned to a package version (old package versions
leave the archive, which would break releases); within one Ubuntu release it only
changes by security updates, and the build still has the attested-provenance and
owner-review checks. Docker image builds use the digest-pinned bases and hashed
Python requirements (`tools/release-requirements.txt`).

### Images from main

`ci` builds the image on every push and smoke-tests it (`image-smoke`: amd64,
started read-only as non-root with `--cap-drop ALL`, then
`scripts/image-smoke.mjs`: the page and its signed headers, every manifest file
byte for byte with the manifest signature verified by the service worker's own
code against the key pinned in `sw.js`, the origin check on `/tunnel` and
`/mailbox`, and a real two-party mailbox exchange; arm64 and arm/v7 are
cross-built). Its limits: the mailbox exchange is a byte-level relay test, not
a Noise pairing with app and origin binding (that is covered by the in-process
Rust tests, `core/src/client/tests/vaultkit.rs`); `RELAY_TRUST_PROXY` is
not exercised in the container; the arm images are never started; and no
successful `/tunnel` upgrade is tested (it would need the network). A push to `main` whose run passed in every job then publishes
`ghcr.io/5v715/signal-web:sha-<commit>` and moves `:main` to it if that commit
is still the tip (`publish-image`), and attests it (`attest-image`).

The bundle in those images is signed with a **throwaway key**: the `wasm` job
generates a key pair, builds the bundle with the public half pinned in `sw.js`,
signs it, and uploads only `dist/` and the public key as the artifact `bundle`
(two days); the private key stays in that job's temp directory and is never
uploaded. The key file is deleted (`shred -u`) as soon as the bundle is
verified, and the job asserts it is gone before anything is uploaded; the
`stage` step asserts it again. The owner's release key never enters CI, so these
images are **not** owner-signed releases, and the signed manifest says so
itself: `"channel": "ci-ephemeral"`, `"version": 0` (owner releases are
`"channel": "release"`, version >= 1, so the two can never collide) and
`"signer"`, the SHA-256 fingerprint of the key that signed it. `bundle.sh`
refuses a release bundle of version 0 and a CI bundle of any other version, and
`signer sign` refuses a key that is not the one the manifest names, so the
owner key cannot produce a CI-channel bundle either. The service worker binds an
install to its (channel, signer) and installs nothing from another signer or
channel, whatever the version: a `main` build never replaces another `main`
build or an owner release, and an owner release never replaces a `main` build.
The page shows "UNRELEASED CI BUILD v0 · throwaway key, not an owner release"
in a banner, never "Signed release ... verified"; a refused offer shows "Another
build of this site was offered and not installed" (only for a recorded
signer/channel mismatch on a CI install; on an **owner-release install** the same
situation is a WARNING that tells users not to clear site data unless they trust
the other signer, and ordinary install failures such as network or storage
errors get a separate message). The footer always shows the installed channel
and the first 12 hex digits of the signer fingerprint. Switching a CI-build
install needs "Clear site data" (see [DEPLOY.md](DEPLOY.md#get-the-image)). The label
`dev.silas.signal-web.bundle-signer` (`ci-ephemeral`; releases `owner`) is
informational only. Releases are built by `release.yml` from the owner-signed
`dist/`, not retagged from the `main` image.

## 2. Cut a release

1. Tag (signed, see above) and push. The tag sets the manifest version, which must be higher than
   every earlier release. Clients refuse lower or equal versions.
   - `vN` gives version `N`, for example `v3` → `3`.
   - `vX.Y.Z` gives `X*1000000 + Y*1000 + Z` (Y and Z < 1000), for example
     `v1.2.3` → `1002003`.
   Do not mix the two schemes: `v4` after `v1.0.0` (= 1000000) would be refused.
   ```sh
   git tag -s v1 -m v1 && git push origin v1
   ```
2. Wait for workflow **release / dist**. It runs `scripts/bundle.sh dist <version>`
   with the committed `keys/release.pub`. It uploads `dist/` as an artifact and
   pushes the tagged sources plus `dist/` to branch `release-dist/v1`. The job
   summary shows the sha256 of `dist/manifest.json`. Job **attest-dist** attests
   that `manifest.json` (build provenance, bound to the tag and its commit).
3. Sign offline, on the machine that holds the key, from **your own clone**
   that has **your** tag (the commit you reviewed). Install and log in the
   GitHub CLI (`gh`) first:
   ```sh
   scripts/sign-release.sh v1 /path/to/release.key           # checks, signs, commits locally
   git push origin <signed commit>:refs/heads/release-dist/v1   # the command it prints (or use --push)
   ```
   Before it signs anything the script:
   - takes the commit from your **local** tag (`git tag -v` must pass for a
     signed tag; for an unsigned tag it says that only your clone vouches);
   - requires the **remote** tag to name the same commit (a moved tag is
     refused);
   - requires `release-dist/v1` to equal that commit outside `dist/`, and not to
     be signed yet;
   - verifies the **attestation** of `dist/manifest.json` with
     `gh attestation verify --cert-identity https://github.com/5V715/signal-web/.github/workflows/release.yml@refs/tags/v1 --source-ref refs/tags/v1 --source-digest <your tag's commit> --deny-self-hosted-runners`.
     That binds the manifest to the commit you reviewed and to the exact
     workflow; `--signer-workflow` is a prefix match that would also accept a
     look-alike such as `release.yml.yml`, so it is not used;
   - requires `"channel": "release"` and the version the tag stands for, and
     prints the version, signer fingerprint, file count and sha256, so you can
     read them against the job summary.
   Attestations exist only while the repository is public; for a private
   repository `attest-dist` is skipped and the script refuses to sign (make it
   public first, or do not release).
   It then signs, verifies against `keys/release.pub` of the tagged commit, and
   commits `dist/manifest.sig` on the branch in a temporary worktree. It pushes
   only with `--push`, never with force.
   **What you are signing:** the bundle CI built from the tag you reviewed. Read
   `dist/manifest.json` too: the file list, the headers and the version. Builds
   are not guaranteed to be bit-for-bit reproducible (wasm-pack/rustc output),
   so to compare, rebuild locally with `scripts/bundle.sh /tmp/dist <version>`
   and diff the two manifests; a difference is worth understanding before you
   sign. The attestation, not the diff, is what proves where the file came from.
4. Your push runs workflow **release / image**. It checks:
   - the branch equals the tag plus `dist/` only;
   - `signer verify dist keys/release.pub` passes;
   - the manifest version matches the tag.
   It builds amd64 locally and runs the same smoke test as `ci` against it
   (with your key), then builds every supported platform (table below) with
   buildx and pushes `ghcr.io/5v715/signal-web:v1` with BuildKit provenance and
   a GitHub attestation (identity `release.yml@refs/heads/release-dist/v1`,
   recipe in [DEPLOY.md](DEPLOY.md#pin-the-digest)). It refuses to push when
   `:v1` already exists (the image is a rebuild and not reproducible; to rebuild
   on purpose, delete that tag in the package settings first). It also pushes `:latest`, but only if `v1` is
   the highest release tag, so rebuilding an old release does not move
   `:latest` back. The Dockerfile repeats `signer verify` in its own build
   stage, so an image never contains an unverified bundle. If the image build
   fails, rerun it with *Run workflow*, **choosing branch `release-dist/v1`**
   and tag `v1` (manual dispatch); any other branch is refused, so every release
   image has the attestation identity `release.yml@refs/heads/release-dist/v1`.
   A manual dispatch for a branch without `dist/manifest.sig` fails.
   The first release works before the package exists (the check asks the GitHub
   packages API, and "no such package" means the tag is free); an existing
   `:v1`, or an answer the check cannot interpret, stops the job.

To rebuild a tag's dist, delete the `release-dist/<tag>` branch and re-run the
`dist` job.

### Build locally

```sh
scripts/bundle.sh dist 1                                  # needs wasm-pack, node 22, cargo
cargo run -p signer -- sign dist keys/release.key
docker buildx build --platform linux/arm64 -t signal-web:local --load .
```

`keys/release.pub` must be the public key that signed `dist/` (the key pinned in
`dist/sw.js`). The Dockerfile fetches the relay's crates itself, over plain
https, and checks that trimming the workspace changed nothing in `Cargo.lock`
but the removal of unused entries. Pass `--build-arg BUNDLE_SIGNER=owner` for the
image label.

The Dockerfile builds only the relay. It cross-compiles a static musl binary with
**cargo-zigbuild** (zig as the linker; both pinned by version and sha256 in
`tools/release-requirements.txt`). All `RUN` steps execute on the build host, so
no QEMU is needed. The base image (`rust:1-bookworm`) and the Dockerfile
frontend are pinned by digest; CI posts a notice when upstream moved
(`image-smoke`), and the pins are updated on purpose, in a commit. The Dockerfile
copies the already-signed `dist/` and fails unless
`signer verify dist keys/release.pub` passes. The final image is `FROM scratch`:
`/relay`, `/srv/signal-web`, user `65532:65532`, port 8080.

| Docker platform | Rust target | Typical hosts |
|---|---|---|
| `linux/amd64` | `x86_64-unknown-linux-musl` | PCs, servers, most VPS |
| `linux/arm64` | `aarch64-unknown-linux-musl` | Raspberry Pi 3/4/5 and Zero 2 W (64-bit OS), ARM servers |
| `linux/arm/v7` | `armv7-unknown-linux-musleabihf` | Raspberry Pi 2/3/4/5 and Zero 2 W (32-bit OS) |

Not built: `linux/arm/v6` (Pi 1, Zero), `linux/386`, `linux/ppc64le`,
`linux/riscv64` and `linux/s390x`. A smaller matrix is what CI can build, test
and publish on every push (`arm/v6` and `riscv64` did cross-build cleanly in CI
before they were dropped; `386` and `ppc64le` were only ever built by a release).
One `case` line per platform in the Dockerfile and the platform lists in
`ci.yml` and `release.yml` bring one back. CI (`image-smoke`, on every
push) starts the `linux/amd64` image and cross-compiles `linux/arm64` and
`linux/arm/v7`; there is no QEMU, so the arm images are never run in CI.

## 3. Run the image

Moved to [DEPLOY.md](DEPLOY.md): getting and pinning the image, the reverse
proxy (Caddy, Traefik), the public origin and `RELAY_ALLOWED_ORIGINS`, every
relay environment variable, Raspberry Pi platforms, and using the deployment
with the vault phone app.

## 4. Release-blocking browser checks

The node tests run in node/linkedom and cannot show browser behaviour. Before a
release is announced, test it in current **Firefox, Chrome and Safari** against
the deployed HTTPS origin, starting from a fresh profile. Every item must pass.
If one fails, do not ship: fix it, or document the gap here and in the README.

**A. Install and integrity (service worker)**
1. Open the origin. "Verifying and installing…" appears, then the app loads.
   In DevTools → Application → Service Workers, `sw.js` is *activated*.
2. In DevTools → Network, reload. Every app request shows "from ServiceWorker"
   and nothing else goes to the network, except `/tunnel` and the background
   fetches `manifest.json` / `manifest.sig` / `sw.js`.
3. Response headers of `/` (served by the SW) equal `.headers.json` in the
   bundle: CSP, COOP, COEP, CORP, Referrer-Policy, Permissions-Policy and
   nosniff. In the console, `crossOriginIsolated === true`.
4. Tamper check: on a test deployment, change one byte of `shell.js` in
   `/srv/signal-web` (e.g. `docker cp`) without re-signing, and open a fresh
   profile. Installation must fail with the "could not be verified" message.
5. Tampered `sw.js` update: on a test deployment, replace `sw.js` with a
   modified copy and wait for the update check (or click *Update* in DevTools).
   The open app shows the integrity alert and refuses to unlock.
6. Downgrade: serve an older correctly signed release. The installed client keeps
   the newer one.
7. The worker's own requests are served by the service worker too: in the
   Network panel (or the worker's DevTools), `worker.js`, `protocol.js`,
   `worker-logic.js`, `core/signal_web_core.js`
   and `core/signal_web_core_bg.wasm` all show "from ServiceWorker".
8. Legitimate update N → N+1 with the app open: publish a correctly signed
   N+1. No integrity alert appears; the open tabs keep running N and switch
   to N+1 only after all signal-web tabs were closed and the app reopened
   (the footer shows the new version).
9. Open `/index.html` directly while installed, and Shift+Reload `/`, then
   reload normally. Each time the app appears; no reload loop, no stall on
   "Verifying and installing…".
10. Fresh install over DevTools "Slow 3G" through the Caddy reverse proxy
    completes (the large `signal_web_core_bg.wasm` is not cut off), and the
    app loads.

10a. **Release or CI build.** The release you ship shows "Signed release vN ·
    verified" and **no** red banner. An image from `main` shows the red banner
    "UNRELEASED CI BUILD v0 · throwaway key, not an owner release" and never
    "Signed release ... verified". The footer shows the channel and the signer
    fingerprint (first 12 hex digits): for the release, they equal
    `sha256sum keys/release.pub` of the release tag. Test with a throwaway main
    image: after it is installed, serve a second main image (another throwaway
    key) or the release: the page keeps the first build and shows "Another build
    of this site was offered and not installed"; clearing the site's data lets
    the other build install. The reverse (installed **release**, then a `main`
    image or any build from another key) must show the red WARNING ("signed by a
    different key ... Do not clear this site's data unless you trust that
    signer") and **no** clear-site-data invitation. Make the server fail an update
    (offline or block `/manifest.json`): any install error then shows only
    "An update could not be installed ...", never the signer warning.

**B. CSP, Trusted Types, isolation**
11. The console shows no CSP violations during install, vault pairing, linking,
    receiving and sending. Warnings about unknown Permissions-Policy features or
    the `webrtc` directive are expected.
12. Trusted Types (Chrome): the renderer iframe mounts (policy
    `signal-web-srcdoc`), the core worker starts and `register('/sw.js')` works
    (policy `signal-web-script-url`). Then run
    `document.body.innerHTML = '<b>x</b>'` in the shell console. It must throw.
13. Worker + wasm under COOP/COEP: the core loads (no "could not load the core"
    error). `'wasm-unsafe-eval'` covers WebAssembly compilation.
    `connect-src 'self'` must allow the same-origin `wss://…/tunnel`
    (status pill connects).
14. The renderer CSP is enforced. In the renderer frame's console (pick the
    `about:srcdoc` context): `fetch('https://example.org')` and
    `new WebSocket('wss://example.org')` are blocked, and so is
    `new RTCPeerConnection()` where `webrtc 'block'` is supported.
    `document.createElement('script')` with inline text does not run.
15. **Renderer self-navigation (exfiltration).** Run
    `location.href = "https://example.org/?leak=1"` in the renderer frame's
    console. Pass: the navigation is blocked (CSP violation in the console) and
    the Network panel shows **no** request to example.org. Also try
    `location.href = "data:text/html,x"` and
    `window.open("https://example.org")`. The sandbox has no `allow-popups`, so
    the latter must fail.
    Record the result for each browser here. See "What `frame-src 'none'` does
    and does not cover" below.
16. The shell cannot be framed: an `<iframe src="https://your-origin/">` on
    another site stays empty (`frame-ancestors 'none'`).
17. `/tunnel` carries binary WebSocket frames only (DevTools → Network → the
    `/tunnel` request → Messages: no text frames), and the relay logs
    (`docker logs`) show hosts, ports and open/close events, never payload
    bytes or message content.

**C. Vault pairing and functional**
Use a real phone with the vault app, [DEPLOY.md, "Use it with the vault phone
app"](DEPLOY.md#use-it-with-the-vault-phone-app) is the step-by-step. Use a
vault created in the app for app id `signal-web` and **exactly this origin**
(create it from "No vault for this app" after scanning, or in advance).
18. Happy path: open the page ("Connect to your vault" with a QR code), scan it
    in the app. The phone shows app id `signal-web`, this origin, your relay
    host, the browser's device name and a 6-digit code; the page shows the same
    code. Press *Codes match - approve* and confirm with fingerprint/screen
    lock, then **Codes match** in the browser. The page continues with "Link this
    browser to your phone"; link from Signal's *Settings → Linked devices* and
    receive a message. Send a message by button and by Enter. Open a link: the
    confirm dialog shows the full URL, and it opens with `noopener`. The
    renderer uses no `<form>`, because the sandbox lacks `allow-forms`.
19. A second tab shows "open in another tab" and does not connect.
20. **Code mismatch is refused.** Start a pairing and do not approve: deny on the
    phone (or press Cancel in the browser). The page shows "The pairing was
    cancelled in this browser or not approved on your phone." and no vault
    session exists (the phone's notification is gone, no chats are shown). A
    new attempt with a fresh QR code works. If a code ever differs between the
    phone and the page, that is a failure of this release.
21. **Mailbox taken.** Before the app scans, connect another client to the same
    `/mailbox/<id>` (a second vault app scanning the same QR code first, or
    `vault-dev`). The app must warn that the pairing mailbox was taken and
    pairing must not complete after you deny.
22. **Wrong app or origin.** Scan with a vault created for another app id, and
    again with one created for another origin (for example `http://localhost`
    or a different host). Each time the page shows "This vault belongs to a
    different app or address." and no session starts.
23. **Lock and re-pair.** Press *Lock* in the page: the vault locks and the page
    shows "Vault disconnected" ("This browser was disconnected from your
    vault.") with *Connect again*; a new pairing (steps of check 18) works
    and the chats are back. Do the same after each of: *Stop* in the phone
    app's notification ("The vault ended this session..."), the phone's screen
    turning off, and the vault's idle timeout. Closing the tab ends the session
    too.
24. **Process death.** Force-stop the vault app (or kill the browser tab or the
    browser) during a session. The page shows the vault as disconnected
    ("This browser was disconnected from your vault." or "The connection to
    your vault was lost..."), shows no stale chat contents, and *Connect again*
    pairs normally after reopening the app.
25. Lock while the QR code is shown, then reconnect: a new, working QR code
    appears. Scanning the *old* code on the phone pairs nothing (the phone
    reports an error or times out, no session starts).
26. Unlink this browser from the phone (Signal → Settings → Linked devices):
    the page shows "This device was removed from your Signal account. The vault
    session was closed. Connect again to link it.", and DevTools → Application →
    IndexedDB holds no signal-web data (the app keeps nothing on this device;
    the vault holds the state).
27. Drop the network for 2 minutes (DevTools offline, or Wi-Fi off) while
    messages are sent to this account: the pill shows offline, then recovers
    by itself, and each message appears exactly once.
28. Leave the linking QR code open for more than 3 minutes, then scan: it links,
    or the screen clearly offers a new code and the retry works.
29. A message from a contact never seen before opens a new chat; reply works.
    A group chat shows "Loading group…" until its state is fetched, then the
    composer (or, when sending is not allowed, the fixed line in its place,
    e.g. "Only admins can send messages."); a message some members did not
    get shows "Not delivered to N" with a Retry.

**D. Sending attachments**
30. **The file picker opens in the sandboxed renderer.** In a chat, press the
    paperclip (*Attach files*): the browser's file picker opens (the renderer
    is sandboxed without `allow-forms`; a picker that does not open fails this
    release). Pick two files: both appear as drafts above the message field, in
    order. Pick the same file again: it is added again.
31. **Photos from every browser are cleaned, none is blocked (release-blocking
    in each of Safari, Chrome and Firefox).** Send a phone photo (JPEG, and a
    PNG screenshot) from Safari, Chrome and Firefox: none is blocked with "This
    photo format can't be cleaned. Save it as JPEG and try again." (each
    browser's canvas encoder must pass the metadata check). The node tests
    cannot produce real browser encoder output: a block in any one browser
    stops the release.
32. **No GPS or camera tags, upright.** Send a phone photo that carries GPS
    EXIF and was taken in portrait. Download it on another device (Signal on
    the phone, or Save in signal-web on another browser) and run
    `exiftool <file>`: no GPS, camera make/model or date tags, and the photo is
    upright. Do it for *Standard* and for *High*.
33. **Lock during an upload.** Start sending a 50 MB file, press *Lock* while
    it uploads, then unlock: the message shows "Not sent. Attach the file
    again to resend." and *Remove*. No draft or preview is left. Repeat with
    the session ended from the vault (lock or revoke it on the phone) while
    drafts and waiting files are present: the same holds. Then (best effort)
    take a DevTools heap snapshot of the tab: it holds no draft bytes (search
    for a distinctive string from a text file that was a draft).
34. **Paste.** Paste a screenshot into the message field: it becomes a photo
    draft and no text is pasted. Then paste text: it goes into the message
    field as before. Drag a file from the desktop onto the chat: it becomes a
    draft, and the frame does not navigate to the file.
35. **HEIC.** Attach a HEIC photo in Chrome and in Firefox: it is blocked with
    "This photo format can't be cleaned. Save it as JPEG and try again." and
    cannot be sent. In Safari the same photo is cleaned and sent (check it with
    `exiftool` as in check 32).
36. **A ZIP named .jpg.** Rename a ZIP file to `photo.jpg` and attach it: it is
    a file draft with "Sent unchanged. Files can contain hidden details, like
    location.", it is sent unchanged and arrives as the same bytes.
37. **Cancel, Cancel waiting files, Retry, Remove.** Attach three files of
    about 20 MB and send them. *Cancel* on the running one stops it ("Not
    sent" with *Retry*); *Cancel waiting files* drops the ones not started
    (they are never sent). *Retry* sends the failed one again; *Remove* deletes a failed
    message (and a refused removal shows "This message can't be removed." or
    "This message is busy. Try again in a moment." without "Message not
    sent").

**E. Profile and group pictures**
38. **Pictures appear.** Open a chat with a contact who has a profile picture,
    and a group with a group picture, and send a message in each. Both
    pictures appear (in the row and in the chat header) within a few seconds,
    and the list rows of other contacts with pictures fill in too.
39. **Layout.** The header avatar sits in line with the title, the same size as
    before, and the picture covers the coloured circle exactly (no initial
    peeking out at the edge, no square corners, no stretching) in Firefox,
    Chrome and Safari, in light and dark.
40. **No flicker.** With pictures shown, receive several new messages (the
    list re-renders and reorders): no picture blinks, reloads or falls back to
    the initial for a moment.

**F. Notifications**
Run these in Firefox, Chrome and Safari, from a profile where the site's
notification permission is still "ask", with a second linked device or phone to
send messages.
41. **Prompt from the switch.** In the chats header, click the bell
    ("Turn on notifications"). The browser's permission prompt appears right
    away. Allow: the switch shows the bell and "Turn off notifications".
    Reload and unlock: it is still on (the setting is in the vault).
42. **Fallback dialog.** Reset the site's permission to "ask". If the browser
    shows no prompt from the click (Safari may refuse), the shell's "Allow
    notifications?" dialog appears once, with "Allow" and "Not now". "Allow"
    asks again. "Not now" closes it and the switch stays off; clicks on it are
    ignored for 10 s, then it can be clicked again. No loop of prompts. Then
    block notifications in the browser's site settings and click the switch: it stays off and shows
    "Notifications are blocked in this browser."
43. **Hidden tab.** With notifications on, switch to another tab and send one
    message from the phone: exactly one notification. Send twenty quickly:
    one shows at once, at most one more after 5 s, never a pile.
44. **Visible open chat.** Open that chat in the visible tab and send a
    message: no notification. Open a different chat and send to the first one:
    one notification.
45. **History.** Import history (and load older pages) with notifications on:
    no notification at all.
46. **Click.** Click the notification: the tab is focused and the chat of the
    message opens.
47. **Lock.** Show a notification, then click *Lock*: it closes. Unlock and
    click a stale one still in the OS notification centre: nothing opens.
48. **Content.** In the OS notification centre (and on the lock screen) the
    notification reads only "Signal" and "New message": no name, text or
    count, with the default sound.
49. **Revoked permission.** With notifications on, lock, block notifications
    in the browser's site settings, and unlock: the switch shows off with
    "Notifications are blocked in this browser." Allow them again in the site
    settings and send a message: nothing shows until the switch is turned on
    again. Turn notifications on again, lock, then reset the permission to
    "ask" and unlock: the switch shows off without the note, and a click
    prompts.

(The old passphrase and Argon2id checks are gone: there is no passphrase and
no local store.)

### What `frame-src 'none'` does and does not cover

- **The renderer still loads.** It is an `iframe` whose document comes from
  `srcdoc`. Its URL is `about:srcdoc`, which browsers do not fetch, and current
  browsers do not apply `frame-src` to it. This is the reason check 15 asks
  first whether the renderer appears at all.
- **Self-navigation by a compromised renderer.** The `navigate-to` directive was
  removed from CSP, so no header can directly forbid a frame from navigating
  itself. Two policies could apply instead. A `srcdoc` document inherits the
  shell's policy, which includes `frame-src 'none'`. Its own meta CSP adds
  `default-src 'none'`, from which `frame-src` falls back. Which policy a browser
  checks for a frame's self-initiated navigation (the initiator's or the
  parent's) has varied between implementations and spec revisions. **We do not
  claim this is blocked until check 15 has passed in each browser.** If a browser
  lets it through, a compromised renderer can leak what it displays (message
  text it was sent, never keys) in a URL to an attacker's server. It still
  cannot reach the worker, the keys or the store.
- **Not affected by these directives:** popups and top-level navigation (blocked
  by the sandbox: no `allow-popups`, no `allow-top-navigation`), forms (no
  `allow-forms`, `form-action 'none'`), and network APIs in the renderer
  (`connect-src 'none'`).

## 5. Known limits

- **Trust on first use.** The first visit trusts whatever the server sends:
  `index.html`, `bootstrap.js` and `sw.js` with its pinned key. Signing protects
  installed clients, not the first load. Install from a network you trust.
  Optionally compare the key in `sw.js` (`RELEASE_PUBLIC_KEY_B64`) with
  `base64 keys/release.pub`.
- **`sw.js` is re-fetched by the browser** (at least every 24 h, and on
  navigations). A malicious server can replace it. The running app detects a
  waiting service worker whose script hash is not in the signed manifest. It
  then shows an alert and refuses to unlock, but it cannot stop the browser from
  installing the new worker. A browser extension would be needed to close this
  gap.
- **Shift+Reload** bypasses the service worker: the page comes unverified from
  the server. Our bootstrap and shell then do not start the app (the shell
  refuses to run uncontrolled); reload normally. A malicious server could of
  course serve different code to such a load, which is the TOFU limit again.
- **The relay sees metadata:** client IPs, timing, traffic volume and which
  Signal hosts you connect to. It never sees TLS plaintext, because TLS to
  Signal terminates in the browser's wasm core.
- **Identified sends in M1.** Messages are sent without sealed sender, so
  Signal's server sees the sender of each message. Sealed sender comes in M2.
- **Media is on demand only** (M2a): images (JPEG, PNG, GIF, WebP) are shown in the chat; any file, images included, can be saved (each save asks for confirmation); up to 100 MiB per attachment; no voice playback, no group titles. Sending attachments: files can be picked, pasted or dropped into a chat (up to 102.2 MB each, the largest file whose encrypted size fits Signal's 100 MiB upload cap; at most 10 at a time, sent as separate messages, no albums). Photos are re-encoded in the browser without metadata; GIF, animated images and all other files are sent unchanged, with a note that they can contain hidden details. A still photo the browser cannot decode (often HEIC outside Safari) is blocked, never sent unchanged. Retry after a failure works only while the bytes are still in memory (files up to 32 MiB, until the chat is left or the vault locks); otherwise the file must be attached again. Media past Signal's CDN window (about 45 days) is gone unless kept; re-requesting it from the phone is not implemented.
- `X-Content-Type-Options` in `.headers.json` is applied by the service worker.
  The relay always sets it itself and ignores the bundle's copy.

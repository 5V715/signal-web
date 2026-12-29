# Load the new build — design (short)

Approved by the owner on 2026-12-29: "enable the load new version button if there is a new build
detected".

## Intent
signal-web is installed from CI builds. Each CI build is signed with its own throwaway key, so when
main publishes a new image the service worker refuses to install it over the installed build
(signer mismatch). The banner then says "Clear this site's data to switch". Today the owner does
that by hand in the browser settings and reloads. This puts one button in that message.

## Goals
- When the installed build is a CI build (`channel === "ci-ephemeral"`) and the service worker
  refused a newer build for a signer/channel mismatch, the banner shows a **"Load new build"**
  button next to its text.
- The button asks for confirmation: "Load the build this server offers now? signal-web resets
  on this device and you pair with your vault again." with **Load new build** / **Cancel**.
- On confirm: the session ends (as a lock does), then the service worker registration, the
  release caches and the service worker's stored install state are removed, and the page goes to
  `/`. The installer page installs and verifies the offered build as on a first visit.

## Non-goals and anti-goals
- **Never** on an owner-release install. The release mismatch text stays a WARNING that says not
  to clear, with no button: clearing there installs whatever this server serves.
- **Never** for a "failed" refusal (network/storage/verification): that text keeps saying it is
  no reason to clear.
- No new way for the service worker to accept another signer while keeping the install (the
  rejected approach below).
- The untrusted renderer never clears anything itself and cannot trigger the reset without the
  trusted shell's own confirmation.

## Constraints
- The confirmation dialog and the reset are done by the trusted shell. The renderer only sends
  a fixed `{t:"loadNewBuild"}` action. The shell acts on it only if its own state says the
  install is CI and a mismatch refusal was recorded; otherwise it ignores it.
- The renderer gains no HTML sink (check-sinks stays green).
- Nothing persistent beyond what exists today: the reset only removes state.
- One-tab lock: the reset runs in the tab that holds the lock.

## Approaches
1. **Clear from the page (chosen).** The shell ends the session, unregisters the service worker,
   deletes the release caches and the service worker's IndexedDB, and navigates to `/`. The same
   effect as clearing site data by hand, with no change to the service worker's install rules.
2. Let the service worker accept the refused signer on an explicit confirm, keeping the install.
   Rejected: it adds a second way to move the pinned signer, in the most security-sensitive
   file, only to save one vault pairing.
3. A relay endpoint answering `Clear-Site-Data`. Rejected: not supported the same way in every
   browser, and it adds a relay change for a page-side action.

## Left to the builder
- Exact placement and styling of the button inside the banner (Desktop has no equivalent; follow
  the banner's existing look).
- How the shell enumerates what to delete (registration(s) for this origin, caches with the
  release prefix, the service worker's IndexedDB by its known name).

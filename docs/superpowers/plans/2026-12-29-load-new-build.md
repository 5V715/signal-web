# Load new build Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** On a CI-build install whose service worker refused a newer build for a signer/channel mismatch, the build banner gets a **"Load new build"** button. After a shell-owned confirmation, it ends the session, removes this install (service worker registration, release caches, the service worker's IndexedDB) and opens the installer at `/`.

**Architecture:**
- **Clearing** lives in a new, small trusted module, `ui/src/install-reset.ts`: `clearInstall(store)` over an injected `InstallStore`, and `browserInstallStore(...)` for the page. It is shipped automatically, because `scripts/bundle.sh` copies every `ui/build/*` file.
- **Shell** (`shell-app.ts`): it accepts a fixed `{t:"loadNewBuild"}` renderer action only when its own state says `channel === "ci-ephemeral"` and `refused?.kind === "mismatch"`. It then opens a confirm dialog. On confirm it calls `stop("newBuild")` (the session ends as a lock does), then `env.resetInstall()`, then `env.openInstaller()`. If the reset fails, it shows a shell-owned failure screen.
- **Renderer** (`renderer/main.ts`): it draws the button in `.build-banner` when it gets the same condition, and sends the action. It never clears anything itself.
- **Unchanged:** `web/sw.js`, `web/release.mjs`, `web/verify.mjs`, `web/bootstrap.js`. Approach 1 of the spec: the service worker's install rules stay exactly as they are.

**Tech Stack:** TypeScript (shell, renderer, protocol), CSS, Node tests (`node --test`, linkedom via `ui/test/dom.mjs`), headless Chrome e2e (`BUNDLE_E2E=1`).

**Spec:** `docs/superpowers/specs/2026-12-29-load-new-build-design.md` (approach 1, approved 2026-12-29).

## Global Constraints

- **Security:** maximum security.
  - The renderer is untrusted. Its only new output is the fixed action `{ t: "loadNewBuild" }`, which has no fields: `parseRendererAction` accepts it only with `exactKeys(o, [])`.
  - The renderer gets no new HTML sink. All new DOM goes through `el(...)` and text. `scripts/check-sinks.sh` stays green.
  - The shell decides alone. It acts only if `!stopped && !dialog && channel === "ci-ephemeral" && refused?.kind === "mismatch" && env.resetInstall && env.openInstaller`. Otherwise the action is dropped silently.
  - The shell checks the same condition again on the confirm click. The confirm button is disabled for `LINK_OPEN_DELAY_MS` (no click-through, as `confirmLink` does), and focus starts on Cancel.
- **Never on an owner-release install** and **never for a `"failed"` refusal**. The banner texts of `refusalText` stay as they are, byte for byte: the release WARNING and the failed text are unchanged (spec non-goal).
- **Service worker untouched:** no change to `web/sw.js` or to its sources (`sw-src.mjs`, `release.mjs`, `verify.mjs`), so its hash and pins stay. There is no second way to move the pinned signer.
- **Persistent data:** nothing new is stored anywhere. The reset only removes things: the registrations of this origin, the caches whose name starts with `"release-"`, and the IndexedDB `"sw-meta"`. The vault and other caches or databases are not touched.
- **Names copied from the service worker:** `RELEASE_CACHE_PREFIX = "release-"`, `SW_META_DB = "sw-meta"` and `INSTALL_LOCK = "signal-web-sw-install"` (from `web/release.mjs` L13, L64 and L90). A test pins them to `web/release.mjs`.
- **One tab:** the reset runs only in the shell that holds the connection lock. A shell that is `stopped` (otherTab or integrityAlert) drops the action.
- **Copy (exact):**
  - Banner button: `Load new build`.
  - Dialog title (`h2`, id `newbuild-title`): `Load the build this server offers now?`
  - Dialog body (`p`): `signal-web resets on this device and you pair with your vault again.`
  - Dialog buttons: `Load new build` (class `danger`) and `Cancel` (class `cancel`).
  - Shell screen `newBuild`: title `Loading the new build`, text `signal-web is resetting on this device. The installer opens next; then pair with your vault again.`
  - Shell screen `newBuildFailed`: title `The new build could not be loaded`, text `This install could not be removed. Clear this site's data in your browser's settings, then reload this page.`
- **Desktop wins:** Desktop has no equivalent. The button follows the banner's look and uses the measured pair `on-primary` on `alert-solid` (`ui/test/contrast.test.mjs` L40). It is a 44 px target like the other banner buttons.
- **Fix minors too:** review findings of every severity are fixed in the task that owns the code.
- **Checks (repo root), every task:**
  - `npm run --prefix ui build && (cd ui && npm test -- --test-concurrency=1) && scripts/check-sinks.sh`
  - `node --test --test-concurrency=1 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'`
  - Task 3, which changes the banner's layout, also runs: `BUNDLE_E2E=1 node --test --test-concurrency=1 scripts/test/renderer-layout.test.mjs` (it needs Chrome). If Chrome is missing, say so in the report; do not skip it silently.
- **Commits:**
  - Test first, then commit by path (never `git add -A`). Never amend or force-push.
  - Trailers:
    - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
    - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`

## Review Focus

1. **A compromised renderer sends `loadNewBuild` when it should not:** on a release install, after a `"failed"` refusal, with no refusal, with extra keys, or while another dialog is open. Expected: no dialog, no reset, nothing changes. The tests are in Task 1 (parser) and Task 2 (shell gate).
2. **The refusal changes while the dialog is open** (a later `onRefused({kind:"failed"})`), or the confirm is clicked twice. Expected: the confirm re-checks and only closes the dialog; `resetInstall` runs at most once. Test in Task 2.
3. **The tab loses the connection lock, or an integrity alert comes, while the dialog is open or the reset runs.** Expected:
   - an open dialog closes and nothing is reset (stop's `ownScreen` closes it, and `stopped` drops the confirm);
   - an alert screen is never replaced by `newBuildFailed`.

   Test in Task 2.
4. **A clearing step fails:** `unregister()` rejects or returns false, `caches.delete` rejects, or `deleteDatabase` errors. Expected:
   - an unregister failure touches nothing else (the install stays intact) and returns false;
   - other failures still try the remaining steps and return false;
   - false means the `newBuildFailed` screen and no navigation.

   Test in Task 1 (`clearInstall`) and Task 2 (shell).
5. **A service worker install is running when the user confirms.** Expected: the clearing waits for `INSTALL_LOCK`, so an install in progress cannot recreate `sw-meta` or a `release-` cache halfway through the reset. Test in Task 1.

---

### Task 1: Protocol action and `clearInstall`

**Files:**
- Create: `ui/src/install-reset.ts`
- Modify: `ui/src/protocol.ts` (`RendererAction` near L475; `parseRendererAction` near L2662)
- Test: `ui/test/install-reset.test.mjs` (new), `ui/test/protocol.test.mjs`
- Modify: `scripts/test/bundle.test.mjs` L94-97 (add `"install-reset.js"` to the expected file list)

**Interfaces:**
- Produces:
  - `RendererAction` gains `| { t: "loadNewBuild" }`, with the doc comment "Ask for the shell's 'Load new build' confirmation (CI install, mismatch refusal only; the shell decides)."
  - `ui/src/install-reset.ts` exports:
    ```ts
    export const RELEASE_CACHE_PREFIX = "release-";
    export const SW_META_DB = "sw-meta";
    export const INSTALL_LOCK = "signal-web-sw-install";
    export interface InstallStore {
      /** Every service worker registration of this origin. */
      registrations(): Promise<readonly { unregister(): Promise<boolean> }[]>;
      cacheKeys(): Promise<readonly string[]>;
      deleteCache(name: string): Promise<boolean>;
      /** Resolves on success, rejects on error; "blocked" only waits (the SW's connections are short-lived). */
      deleteDatabase(name: string): Promise<void>;
      /** Runs fn holding INSTALL_LOCK (Web Locks), or directly where Web Locks are absent. */
      withInstallLock<T>(fn: () => Promise<T>): Promise<T>;
    }
    /** true only if every step succeeded. */
    export function clearInstall(store: InstallStore): Promise<boolean>;
    export function browserInstallStore(g: {
      serviceWorker: ServiceWorkerContainer | undefined;
      caches: CacheStorage | undefined;
      indexedDB: IDBFactory | undefined;
      locks: LockManager | undefined;
    }): InstallStore;
    ```
- `clearInstall` algorithm, all inside `withInstallLock`:
  1. Unregister every registration. If any unregister rejects or returns false, return false and touch nothing else.
  2. Delete every cache key that `startsWith(RELEASE_CACHE_PREFIX)`, and no other.
  3. Delete `SW_META_DB`.

  A failure in step 2 or 3 is recorded and the remaining deletions still run; the result is false. Any exception, including from `withInstallLock`, gives false: the function never rejects. A missing API in `browserInstallStore` (`serviceWorker`, `caches` or `indexedDB` undefined) makes that method reject.

- [ ] **Step 1: Write the failing tests**

`ui/test/protocol.test.mjs`:
```js
test("loadNewBuild_is_a_fixed_action_without_fields", () => {
  assert.deepEqual(parseRendererAction({ t: "loadNewBuild" }), { t: "loadNewBuild" });
  for (const bad of [{ t: "loadNewBuild", x: 1 }, { t: "loadNewBuild", confirm: true }, { t: "loadNewBuild", channel: "ci-ephemeral" }]) {
    assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
  }
  assert.equal(parseShellCommand({ t: "loadNewBuild" }), null, "never a worker command");
});
```

`ui/test/install-reset.test.mjs`: imports `../build/install-reset.js` and `../../web/release.mjs`. It uses a fake store that logs every call in order into `log`, with per-call switches for failures, and a `withInstallLock` that logs `"lock"` / `"unlock"` around fn.
- `names_match_the_service_worker`:
  - `RELEASE_CACHE_PREFIX === release.RELEASE_CACHE_PREFIX`;
  - `INSTALL_LOCK === release.INSTALL_LOCK`;
  - `SW_META_DB` equals the name passed to `fakeIdb.open` when `release.idbMeta(fakeIdb).get()` runs (fake `open` records the name and then fires `onerror`; the get's rejection is caught).
- `clears_registrations_then_release_caches_then_meta_under_the_install_lock`:
  - two registrations; keys `["release-6", "release-7", "other", "releases"]`;
  - result `true`;
  - `log` deep-equals `["lock", "unregister", "unregister", "keys", "deleteCache:release-6", "deleteCache:release-7", "deleteDatabase:sw-meta", "unlock"]`.

    Note: `"releases"` does not start with `"release-"`, and `"other"` is kept.
- `an_unregister_failure_touches_nothing_else`: for `unregister` returning `false` and for it rejecting, the result is `false`, and `log` has no `keys`, `deleteCache:*` or `deleteDatabase:*`.
- `a_later_failure_still_tries_the_rest_and_reports_false`:
  - `deleteCache("release-6")` rejects: the result is `false`, and `log` still contains `deleteCache:release-7` and `deleteDatabase:sw-meta`;
  - `deleteDatabase` rejects: the result is `false`.
- `waits_for_a_running_install`: `withInstallLock` holds the lock until a test-controlled promise resolves; no `unregister` is logged before it resolves.
- `never_rejects`: `withInstallLock` throws, and the result is `false`.
- `browser_store_uses_the_page_apis`: fakes for `serviceWorker.getRegistrations`, `caches.keys/delete`, `indexedDB.deleteDatabase` and `locks.request`.
  - The fake request fires `onblocked`, then `onsuccess`: the promise resolves only after `onsuccess`.
  - A request that fires `onerror` rejects.
  - `locks.request` is called with `INSTALL_LOCK`.
  - With `locks: undefined`, fn runs directly.
  - With `serviceWorker: undefined`, `clearInstall` gives `false`.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `npm run --prefix ui build && (cd ui && node --test --test-concurrency=1 test/install-reset.test.mjs test/protocol.test.mjs)`
Expected: FAIL. `install-reset.js` cannot be found, and `loadNewBuild` parses to `null`.

- [ ] **Step 3: Implement**

- `protocol.ts`: add the union member and `case "loadNewBuild": return exactKeys(o, []) ? { t } : null;`, next to `resetData`.
- `install-reset.ts`: implement as described in Interfaces. Use the SPDX header and a header comment that names `web/release.mjs` as the source of the three names.
- `bundle.test.mjs`: add `"install-reset.js"` to the expected list.

- [ ] **Step 4: Run the checks**

Run: the Global Constraints checks.
Expected: all PASS; `check-sinks: OK (ui/src)`.

- [ ] **Step 5: Commit**

```bash
git add ui/src/install-reset.ts ui/src/protocol.ts ui/test/install-reset.test.mjs ui/test/protocol.test.mjs scripts/test/bundle.test.mjs
git commit -m "Load new build: loadNewBuild action and clearInstall"   # + trailers
```

---

### Task 2: Shell confirmation, session end and reset

**Files:**
- Modify: `ui/src/shell-app.ts` (`ShellEnv` L39; `stop` L525; `ownScreen` L500; a new `confirmNewBuild` next to `confirmReset` L714; `onAction` switch near L1233)
- Modify: `ui/src/shell.ts` (env wiring)
- Test: `ui/test/shell.test.mjs` (extend `fakeEnv` with an optional `resetInstall` and with `openInstaller` recording into `env.installerOpened`)

**Interfaces:**
- Consumes: `{ t: "loadNewBuild" }` (Task 1), and `clearInstall` and `browserInstallStore` from `./install-reset.js` (Task 1, shell.ts only).
- Produces:
  - `ShellEnv.resetInstall?: () => Promise<boolean>`: "Remove this install (clearInstall); true only if all of it went. Absent: no Load new build."
  - `ShellEnv.openInstaller?: () => void`: "Replace this page with the installer at '/' (location.replace)."
  - `type ShellScreen = Screen | "newBuild" | "newBuildFailed"` (exported). It is used for the shell's `screen` and for `ShellHandle.screen`. The renderer's `Screen` and `SCREENS` are unchanged.
  - `stop(s: "otherTab" | "integrityAlert" | "newBuild"): Promise<void>`. It resolves once the worker is terminated: on its locked state through `terminateOnLocked`, after `LOCK_GRACE_MS`, or at once when there is no worker. Existing callers keep ignoring the result.
  - `ownScreen` gains `"newBuild"` (class `warn`) and `"newBuildFailed"` (class `danger`), with the Global Constraints copy.
- Flow on confirm:
  1. Re-check the gate and that `dialog === overlay`, then `closeDialog()`.
  2. `await stop("newBuild")`.
  3. `ok = await env.resetInstall!()`, with a rejection counting as false.
  4. If `ok`, call `env.openInstaller!()`. Otherwise, call `ownScreen("newBuildFailed")`, unless `screen === "integrityAlert"`: the alert wins.
- Wiring in `shell.ts`:
  - `resetInstall: () => clearInstall(browserInstallStore({ serviceWorker: navigator.serviceWorker, caches: globalThis.caches, indexedDB: globalThis.indexedDB, locks: navigator.locks }))`;
  - `openInstaller: () => location.replace("/")`.

- [ ] **Step 1: Write the failing tests** (in `shell.test.mjs`, after the buildRefused tests near L660)

Shared setup: `ciMismatch(opts)`.
- It starts the shell with `integrity: async () => ({ version: 0, channel: "ci-ephemeral", signer: SIG, refused: { kind: "mismatch", channel: "ci-ephemeral", signer: OTHER } })`, with `resetInstall` recording calls into `env.resets` and resolving to `opts.ok ?? true`.
- It returns `{ env, w, r }`.
- `newBuildDialog = (env) => env.doc.querySelector("[role=dialog][aria-labelledby=newbuild-title]")`.

Tests:
- `load_new_build_asks_in_a_shell_dialog_with_the_spec_text`:
  - after `r.act({ t: "loadNewBuild" })`, the dialog exists and `r.inert` is set;
  - `h2` is `"Load the build this server offers now?"` and `p` is `"signal-web resets on this device and you pair with your vault again."`;
  - the button `.danger` reads `"Load new build"` and is disabled at once; `.cancel` reads `"Cancel"`;
  - focus starts on the cancel button. linkedom has no `activeElement`, so the test wraps `env.doc.defaultView.HTMLElement.prototype.focus` to record `this`, and the last element recorded is `.cancel`;
  - clicking `.danger` while disabled does nothing (`env.resets.length === 0`).
- `load_new_build_confirm_ends_the_session_then_resets_then_opens_the_installer`:
  - after `sleep(S.LINK_OPEN_DELAY_MS + 50)`, click `.danger`;
  - at once: `w.sent.at(-1)` is `{ t: "lock" }`, `env.resets.length === 0`, and the body shows `"Loading the new build"`;
  - `w.emit({ t: "state", state: "pair" })`, then flush microtasks: `w.terminated`, `env.resets.length === 1` and `env.installerOpened === 1`;
  - the handle's `screen` is `"newBuild"`.
- `load_new_build_cancel_and_escape_change_nothing`:
  - Cancel: the dialog is gone, and there is no reset, no lock and no installer;
  - reopen, then an Escape keydown on the overlay: the same.
- `load_new_build_is_ignored_unless_ci_and_mismatch`: there is no dialog and no reset for:
  - a release install with a mismatch refusal;
  - a CI install with `refused` absent;
  - a CI install after `env.refusedCb({ kind: "failed" })` replaced the mismatch;
  - an env without `resetInstall`;
  - a second `loadNewBuild` while the dialog is open (still exactly one dialog);
  - `{ t: "loadNewBuild", x: 1 }` (dropped by the parser).
- `load_new_build_confirm_rechecks_the_refusal`:
  - open the dialog, then `env.refusedCb({ kind: "failed" })`;
  - after the delay, click `.danger`: the dialog closes, `env.resets.length === 0`, no lock is sent, and the shell is not stopped (a later `w.emit` of chats state still reaches the renderer);
  - a double click on a valid dialog gives `env.resets.length === 1`.
- `load_new_build_dialog_closes_on_lost_lock_and_does_nothing`: open the dialog, `env.lostCb()`, then the dialog is gone, `h.screen === "otherTab"`, and `r.act({ t: "loadNewBuild" })` afterwards does nothing.
- `load_new_build_failure_shows_the_failed_screen_and_stays`:
  - with `ciMismatch({ ok: false })`, confirm and emit the pair state;
  - the body shows `"The new build could not be loaded"` and `"Clear this site's data in your browser's settings, then reload this page."`;
  - `env.installerOpened` is 0 and `h.screen === "newBuildFailed"`;
  - the same when `resetInstall` rejects.
- `an_integrity_alert_during_the_reset_is_not_replaced`: `resetInstall` resolves to false only after `env.alertCb()` ran; the screen stays `"integrityAlert"`.
- `load_new_build_works_from_the_pair_screen_without_a_session`: the worker reports `pair` first, and the confirm still resets and opens the installer; `stop` waits for the locked state or the grace, as on chats.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `npm run --prefix ui build && (cd ui && node --test --test-concurrency=1 test/shell.test.mjs)`
Expected: the new tests FAIL (there is no dialog); the existing tests PASS.

- [ ] **Step 3: Implement** `confirmNewBuild(): void`, the `case "loadNewBuild"`, `stop`'s promise, the two own screens, `ShellScreen`, and the `shell.ts` wiring.

`confirmNewBuild` follows `confirmReset` and `confirmLink`:
- `overlay` / `dialog`, `role="dialog"`, `aria-modal`, `aria-labelledby="newbuild-title"`;
- `openDialog(overlay)`;
- Escape → `closeDialog`;
- the `LINK_OPEN_DELAY_MS` disable;
- `cancel.focus?.()`.

A `newBuildRunning` flag, or `stopped` itself, makes the confirm one-shot.

- [ ] **Step 4: Run the checks**

Run: the Global Constraints checks.
Expected: all PASS, check-sinks OK.

- [ ] **Step 5: Commit**

```bash
git add ui/src/shell-app.ts ui/src/shell.ts ui/test/shell.test.mjs
git commit -m "Load new build: shell confirmation, session end and install reset"   # + trailers
```

---

### Task 3: Banner button in the renderer

**Files:**
- Modify: `ui/src/renderer/main.ts` (`refreshBuild` L817; the banner L335)
- Modify: `ui/src/renderer/renderer.css` (`.build-banner` L750)
- Test: `ui/test/render.test.mjs` (next to the buildRefused tests, L260-L297), `scripts/test/renderer-layout.test.mjs`

**Interfaces:**
- Consumes: `{ t: "loadNewBuild" }` (Task 1).
- Produces:
  - `refreshBuild()` rebuilds the banner with `banner.replaceChildren(...)`: a `span.build-text` with the joined parts (the same text as today), plus a `button.build-load` (`type="button"`, text `"Load new build"`). The button is there exactly when `st.channel === "ci-ephemeral" && st.refused?.kind === "mismatch"`.
  - Its click calls `send({ t: "loadNewBuild" })` and nothing else.
  - CSS:
    - `.build-banner` becomes a centered flex row that wraps, with an 8 px gap;
    - `.build-banner .build-load`: transparent background, `color: var(--on-primary)`, `border: 1px solid var(--on-primary)`, `min-height: 44px`, padding `0 14px`.

- [ ] **Step 1: Write the failing tests** (`render.test.mjs`, with `rendererWithPort` and `button(document, "Load new build")`)

- `ci_install_mismatch_offers_load_new_build_and_sends_only_the_fixed_action`:
  - CI release, pair screen, a CI mismatch: the button exists inside `bannerOf(document)`;
  - its click gives `sent` deep-equal `[{ t: "loadNewBuild" }]`;
  - the banner text still matches `/Clear this site's data to switch\./`;
  - the same holds after `h.apply({ t: "screen", screen: "chats" })`.
- `no_load_new_build_on_a_release_install_or_a_failed_refusal`: there is no button for:
  - a release install with a mismatch;
  - a CI install with `kind: "failed"`;
  - a CI install with no refusal;
  - a CI mismatch followed by `{ kind: "failed" }` (the button goes).
- `the_banner_text_is_unchanged_by_the_button`: the existing assertions of `release_install_signer_mismatch_warns...` and `a_plain_install_failure...` still pass. Add `bannerOf(document).querySelector(".build-text").textContent` equal to the exact `refusalText` string of each case.

`scripts/test/renderer-layout.test.mjs`: for `channel === "ci-ephemeral"`, after `release` post `{ t: "buildRefused", kind: "mismatch", channel: "ci-ephemeral", signer: "cd".repeat(32) }`. Assert that `.build-banner .build-load` exists and that its height is at least 44. The existing no-taller-than-the-window checks then cover the banner with its button at 380, 800, 1024 and 1600 px.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `npm run --prefix ui build && (cd ui && node --test --test-concurrency=1 test/render.test.mjs)`
Expected: the new tests FAIL (there is no button).

- [ ] **Step 3: Implement** `refreshBuild` and the CSS as described in Interfaces. Do not change `refusalText` or `footerText`.

- [ ] **Step 4: Run the checks**

Run:
- the Global Constraints checks, including `ui/test/contrast.test.mjs` and `layout.test.mjs` in the ui suite;
- `npm run --prefix ui build && BUNDLE_E2E=1 node --test --test-concurrency=1 scripts/test/renderer-layout.test.mjs`.

Expected: all PASS; check-sinks OK.

- [ ] **Step 5: Commit**

```bash
git add ui/src/renderer/main.ts ui/src/renderer/renderer.css ui/test/render.test.mjs scripts/test/renderer-layout.test.mjs
git commit -m "Load new build: banner button"   # + trailers
```

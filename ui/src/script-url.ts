// SPDX-License-Identifier: AGPL-3.0-only
// The shell's script URLs (shell only): the core's module Worker and the voice-note
// AudioWorklet. Both go through one Trusted Types policy with an exact allowlist, so no other
// URL can ever be turned into a script URL by the shell.

interface TrustedScriptUrlPolicy { createScriptURL(s: string): unknown }
interface TrustedTypesFactory {
  createPolicy(name: string, rules: { createScriptURL(s: string): string }): TrustedScriptUrlPolicy;
}

/**
 * Trusted Types policy for the shell's script URLs (`new Worker()` is a TrustedScriptURL sink
 * under `require-trusted-types-for 'script'`). The shell CSP allows it as
 * `trusted-types ... signal-web-script-url`.
 */
export const SCRIPT_URL_POLICY = "signal-web-script-url";

/** The only scripts the shell starts: the core worker and the MP3 encoder worklet. */
export type ScriptPath = "./worker.js" | "./voice-worklet.js";
const SCRIPT_PATHS: readonly string[] = ["./worker.js", "./voice-worklet.js"];

let policy: TrustedScriptUrlPolicy | null = null;

/**
 * The URL of one of our own scripts (next to this module in the bundle), as TrustedScriptURL
 * where Trusted Types are enforced. Throws for any other path or URL.
 */
export function scriptUrl(path: ScriptPath): string {
  if (!SCRIPT_PATHS.includes(path)) throw new TypeError("refusing unexpected script URL");
  const url = new URL(path, import.meta.url).href;
  const tt = (globalThis as { trustedTypes?: TrustedTypesFactory }).trustedTypes;
  if (!tt) return url;
  const allowed = new Set(SCRIPT_PATHS.map((p) => new URL(p, import.meta.url).href));
  policy ??= tt.createPolicy(SCRIPT_URL_POLICY, {
    // Only our own scripts may ever be turned into a script URL.
    createScriptURL: (s: string) => {
      if (!allowed.has(s)) throw new TypeError("refusing unexpected script URL");
      return s;
    },
  });
  return policy.createScriptURL(url) as string;
}

// SPDX-License-Identifier: AGPL-3.0-only
// The renderer iframe, as the shell mounts it (shell.ts; also the e2e tests' real frame): the
// build-time srcdoc in an opaque-origin sandbox, with no microphone, and a MessageChannel.

import { RENDERER_SRCDOC } from "./renderer-bundle.js";
import type { ViewUpdate } from "./protocol.js";
import type { RendererPort } from "./shell-app.js";

interface TrustedHtmlPolicy { createHTML(s: string): unknown }
interface TrustedTypesFactory {
  createPolicy(name: string, rules: { createHTML(s: string): string }): TrustedHtmlPolicy;
}

/** Trusted Types policy name the shell's CSP must allow (`trusted-types signal-web-srcdoc`). */
export const SRCDOC_POLICY = "signal-web-srcdoc";
let srcdocPolicy: TrustedHtmlPolicy | null = null;

/** The renderer document, as TrustedHTML where Trusted Types are enforced. */
function rendererSrcdoc(): string {
  const tt = (globalThis as { trustedTypes?: TrustedTypesFactory }).trustedTypes;
  if (!tt) return RENDERER_SRCDOC;
  srcdocPolicy ??= tt.createPolicy(SRCDOC_POLICY, {
    // Only the build-time constant may ever become a srcdoc.
    createHTML: (s: string) => {
      if (s !== RENDERER_SRCDOC) throw new TypeError("refusing unexpected renderer document");
      return s;
    },
  });
  return srcdocPolicy.createHTML(RENDERER_SRCDOC) as string;
}

/** Mount the renderer frame in `document.body`; `onAction`: every message it posts on its port. */
export function mountRenderer(onAction: (data: unknown) => void): RendererPort {
  const iframe = document.createElement("iframe");
  // allow-scripts only: opaque origin (no storage, no cookies, no access to the shell).
  iframe.setAttribute("sandbox", "allow-scripts");
  // No microphone, whatever the top document's Permissions-Policy allows (only the shell records).
  iframe.setAttribute("allow", "microphone 'none'");
  iframe.setAttribute("referrerpolicy", "no-referrer");
  iframe.setAttribute("title", "signal-web");
  iframe.className = "renderer";
  const ch = new MessageChannel();
  ch.port1.onmessage = (e: MessageEvent) => onAction(e.data);
  iframe.addEventListener("load", () => {
    // The only window-level message: hand over the port. "*" is required
    // because the sandboxed document has an opaque origin.
    iframe.contentWindow?.postMessage({ t: "port" }, "*", [ch.port2]);
  }, { once: true });
  iframe.srcdoc = rendererSrcdoc();
  document.body.appendChild(iframe);
  return {
    // Queued until the port is handed over; `transfer` moves attachment bytes (no copy).
    post: (u: ViewUpdate, transfer?: Transferable[]) => ch.port1.postMessage(u, transfer ?? []),
    setInert: (on: boolean) => { iframe.inert = on; },
    // Still running (it zero-fills on "wipe") until destroy, a task later.
    hide: () => { iframe.hidden = true; iframe.inert = true; },
    destroy: () => {
      ch.port1.close();
      iframe.remove();
    },
  };
}

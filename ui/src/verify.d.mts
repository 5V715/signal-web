// SPDX-License-Identifier: AGPL-3.0-only
// Types for web/verify.mjs (shipped next to shell.js in the bundle).

export interface Manifest {
  version: number;
  /** Who signed it: the owner (`release`) or CI with a throwaway key (`ci-ephemeral`). */
  channel: "release" | "ci-ephemeral";
  /** SHA-256 (hex) of the signing public key. */
  signer: string;
  files: Record<string, string>;
  headers: Record<string, string>;
}

export function requestManifests(
  worker: ServiceWorker,
  opts?: { timeoutMs?: number },
): Promise<{ current: Manifest; staged: Manifest | null; refusal: { channel: "release" | "ci-ephemeral"; signer: string } | null }>;

export function watchServiceWorker(
  registration: ServiceWorkerRegistration,
  manifest: Manifest,
  onAlert: (alert: { type: "integrity-alert" }) => void,
  opts?: {
    extraManifests?: () => Promise<Manifest[]>;
    refusalInfo?: () => Promise<{ channel: "release" | "ci-ephemeral"; signer: string } | null>;
    onRefused?: (why: { kind: "failed" } | { kind: "mismatch"; channel: "release" | "ci-ephemeral"; signer: string }) => void;
  },
): void;

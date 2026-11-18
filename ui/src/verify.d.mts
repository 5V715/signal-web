// SPDX-License-Identifier: AGPL-3.0-only
// Types for web/verify.mjs (shipped next to shell.js in the bundle).

export interface Manifest {
  version: number;
  files: Record<string, string>;
  headers: Record<string, string>;
}

export function requestManifests(
  worker: ServiceWorker,
  opts?: { timeoutMs?: number },
): Promise<{ current: Manifest; staged: Manifest | null }>;

export function watchServiceWorker(
  registration: ServiceWorkerRegistration,
  manifest: Manifest,
  onAlert: (alert: { type: "integrity-alert" }) => void,
  opts?: { extraManifests?: () => Promise<Manifest[]> },
): void;

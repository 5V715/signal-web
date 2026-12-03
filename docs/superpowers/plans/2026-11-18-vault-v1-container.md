# Vault V1 — encrypted container + backends Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Rust crate `container` implementing the vault's encrypted, append-only segment container with a key hierarchy and recovery key, local/S3/WebDAV backends with conditional writes, multi-replica replication and restore with rollback detection, plus a `vaultctl` CLI to exercise it against real S3/WebDAV before the Android app exists.

**Architecture:** Pure-Rust library (no browser, no Android code yet): keys → segment/manifest codecs → backend trait + backends → container engine (KV semantics) → replication/restore → CLI. Async with `async_trait(?Send)`-free `Send` traits (the vault runs on tokio on Android).

**Tech Stack:** Rust ≥ 1.93, tokio, aes-gcm, hkdf/sha2/hmac, rand 0.9 (OsRng), zeroize, postcard + serde, reqwest (rustls, no default features) for S3/WebDAV, quick-xml for S3/WebDAV listings, data-encoding (base32), qrcode, clap (CLI).

**Spec:** `docs/superpowers/specs/2026-11-18-vault-design.md`

## Global Constraints

- License AGPL-3.0-only; SPDX headers.
- CRK = 32 random bytes; subkeys via HKDF-SHA256 with info `signal-web/vault/v1/enc`, `signal-web/vault/v1/mac`, `signal-web/vault/v1/manifest`, `signal-web/vault/v1/manifest-auth`, `signal-web/vault/v1/replica-id`.
- Recovery key = 32 random bytes, displayed as 64 base32 characters (RFC 4648 alphabet, no padding, upper case) in 16 groups of 4 separated by `-`; recovery wrap key = HKDF-SHA256(recovery key, info `signal-web/vault/v1/recovery`).
- AEAD everywhere: AES-256-GCM, 12-byte random nonces; AAD binds object kind + object id + format version.
- Segments: immutable, random 128-bit ids, 64 KiB framed chunks, total size padded up to the next bucket (powers of 2 from 64 KiB).
- Manifest: `seq` (u64, strictly increasing), `prev` = SHA-256 of the previous sealed manifest, live segment ids (duplicates rejected), recovery-wrapped CRK, and `auth_tag` = HMAC-SHA256(manifest-auth key, canonical bytes of `{seq, prev, segments, recovery_wrapped_crk}`); padded to buckets; sealed with the manifest key. The manifest key alone (kept without user auth for background replication) lets a holder read `seq`/segment ids and copy sealed manifests, not forge one; engine open and restore verify `auth_tag`, replication copies sealed manifests unchanged.
- No plaintext identifiers in any object name or unencrypted field (object names derived via HMAC with the replica-id key or random).
- Replica providers must support conditional writes (S3 `If-None-Match: *` / `If-Match: <etag>`, WebDAV `If-None-Match`/`If-Match` ETags); refuse at setup otherwise.
- Commits never wait for replication; restore takes the highest valid manifest chain across reachable replicas; a replica serving `seq` lower than last seen is reported as rollback and not used.
- Secrets in `Zeroizing`; no secrets in Debug/Display/logs.

## Review Focus

- Crash between segment write and manifest commit → reopen shows last committed state, orphan segment ignored and later garbage-collected. Test: `crash_before_manifest_commit_recovers_last_state` (Task 5).
- Two writers racing the manifest on one backend → second commit fails with `CoreError::Conflict`, nothing lost. Test: `concurrent_manifest_commit_conflicts` (Task 4/5).
- Tampered/truncated/reordered segment or manifest bytes from a replica → rejected, never partially applied. Test: `tampered_objects_rejected` (Task 2/3).
- Wrong or mistyped recovery key (bad group, wrong char) → clear error, checksum catches typos. Test: `recovery_key_typo_detected` (Task 1).
- Replica serving an older valid manifest → rollback reported, newest replica used. Test: `restore_picks_highest_and_flags_rollback` (Task 8).

---

## File Structure

```
container/Cargo.toml
container/src/lib.rs            errors, re-exports
container/src/keys.rs           CRK, subkeys, recovery key encode/decode/wrap
container/src/segment.rs        segment writer/reader (framed AEAD, padding)
container/src/manifest.rs       manifest seal/open/chain/padding
container/src/backend/{mod,memory,local,s3,webdav}.rs
container/src/engine.rs         Container: create/open/get/put/put_if_absent/delete/scan/commit/compact
container/src/replicate.rs      replica set, async replication, restore
container/src/bin/vaultctl.rs   CLI
container/tests/*.rs            integration tests (mock S3/WebDAV servers in tests/support/)
```

### Task 1: Keys and recovery key

**Files:** `container/Cargo.toml`, `container/src/{lib,keys}.rs`; add `container` to workspace members.

**Interfaces:** Produces `Crk::generate()`, `Crk::subkeys() -> Subkeys{enc,mac,manifest,replica_id}`, `RecoveryKey::generate()`, `RecoveryKey::to_display() -> String` (encodes 40 bytes = 32 key bytes ‖ first 8 bytes of SHA-256("signal-web/vault/v1/recovery-check" ‖ key) → exactly 64 base32 chars, shown as 16 groups of 4), `RecoveryKey::parse(&str)` (case-insensitive, ignores spaces and dashes, maps `0→O`, `1→I`, `8→B` since those digits are not in the base32 alphabet; checksum mismatch → `CoreError::RecoveryKeyTypo`), `RecoveryKey::qr_payload() -> String` (`signal-web-recovery:v1:<64 chars>`), `wrap_crk(&Crk, &RecoveryKey) -> Vec<u8>`, `unwrap_crk(&[u8], &RecoveryKey) -> Result<Crk>`.

- [ ] Tests: `subkeys_are_distinct_and_deterministic`, `recovery_roundtrip_display_and_qr`, `recovery_key_typo_detected`, `wrong_recovery_key_fails_unwrap`, `debug_redacts_secrets`.
- [ ] Implement. `cargo test -p container keys` passes. Commit.

### Task 2: Segment codec

**Files:** `container/src/segment.rs`.

**Interfaces:** `Record::{Put{key_mac:[u8;32], key:Vec<u8>, value:Vec<u8>}, Delete{key_mac:[u8;32]}}` (segments are the only encryption layer; the record carries the logical key and value in plaintext inside the AEAD): `SegmentWriter::new(enc_key, segment_id)`, `push(Record)`, `finish() -> Vec<u8>` (padded); `SegmentReader::open(enc_key, segment_id, bytes) -> Result<impl Iterator<Item=Result<Record>>>`; chunk AAD = `b"seg" ‖ version ‖ segment_id ‖ chunk_index ‖ is_last`.

- [ ] Tests: `segment_roundtrip`, `tampered_objects_rejected` (bit flip, truncation, chunk reorder, chunk from another segment), `padding_hides_exact_size`, `last_chunk_flag_prevents_truncation`.
- [ ] Implement. Tests pass. Commit.

### Task 3: Manifest

**Files:** `container/src/manifest.rs`.

**Interfaces:** `Manifest{seq:u64, prev:[u8;32], segments:Vec<[u8;16]>, recovery_wrapped_crk: Vec<u8>}`; `seal(&Manifest, manifest_key) -> Vec<u8>`, `open(bytes, manifest_key) -> Result<Manifest>`, `hash(sealed:&[u8]) -> [u8;32]`, `verify_successor(prev_sealed, next:&Manifest) -> Result<()>`.

- [ ] Tests: `manifest_roundtrip_padded`, `tampered_objects_rejected` (manifest variant), `successor_requires_seq_plus_and_prev_hash`.
- [ ] Implement. Tests pass. Commit.

### Task 4: Backend trait + memory + local directory

**Files:** `container/src/backend/{mod,memory,local}.rs`.

**Interfaces:** `#[async_trait] pub trait ContainerBackend: Send + Sync { async fn get(&self, name:&str) -> Result<Option<(Vec<u8>, Etag)>>; async fn put_if_absent(&self, name:&str, data:&[u8]) -> Result<PutOutcome>; async fn put_if_match(&self, name:&str, data:&[u8], etag:&Etag) -> Result<PutOutcome>; async fn delete(&self, name:&str) -> Result<()>; async fn list(&self, prefix:&str) -> Result<Vec<String>>; }` with `PutOutcome::{Written(Etag), Conflict}`. Object names: `header`, `manifest`, `seg/<hex id>`. Local backend: atomic write (temp + rename), etag = SHA-256 of content, put_if_match via an exclusive lock file.

- [ ] Tests (shared conformance suite run against both): `conformance_put_if_absent`, `concurrent_manifest_commit_conflicts`, `local_atomic_write_survives_crash` (kill between temp write and rename simulated).
- [ ] Implement. Tests pass. Commit.

### Task 5: Container engine

**Files:** `container/src/engine.rs`.

**Interfaces:** `Container::create(backend, rng) -> (Container, RecoveryKey)` (writes header + empty manifest seq 0), `Container::open_with_crk(backend, Crk)`, `Container::open_with_recovery(backend, &RecoveryKey) -> (Container, Crk)`, `get(key:&[u8])`, `put`, `put_if_absent -> bool`, `delete`, `scan_prefix(prefix) -> Vec<(Vec<u8>,Vec<u8>)>` (logical keys are stored encrypted inside records alongside values so scans work — key_mac indexes, plaintext key inside the AEAD'd record), `commit() -> Result<u64 seq>` (flush active segment, new manifest via put_if_match), `compact()`. In-memory index rebuilt on open by replaying segments listed in the manifest. Same method names/semantics as M1 `KvBackend` so a later adapter is trivial.

- [ ] Tests: `crud_and_scan_roundtrip`, `crash_before_manifest_commit_recovers_last_state`, `reopen_replays_to_same_state`, `compaction_preserves_state_and_drops_old_segments`, `orphan_segments_garbage_collected`, `concurrent_manifest_commit_conflicts` (engine level).
- [ ] Implement. Tests pass. Commit.

### Task 6: S3 backend

**Files:** `container/src/backend/s3.rs`, `container/tests/support/mock_s3.rs`, `container/tests/s3.rs`.

**Interfaces:** `S3Backend::new(S3Config{endpoint, region, bucket, prefix, access_key, secret_key: Zeroizing<String>, path_style: bool})`; SigV4 hand-written (no AWS SDK) with tests against the AWS documented SigV4 example vectors; conditional PUT via `If-None-Match: *` and `If-Match`; `probe_conditional_writes()` used at setup (writes a probe object twice; must get 412 on the second) → `CoreError::Unsupported` if not honoured.

- [ ] Tests: `sigv4_matches_aws_vectors`, conformance suite against `mock_s3` (in-process hyper server enforcing conditional semantics), `probe_rejects_provider_without_conditional_writes`.
- [ ] Implement. Tests pass. Commit.

### Task 7: WebDAV backend

**Files:** `container/src/backend/webdav.rs`, `container/tests/support/mock_webdav.rs`, `container/tests/webdav.rs`.

**Interfaces:** `WebDavBackend::new(WebDavConfig{base_url, username, password: Zeroizing<String>})`; PUT with `If-None-Match: *` / `If-Match: <etag>`, GET with ETag, PROPFIND depth 1 for list, MKCOL for `seg/`; same probe as S3.

- [ ] Tests: conformance suite against `mock_webdav`, `probe_rejects_server_without_etag_preconditions`.
- [ ] Implement. Tests pass. Commit.

### Task 8: Replication and restore

**Files:** `container/src/replicate.rs`.

**Interfaces:** `ReplicaSet::new(primary: Arc<dyn ContainerBackend>, replicas: Vec<(ReplicaId, Arc<dyn ContainerBackend>)>, state: ReplicaState)` where `ReplicaState` (persisted by the caller, encrypted) holds last-seen seq per replica; `replicate_once() -> Vec<ReplicaStatus>` (upload missing segments then manifest with put_if_match; header's recovery blob too); `restore(replicas, &RecoveryKey) -> Result<RestoreReport{chosen, seq, rollbacks: Vec<ReplicaId>}>` copies the chosen chain into a fresh primary.

- [ ] Tests: `replication_converges`, `replica_failure_retries_and_reports`, `restore_picks_highest_and_flags_rollback`, `restore_rejects_broken_chain`.
- [ ] Implement. Tests pass. Commit.

### Task 9: vaultctl CLI + docs

**Files:** `container/src/bin/vaultctl.rs`, `docs/vault/README.md`.

**Interfaces:** `vaultctl create --dir D` (prints recovery key + QR in terminal once), `vaultctl replica add s3|webdav …`, `vaultctl replicate`, `vaultctl restore --from s3|webdav … --recovery-key K --dir D`, `vaultctl put/get` (debug). CRK for the CLI stored wrapped by a passphrase (Argon2id m=65536,t=3,p=1) — CLI only; the Android app will use Keystore.

- [ ] Tests: `cli_create_put_replicate_restore_roundtrip` (memory/local + mock S3).
- [ ] Docs: how to try it against MinIO / Nextcloud WebDAV. Commit.

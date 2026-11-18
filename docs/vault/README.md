# Vault V1: encrypted, replicated container

V1 is the storage layer of the vault: a single encrypted container that holds all
persistent user data, stored as opaque objects (`header`, `manifest`, `seg/<id>`) and
copied to one or more replicas (S3-compatible storage or WebDAV such as Nextcloud).
The code lives in the `container` crate; `vaultctl` is a command-line tool that
exercises it before the Android vault exists. Design: `docs/superpowers/specs/2026-11-18-vault-design.md`.

## Threat model (summary)

- A storage provider (or anyone with the bucket / WebDAV credentials) sees only
  ciphertext, object sizes, and timing. Keys, values and key names are encrypted or MACed.
- Tampering is detected (AES-GCM, authenticated manifest); a replica that serves an
  older manifest than the one last written there is reported as a **rollback** and
  automatically repaired (the current manifest is written to it again); replicas
  holding different valid manifests are reported as **diverged** and are never
  overwritten without explicit confirmation.
- The manifest carries a second authenticator keyed from the root key, so the manifest
  subkey alone (which replication uses) lets a holder read sequence numbers and segment
  ids and copy manifests, but not forge one.
- All keys derive from one 32-byte container root key (CRK). The **recovery key**
  (64 base32 characters) unwraps it; with the recovery key alone, the whole container
  can be restored from any replica.
- Not covered: a compromised device while the vault is unlocked, traffic analysis,
  providers that ignore conditional writes (these are rejected by a probe when adding a replica).

## Build

```sh
cargo build -p container --release --bin vaultctl
# binary: target/release/vaultctl
```

## Quick start

Every command takes `--dir D`, the local container directory (must be empty or new for
`create`). The passphrase protecting the CLI's secrets file is prompted for
(recommended; an empty passphrase is refused). For scripts, read it without echo and
export it for the session:

```sh
read -rs VAULTCTL_PASSPHRASE; export VAULTCTL_PASSPHRASE
```

Never type the secret into a command line or `export VAR='...'`: it would land in your
shell history, and exported variables are visible to every child process you start (and
to same-user processes via `/proc`). The same applies to `VAULTCTL_S3_SECRET_KEY`,
`VAULTCTL_WEBDAV_PASSWORD` and `VAULTCTL_RECOVERY_KEY`; each is also prompted for when unset.

```sh
vaultctl --dir ~/vault create          # prints the recovery key + QR code once
vaultctl --dir ~/vault put greeting hello
vaultctl --dir ~/vault get greeting
vaultctl --dir ~/vault scan gr          # key<TAB>value; add --base64 for binary values
```

`put` commits immediately (each invocation is its own process); `commit` prints the
current sequence number.

### Replica: S3 with MinIO

```sh
docker run -d --name minio -p 9000:9000 \
  -e MINIO_ROOT_USER=minioadmin -e MINIO_ROOT_PASSWORD=minioadmin123 \
  -v minio-data:/data minio/minio server /data
# create a bucket "vault" (e.g. with `mc mb`), then:
# the S3 secret key (minioadmin123 here) is prompted for
vaultctl --dir ~/vault replica add s3 --id minio \
  --endpoint http://127.0.0.1:9000 --region us-east-1 --bucket vault \
  --prefix my-vault --access-key minioadmin --path-style
vaultctl --dir ~/vault replicate
```

`http://` is accepted for loopback hosts only; for other hosts use `https://`, or
`--allow-insecure-http` if you accept unencrypted transport (requests are signed, the
ciphertext is not hidden from the network). A private CA can be trusted with `--ca-pem FILE`.

### Replica: Nextcloud (WebDAV)

Create an app password in Nextcloud (Settings, Security, "Create new app password")
and an empty folder, e.g. `vault`. The URL is the folder's WebDAV URL:

```sh
# the app password (xxxxx-xxxxx-...) is prompted for
vaultctl --dir ~/vault replica add webdav --id nextcloud \
  --url https://cloud.example.com/remote.php/dav/files/alice/vault --username alice
vaultctl --dir ~/vault replicate
```

Adding a replica first runs a conditional-write probe; if the server ignores
`If-Match` / `If-None-Match`, the replica is refused and nothing is saved.
The URL must not contain `user:password@`; it is rejected.
`vaultctl replica list` shows replicas and their last sync (never secrets).

### Restore with the recovery key

Into a new or empty directory, from one replica: the CLI reads exactly the replica
given on the command line (the library's `restore` can read several and picks the
highest valid manifest; the CLI does not expose that yet). The source is probed for
conditional writes first, like `replica add`. Nothing is created in the target
unless the restore verifies; on failure it is left untouched.

```sh
# the recovery key is prompted for
vaultctl --dir ~/vault-restored restore s3 --id minio \
  --endpoint http://127.0.0.1:9000 --region us-east-1 --bucket vault \
  --prefix my-vault --access-key minioadmin --path-style
```

The report names the replica restored from and any stale, diverged, unreachable or
broken replicas. The restored directory gets a new secrets file (protected by the
passphrase you provide) and keeps the source as a replica.

### Divergence

If `replicate` reports `DIVERGED`, the replica holds a manifest this container does not
descend from (e.g. another device wrote to it). Nothing is overwritten. To keep this
container and overwrite the replica, run `vaultctl --dir D replica adopt <id>`. It shows
what the replica held when `replicate` last reported it (manifest seq and a short hash,
or "foreign container header hash") and asks you to type the replica id again. The
confirmation applies only to exactly that state: if the replica changed since, the next
`replicate` reports it diverged again and nothing is overwritten. Then run `replicate`;
it prints `ADOPTED`, and exits 2 if the replaced manifest was older than the last one
written there (a rollback). To keep the replica's content instead,
restore from it into a new directory.

## Recovery key handling

- It is shown once at `create`, as 16 groups of 4 characters plus a QR code. It cannot be
  displayed again (the CLI keeps a copy only inside its passphrase-encrypted secrets file).
  The recovery key alone restores everything, so keep it offline and private.
- Write it on paper (or use the QR) and keep it offline, apart from the passphrase.
  Anyone with it can read the data; without it, a lost device means lost data.
- Typing is forgiving: case, spaces and dashes are ignored, and a checksum catches typos.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | error (bad arguments, wrong passphrase, I/O or provider failure, non-empty target directory, a replica failed) |
| 2 | a replica diverged, or a rollback was detected |

## Limits

- Single writer: one process at a time commits to a container; concurrent writers
  conflict, they do not merge. The whole index is held in memory.
- Multiple writing devices are a non-goal: with two devices (e.g. an old phone or a
  second copy of the directory) using the same replicas, the older one could overwrite
  newer data on a replica it last saw in sync with itself.
- Recovery key rotation is not implemented yet.
- `.vaultctl` (Argon2id with 64 MiB, t=3, p=1, then AES-256-GCM) holds the recovery key,
  replication state and replica credentials. It is a testing aid for the CLI; the
  Android app keeps its keys in the Keystore instead. Do not use the CLI passphrase file
  as your only protection for real data on a shared machine.
- Secrets passed as flags are visible to other local users; use the environment
  variables or prompts. Environment variables: `VAULTCTL_PASSPHRASE`,
  `VAULTCTL_S3_SECRET_KEY`, `VAULTCTL_WEBDAV_PASSWORD`, `VAULTCTL_RECOVERY_KEY`.

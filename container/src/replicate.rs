// SPDX-License-Identifier: AGPL-3.0-only

//! Replication of the sealed container to several replicas, and restore from them.
//!
//! Only objects the backends already hold are copied: the `header` (recovery-wrapped
//! CRK, no plaintext identifiers), encrypted `seg/` objects and the sealed `manifest`.
//!
//! [`ReplicaSet::replicate_once`] brings every replica to the primary's current
//! manifest, each replica independently and concurrently: header first, then the
//! segments the manifest lists, then the manifest with compare-and-swap, and only
//! then deletes the replica's unreferenced segments. It is idempotent; retry and
//! backoff are the caller's job (see [`ReplicaRecord::last_error`]).
//!
//! Anti-rollback per replica: [`ReplicaState`] keeps the last manifest mark written
//! to each replica. A replica serving an older `seq` (or no manifest) is reported as
//! [`ReplicaOutcome::Rollback`] and repaired; a replica whose manifest is newer than
//! the primary, forks from it, or is not the mark last written there is
//! [`ReplicaOutcome::Diverged`] and never overwritten. The caller must persist the
//! state (encrypted) after every call: after a crash between a manifest write and
//! persisting the state, the replica is reported diverged until the user resolves it.
//!
//! [`restore`] reads every reachable replica, unwraps the CRK with the recovery key
//! and copies the highest manifest whose every segment verifies onto an empty target.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures::future::join_all;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::backend::{ContainerBackend, Etag, PutOutcome};
use crate::engine::{HighWater, decode_header, seg_name};
use crate::manifest::{self, Manifest};
use crate::segment::SegmentReader;
use crate::{Crk, Error, RecoveryKey, Result, Subkeys, unwrap_crk};

const HEADER: &str = "header";
const MANIFEST: &str = "manifest";
const SEG_PREFIX: &str = "seg/";

/// Caller-chosen, stable name of a replica (e.g. a config entry id).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReplicaId(pub String);

/// What the vault remembers about one replica.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaRecord {
    /// Manifest mark last written to (or found in sync on) the replica.
    pub last_seen: Option<HighWater>,
    /// Wall-clock time (ms since the Unix epoch) of the last successful sync.
    pub last_ok_at_ms: Option<u64>,
    /// Error of the last attempt, `None` after a successful one.
    pub last_error: Option<String>,
}

/// Replication state; the caller persists it (encrypted) and passes it back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaState {
    pub replicas: BTreeMap<ReplicaId, ReplicaRecord>,
}

/// Result of one replica in [`ReplicaSet::replicate_once`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicaOutcome {
    /// The replica now holds the primary's manifest `seq`.
    Synced {
        seq: u64,
        /// Segments uploaded in this call.
        uploaded: usize,
        /// Unreferenced replica segments deleted in this call.
        deleted: usize,
    },
    /// The replica served an older manifest (`found_seq`, `None` = no manifest) than
    /// the mark last written there; it was repaired to the primary's `seq`.
    Rollback {
        found_seq: Option<u64>,
        last_seen_seq: u64,
        seq: u64,
    },
    /// The replica holds a manifest that is newer than, forks from, or does not
    /// belong to the primary's container (`replica_seq` is `None` if it cannot be
    /// opened). Nothing of it was overwritten or deleted.
    Diverged {
        replica_seq: Option<u64>,
        primary_seq: u64,
    },
    /// The attempt failed (network, provider, concurrent change); retry later.
    Failed { error: String },
}

/// Status of one replica after [`ReplicaSet::replicate_once`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaStatus {
    pub id: ReplicaId,
    pub outcome: ReplicaOutcome,
}

/// A primary backend and the replicas it is copied to.
pub struct ReplicaSet {
    primary: Arc<dyn ContainerBackend>,
    replicas: Vec<(ReplicaId, Arc<dyn ContainerBackend>)>,
    state: ReplicaState,
}

/// The primary's current objects, read once per [`ReplicaSet::replicate_once`].
struct Source {
    header: Vec<u8>,
    sealed: Vec<u8>,
    mark: HighWater,
    segments: Vec<String>,
}

fn now_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as u64)
}

fn same_mark(a: &HighWater, b: &HighWater) -> bool {
    a.seq == b.seq && bool::from(a.hash.ct_eq(&b.hash))
}

impl ReplicaSet {
    pub fn new(
        primary: Arc<dyn ContainerBackend>,
        replicas: Vec<(ReplicaId, Arc<dyn ContainerBackend>)>,
        state: ReplicaState,
    ) -> Self {
        Self {
            primary,
            replicas,
            state,
        }
    }

    /// The state to persist after each call.
    pub fn state(&self) -> &ReplicaState {
        &self.state
    }

    /// Syncs every replica to the primary's current manifest; one status per replica,
    /// in configuration order. `manifest_key` (`Subkeys::manifest`) is needed to read
    /// the primary's segment list and the replicas' `seq`.
    pub async fn replicate_once(&mut self, manifest_key: &[u8; 32]) -> Vec<ReplicaStatus> {
        let source = match read_source(self.primary.as_ref(), manifest_key).await {
            Ok(s) => s,
            Err(e) => {
                let error = format!("primary: {e}");
                return self
                    .replicas
                    .iter()
                    .map(|(id, _)| {
                        self.state
                            .replicas
                            .entry(id.clone())
                            .or_default()
                            .last_error = Some(error.clone());
                        ReplicaStatus {
                            id: id.clone(),
                            outcome: ReplicaOutcome::Failed {
                                error: error.clone(),
                            },
                        }
                    })
                    .collect();
            }
        };
        let jobs = self.replicas.iter().map(|(id, replica)| {
            let last_seen = self.state.replicas.get(id).and_then(|r| r.last_seen);
            let primary = self.primary.as_ref();
            let source = &source;
            async move {
                sync_one(primary, replica.as_ref(), source, last_seen, manifest_key)
                    .await
                    .unwrap_or_else(|e| ReplicaOutcome::Failed {
                        error: e.to_string(),
                    })
            }
        });
        let outcomes = join_all(jobs).await;
        let mut out = Vec::with_capacity(outcomes.len());
        for ((id, _), outcome) in self.replicas.iter().zip(outcomes) {
            let rec = self.state.replicas.entry(id.clone()).or_default();
            match &outcome {
                ReplicaOutcome::Synced { .. } | ReplicaOutcome::Rollback { .. } => {
                    rec.last_seen = Some(source.mark);
                    rec.last_ok_at_ms = now_ms();
                    rec.last_error = None;
                }
                ReplicaOutcome::Diverged {
                    replica_seq,
                    primary_seq,
                } => {
                    rec.last_error = Some(match replica_seq {
                        Some(s) => format!("diverged: replica seq {s}, primary seq {primary_seq}"),
                        None => "diverged: replica holds a foreign container".into(),
                    });
                }
                ReplicaOutcome::Failed { error } => rec.last_error = Some(error.clone()),
            }
            out.push(ReplicaStatus {
                id: id.clone(),
                outcome,
            });
        }
        out
    }
}

async fn read_source(primary: &dyn ContainerBackend, key: &[u8; 32]) -> Result<Source> {
    let (header, _) = primary
        .get(HEADER)
        .await?
        .ok_or_else(|| Error::Format("no container header".into()))?;
    let (sealed, _) = primary
        .get(MANIFEST)
        .await?
        .ok_or_else(|| Error::Format("no manifest".into()))?;
    let m = manifest::open(&sealed, key)?;
    Ok(Source {
        header,
        mark: HighWater {
            seq: m.seq,
            hash: manifest::hash(&sealed),
        },
        segments: m.segments.iter().map(seg_name).collect(),
        sealed,
    })
}

/// How the replica's current manifest relates to the primary's.
enum Plan {
    /// Already the primary's manifest.
    InSync,
    /// Write the primary's manifest: `None` = create, `Some` = replace this etag.
    Write {
        etag: Option<Etag>,
        rollback: Option<(Option<u64>, u64)>,
    },
    Diverged(Option<u64>),
}

fn classify(
    replica: Option<(Vec<u8>, Etag)>,
    source: &Source,
    last_seen: Option<HighWater>,
    key: &[u8; 32],
) -> Result<Plan> {
    let p = source.mark;
    let Some((bytes, etag)) = replica else {
        return Ok(Plan::Write {
            etag: None,
            rollback: last_seen.map(|ls| (None, ls.seq)),
        });
    };
    let m = match manifest::open(&bytes, key) {
        Ok(m) => m,
        Err(Error::Crypto | Error::Format(_) | Error::Unsupported(_)) => {
            return Ok(Plan::Diverged(None));
        }
        Err(e) => return Err(e),
    };
    let r = HighWater {
        seq: m.seq,
        hash: manifest::hash(&bytes),
    };
    if r.seq > p.seq {
        return Ok(Plan::Diverged(Some(r.seq)));
    }
    if r.seq == p.seq {
        return Ok(if same_mark(&r, &p) {
            Plan::InSync
        } else {
            Plan::Diverged(Some(r.seq))
        });
    }
    let write = |rollback| Plan::Write {
        etag: Some(etag.clone()),
        rollback,
    };
    Ok(match last_seen {
        None => write(None),
        Some(ls) if r.seq < ls.seq => write(Some((Some(r.seq), ls.seq))),
        Some(ls) if same_mark(&r, &ls) => write(None),
        Some(_) => Plan::Diverged(Some(r.seq)),
    })
}

async fn sync_one(
    primary: &dyn ContainerBackend,
    replica: &dyn ContainerBackend,
    source: &Source,
    last_seen: Option<HighWater>,
    key: &[u8; 32],
) -> Result<ReplicaOutcome> {
    let diverged = |replica_seq| ReplicaOutcome::Diverged {
        replica_seq,
        primary_seq: source.mark.seq,
    };
    // 1. Header (written once; must be byte-identical).
    if replica.put_if_absent(HEADER, &source.header).await? == PutOutcome::Conflict {
        match replica.get(HEADER).await? {
            Some((h, _)) if h == source.header => {}
            Some(_) => return Ok(diverged(None)),
            None => return Err(Error::Conflict),
        }
    }
    // Decide about the manifest before uploading anything else.
    let plan = classify(replica.get(MANIFEST).await?, source, last_seen, key)?;
    let (etag, rollback, write) = match plan {
        Plan::Diverged(s) => return Ok(diverged(s)),
        Plan::InSync => (None, None, false),
        Plan::Write { etag, rollback } => (etag, rollback, true),
    };
    // 2. Segments listed in the primary's manifest that the replica lacks.
    let present: HashSet<String> = replica.list(SEG_PREFIX).await?.into_iter().collect();
    let mut uploaded = 0;
    for name in source.segments.iter().filter(|n| !present.contains(*n)) {
        let (data, _) = primary
            .get(name)
            .await?
            .ok_or_else(|| Error::Format(format!("primary lacks listed {name}")))?;
        if replica.put_if_absent(name, &data).await? == PutOutcome::Conflict {
            match replica.get(name).await? {
                Some((d, _)) if d == data => {}
                _ => return Err(Error::Format(format!("replica holds a different {name}"))),
            }
        } else {
            uploaded += 1;
        }
    }
    // 3. Manifest with compare-and-swap against what was classified above.
    if write {
        let outcome = match &etag {
            None => replica.put_if_absent(MANIFEST, &source.sealed).await?,
            Some(e) => replica.put_if_match(MANIFEST, &source.sealed, e).await?,
        };
        if outcome == PutOutcome::Conflict {
            return Err(Error::Io("replica manifest changed concurrently".into()));
        }
    }
    // 4. Segments no longer referenced, only now that the manifest is switched.
    let live: HashSet<&String> = source.segments.iter().collect();
    let mut deleted = 0;
    for name in present.iter().filter(|n| !live.contains(n)) {
        replica.delete(name).await?;
        deleted += 1;
    }
    Ok(match rollback {
        Some((found_seq, last_seen_seq)) => ReplicaOutcome::Rollback {
            found_seq,
            last_seen_seq,
            seq: source.mark.seq,
        },
        None => ReplicaOutcome::Synced {
            seq: source.mark.seq,
            uploaded,
            deleted,
        },
    })
}

/// Outcome of [`restore`].
#[derive(Debug)]
pub struct RestoreReport {
    /// The replica that was copied.
    pub chosen: ReplicaId,
    /// Its manifest `seq`.
    pub seq: u64,
    /// Valid replicas behind the chosen one (stale or rolled back).
    pub rollbacks: Vec<ReplicaId>,
    /// Replicas forked from the choice (same `seq`, other manifest) or from the
    /// caller's high-water mark.
    pub diverged: Vec<ReplicaId>,
    /// Replicas that could not be read.
    pub unreachable: Vec<ReplicaId>,
    /// Replicas whose header, manifest or segments failed to verify.
    pub broken: Vec<ReplicaId>,
    /// The unwrapped root key, to re-protect on this device (wiped on drop).
    pub crk: Crk,
}

struct Candidate {
    id: ReplicaId,
    backend: Arc<dyn ContainerBackend>,
    header: Vec<u8>,
    sealed: Vec<u8>,
    manifest: Manifest,
    hash: [u8; 32],
    crk: Crk,
    subkeys: Subkeys,
}

enum ReadFail {
    Unreachable,
    Broken,
    WrongKey,
}

enum ChainFail {
    Unreachable,
    Broken,
    Target(Error),
}

async fn read_candidate(
    id: ReplicaId,
    backend: Arc<dyn ContainerBackend>,
    rk: &RecoveryKey,
) -> std::result::Result<Candidate, (ReplicaId, ReadFail)> {
    let fail = |e: Error| match e {
        Error::Io(_) => ReadFail::Unreachable,
        _ => ReadFail::Broken,
    };
    let header = match backend.get(HEADER).await {
        Ok(Some((h, _))) => h,
        Ok(None) => return Err((id, ReadFail::Broken)),
        Err(e) => return Err((id, fail(e))),
    };
    let body = match decode_header(&header) {
        Ok(b) => b,
        Err(_) => return Err((id, ReadFail::Broken)),
    };
    let crk = match unwrap_crk(&body.recovery_wrapped_crk, rk) {
        Ok(c) => c,
        Err(Error::Crypto) => return Err((id, ReadFail::WrongKey)),
        Err(_) => return Err((id, ReadFail::Broken)),
    };
    let sealed = match backend.get(MANIFEST).await {
        Ok(Some((m, _))) => m,
        Ok(None) => return Err((id, ReadFail::Broken)),
        Err(e) => return Err((id, fail(e))),
    };
    let subkeys = crk.subkeys();
    let manifest = match manifest::open(&sealed, &subkeys.manifest) {
        Ok(m) if m.recovery_wrapped_crk == body.recovery_wrapped_crk => m,
        _ => return Err((id, ReadFail::Broken)),
    };
    Ok(Candidate {
        id,
        backend,
        hash: manifest::hash(&sealed),
        header,
        sealed,
        manifest,
        crk,
        subkeys,
    })
}

/// Refuses manifests older than the mark or forked from it (as the engine does).
fn passes_mark(c: &Candidate, hw: Option<HighWater>) -> std::result::Result<(), bool> {
    let Some(hw) = hw else { return Ok(()) };
    let m = &c.manifest;
    if m.seq < hw.seq {
        Err(true) // rollback
    } else if (m.seq == hw.seq && !bool::from(c.hash.ct_eq(&hw.hash)))
        || (m.seq == hw.seq + 1 && !bool::from(m.prev.ct_eq(&hw.hash)))
    {
        Err(false) // fork
    } else {
        Ok(())
    }
}

/// Fetches and verifies every listed segment; with a target, also writes the whole
/// chain there (segments, header, manifest) and removes it again on failure.
async fn check_chain(
    c: &Candidate,
    target: Option<&dyn ContainerBackend>,
) -> std::result::Result<(), ChainFail> {
    let mut written = Vec::new();
    let r = check_chain_inner(c, target, &mut written).await;
    if r.is_err()
        && let Some(t) = target
    {
        for name in written.iter().rev() {
            let _ = t.delete(name).await;
        }
    }
    r
}

async fn put_new(
    t: &dyn ContainerBackend,
    name: String,
    data: &[u8],
) -> std::result::Result<String, ChainFail> {
    match t.put_if_absent(&name, data).await {
        Ok(PutOutcome::Written(_)) => Ok(name),
        Ok(PutOutcome::Conflict) => Err(ChainFail::Target(Error::Conflict)),
        Err(e) => Err(ChainFail::Target(e)),
    }
}

async fn check_chain_inner(
    c: &Candidate,
    target: Option<&dyn ContainerBackend>,
    written: &mut Vec<String>,
) -> std::result::Result<(), ChainFail> {
    for id in &c.manifest.segments {
        let name = seg_name(id);
        let data = match c.backend.get(&name).await {
            Ok(Some((d, _))) => d,
            Ok(None) => return Err(ChainFail::Broken),
            Err(Error::Io(_)) => return Err(ChainFail::Unreachable),
            Err(_) => return Err(ChainFail::Broken),
        };
        let reader =
            SegmentReader::open(&c.subkeys.enc, *id, &data).map_err(|_| ChainFail::Broken)?;
        for record in reader {
            record.map_err(|_| ChainFail::Broken)?;
        }
        if let Some(t) = target {
            written.push(put_new(t, name, &data).await?);
        }
    }
    if let Some(t) = target {
        written.push(put_new(t, HEADER.into(), &c.header).await?);
        written.push(put_new(t, MANIFEST.into(), &c.sealed).await?);
    }
    Ok(())
}

/// Restores the container onto the empty backend `target` from whichever replicas
/// are reachable, using only the recovery key.
///
/// Picks the highest `seq` whose every listed segment can be fetched and verified.
/// Replicas at that `seq` with another manifest are reported as diverged; if more
/// than one such manifest verifies, the user must choose
/// ([`Error::DivergedReplicas`]; call again with only the chosen replica). With
/// `known_high_water`, anything older or forked from it is refused
/// ([`Error::Rollback`] if nothing else is left). Fails with [`Error::Conflict`] if
/// the target is not empty, [`Error::Crypto`] if the recovery key opens no replica,
/// [`Error::Format`] if no replica holds a complete chain.
pub async fn restore(
    replicas: &[(ReplicaId, Arc<dyn ContainerBackend>)],
    rk: &RecoveryKey,
    target: &dyn ContainerBackend,
    known_high_water: Option<HighWater>,
) -> Result<RestoreReport> {
    if target.get(HEADER).await?.is_some()
        || target.get(MANIFEST).await?.is_some()
        || !target.list(SEG_PREFIX).await?.is_empty()
    {
        return Err(Error::Conflict);
    }
    let reads = join_all(
        replicas
            .iter()
            .map(|(id, b)| read_candidate(id.clone(), Arc::clone(b), rk)),
    )
    .await;
    let (mut unreachable, mut broken, mut diverged, mut rollbacks) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut wrong_key = Vec::new();
    let mut candidates = Vec::new();
    for r in reads {
        match r {
            Ok(c) => candidates.push(c),
            Err((id, ReadFail::Unreachable)) => unreachable.push(id),
            Err((id, ReadFail::Broken)) => broken.push(id),
            Err((id, ReadFail::WrongKey)) => wrong_key.push(id),
        }
    }
    if candidates.is_empty() {
        return Err(if !wrong_key.is_empty() {
            Error::Crypto
        } else if !broken.is_empty() {
            Error::Format("no replica holds a valid container".into())
        } else {
            Error::Io("no replica reachable".into())
        });
    }
    // Replicas the recovery key does not open hold another container.
    broken.extend(wrong_key);

    let mut refused_by_mark = false;
    candidates.retain(|c| match passes_mark(c, known_high_water) {
        Ok(()) => true,
        Err(is_rollback) => {
            refused_by_mark = true;
            if is_rollback {
                rollbacks.push(c.id.clone());
            } else {
                diverged.push(c.id.clone());
            }
            false
        }
    });
    candidates.sort_by_key(|c| std::cmp::Reverse(c.manifest.seq));

    let mut chosen: Option<usize> = None;
    let mut start = 0;
    while start < candidates.len() && chosen.is_none() {
        let seq = candidates[start].manifest.seq;
        let end = start
            + candidates[start..]
                .iter()
                .take_while(|c| c.manifest.seq == seq)
                .count();
        let group = start..end;
        let mut hashes: Vec<[u8; 32]> = group.clone().map(|i| candidates[i].hash).collect();
        hashes.sort();
        hashes.dedup();

        // Indices whose chain verified (and, with a single manifest, was copied).
        let mut ok: Vec<usize> = Vec::new();
        let mut failed: Vec<usize> = Vec::new();
        let single = hashes.len() == 1;
        for i in group.clone() {
            if single && !ok.is_empty() {
                break;
            }
            let tgt = if single { Some(target) } else { None };
            match check_chain(&candidates[i], tgt).await {
                Ok(()) => ok.push(i),
                Err(ChainFail::Target(e)) => return Err(e),
                Err(ChainFail::Unreachable) => {
                    unreachable.push(candidates[i].id.clone());
                    failed.push(i);
                }
                Err(ChainFail::Broken) => {
                    failed.push(i);
                }
            }
        }
        let mut ok_hashes: Vec<[u8; 32]> = ok.iter().map(|&i| candidates[i].hash).collect();
        ok_hashes.sort();
        ok_hashes.dedup();
        if ok_hashes.len() > 1 {
            let mut ids: Vec<String> = ok.iter().map(|&i| candidates[i].id.0.clone()).collect();
            ids.sort();
            return Err(Error::DivergedReplicas(ids));
        }
        if let Some(&first) = ok.first() {
            let h = candidates[first].hash;
            if !single {
                // Copy from a verified candidate with the winning manifest.
                let mut copied = None;
                for &i in ok.iter() {
                    match check_chain(&candidates[i], Some(target)).await {
                        Ok(()) => {
                            copied = Some(i);
                            break;
                        }
                        Err(ChainFail::Target(e)) => return Err(e),
                        Err(_) => {}
                    }
                }
                let Some(i) = copied else {
                    return Err(Error::Io("chosen replica changed during restore".into()));
                };
                chosen = Some(i);
            } else {
                chosen = Some(first);
            }
            for i in group.clone() {
                let c = &candidates[i];
                let id = c.id.clone();
                if c.hash != h {
                    diverged.push(id);
                } else if failed.contains(&i) && !unreachable.contains(&id) {
                    broken.push(id);
                }
            }
        } else {
            for i in failed {
                let id = candidates[i].id.clone();
                if !unreachable.contains(&id) {
                    broken.push(id);
                }
            }
        }
        start = end;
    }

    let Some(ci) = chosen else {
        return Err(if refused_by_mark {
            Error::Rollback
        } else {
            Error::Format("no replica holds a complete, verifiable manifest chain".into())
        });
    };
    let seq = candidates[ci].manifest.seq;
    rollbacks.extend(
        candidates
            .iter()
            .filter(|c| c.manifest.seq < seq)
            .map(|c| c.id.clone()),
    );
    let c = candidates.swap_remove(ci);
    Ok(RestoreReport {
        chosen: c.id,
        seq,
        rollbacks,
        diverged,
        unreachable,
        broken,
        crk: c.crk,
    })
}

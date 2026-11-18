// SPDX-License-Identifier: AGPL-3.0-only
//! One session after the Noise handshake: AwaitApproval -> Active -> Closed.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use vault_proto::frame::MAX_MESSAGE;
use vault_proto::msg::{MAX_ENTRIES_TOTAL, MAX_VALUE, VaultMessage};
use vault_proto::{ErrorCode, Notice, Request, RequestBody, Response, ResponseBody};
use zeroize::Zeroize;

use crate::transport::{Channel, ChannelError};
use crate::{EndReason, Inner, SessionRecord, Terminate, VaultContainer, now_ms};

/// How long a newly approved session waits for the replaced one to send its notice.
const REPLACE_ACK_TIMEOUT: Duration = Duration::from_secs(5);

impl From<ChannelError> for EndReason {
    fn from(e: ChannelError) -> Self {
        match e {
            ChannelError::Disconnected => EndReason::Disconnected,
            ChannelError::Protocol => EndReason::ProtocolError,
        }
    }
}

pub(crate) async fn run(
    inner: Arc<Inner>,
    id: u64,
    mut ch: Channel,
    sas: String,
    mut ctl: mpsc::UnboundedReceiver<Terminate>,
) -> EndReason {
    let started_at_ms = now_ms();
    let mut device_name = String::new();
    let mut ack = None;
    let reason = drive(
        &inner,
        id,
        &mut ch,
        &sas,
        &mut ctl,
        &mut device_name,
        &mut ack,
    )
    .await;
    // Drop our uncommitted writes if we are still the active session.
    {
        let mut c = inner.container.lock().await;
        let mut st = inner.state();
        if st.active == Some(id) {
            st.active = None;
            if let Some(c) = c.as_mut() {
                c.discard_pending();
            }
        }
    }
    ch.close().await;
    if let Some(ack) = ack {
        let _ = ack.send(());
    }
    {
        let mut st = inner.state();
        st.sessions.remove(&id);
        st.log.push(SessionRecord {
            id,
            device_name,
            sas,
            started_at_ms,
            ended_at_ms: now_ms(),
            reason,
        });
    }
    tracing::info!(
        session = id,
        reason = reason.as_str(),
        "vault session ended"
    );
    reason
}

enum Ev {
    Ctl(Option<Terminate>),
    Msg(Result<zeroize::Zeroizing<Vec<u8>>, ChannelError>),
    Approval(Option<bool>),
    Timeout,
    Idle,
}

/// Runs the session until it ends; sends the final response or notice itself.
#[allow(clippy::too_many_arguments)]
async fn drive(
    inner: &Inner,
    id: u64,
    ch: &mut Channel,
    sas: &str,
    ctl: &mut mpsc::UnboundedReceiver<Terminate>,
    device_name: &mut String,
    ack: &mut Option<oneshot::Sender<()>>,
) -> EndReason {
    let cfg = &inner.config;

    // AwaitApproval: the first message must be OpenSession.
    let ev = tokio::select! {
        biased;
        c = ctl.recv() => Ev::Ctl(c),
        m = timeout(cfg.approval_timeout, ch.recv()) => match m {
            Ok(m) => Ev::Msg(m),
            Err(_) => Ev::Timeout,
        },
    };
    let req = match ev {
        Ev::Ctl(c) => return terminated(ch, c, ack).await,
        Ev::Timeout => return EndReason::ApprovalTimeout,
        Ev::Msg(Err(e)) => return e.into(),
        Ev::Msg(Ok(bytes)) => match Request::decode(&bytes) {
            Ok(r) => r,
            Err(_) => return EndReason::ProtocolError,
        },
        Ev::Approval(_) | Ev::Idle => unreachable!(),
    };
    let open_id = req.id;
    let RequestBody::OpenSession { device_name: name } = req.body else {
        refuse_unapproved(ch, req.id).await;
        wipe_request(req.body);
        return EndReason::NotApproved;
    };
    *device_name = name;
    tracing::info!(session = id, "vault session: awaiting user approval");

    let ev = tokio::select! {
        biased;
        c = ctl.recv() => Ev::Ctl(c),
        a = timeout(cfg.approval_timeout, inner.approver.approve(device_name, sas)) => {
            Ev::Approval(a.ok())
        }
        m = ch.recv() => Ev::Msg(m),
    };
    match ev {
        Ev::Ctl(c) => return terminated(ch, c, ack).await,
        Ev::Msg(Err(e)) => return e.into(),
        Ev::Msg(Ok(bytes)) => {
            // Anything before the user's answer is refused and ends the session.
            match Request::decode(&bytes) {
                Ok(r) => {
                    refuse_unapproved(ch, r.id).await;
                    wipe_request(r.body);
                }
                Err(_) => return EndReason::ProtocolError,
            }
            return EndReason::NotApproved;
        }
        Ev::Approval(None) => {
            let _ = respond(ch, open_id, ResponseBody::Denied).await;
            return EndReason::ApprovalTimeout;
        }
        Ev::Approval(Some(false)) => {
            let _ = respond(ch, open_id, ResponseBody::Denied).await;
            return EndReason::Denied;
        }
        Ev::Approval(Some(true)) => {}
        Ev::Timeout | Ev::Idle => unreachable!(),
    }

    // Become the active session: atomically (under the container lock) take over
    // and discard the old session's uncommitted writes, then end the old session.
    let old = {
        let mut c = inner.container.lock().await;
        let Some(c) = c.as_mut() else {
            let _ = send_notice(ch, Notice::Locked).await;
            return EndReason::Locked;
        };
        c.discard_pending();
        let mut st = inner.state();
        let old = st.active.replace(id);
        old.and_then(|o| st.sessions.get(&o).cloned())
    };
    if let Some(tx) = old {
        let (atx, arx) = oneshot::channel();
        let sent = tx.send(Terminate {
            reason: EndReason::Replaced,
            ack: Some(atx),
        });
        if sent.is_ok() {
            let _ = timeout(REPLACE_ACK_TIMEOUT, arx).await;
        }
    }
    if let Err(e) = respond(ch, open_id, ResponseBody::Approved).await {
        return e.into();
    }
    tracing::info!(session = id, "vault session: approved");

    // Active.
    let deadline = Instant::now() + cfg.session_timeout;
    loop {
        let idle = async {
            match cfg.idle_timeout {
                Some(d) => sleep(d).await,
                None => std::future::pending().await,
            }
        };
        let ev = tokio::select! {
            biased;
            c = ctl.recv() => Ev::Ctl(c),
            _ = sleep_until(deadline) => Ev::Timeout,
            _ = idle => Ev::Idle,
            m = ch.recv() => Ev::Msg(m),
        };
        let req = match ev {
            Ev::Ctl(c) => return terminated(ch, c, ack).await,
            Ev::Timeout => {
                let _ = send_notice(ch, terminated_notice("timeout")).await;
                return EndReason::Timeout;
            }
            Ev::Idle => {
                let _ = send_notice(ch, terminated_notice("idle")).await;
                return EndReason::IdleTimeout;
            }
            Ev::Msg(Err(e)) => return e.into(),
            Ev::Msg(Ok(bytes)) => match Request::decode(&bytes) {
                Ok(r) => r,
                Err(_) => return EndReason::ProtocolError,
            },
            Ev::Approval(_) => unreachable!(),
        };
        let close = matches!(req.body, RequestBody::Close);
        let body = handle(inner, id, req.body).await;
        if let Err(e) = respond(ch, req.id, body).await {
            return e.into();
        }
        if close {
            return EndReason::Closed;
        }
    }
}

fn terminated_notice(reason: &str) -> Notice {
    Notice::SessionTerminated {
        reason: reason.into(),
    }
}

/// Send the notice for a termination request and keep its ack for after the close.
async fn terminated(
    ch: &mut Channel,
    t: Option<Terminate>,
    ack: &mut Option<oneshot::Sender<()>>,
) -> EndReason {
    // A dropped control channel only happens on lock.
    let (reason, a) = t.map_or((EndReason::Locked, None), |t| (t.reason, t.ack));
    *ack = a;
    let notice = match reason {
        EndReason::Locked => Notice::Locked,
        other => terminated_notice(other.as_str()),
    };
    let _ = send_notice(ch, notice).await;
    reason
}

async fn refuse_unapproved(ch: &mut Channel, id: u64) {
    let _ = respond(
        ch,
        id,
        error(ErrorCode::NotApproved, "session not approved"),
    )
    .await;
}

async fn send_notice(ch: &mut Channel, n: Notice) -> Result<(), ChannelError> {
    ch.send(&VaultMessage::Notice(n).encode()).await
}

async fn respond(ch: &mut Channel, id: u64, body: ResponseBody) -> Result<(), ChannelError> {
    let msg = VaultMessage::Response(Response { id, body });
    let mut bytes = zeroize::Zeroizing::new(msg.encode());
    wipe_message(msg);
    if bytes.len() > MAX_MESSAGE {
        bytes.zeroize();
        let msg = VaultMessage::Response(Response {
            id,
            body: error(ErrorCode::TooLarge, "response too large"),
        });
        return ch.send(&msg.encode()).await;
    }
    ch.send(&bytes).await
}

fn error(code: ErrorCode, msg: &str) -> ResponseBody {
    ResponseBody::Error {
        code,
        msg: msg.into(),
    }
}

fn storage_error(e: &container::Error) -> ResponseBody {
    use container::Error as E;
    match e {
        E::Conflict | E::Rollback | E::DivergedReplicas(_) => {
            error(ErrorCode::Conflict, "write conflict")
        }
        E::Unsupported(_) => error(ErrorCode::TooLarge, "record too large"),
        _ => error(ErrorCode::Storage, "storage failure"),
    }
}

/// Serve one request against the container. Holds the container lock for the
/// whole request (including `Commit`), so requests are serialized.
async fn handle(inner: &Inner, id: u64, body: RequestBody) -> ResponseBody {
    let mut guard = inner.container.lock().await;
    let Some(c) = guard.as_mut() else {
        wipe_request(body);
        return error(ErrorCode::Locked, "vault is locked");
    };
    if inner.state().active != Some(id) {
        wipe_request(body);
        return error(ErrorCode::NotApproved, "session no longer active");
    }
    let r = apply(c, &body).await;
    wipe_request(body);
    r
}

async fn apply(c: &mut VaultContainer, body: &RequestBody) -> ResponseBody {
    match body {
        RequestBody::OpenSession { .. } => error(ErrorCode::BadRequest, "session already open"),
        RequestBody::Get { key } => match c.get(key) {
            Some(v) if v.len() > MAX_VALUE => {
                let mut v = v;
                v.zeroize();
                error(ErrorCode::TooLarge, "value too large")
            }
            v => ResponseBody::Value(v),
        },
        RequestBody::Put { key, value } => match c.put(key, value) {
            Ok(()) => ResponseBody::Ok,
            Err(e) => storage_error(&e),
        },
        RequestBody::PutIfAbsent { key, value } => match c.put_if_absent(key, value) {
            Ok(b) => ResponseBody::Bool(b),
            Err(e) => storage_error(&e),
        },
        RequestBody::Delete { key } => {
            c.delete(key);
            ResponseBody::Ok
        }
        RequestBody::ScanPrefix { prefix } => {
            let entries = c.scan_prefix(prefix);
            let mut total = 0usize;
            let fits = entries.iter().all(|(k, v)| {
                total = total.saturating_add(k.len() + v.len());
                v.len() <= MAX_VALUE && total <= MAX_ENTRIES_TOTAL
            });
            if fits {
                ResponseBody::Entries(entries)
            } else {
                wipe_entries(entries);
                error(ErrorCode::TooLarge, "scan result too large")
            }
        }
        RequestBody::Commit => match c.commit().await {
            Ok(seq) => ResponseBody::Committed { seq },
            Err(e) => {
                tracing::warn!("vault commit failed");
                storage_error(&e)
            }
        },
        RequestBody::Clear => {
            let all = c.scan_prefix(b"");
            for (k, _) in &all {
                c.delete(k);
            }
            wipe_entries(all);
            ResponseBody::Ok
        }
        RequestBody::Close => ResponseBody::Ok,
    }
}

fn wipe_entries(entries: Vec<(Vec<u8>, Vec<u8>)>) {
    for (mut k, mut v) in entries {
        k.zeroize();
        v.zeroize();
    }
}

fn wipe_request(body: RequestBody) {
    match body {
        RequestBody::Get { mut key } | RequestBody::Delete { mut key } => key.zeroize(),
        RequestBody::ScanPrefix { mut prefix } => prefix.zeroize(),
        RequestBody::Put { mut key, mut value }
        | RequestBody::PutIfAbsent { mut key, mut value } => {
            key.zeroize();
            value.zeroize();
        }
        RequestBody::OpenSession { .. }
        | RequestBody::Commit
        | RequestBody::Clear
        | RequestBody::Close => {}
    }
}

fn wipe_message(msg: VaultMessage) {
    if let VaultMessage::Response(r) = msg {
        match r.body {
            ResponseBody::Value(Some(mut v)) => v.zeroize(),
            ResponseBody::Entries(es) => wipe_entries(es),
            _ => {}
        }
    }
}

// SPDX-License-Identifier: AGPL-3.0-only

//! Attachment send tests ([`Sender::send_attachment`]): the upload form
//! from the fake chat, the upload to Task 3's fake CDN (real TLS, cdn2
//! resumable), and the message through the real 1:1 paths, decrypted by
//! the recipient and our phone.

use super::*;
use crate::attachment::{decrypt_attachment, fits_upload};
use crate::model::{Integrity, MessageRecord, MessageView};
use crate::net::tls::Roots;
use crate::send::attachment::{
    AttachmentSend, MAX_FILE_NAME_BYTES, OutgoingAttachment, UploadCtx, Uploader, clean_file_name,
};
use crate::upload::UploadForm;
use crate::upload::tests::{AutoClock, Cdn, Factory, KEY, fake_cdn};
use futures::executor::LocalPool;
use sha2_011::{Digest, Sha256};

/// Local clock reading of the sends.
const NOW: u64 = T0 + 1_000;
/// Signal server time runs this far ahead of the local clock.
const SERVER_AHEAD: u64 = 7_000;
const CHUNK: usize = 256 * 1024;

/// The fake CDN as an [`Uploader`]; checks that no store lock is held
/// while it runs.
pub(super) struct CdnUp {
    pub(super) factory: Factory,
    pub(super) cdn: Rc<RefCell<Cdn>>,
    roots: Roots,
    clock: AutoClock,
    pub(super) calls: Cell<usize>,
    rx: Rc<Receiver<MemoryBackend>>,
    /// Per upload: the ACI lock and the commit gate were both free.
    pub(super) locks_free: RefCell<Vec<bool>>,
}

impl CdnUp {
    pub(super) fn new(pool: &LocalPool, rx: Rc<Receiver<MemoryBackend>>) -> Self {
        let (factory, cdn, roots) = fake_cdn(pool.spawner(), "cdn2.signal.org");
        Self {
            factory,
            cdn,
            roots,
            clock: AutoClock::default(),
            calls: Cell::new(0),
            rx,
            locks_free: RefCell::default(),
        }
    }

    /// The blob the CDN holds.
    pub(super) fn stored(&self) -> Vec<u8> {
        self.cdn.borrow().stored.clone()
    }
}

#[async_trait(?Send)]
impl Uploader for CdnUp {
    async fn upload(
        &self,
        form: &UploadForm,
        ciphertext: &[u8],
        progress: &dyn Fn(u64),
        cancel: &dyn Fn() -> bool,
    ) -> Result<(), CoreError> {
        self.calls.set(self.calls.get() + 1);
        let free =
            self.rx.aci_lock().try_lock().is_some() && self.rx.commit_gate().try_lock().is_some();
        self.locks_free.borrow_mut().push(free);
        {
            let mut c = self.cdn.borrow_mut();
            c.total = ciphertext.len();
            c.stored.clear();
            c.complete = false;
        }
        crate::upload::upload_with_roots(
            &self.factory,
            &self.clock,
            form,
            ciphertext,
            progress,
            cancel,
            self.roots.clone(),
            CHUNK,
        )
        .await
    }
}

/// An uploader that accepts every blob without a network (for the
/// near-cap size, where a TLS upload would be slow): records lengths.
#[derive(Default)]
struct NullUp {
    lens: RefCell<Vec<usize>>,
}

#[async_trait(?Send)]
impl Uploader for NullUp {
    async fn upload(
        &self,
        _form: &UploadForm,
        ciphertext: &[u8],
        progress: &dyn Fn(u64),
        _cancel: &dyn Fn() -> bool,
    ) -> Result<(), CoreError> {
        self.lens.borrow_mut().push(ciphertext.len());
        progress(ciphertext.len() as u64);
        Ok(())
    }
}

pub(super) fn att(bytes: Vec<u8>, name: Option<&str>, w: u32, h: u32) -> OutgoingAttachment {
    OutgoingAttachment {
        bytes: Zeroizing::new(bytes),
        file_name: name.map(str::to_owned),
        width: w,
        height: h,
        voice: None,
    }
}

/// `n` bytes of a PNG (magic, then random).
pub(super) fn png(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    SystemRng.fill_bytes(&mut v);
    v[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    v
}

/// `n` random bytes of no known type.
fn noise(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    SystemRng.fill_bytes(&mut v);
    v[..4].copy_from_slice(b"rnd!");
    v
}

/// Send `a` through `sender` with `up` (no cancel, local clock [`NOW`]
/// unless `now` says otherwise).
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_with(
    sender: &Sender<MemoryBackend, FakeChat>,
    up: &dyn Uploader,
    conv: &str,
    a: &OutgoingAttachment,
    caption: Option<&str>,
    retry: Option<&str>,
    now: u64,
    cancel: &dyn Fn() -> bool,
) -> Result<AttachmentSend, CoreError> {
    send_started(sender, up, conv, a, caption, retry, now, cancel)
        .await
        .0
}

/// [`send_with`], with the ids `started` was called with.
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_started(
    sender: &Sender<MemoryBackend, FakeChat>,
    up: &dyn Uploader,
    conv: &str,
    a: &OutgoingAttachment,
    caption: Option<&str>,
    retry: Option<&str>,
    now: u64,
    cancel: &dyn Fn() -> bool,
) -> (Result<AttachmentSend, CoreError>, Vec<String>) {
    let now_ms = move || now;
    let progress = |_n: u64| {};
    let ids = RefCell::new(vec![]);
    let started = |id: &str| ids.borrow_mut().push(id.to_owned());
    let ctx = UploadCtx {
        uploader: up,
        progress: &progress,
        cancel,
        now_ms: &now_ms,
        started: &started,
    };
    let r = sender
        .send_attachment(conv, a, caption, &Default::default(), retry, &ctx)
        .await
        .map_err(|f| f.error);
    (r, ids.into_inner())
}

/// [`sealed_us_with`] whose server time runs [`SERVER_AHEAD`] ahead.
async fn us_ahead() -> Us {
    let time = Rc::new(ServerTime::default());
    assert!(time.observe(T0 + SERVER_AHEAD, T0));
    sealed_us_with(time).await
}

fn data_of(c: &sp::Content) -> sp::DataMessage {
    match &c.content {
        Some(sp::content::Content::DataMessage(d)) => d.clone(),
        other => panic!("not a data message: {other:?}"),
    }
}

/// The `DataMessage` Bob (device 1) got sealed, from the `n`-th sealed PUT
/// to him.
async fn bob_got(us: &Us, bob: &str, n: usize) -> sp::DataMessage {
    let puts: Vec<Put> = us
        .server
        .unauth_puts
        .borrow()
        .iter()
        .filter(|p| p.sid == bob && p.status == 200)
        .cloned()
        .collect();
    let remotes = us.server.remotes.borrow();
    let (sender, _, c) = open_sealed(us, &remotes[bob], 1, &puts[n]).await;
    assert_eq!(sender, us.aci_str());
    data_of(&c)
}

fn not_found_err(e: &CoreError) -> bool {
    matches!(e, CoreError::Protocol(m) if m == "nothing to retry")
}

#[test]
fn sends_pointer_with_fields() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let plain = png(700_000);
        let a = att(plain.clone(), Some("holiday.png"), 640, 480);
        let out = send_with(&us.sender, &up, &bob, &a, Some("look"), None, NOW, &|| {
            false
        })
        .await
        .unwrap();
        assert!(out.uploaded);
        assert_eq!(out.outcome.message.status, MessageStatus::Sent);
        assert_eq!(up.calls.get(), 1);
        let blob = up.stored();
        assert!(up.cdn.borrow().complete);
        assert!(up.cdn.borrow().violations.is_empty());
        let hosts = up.factory.opened();
        assert!(!hosts.is_empty() && hosts.iter().all(|h| h == "cdn2.signal.org"));
        assert_eq!(
            *us.server.form_gets.borrow(),
            [format!(
                "/v4/attachments/form/upload?uploadLength={}",
                blob.len()
            )]
        );

        let d = bob_got(&us, &bob, 0).await;
        assert_eq!(d.body.as_deref(), Some("look"));
        assert_eq!(d.timestamp, Some(out.outcome.message.ts));
        assert_eq!(d.attachments.len(), 1);
        let p = &d.attachments[0];
        assert_eq!(p.cdn_number, Some(2));
        assert_eq!(
            p.attachment_identifier,
            Some(sp::attachment_pointer::AttachmentIdentifier::CdnKey(
                KEY.into()
            ))
        );
        let key: [u8; 64] = p.key.clone().unwrap().try_into().unwrap();
        let digest = p.digest.clone().unwrap();
        assert_eq!(digest, Sha256::digest(&blob).to_vec(), "digest of the blob");
        assert_eq!(p.size, Some(plain.len() as u32), "plaintext size");
        assert_eq!(p.content_type.as_deref(), Some("image/png"));
        // Images go without a file name (Desktop strips it too).
        assert_eq!(p.file_name, None);
        assert_eq!((p.width, p.height), (Some(640), Some(480)));
        // Signal server time, not the local clock.
        assert_eq!(p.upload_timestamp, Some(NOW + SERVER_AHEAD));
        assert_eq!(p.caption, None);
        assert_eq!(p.thumbnail, None);
        // The blob on the CDN decrypts to the file with that key.
        let opened = decrypt_attachment(
            &blob,
            &key,
            &Integrity::EncryptedDigest(digest),
            plain.len() as u32,
        )
        .unwrap();
        assert!(opened[..] == plain[..]);
    });
}

#[test]
fn sync_transcript_same_pointer() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        with_phone(&us).await;
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let a = att(noise(5000), Some("notes.bin"), 0, 0);
        let out = send_with(&us.sender, &up, &bob, &a, Some("cap"), None, NOW, &|| false)
            .await
            .unwrap();
        assert!(out.outcome.sync_ok);
        let to_bob = bob_got(&us, &bob, 0).await;
        let own = auth_puts_to(&us, &us.aci_str());
        assert_eq!(own.len(), 1);
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&us.aci_str()], 1, &own[0]).await;
        let sent = sent_of(&c);
        assert_eq!(sent.destination_service_id.as_deref(), Some(bob.as_str()));
        assert_eq!(sent.timestamp, Some(out.outcome.message.ts));
        let m = sent.message.unwrap();
        assert_eq!(m.attachments, to_bob.attachments, "the same pointer");
        assert_eq!(m.body.as_deref(), Some("cap"));
        assert_eq!(
            m.attachments[0].file_name.as_deref(),
            Some("notes.bin"),
            "other files keep their name"
        );
        assert_eq!(
            m.attachments[0].content_type.as_deref(),
            Some("application/octet-stream")
        );
        // No pixel size for a file that is no image or video.
        assert_eq!(
            (m.attachments[0].width, m.attachments[0].height),
            (None, None)
        );
    });
}

#[test]
fn stored_message_renders_like_received() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let a = att(png(3000), Some("x.png"), 10, 20);
        let out = send_with(&us.sender, &up, &bob, &a, Some("pic"), None, NOW, &|| false)
            .await
            .unwrap();
        let m = out.outcome.message;
        let stored = crate::receive::get_message(&us.store, &bob, &m.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored, m);
        // The record is the current version and roundtrips.
        let bytes = crate::model::encode_message(&stored).unwrap();
        assert!(matches!(
            MessageRecord::decode(&bytes).unwrap(),
            MessageRecord::V10(_)
        ));
        // What Bob received, converted by the receive path, is exactly
        // what we stored: the view (and opening) takes the same path.
        let got = bob_got(&us, &bob, 0).await;
        let received = crate::receive::attachment_ref(&got.attachments[0]).unwrap();
        assert_eq!(stored.attachments, vec![received.clone()]);
        let mut as_received = stored.clone();
        as_received.outgoing = false;
        as_received.attachments = vec![received];
        let ours = serde_json::to_value(MessageView::from(&stored)).unwrap();
        let theirs = serde_json::to_value(MessageView::from(&as_received)).unwrap();
        assert_eq!(ours["attachments"], theirs["attachments"]);
        assert_eq!(ours["attachments"][0]["contentType"], "image/png");
        assert_eq!(ours["body"], "pic");
        assert!(ours.get("notKept").is_none(), "left out when false");
        // The cdn locator is valid for the download path.
        assert!(crate::cdn::cdn_location(&stored.attachments[0]).is_ok());
        // No key, digest or CDN key in the view or Debug.
        let view = ours.to_string();
        assert!(!view.contains(KEY));
        let dbg = format!("{stored:?}");
        assert!(!dbg.contains(KEY) && !dbg.contains("x.png"), "{dbg}");
    });
}

#[test]
fn cancel_mid_upload_stores_failed_no_kept() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        with_phone(&us).await;
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let a = att(png(700_000), None, 1, 1);
        let confirmed = Cell::new(0u64);
        let progress = |n: u64| confirmed.set(n);
        let cancel = || confirmed.get() >= CHUNK as u64;
        let now_ms = || NOW;
        let ctx = UploadCtx {
            uploader: &up,
            progress: &progress,
            cancel: &cancel,
            now_ms: &now_ms,
            started: &|_| {},
        };
        let e = us
            .sender
            .send_attachment(&bob, &a, Some("never"), &Default::default(), None, &ctx)
            .await
            .unwrap_err()
            .error;
        assert!(crate::upload::is_cancelled(&e), "{e:?}");
        assert!(!up.cdn.borrow().complete);
        // Nothing sent, to anybody.
        assert!(us.server.unauth_puts.borrow().is_empty());
        assert!(us.server.puts.borrow().is_empty());
        // Stored as Failed, with a placeholder that never downloads.
        let msgs = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap();
        assert_eq!(msgs.len(), 1);
        let m = &msgs[0];
        assert_eq!(m.status, MessageStatus::Failed);
        assert_eq!(m.body, "never");
        assert_eq!(m.attachments.len(), 1);
        assert!(m.attachments[0].is_unavailable());
        assert_eq!(m.attachments[0].key, [0; 64]);
        assert_eq!(m.attachments[0].content_type, "image/png");
        assert_eq!(m.attachments[0].size, 700_000);
        assert_eq!(m.not_kept, None);
        // No plaintext anywhere in the vault: nothing kept.
        for ns in [crate::kept::NS_KEPT, crate::kept::NS_KEPT_INDEX] {
            assert!(us.store.list_with(ns, |_| Ok(())).await.unwrap().is_empty());
        }
    });
}

#[test]
fn failed_upload_stores_failed() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        // The CDN session is gone mid-upload.
        up.cdn.borrow_mut().fail_next_body = Some(404);
        let a = att(noise(1000), Some("a.txt"), 0, 0);
        let e = send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap_err();
        assert!(matches!(e, CoreError::Network(_)), "{e:?}");
        // The upload form refused: the same.
        *us.server.form.borrow_mut() = Some((500, String::new()));
        let e = send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap_err();
        assert!(matches!(e, CoreError::Network(_)), "{e:?}");
        assert_eq!(up.calls.get(), 1, "no upload without a form");
        // A 413 for the form is "too large".
        *us.server.form.borrow_mut() = Some((413, String::new()));
        let e = send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap_err();
        assert!(crate::upload::is_too_large(&e));
        assert_eq!(crate::client::send_error_code(&e), Some("too-large"));
        assert!(us.server.unauth_puts.borrow().is_empty());
        assert!(us.server.puts.borrow().is_empty());
        let msgs = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap();
        assert_eq!(msgs.len(), 3);
        for m in &msgs {
            assert_eq!(m.status, MessageStatus::Failed);
            assert_eq!(m.attachments[0].file_name.as_deref(), Some("a.txt"));
            assert!(m.attachments[0].is_unavailable());
        }
        // Errors carry no key, URL or file name.
        let text = e.to_string();
        assert!(!text.contains(KEY) && !text.contains("signal.org") && !text.contains("a.txt"));
    });
}

#[test]
fn retry_reuses_id_and_timestamp() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        up.cdn.borrow_mut().fail_next_body = Some(404);
        let a = att(png(2000), None, 4, 4);
        send_with(&us.sender, &up, &bob, &a, Some("again"), None, NOW, &|| {
            false
        })
        .await
        .unwrap_err();
        let failed = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap();
        let failed = failed[0].clone();
        assert_eq!(failed.status, MessageStatus::Failed);

        // Retried a minute later: same id and timestamp, uploaded again.
        let later = NOW + 60_000;
        let out = send_with(
            &us.sender,
            &up,
            &bob,
            &a,
            Some("again"),
            Some(&failed.id),
            later,
            &|| false,
        )
        .await
        .unwrap();
        assert!(out.uploaded);
        assert_eq!(up.calls.get(), 2);
        let m = out.outcome.message;
        assert_eq!((m.id.as_str(), m.ts), (failed.id.as_str(), failed.ts));
        assert_eq!(m.status, MessageStatus::Sent);
        assert!(!m.attachments[0].is_unavailable());
        let d = bob_got(&us, &bob, 0).await;
        assert_eq!(d.timestamp, Some(failed.ts));
        // Replaced in place: still one message, now Sent with the pointer.
        let msgs = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap();
        assert_eq!(msgs, vec![m.clone()]);
        assert!(matches!(
            &out.outcome.events[..],
            [Event::MessageUpdated { .. }]
        ));
        // A sent message is no retry target; neither is an unknown id.
        let e = send_with(&us.sender, &up, &bob, &a, None, Some(&m.id), later, &|| {
            false
        })
        .await
        .unwrap_err();
        assert!(not_found_err(&e));
        let e = send_with(&us.sender, &up, &bob, &a, None, Some("x.1"), later, &|| {
            false
        })
        .await
        .unwrap_err();
        assert!(not_found_err(&e));
        // Nor a failed text message.
        us.server.unauth_down.set(true);
        let t = us.sender.send_text(&bob, "text", later).await.unwrap_err();
        assert!(matches!(t, CoreError::Network(_)), "{t:?}");
        us.server.unauth_down.set(false);
        let text_id = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.status == MessageStatus::Failed)
            .unwrap()
            .id;
        let e = send_with(
            &us.sender,
            &up,
            &bob,
            &a,
            None,
            Some(&text_id),
            later,
            &|| false,
        )
        .await
        .unwrap_err();
        assert!(not_found_err(&e));
        assert_eq!(up.calls.get(), 2);
    });
}

/// The largest plaintext size whose encrypted, padded blob fits the cap.
fn largest_sendable() -> u32 {
    let (mut lo, mut hi) = (1u32, 101 * 1024 * 1024);
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if fits_upload(mid) { lo = mid } else { hi = mid }
    }
    lo
}

#[test]
fn exact_cap_ok_over_cap_rejected() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let max = largest_sendable();
        assert!(fits_upload(max) && !fits_upload(max + 1));
        let up = NullUp::default();
        // One byte over: refused before encryption, nothing requested or
        // stored.
        let over = att(vec![0u8; max as usize + 1], None, 0, 0);
        let e = send_with(&us.sender, &up, &bob, &over, None, None, NOW, &|| false)
            .await
            .unwrap_err();
        assert!(crate::upload::is_too_large(&e), "{e:?}");
        drop(over);
        assert!(us.server.form_gets.borrow().is_empty());
        assert!(up.lens.borrow().is_empty());
        assert!(
            crate::receive::list_messages(&us.store, &bob)
                .await
                .unwrap()
                .is_empty()
        );
        // Exactly the largest: accepted, the blob is at most 100 MiB.
        let exact = att(vec![0u8; max as usize], None, 0, 0);
        let out = send_with(&us.sender, &up, &bob, &exact, None, None, NOW, &|| false)
            .await
            .unwrap();
        assert_eq!(out.outcome.message.status, MessageStatus::Sent);
        let lens = up.lens.borrow().clone();
        assert_eq!(lens.len(), 1);
        assert!(lens[0] as u64 <= crate::attachment::MAX_UPLOAD_CIPHERTEXT_BYTES);
        assert_eq!(out.outcome.message.attachments[0].size, max);
        // Empty files are refused too.
        let e = send_with(
            &us.sender,
            &up,
            &bob,
            &att(vec![], None, 0, 0),
            None,
            None,
            NOW,
            &|| false,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, CoreError::Protocol(_)));
    });
}

#[test]
fn content_type_is_sniffed_not_trusted() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let mut pdf = b"%PDF-1.7\n".to_vec();
        pdf.extend_from_slice(&noise(500));
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        jpeg.extend_from_slice(&noise(500));
        let cases: Vec<(Vec<u8>, &str, &str, Option<&str>)> = vec![
            // (bytes, the name's claim, sent type, sent name)
            (pdf, "photo.jpg", "application/pdf", Some("photo.jpg")),
            (jpeg, "report.pdf", "image/jpeg", None),
            (
                noise(500),
                "image.png",
                "application/octet-stream",
                Some("image.png"),
            ),
        ];
        for (i, (bytes, name, want, sent_name)) in cases.into_iter().enumerate() {
            let a = att(bytes, Some(name), 100, 100);
            let out = send_with(
                &us.sender,
                &up,
                &bob,
                &a,
                None,
                None,
                NOW + i as u64,
                &|| false,
            )
            .await
            .unwrap();
            let d = bob_got(&us, &bob, i).await;
            let p = &d.attachments[0];
            assert_eq!(p.content_type.as_deref(), Some(want), "{name}");
            assert_eq!(p.file_name.as_deref(), sent_name, "{name}");
            assert_eq!(out.outcome.message.attachments[0].content_type, want);
            // No caption: no body.
            assert_eq!(d.body, None);
        }
    });
}

#[test]
fn file_name_path_stripped_and_bounded() {
    let bin = "application/octet-stream";
    assert_eq!(
        clean_file_name(Some("../../etc/passwd"), bin).as_deref(),
        Some("passwd")
    );
    assert_eq!(
        clean_file_name(Some("C:\\Users\\me\\a.doc"), bin).as_deref(),
        Some("a.doc")
    );
    assert_eq!(
        clean_file_name(Some("in\u{202e}fdp.exe"), bin).as_deref(),
        Some("infdp.exe"),
        "bidi overrides dropped"
    );
    assert_eq!(
        clean_file_name(Some("a\nb\u{0}c.txt"), bin).as_deref(),
        Some("abc.txt")
    );
    for gone in ["", "dir/", "..", ".", "  ", "\u{7}"] {
        assert_eq!(clean_file_name(Some(gone), bin), None, "{gone:?}");
    }
    assert_eq!(clean_file_name(None, bin), None);
    assert_eq!(clean_file_name(Some("a.png"), "image/png"), None);
    assert_eq!(clean_file_name(Some("a.mp4"), "video/mp4"), None);
    // Long: at most 255 bytes, the extension kept, cut at a char boundary.
    let long = format!("{}.pdf", "ä".repeat(200));
    let c = clean_file_name(Some(&long), bin).unwrap();
    assert!(c.len() <= MAX_FILE_NAME_BYTES && c.ends_with(".pdf"), "{c}");
    assert!(c.len() >= MAX_FILE_NAME_BYTES - 1);
    let c = clean_file_name(Some(&"x".repeat(400)), bin).unwrap();
    assert_eq!(c.len(), MAX_FILE_NAME_BYTES);

    // And on the wire.
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let a = att(
            noise(100),
            Some("/home/me/secret/plan\u{202e}gpj.exe"),
            0,
            0,
        );
        let out = send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap();
        let p = &bob_got(&us, &bob, 0).await.attachments[0];
        assert_eq!(p.file_name.as_deref(), Some("plangpj.exe"));
        assert_eq!(
            out.outcome.message.attachments[0].file_name.as_deref(),
            Some("plangpj.exe")
        );
        // Debug of the input shows no name.
        assert!(!format!("{a:?}").contains("plan"));
    });
}

#[test]
fn upload_not_under_gate() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let a = att(png(1000), None, 1, 1);
        send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap();
        // A retry goes the same way.
        up.cdn.borrow_mut().fail_next_body = Some(404);
        send_with(&us.sender, &up, &bob, &a, None, None, NOW + 1, &|| false)
            .await
            .unwrap_err();
        let id = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.status == MessageStatus::Failed)
            .unwrap()
            .id;
        send_with(&us.sender, &up, &bob, &a, None, Some(&id), NOW + 2, &|| {
            false
        })
        .await
        .unwrap();
        assert_eq!(*up.locks_free.borrow(), vec![true, true, true]);
    });
}

#[test]
fn one_to_one_attachment_goes_sealed_with_profile_key() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let (bob, carol) = (bob_name(), bob_name());
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let a = att(png(1000), None, 1, 1);
        send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap();
        // Sealed: envelope type 6 on the unauthenticated socket with his
        // access key; no identified PUT to him.
        let puts = us.server.unauth_puts.borrow().clone();
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].sid, bob);
        assert!(puts[0].headers.contains(&bob_access_header()));
        assert!(auth_puts_to(&us, &bob).is_empty());
        bob_got(&us, &bob, 0).await;

        // Without a profile key: identified, as texts are.
        add_bob(&us, &carol, &[1], None).await;
        send_with(&us.sender, &up, &carol, &a, None, None, NOW + 1, &|| false)
            .await
            .unwrap();
        let to_carol = auth_puts_to(&us, &carol);
        assert_eq!(to_carol.len(), 1);
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&carol], 1, &to_carol[0]).await;
        assert_eq!(data_of(&c).attachments.len(), 1);
    });
}

#[test]
fn bad_input_is_refused_before_anything() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    pool.run_until(async {
        let a = att(png(10), None, 0, 0);
        let e = send_with(&us.sender, &up, "nope", &a, None, None, NOW, &|| false)
            .await
            .unwrap_err();
        assert!(matches!(e, CoreError::Protocol(_)));
        let long = "x".repeat(2049);
        let e = send_with(
            &us.sender,
            &up,
            &bob_name(),
            &a,
            Some(&long),
            None,
            NOW,
            &|| false,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, CoreError::Protocol(_)));
        assert_eq!(up.calls.get(), 0);
        assert!(us.server.form_gets.borrow().is_empty());
    });
}

#[test]
fn identity_change_after_upload_stores_failed_for_retry() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        // No profile key: identified, and we know another identity key.
        add_bob(&us, &bob, &[1], None).await;
        let other = IdentityKeyPair::generate(&mut SystemRng);
        let mut stores = us.stores.clone();
        let addr = ProtocolAddress::new(bob.clone(), DeviceId::try_from(1u32).unwrap());
        stores
            .save_identity(&addr, other.identity_key())
            .await
            .unwrap();
        let a = att(png(1500), None, 2, 2);
        let now_ms = || NOW;
        let progress = |_n: u64| {};
        let ctx = UploadCtx {
            uploader: &up,
            progress: &progress,
            cancel: &|| false,
            now_ms: &now_ms,
            started: &|_| {},
        };
        let f = us
            .sender
            .send_attachment(&bob, &a, Some("hi"), &Default::default(), None, &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(&f.error, CoreError::Protocol(m) if m == "identity changed"),
            "{f:?}"
        );
        assert!(f.recorded);
        assert!(matches!(&f.events[..], [Event::MessageAdded { .. }, ..]));
        assert_eq!(up.calls.get(), 1);
        assert!(auth_puts_to(&us, &bob).is_empty(), "nothing sent");
        let msgs = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap();
        assert_eq!(msgs.len(), 1);
        let m = &msgs[0];
        assert_eq!(m.status, MessageStatus::Failed);
        assert!(m.attachments[0].is_unavailable());
        assert_eq!(m.attachments[0].key, [0; 64]);
        // Once the new identity is accepted, a retry sends the same file.
        stores
            .save_identity(
                &addr,
                us.server.remotes.borrow()[&bob].identity.identity_key(),
            )
            .await
            .unwrap();
        let out = send_with(
            &us.sender,
            &up,
            &bob,
            &a,
            Some("hi"),
            Some(&m.id),
            NOW + 5,
            &|| false,
        )
        .await
        .unwrap();
        assert_eq!(out.outcome.message.id, m.id);
        assert_eq!(out.outcome.message.status, MessageStatus::Sent);
    });
}

/// An uploader that waits for a signal before it accepts the blob.
struct GatedUp {
    gate: RefCell<Option<futures::channel::oneshot::Receiver<()>>>,
    calls: Cell<usize>,
}

#[async_trait(?Send)]
impl Uploader for GatedUp {
    async fn upload(
        &self,
        _form: &UploadForm,
        _ciphertext: &[u8],
        _progress: &dyn Fn(u64),
        _cancel: &dyn Fn() -> bool,
    ) -> Result<(), CoreError> {
        self.calls.set(self.calls.get() + 1);
        let gate = self.gate.borrow_mut().take();
        if let Some(g) = gate {
            let _ = g.await;
        }
        Ok(())
    }
}

#[test]
fn concurrent_retry_of_one_message_is_refused() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        up.cdn.borrow_mut().fail_next_body = Some(404);
        let a = att(png(800), None, 1, 1);
        send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap_err();
        let id = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap()[0]
            .id
            .clone();

        let (tx, rx) = futures::channel::oneshot::channel();
        let gated = GatedUp {
            gate: RefCell::new(Some(rx)),
            calls: Cell::new(0),
        };
        let first = send_with(
            &us.sender,
            &gated,
            &bob,
            &a,
            None,
            Some(&id),
            NOW + 1,
            &|| false,
        );
        let second = async {
            let r = send_started(
                &us.sender,
                &gated,
                &bob,
                &a,
                None,
                Some(&id),
                NOW + 2,
                &|| false,
            )
            .await;
            let _ = tx.send(());
            r
        };
        let (first, (second, second_started)) = futures::join!(first, second);
        // Refused before it began: never reported as started.
        assert!(second_started.is_empty(), "{second_started:?}");
        let e = second.unwrap_err();
        assert!(
            matches!(&e, CoreError::Protocol(m) if m == "retry in progress"),
            "{e:?}"
        );
        assert_eq!(gated.calls.get(), 1, "the second never uploaded");
        assert_eq!(first.unwrap().outcome.message.status, MessageStatus::Sent);
        // Done: the guard is gone (the message is sent, so nothing to retry).
        let e = send_with(
            &us.sender,
            &gated,
            &bob,
            &a,
            None,
            Some(&id),
            NOW + 3,
            &|| false,
        )
        .await
        .unwrap_err();
        assert!(not_found_err(&e), "{e:?}");
        assert!(us.sender.retries_in_progress.borrow().is_empty());
    });
}

#[test]
fn pointer_wipe_covers_key_digest_and_cdn_key() {
    let mut p = sp::AttachmentPointer {
        attachment_identifier: Some(sp::attachment_pointer::AttachmentIdentifier::CdnKey(
            KEY.into(),
        )),
        key: Some(vec![7; 64]),
        digest: Some(vec![8; 32]),
        ..Default::default()
    };
    crate::send::attachment::wipe_pointer(&mut p);
    assert!(p.key.unwrap().iter().all(|b| *b == 0));
    assert!(p.digest.unwrap().iter().all(|b| *b == 0));
    match p.attachment_identifier {
        Some(sp::attachment_pointer::AttachmentIdentifier::CdnKey(k)) => {
            assert!(!k.contains(KEY), "cdn key wiped")
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn retry_guard_uses_normalized_conversation_id() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    let bob_upper = bob.to_uppercase();
    assert_ne!(bob, bob_upper);
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        up.cdn.borrow_mut().fail_next_body = Some(404);
        let a = att(png(800), None, 1, 1);
        send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap_err();
        let id = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap()[0]
            .id
            .clone();
        let (tx, rx) = futures::channel::oneshot::channel();
        let gated = GatedUp {
            gate: RefCell::new(Some(rx)),
            calls: Cell::new(0),
        };
        let first = send_with(
            &us.sender,
            &gated,
            &bob,
            &a,
            None,
            Some(&id),
            NOW + 1,
            &|| false,
        );
        // The same conversation spelled differently is the same retry.
        let second = async {
            let r = send_with(
                &us.sender,
                &gated,
                &bob_upper,
                &a,
                None,
                Some(&id),
                NOW + 2,
                &|| false,
            )
            .await;
            let _ = tx.send(());
            r
        };
        let (first, second) = futures::join!(first, second);
        let e = second.unwrap_err();
        assert!(
            matches!(&e, CoreError::Protocol(m) if m == "retry in progress"),
            "{e:?}"
        );
        assert_eq!(gated.calls.get(), 1);
        assert_eq!(first.unwrap().outcome.message.status, MessageStatus::Sent);
        assert!(us.sender.retries_in_progress.borrow().is_empty());
    });
}

/// An uploader that, mid-upload, deletes a stored original for everyone
/// (a delete handled while the bytes go out), then accepts the blob.
struct WipeUp {
    store: Rc<crate::store::EncryptedStore<MemoryBackend>>,
    conv: String,
    id: String,
    /// Instead of deleting it: expire it by this time (`Some`) or make its
    /// record undecodable (`Some(None)`).
    spoil: Option<Option<u64>>,
}

#[async_trait(?Send)]
impl Uploader for WipeUp {
    async fn upload(
        &self,
        _form: &UploadForm,
        ciphertext: &[u8],
        progress: &dyn Fn(u64),
        _cancel: &dyn Fn() -> bool,
    ) -> Result<(), CoreError> {
        match self.spoil {
            None => super::wipe_original(&self.store, &self.conv, &self.id).await,
            Some(at) => super::spoil_original(&self.store, &self.conv, &self.id, at).await,
        }
        progress(ciphertext.len() as u64);
        Ok(())
    }
}

#[test]
fn an_original_deleted_during_the_upload_is_not_quoted() {
    use crate::model::QuoteKind;
    use crate::send::compose::Compose;
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let bob = bob_name();
    pool.run_until(async {
        with_phone(&us).await;
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let orig = super::original(&bob, &bob, T0 - 100);
        super::put_original(&us.store, &orig).await;
        let compose = Compose {
            quote: crate::receive::reply_quote(&orig),
            ranges: vec![],
        };
        let up = WipeUp {
            store: us.store.clone(),
            conv: bob.clone(),
            id: orig.id.clone(),
            spoil: None,
        };
        let a = att(png(900), None, 1, 1);
        let now_ms = move || NOW;
        let progress = |_n: u64| {};
        let started = |_: &str| {};
        let ctx = UploadCtx {
            uploader: &up,
            progress: &progress,
            cancel: &|| false,
            now_ms: &now_ms,
            started: &started,
        };
        let out = us
            .sender
            .send_attachment(&bob, &a, Some("pic"), &compose, None, &ctx)
            .await
            .map_err(|f| f.error)
            .unwrap();
        super::assert_quote_wiped(&bob_got(&us, &bob, 0).await, &bob, T0 - 100);
        let own = auth_puts_to(&us, &us.aci_str());
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&us.aci_str()], 1, &own[0]).await;
        super::assert_quote_wiped(&sent_of(&c).message.unwrap(), &bob, T0 - 100);
        let stored = crate::receive::get_message(&us.store, &bob, &out.outcome.message.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.quote.unwrap().kind, QuoteKind::Removed);
    });
}

#[test]
fn a_resend_whose_original_expired_or_rotted_meanwhile_stores_what_went_out() {
    use crate::model::QuoteKind;
    use crate::send::compose::Compose;
    let mut pool = LocalPool::new();
    // Server time NOW + SERVER_AHEAD: the sweep's clock.
    let us = pool.run_until(us_ahead());
    let bob = bob_name();
    pool.run_until(async {
        with_phone(&us).await;
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        for (i, spoil) in [Some(NOW), None].into_iter().enumerate() {
            let orig = super::original(&bob, &bob, T0 - 100 + i as u64);
            super::put_original(&us.store, &orig).await;
            let compose = Compose {
                quote: crate::receive::reply_quote(&orig),
                ranges: vec![],
            };
            // The upload's pending record is resent once the bytes are up
            // (`retry` = the pending record): meanwhile the original ran out
            // or rotted.
            let up = WipeUp {
                store: us.store.clone(),
                conv: bob.clone(),
                id: orig.id.clone(),
                spoil: Some(spoil),
            };
            let a = att(png(900), None, 1, 1);
            let now_ms = move || NOW + i as u64;
            let progress = |_n: u64| {};
            let started = |_: &str| {};
            let ctx = UploadCtx {
                uploader: &up,
                progress: &progress,
                cancel: &|| false,
                now_ms: &now_ms,
                started: &started,
            };
            let out = us
                .sender
                .send_attachment(&bob, &a, Some("pic"), &compose, None, &ctx)
                .await
                .map_err(|f| f.error)
                .unwrap();
            super::assert_quote_wiped(&bob_got(&us, &bob, i).await, &bob, orig.ts);
            let own = auth_puts_to(&us, &us.aci_str());
            {
                let remotes = us.server.remotes.borrow();
                let (_, c) = open(&us, &remotes[&us.aci_str()], 1, &own[i]).await;
                super::assert_quote_wiped(&sent_of(&c).message.unwrap(), &bob, orig.ts);
            }
            let stored = crate::receive::get_message(&us.store, &bob, &out.outcome.message.id)
                .await
                .unwrap()
                .unwrap();
            let q = stored.quote.unwrap();
            assert_eq!(q.kind, QuoteKind::Removed, "stored as sent");
            assert!(q.text.is_empty() && q.attachments.is_empty() && q.ranges.is_empty());
            // No index entry is left for the wiped copy.
            let by = crate::receive::read_quoted_by(&us.store, &orig.id)
                .await
                .unwrap();
            assert!(by.ids.is_empty(), "{:?}", by.ids.len());
        }
    });
}

// ------------------------------------------------------------ voice notes

/// `frames` MPEG-1 Layer III frames (64 kbps, 48 kHz: 192 bytes each),
/// random after each header: sniffed as `audio/mpeg`.
fn mp3(frames: usize) -> Vec<u8> {
    let mut v = vec![0u8; 192 * frames];
    SystemRng.fill_bytes(&mut v);
    for f in v.chunks_mut(192) {
        f[..4].copy_from_slice(&[0xFF, 0xFB, 0x54, 0xC4]);
    }
    v
}

fn voice_meta(waveform: &[u8], ms: u32) -> crate::model::AudioMeta {
    crate::model::AudioMeta {
        waveform: waveform.to_vec(),
        duration_ms: Some(ms),
    }
}

/// `bytes` as a voice note with `meta`: no name, no pixel size.
fn voice(bytes: Vec<u8>, meta: crate::model::AudioMeta) -> OutgoingAttachment {
    let mut a = att(bytes, None, 0, 0);
    a.voice = Some(meta);
    a
}

fn bad_voice(e: &CoreError) -> bool {
    matches!(e, CoreError::Protocol(m) if m == crate::client::ERR_BAD_VOICE)
}

#[test]
fn a_voice_note_goes_out_as_desktop_sends_it() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        with_phone(&us).await;
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let a = voice(mp3(10), voice_meta(&[1, 2, 3], 2500));
        let out = send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap();
        assert!(out.uploaded);
        let d = bob_got(&us, &bob, 0).await;
        assert_eq!(d.body, None);
        let p = &d.attachments[0];
        assert_eq!(p.content_type.as_deref(), Some("audio/mpeg"));
        assert_eq!(p.flags, Some(1), "VOICE_MESSAGE");
        assert_eq!(p.audio_waveform.as_deref(), Some(&[1u8, 2, 3][..]));
        assert_eq!(p.audio_duration_seconds, Some(2.5));
        assert_eq!(p.file_name, None);
        assert_eq!((p.width, p.height), (None, None));
        assert_eq!(p.caption, None);
        // The sync transcript carries the same pointer.
        let own = auth_puts_to(&us, &us.aci_str());
        assert_eq!(own.len(), 1);
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&us.aci_str()], 1, &own[0]).await;
        let m = sent_of(&c).message.unwrap();
        assert_eq!(m.attachments, d.attachments, "the same pointer");
        // Stored with its metadata, as a received one would be.
        let sent = out.outcome.message;
        assert_eq!(
            sent.attachments[0].audio,
            Some(voice_meta(&[1, 2, 3], 2500))
        );
        assert_eq!(sent.attachments[0].flags, 1);
        let stored = crate::receive::get_message(&us.store, &bob, &sent.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored, sent);
        let view = serde_json::to_value(MessageView::from(&stored)).unwrap();
        let v = &view["attachments"][0];
        assert_eq!(v["voice"], true);
        assert_eq!(v["waveform"], json!([1, 2, 3]));
        assert_eq!(v["durationMs"], 2500);
        // An empty waveform is left out of the pointer; the duration goes.
        let a = voice(mp3(3), voice_meta(&[], 1000));
        send_with(&us.sender, &up, &bob, &a, None, None, NOW + 1, &|| false)
            .await
            .unwrap();
        let d = bob_got(&us, &bob, 1).await;
        assert_eq!(d.attachments[0].audio_waveform, None);
        assert_eq!(d.attachments[0].audio_duration_seconds, Some(1.0));
        // An ordinary file carries no flag and no audio fields.
        let a = att(mp3(3), Some("song.mp3"), 0, 0);
        send_with(&us.sender, &up, &bob, &a, None, None, NOW + 2, &|| false)
            .await
            .unwrap();
        let d = bob_got(&us, &bob, 2).await;
        let p = &d.attachments[0];
        assert_eq!(p.content_type.as_deref(), Some("audio/mpeg"));
        assert_eq!(p.file_name.as_deref(), Some("song.mp3"));
        assert_eq!(
            (p.flags, p.audio_waveform.as_ref(), p.audio_duration_seconds),
            (None, None, None)
        );
    });
}

#[test]
fn a_failed_voice_note_shows_its_player_and_a_retry_resends_its_meta() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        up.cdn.borrow_mut().fail_next_body = Some(404);
        let bytes = mp3(10);
        let a = voice(bytes.clone(), voice_meta(&[9, 8], 4200));
        send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap_err();
        let failed = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap()
            .remove(0);
        assert_eq!(failed.status, MessageStatus::Failed);
        let p = &failed.attachments[0];
        assert!(p.is_unavailable());
        assert_eq!(p.flags, 1);
        assert_eq!(p.audio, Some(voice_meta(&[9, 8], 4200)));
        let view = serde_json::to_value(MessageView::from(&failed)).unwrap();
        assert_eq!(view["attachments"][0]["waveform"], json!([9, 8]));
        assert_eq!(view["attachments"][0]["durationMs"], 4200);
        // The retry brings no metadata of its own: the stored one goes.
        let again = att(bytes.clone(), None, 0, 0);
        let out = send_with(
            &us.sender,
            &up,
            &bob,
            &again,
            None,
            Some(&failed.id),
            NOW + 60_000,
            &|| false,
        )
        .await
        .unwrap();
        assert_eq!(out.outcome.message.id, failed.id);
        let d = bob_got(&us, &bob, 0).await;
        let p = &d.attachments[0];
        assert_eq!(p.flags, Some(1));
        assert_eq!(p.audio_waveform.as_deref(), Some(&[9u8, 8][..]));
        assert_eq!(p.audio_duration_seconds, Some(4.2));
        assert_eq!(
            out.outcome.message.attachments[0].audio,
            Some(voice_meta(&[9, 8], 4200))
        );
        // A retry of a voice note is checked as one: not with other bytes.
        up.cdn.borrow_mut().fail_next_body = Some(404);
        send_with(&us.sender, &up, &bob, &a, None, None, NOW + 1, &|| false)
            .await
            .unwrap_err();
        let failed = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.status == MessageStatus::Failed)
            .unwrap();
        let calls = up.calls.get();
        let e = send_with(
            &us.sender,
            &up,
            &bob,
            &att(png(100), None, 0, 0),
            None,
            Some(&failed.id),
            NOW + 60_000,
            &|| false,
        )
        .await
        .unwrap_err();
        assert!(bad_voice(&e), "{e:?}");
        assert_eq!(up.calls.get(), calls, "nothing uploaded");
    });
}

#[test]
fn a_voice_note_from_the_vendored_lame_encoder_is_sent_as_a_voice_note() {
    // The shell's real encoder output (not synthetic frames) passes the core's
    // sniff and voice checks (final review M7).
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        with_phone(&us).await;
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let bytes = crate::sniff::tests::LAME_VOICE_NOTE.to_vec();
        let a = voice(bytes, voice_meta(&[0, 128, 255], 300));
        let out = send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap();
        assert!(out.uploaded);
        let p = &bob_got(&us, &bob, 0).await.attachments[0];
        assert_eq!(p.content_type.as_deref(), Some("audio/mpeg"));
        assert_eq!(p.flags, Some(1), "VOICE_MESSAGE");
        assert_eq!(p.audio_duration_seconds, Some(0.3));
        assert_eq!(out.outcome.message.attachments[0].flags, 1);
    });
}

#[test]
fn a_voice_note_that_is_not_mp3_or_has_a_caption_is_refused() {
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let meta = voice_meta(&[1, 2, 3], 2500);
        let named = {
            let mut a = voice(mp3(4), meta.clone());
            a.file_name = Some("note.mp3".into());
            a
        };
        let cases: Vec<(OutgoingAttachment, Option<&str>)> = vec![
            (voice(png(1000), meta.clone()), None),
            (voice(noise(1000), meta.clone()), None),
            (voice(mp3(4), meta.clone()), Some("hello")),
            (voice(mp3(4), meta.clone()), Some("")),
            (named, None),
        ];
        for (a, caption) in &cases {
            let e = send_with(&us.sender, &up, &bob, a, *caption, None, NOW, &|| false)
                .await
                .unwrap_err();
            assert!(bad_voice(&e), "{a:?} {caption:?}: {e:?}");
        }
        // Nothing stored, nothing uploaded, nothing sent.
        assert!(
            crate::receive::list_messages(&us.store, &bob)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(up.calls.get(), 0);
        assert!(us.server.form_gets.borrow().is_empty());
        assert!(us.server.unauth_puts.borrow().is_empty());
    });
    // The shell's JSON: durations out of range, NaN (no JSON number: null)
    // and anything malformed are refused with the fixed text.
    use crate::client::{MAX_VOICE_SECONDS, VoiceIn, parse_voice};
    let ok = parse_voice(r#"{"waveform":[1,2,3],"durationS":2.5}"#).unwrap();
    assert_eq!(
        ok,
        VoiceIn {
            waveform: vec![1, 2, 3],
            duration_s: 2.5
        }
    );
    let full = format!(
        r#"{{"waveform":[{}],"durationS":{MAX_VOICE_SECONDS}}}"#,
        vec!["255"; 100].join(",")
    );
    assert_eq!(parse_voice(&full).unwrap().waveform, vec![255; 100]);
    assert_eq!(
        parse_voice(r#"{"waveform":[],"durationS":0.001}"#)
            .unwrap()
            .waveform,
        Vec::<u8>::new()
    );
    let long = format!(
        r#"{{"waveform":[{}],"durationS":1}}"#,
        vec!["1"; 101].join(",")
    );
    let huge = format!(r#"{{"waveform":[1],"durationS":1{}}}"#, " ".repeat(1024));
    for bad in [
        r#"{"waveform":[1],"durationS":0}"#,
        // Positive, but 0 ms once rounded.
        r#"{"waveform":[1],"durationS":1e-300}"#,
        r#"{"waveform":[1],"durationS":0.0004}"#,
        r#"{"waveform":[1],"durationS":-1}"#,
        r#"{"waveform":[1],"durationS":null}"#,
        r#"{"waveform":[1],"durationS":4000}"#,
        r#"{"waveform":[1],"durationS":3601.01}"#,
        r#"{"waveform":[1],"durationS":1e400}"#,
        r#"{"waveform":[1],"durationS":"2"}"#,
        r#"{"waveform":[1]}"#,
        r#"{"durationS":1}"#,
        r#"{"waveform":[256],"durationS":1}"#,
        r#"{"waveform":[-1],"durationS":1}"#,
        r#"{"waveform":[1],"durationS":1,"extra":0}"#,
        r#"{"waveform":[1],"duration_s":1}"#,
        "null",
        "[]",
        "",
        long.as_str(),
        huge.as_str(),
    ] {
        let r = parse_voice(bad);
        assert!(matches!(&r, Err(e) if bad_voice(e)), "{bad:.80}: {r:?}");
    }
    // The refusal crosses to the UI as its fixed text.
    let t = crate::client::attachment_send_error_text(&CoreError::Protocol(
        crate::client::ERR_BAD_VOICE.into(),
    ));
    assert_eq!(t, "bad voice note");
    assert!(crate::client::ATTACHMENT_SEND_ERRORS.contains(&t.as_str()));
}

#[test]
fn a_voice_note_out_of_bounds_from_rust_is_refused() {
    // `OutgoingAttachment::voice` is bounds-checked by the send itself, not
    // only by `parse_voice`: at most 100 waveform bytes, 1 ms ..= 3601 s.
    let mut pool = LocalPool::new();
    let us = pool.run_until(us_ahead());
    let up = CdnUp::new(&pool, us.sender.receiver.clone());
    let bob = bob_name();
    pool.run_until(async {
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        let bad = [
            voice_meta(&[1; 101], 1000),
            voice_meta(&[1], 0),
            voice_meta(&[1], 3_601_001),
            crate::model::AudioMeta {
                waveform: vec![1],
                duration_ms: None,
            },
        ];
        for meta in bad {
            let a = voice(mp3(4), meta.clone());
            let e = send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
                .await
                .unwrap_err();
            assert!(bad_voice(&e), "{meta:?}: {e:?}");
        }
        assert!(
            crate::receive::list_messages(&us.store, &bob)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(up.calls.get(), 0);
        assert!(us.server.form_gets.borrow().is_empty());
        // The edges go.
        let a = voice(mp3(4), voice_meta(&[255; 100], 3_601_000));
        send_with(&us.sender, &up, &bob, &a, None, None, NOW, &|| false)
            .await
            .unwrap();
        let a = voice(mp3(4), voice_meta(&[], 1));
        send_with(&us.sender, &up, &bob, &a, None, None, NOW + 1, &|| false)
            .await
            .unwrap();
        let d = bob_got(&us, &bob, 1).await;
        assert_eq!(d.attachments[0].audio_duration_seconds, Some(0.001));
    });
}

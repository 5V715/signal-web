// SPDX-License-Identifier: AGPL-3.0-only

//! Streaming AES-256-CBC (PKCS#7) decryption, gunzip and varint-delimited frame
//! decoding over a MAC-verified byte slice. Only constructed by
//! [`super::frames`] after [`super::verify_archive`] succeeded.

use std::io::{self, BufRead, Read};

use aes::Aes256;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecryptMut, KeyIvInit};
use flate2::bufread::GzDecoder;
use prost::Message as _;
use zeroize::{Zeroize, Zeroizing};

use super::{BLOCK_LEN, BackupError, Frame, MAX_FRAME_BYTES, proto};

/// Ciphertext decrypted per refill.
const CHUNK: usize = 64 * 1024;
const _: () = assert!(CHUNK.is_multiple_of(BLOCK_LEN));

/// Decrypts `rest` chunk by chunk; strips and checks PKCS#7 on the last block.
/// The plaintext buffer is zeroized on every refill and on drop.
struct CbcReader<'a> {
    cipher: cbc::Decryptor<Aes256>,
    rest: &'a [u8],
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    bad_padding: bool,
}

impl<'a> CbcReader<'a> {
    fn refill(&mut self) -> io::Result<()> {
        self.buf.zeroize();
        self.pos = 0;
        let n = self.rest.len().min(CHUNK);
        let (chunk, rest) = self.rest.split_at(n);
        self.rest = rest;
        self.buf.extend_from_slice(chunk);
        // Never a partial block: `check_len` makes the body a block multiple and
        // CHUNK is one too. Should that ever break, fail rather than drop bytes.
        if !self.buf.len().is_multiple_of(BLOCK_LEN) {
            self.buf.zeroize();
            return Err(io::Error::new(io::ErrorKind::InvalidData, "partial block"));
        }
        let (blocks, remainder) = self.buf.as_chunks_mut::<BLOCK_LEN>();
        debug_assert!(remainder.is_empty());
        for block in blocks {
            self.cipher
                .decrypt_block_mut(GenericArray::from_mut_slice(block));
        }
        if self.rest.is_empty() {
            // Last block: PKCS#7. The MAC has verified, so this is not an oracle.
            let pad = usize::from(*self.buf.last().unwrap_or(&0));
            let ok = (1..=BLOCK_LEN).contains(&pad)
                && pad <= self.buf.len()
                && self.buf[self.buf.len() - pad..]
                    .iter()
                    .all(|&b| usize::from(b) == pad);
            if !ok {
                self.bad_padding = true;
                self.buf.zeroize();
                return Err(io::Error::new(io::ErrorKind::InvalidData, "padding"));
            }
            let keep = self.buf.len() - pad;
            self.buf[keep..].zeroize();
            self.buf.truncate(keep);
        }
        Ok(())
    }
}

impl BufRead for CbcReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.pos == self.buf.len() && !self.rest.is_empty() {
            self.refill()?;
        }
        Ok(&self.buf[self.pos..])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.buf.len());
    }
}

impl Read for CbcReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let avail = self.fill_buf()?;
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

/// Caps the total bytes read from `inner`; reads at most one byte past `limit`.
struct Limited<R> {
    inner: R,
    total: u64,
    limit: u64,
    exceeded: bool,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let allowed = (self.limit - self.total.min(self.limit)).saturating_add(1);
        let n = out
            .len()
            .min(usize::try_from(allowed).unwrap_or(usize::MAX));
        let got = self.inner.read(&mut out[..n])?;
        self.total += got as u64;
        if self.total > self.limit {
            self.exceeded = true;
            return Err(io::Error::other("decompressed size limit"));
        }
        Ok(got)
    }
}

/// Streaming iterator over a verified archive's frames: `(index, Frame)`, the
/// `BackupInfo` first (index 0). Fused: after an error or the end it yields `None`.
pub struct FrameIter<'a> {
    src: Limited<GzDecoder<CbcReader<'a>>>,
    /// One frame's plaintext; zeroized after each decode and on drop.
    buf: Zeroizing<Vec<u8>>,
    index: u64,
    done: bool,
}

impl std::fmt::Debug for FrameIter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameIter")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

impl<'a> FrameIter<'a> {
    pub(super) fn new(
        aes_key: &[u8; 32],
        iv: &[u8],
        body: &'a [u8],
        max_decompressed: u64,
    ) -> Result<Self, BackupError> {
        let cipher = cbc::Decryptor::<Aes256>::new_from_slices(aes_key, iv)
            .map_err(|_| BackupError::Crypto)?;
        let cbc = CbcReader {
            cipher,
            rest: body,
            buf: Zeroizing::new(Vec::with_capacity(CHUNK)),
            pos: 0,
            bad_padding: false,
        };
        Ok(Self {
            src: Limited {
                inner: GzDecoder::new(cbc),
                total: 0,
                limit: max_decompressed,
                exceeded: false,
            },
            buf: Zeroizing::new(Vec::new()),
            index: 0,
            done: false,
        })
    }

    /// The decompression cap this iterator reads with.
    #[cfg(test)]
    pub(super) fn limit(&self) -> u64 {
        self.src.limit
    }

    /// Maps a read error to the cause recorded by the layer that raised it.
    fn io_error(&self, e: &io::Error) -> BackupError {
        if self.src.exceeded {
            BackupError::TooLarge
        } else if self.src.inner.get_ref().bad_padding {
            BackupError::Crypto
        } else if e.kind() == io::ErrorKind::UnexpectedEof {
            BackupError::Format("truncated frame")
        } else {
            BackupError::Format("bad compressed stream")
        }
    }

    /// Reads one byte; `Ok(None)` at a clean end of stream.
    fn read_byte(&mut self) -> Result<Option<u8>, BackupError> {
        let mut b = [0u8; 1];
        loop {
            match self.src.read(&mut b) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(b[0])),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(self.io_error(&e)),
            }
        }
    }

    /// Reads a frame-length varint; `Ok(None)` at a clean end before its first byte.
    fn read_len(&mut self) -> Result<Option<u64>, BackupError> {
        let mut value: u64 = 0;
        for i in 0..10 {
            let Some(b) = self.read_byte()? else {
                return if i == 0 {
                    Ok(None)
                } else {
                    Err(BackupError::Format("truncated frame"))
                };
            };
            if i == 9 && b > 1 {
                return Err(BackupError::Format("bad frame length"));
            }
            value |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(Some(value));
            }
        }
        Err(BackupError::Format("bad frame length"))
    }

    fn next_frame(&mut self) -> Result<Option<Frame>, BackupError> {
        let Some(len) = self.read_len()? else {
            return if self.index == 0 {
                Err(BackupError::Format("missing backup info"))
            } else {
                Ok(None)
            };
        };
        if len > MAX_FRAME_BYTES {
            return Err(BackupError::Format("frame too large"));
        }
        // len <= 4 MiB fits usize on every target.
        self.buf.resize(len as usize, 0);
        let result = match self.src.read_exact(&mut self.buf[..]) {
            Err(e) => Err(self.io_error(&e)),
            Ok(()) if self.index == 0 => proto::BackupInfo::decode(&self.buf[..])
                .map(Frame::Info)
                .map_err(|_| BackupError::Format("bad backup info")),
            Ok(()) => proto::Frame::decode(&self.buf[..])
                .map(|f| Frame::Item(Box::new(f)))
                .map_err(|_| BackupError::Format("bad frame")),
        };
        self.buf.as_mut_slice().zeroize();
        self.buf.clear();
        result.map(Some)
    }
}

impl Iterator for FrameIter<'_> {
    type Item = Result<(u64, Frame), BackupError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.next_frame() {
            Ok(Some(frame)) => {
                let index = self.index;
                self.index += 1;
                Some(Ok((index, frame)))
            }
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

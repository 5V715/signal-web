// SPDX-License-Identifier: AGPL-3.0-only

//! A strict protobuf wire reader for the pin write ([`super::write`]):
//! it splits a message into its fields without decoding them, so the write
//! can copy every field it does not change byte for byte, unknown ones
//! included, and in their order.
//!
//! [`fields`] accepts wire types 0 (varint), 1 (fixed64), 2 (LEN) and 5
//! (fixed32) only; the group types 3 and 4 and the unused 6 and 7 are a
//! [`WireError`]. A varint has at most 10 bytes and fits a `u64` (a 10th
//! byte above 1 overflows); field numbers run 1..=536 870 911; a length
//! must fit the rest of the buffer. Non-canonical (overlong) varints are
//! accepted: their bytes are copied as they are.

use std::fmt;
use zeroize::Zeroizing;

/// The largest protobuf field number (2^29 - 1).
const MAX_FIELD: u64 = 536_870_911;
/// Longest varint of a `u64`.
const MAX_VARINT: usize = 10;

/// A buffer that is not a message [`fields`] reads exactly. Carries
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WireError;

/// One field of a message: its `number` and `wire` type, `bytes` the whole
/// field (tag included) and `payload` its value bytes (for LEN, without
/// the length; for a varint, the varint bytes). `Debug` prints the number,
/// the wire type and the lengths only (a field may hold a key).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Field<'a> {
    pub number: u32,
    pub wire: u8,
    pub bytes: &'a [u8],
    pub payload: &'a [u8],
}

impl fmt::Debug for Field<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("number", &self.number)
            .field("wire", &self.wire)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl Field<'_> {
    /// The value of a varint field (wire type 0); any other is a
    /// [`WireError`].
    pub(crate) fn varint(&self) -> Result<u64, WireError> {
        if self.wire != 0 {
            return Err(WireError);
        }
        Ok(read_varint(self.payload, 0)?.0)
    }
}

/// The varint at `buf[pos..]` and the position after it.
fn read_varint(buf: &[u8], mut pos: usize) -> Result<(u64, usize), WireError> {
    let mut v = 0u64;
    for i in 0..MAX_VARINT {
        let b = *buf.get(pos).ok_or(WireError)?;
        pos += 1;
        if i == MAX_VARINT - 1 && b > 1 {
            return Err(WireError);
        }
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Ok((v, pos));
        }
    }
    Err(WireError)
}

/// `n` more bytes from `pos`: the end position, if it fits `buf`.
fn take(buf: &[u8], pos: usize, n: u64) -> Result<usize, WireError> {
    let n = usize::try_from(n).map_err(|_| WireError)?;
    let end = pos.checked_add(n).ok_or(WireError)?;
    if end > buf.len() {
        return Err(WireError);
    }
    Ok(end)
}

/// The fields of `buf`, in order (see the module docs for what is
/// accepted). An empty buffer has none.
pub(crate) fn fields(buf: &[u8]) -> Result<Vec<Field<'_>>, WireError> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let start = pos;
        let (tag, after_tag) = read_varint(buf, pos)?;
        let number = tag >> 3;
        if !(1..=MAX_FIELD).contains(&number) {
            return Err(WireError);
        }
        let wire = (tag & 7) as u8;
        let (payload_start, end) = match wire {
            0 => (after_tag, read_varint(buf, after_tag)?.1),
            1 => (after_tag, take(buf, after_tag, 8)?),
            2 => {
                let (len, after_len) = read_varint(buf, after_tag)?;
                (after_len, take(buf, after_len, len)?)
            }
            5 => (after_tag, take(buf, after_tag, 4)?),
            _ => return Err(WireError),
        };
        out.push(Field {
            number: u32::try_from(number).map_err(|_| WireError)?,
            wire,
            bytes: &buf[start..end],
            payload: &buf[payload_start..end],
        });
        pos = end;
    }
    Ok(out)
}

/// `v` as a protobuf varint, appended to `out`.
fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// Field `number` as a varint holding `v` (canonical encoding).
pub(crate) fn varint_field(number: u32, v: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * MAX_VARINT);
    put_varint(&mut out, u64::from(number) << 3);
    put_varint(&mut out, v);
    out
}

/// Field `number` as LEN holding `payload`, in a zeroizing buffer
/// allocated at its final size (the payload may be a plaintext).
pub(crate) fn len_field(number: u32, payload: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(2 * MAX_VARINT + payload.len()));
    put_varint(&mut out, (u64::from(number) << 3) | 2);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

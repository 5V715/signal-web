// SPDX-License-Identifier: AGPL-3.0-only

//! The content type of an outgoing attachment, from its magic bytes. The
//! caller's MIME type is never trusted: what is not recognized here is
//! sent as `application/octet-stream`.
//!
//! Recognized: JPEG, PNG, GIF (87a/89a), WebP (RIFF/WEBP), TIFF (both byte
//! orders), PDF, WebM (EBML with DocType `webm`; other Matroska files are
//! not recognized), and ISO base media files by their `ftyp` box: HEIC,
//! AVIF, MP4 and QuickTime. The `ftyp` box is read strictly: its size must
//! be at least 16, a multiple of 4 past the major brand, and inside the
//! file. A generic HEIF/ISO major brand (`mif1`, `msf1`, `isom`, ...) is
//! resolved through the compatible brands (AVIF and HEIC before MP4).
//! MP3 (`audio/mpeg`, what Desktop sends a voice note as) by a leading
//! ID3v2 tag or by its MPEG audio Layer III frame headers ([`mp3`]).

/// The sniffed type of `bytes`, or `None` (send as
/// `application/octet-stream`).
pub fn sniff(bytes: &[u8]) -> Option<&'static str> {
    let starts = |m: &[u8]| bytes.starts_with(m);
    if starts(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if starts(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if starts(b"GIF87a") || starts(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && starts(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if starts(b"II*\0") || starts(b"MM\0*") {
        return Some("image/tiff");
    }
    if starts(b"%PDF-") {
        return Some("application/pdf");
    }
    if starts(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return webm(bytes);
    }
    if let Some(t) = mp3(bytes) {
        return Some(t);
    }
    ftyp(bytes)
}

/// MP3: an ID3v2 tag (`ID3`, a major version 2..=4, a revision and a
/// flags byte, then a four-byte syncsafe size, each byte `< 0x80`), or an
/// MPEG audio Layer III frame header at 0 ([`mpeg_frame_len`]). When the
/// file is longer than that frame, a second frame header must follow at
/// the frame's length.
fn mp3(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 10
        && bytes.starts_with(b"ID3")
        && (2..=4).contains(&bytes[3])
        && bytes[6..10].iter().all(|b| *b < 0x80)
    {
        return Some("audio/mpeg");
    }
    let len = mpeg_frame_len(bytes)?;
    if bytes.len() > len {
        mpeg_frame_len(&bytes[len..])?;
    }
    Some("audio/mpeg")
}

/// The length in bytes of the MPEG audio Layer III frame whose header
/// starts `bytes`, or `None` if it starts with none: the 11 sync bits, a
/// version that is not the reserved `01`, layer bits `01` (Layer III), a
/// bitrate index `1..=14` (neither "free" nor "bad") and a sample-rate
/// index that is not the reserved `11`. The length is `144 * bitrate /
/// rate + padding` for MPEG-1, `72 * bitrate / rate + padding` for MPEG-2
/// and 2.5 (the standard tables, bitrate in bit/s).
fn mpeg_frame_len(bytes: &[u8]) -> Option<usize> {
    const KBPS_V1: [u32; 15] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const KBPS_V2: [u32; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    let &[b0, b1, b2, ..] = bytes.get(..4)? else {
        return None;
    };
    let version = (b1 >> 3) & 0b11;
    let layer = (b1 >> 1) & 0b11;
    let bitrate = usize::from(b2 >> 4);
    let rate = usize::from((b2 >> 2) & 0b11);
    if b0 != 0xFF || b1 & 0xE0 != 0xE0 || version == 0b01 || layer != 0b01 {
        return None;
    }
    if !(1..=14).contains(&bitrate) || rate == 0b11 {
        return None;
    }
    let padding = u32::from((b2 >> 1) & 1);
    let (kbps, hz, per) = match version {
        0b11 => (KBPS_V1[bitrate], [44_100, 48_000, 32_000][rate], 144),
        0b10 => (KBPS_V2[bitrate], [22_050, 24_000, 16_000][rate], 72),
        _ => (KBPS_V2[bitrate], [11_025, 12_000, 8_000][rate], 72),
    };
    usize::try_from(per * kbps * 1000 / hz + padding).ok()
}

/// WebM: the EBML header's DocType element (`42 82`, a 1-byte size of 4)
/// says `webm`, within the header.
fn webm(bytes: &[u8]) -> Option<&'static str> {
    const DOCTYPE: &[u8] = b"\x42\x82\x84webm";
    let head = &bytes[..bytes.len().min(64)];
    head.windows(DOCTYPE.len())
        .any(|w| w == DOCTYPE)
        .then_some("video/webm")
}

/// An ISO base media file by its leading `ftyp` box.
fn ftyp(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 16 || &bytes[4..8] != b"ftyp" {
        return None;
    }
    let size = u32::from_be_bytes(bytes[0..4].try_into().ok()?) as usize;
    if size < 16 || size > bytes.len() || !(size - 16).is_multiple_of(4) {
        return None;
    }
    let major: [u8; 4] = bytes[8..12].try_into().ok()?;
    // bytes[12..16] is the minor version.
    // Whole 4-byte brands only (`size - 16` is a multiple of 4 anyway).
    let compatible = bytes[16..size].as_chunks::<4>().0.iter().map(|b| &b[..]);
    let brands = std::iter::once(&major[..]).chain(compatible);
    let mut found = None::<&'static str>;
    for b in brands {
        let t = match b {
            b"avif" | b"avis" => Some((0, "image/avif")),
            b"heic" | b"heix" | b"heim" | b"heis" | b"hevc" | b"hevx" => Some((1, "image/heic")),
            b"qt  " => Some((2, "video/quicktime")),
            b"isom" | b"iso2" | b"iso4" | b"iso5" | b"iso6" | b"mp41" | b"mp42" | b"avc1"
            | b"dash" | b"M4V " => Some((3, "video/mp4")),
            _ => None,
        };
        // The major brand decides when it is specific; a generic one
        // (`mif1`, `msf1`, an ISO brand) defers to the most specific
        // compatible brand.
        if let Some((rank, t)) = t {
            if b == major && rank <= 2 {
                return Some(t);
            }
            let better = match found {
                None => true,
                Some(f) => rank < rank_of(f),
            };
            if better {
                found = Some(t);
            }
        }
    }
    found
}

fn rank_of(t: &str) -> u8 {
    match t {
        "image/avif" => 0,
        "image/heic" => 1,
        "video/quicktime" => 2,
        _ => 3,
    }
}

/// Whether `content_type` is an image or a video (their file names are
/// not sent, as Desktop does).
pub fn is_visual_media(content_type: &str) -> bool {
    content_type.starts_with("image/") || content_type.starts_with("video/")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn ftyp_box(major: &[u8; 4], compat: &[&[u8; 4]]) -> Vec<u8> {
        let size = 16 + 4 * compat.len();
        let mut v = (size as u32).to_be_bytes().to_vec();
        v.extend_from_slice(b"ftyp");
        v.extend_from_slice(major);
        v.extend_from_slice(&[0, 0, 0, 0]);
        for c in compat {
            v.extend_from_slice(*c);
        }
        v.extend_from_slice(b"\0\0\0\x08free");
        v
    }

    #[test]
    fn recognizes_each_type() {
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10], "image/jpeg"),
            (b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec(), "image/png"),
            (b"GIF89a\x01\0\x01\0".to_vec(), "image/gif"),
            (b"GIF87a\x01\0\x01\0".to_vec(), "image/gif"),
            (b"RIFF\x24\0\0\0WEBPVP8 ".to_vec(), "image/webp"),
            (b"II*\0\x08\0\0\0".to_vec(), "image/tiff"),
            (b"MM\0*\0\0\0\x08".to_vec(), "image/tiff"),
            (b"%PDF-1.7\n".to_vec(), "application/pdf"),
            (
                b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\x82\x84webm\x42\x87".to_vec(),
                "video/webm",
            ),
            (ftyp_box(b"heic", &[b"mif1", b"heic"]), "image/heic"),
            (ftyp_box(b"mif1", &[b"mif1", b"heic"]), "image/heic"),
            (ftyp_box(b"avif", &[b"mif1", b"avif"]), "image/avif"),
            (
                ftyp_box(b"mif1", &[b"avif", b"mif1", b"miaf"]),
                "image/avif",
            ),
            (ftyp_box(b"isom", &[b"isom", b"iso2", b"mp41"]), "video/mp4"),
            (ftyp_box(b"mp42", &[b"mp42", b"isom"]), "video/mp4"),
            (ftyp_box(b"qt  ", &[b"qt  "]), "video/quicktime"),
        ];
        for (bytes, want) in cases {
            assert_eq!(sniff(&bytes), Some(want), "{want}");
        }
    }

    #[test]
    fn unknown_and_malformed_are_none() {
        let none: Vec<Vec<u8>> = vec![
            vec![],
            b"hello world".to_vec(),
            vec![0xFF, 0xD8],
            b"RIFF\x24\0\0\0WAVEfmt ".to_vec(),
            b"GIF90a".to_vec(),
            // Matroska, not WebM.
            b"\x1a\x45\xdf\xa3\x9f\x42\x82\x88matroska".to_vec(),
            // ftyp: unknown brands, bad sizes.
            ftyp_box(b"M4A ", &[b"M4A "]),
            ftyp_box(b"mif1", &[b"mif1"]),
            {
                let mut b = ftyp_box(b"isom", &[b"isom"]);
                b[3] = 200; // past the end
                b
            },
            {
                let mut b = ftyp_box(b"isom", &[b"isom"]);
                b[3] = 18; // not a multiple of 4 past the header
                b
            },
            {
                let mut b = ftyp_box(b"isom", &[]);
                b[3] = 8; // smaller than the header
                b
            },
            b"<html><body>".to_vec(),
        ];
        for bytes in none {
            assert_eq!(sniff(&bytes), None, "{bytes:?}");
        }
    }

    /// An MPEG-1 Layer III frame header (no CRC): 64 kbps at 48 kHz, no
    /// padding, mono (`FF FB 54 C4`): a frame of 144 * 64000 / 48000 = 192
    /// bytes.
    const MP3_FRAME: [u8; 4] = [0xFF, 0xFB, 0x54, 0xC4];

    fn mp3_frames(n: usize) -> Vec<u8> {
        let mut v = Vec::new();
        for _ in 0..n {
            let mut f = vec![0u8; 192];
            f[..4].copy_from_slice(&MP3_FRAME);
            v.extend_from_slice(&f);
        }
        v
    }

    /// A voice note as the shell records it: the vendored LAME build
    /// (`web/vendor/lame`) at the recorder's settings, its LAME tag frame
    /// over the first frame (`testdata/README.md` says how it is made).
    pub(crate) const LAME_VOICE_NOTE: &[u8] = include_bytes!("testdata/voice-lame.mp3");

    #[test]
    fn sniffs_the_vendored_lame_encoders_output() {
        let mp3 = LAME_VOICE_NOTE;
        assert!(mp3.len() < 8 * 1024, "small: {}", mp3.len());
        assert_eq!(sniff(mp3), Some("audio/mpeg"));
        // No ID3 tag: it is the frame-header rule that accepts it. The LAME
        // tag frame (Xing "Info" or "Xing", then "LAME") is the first frame.
        assert!(!mp3.starts_with(b"ID3"));
        let first = mpeg_frame_len(mp3).expect("a Layer III frame at 0");
        let tag = &mp3[..first];
        assert!(
            tag.windows(4).any(|w| w == b"Info" || w == b"Xing"),
            "the Xing/Info tag"
        );
        assert!(tag.windows(4).any(|w| w == b"LAME"), "the LAME tag");
        // Every frame header follows the one before at its length, to the end.
        let mut at = 0;
        let mut frames = 0;
        while at < mp3.len() {
            at += mpeg_frame_len(&mp3[at..]).expect("a frame header");
            frames += 1;
        }
        assert_eq!(at, mp3.len(), "whole frames only");
        assert!(frames > 3, "{frames} frames");
    }

    #[test]
    fn sniffs_mp3_by_id3_or_two_frame_headers() {
        // An ID3v2.3 tag (syncsafe size 10), then anything.
        let mut id3 = b"ID3\x03\0\0\0\0\0\x0a".to_vec();
        id3.extend_from_slice(&[0; 10]);
        id3.extend_from_slice(&mp3_frames(1));
        assert_eq!(sniff(&id3), Some("audio/mpeg"));
        for major in [2, 4] {
            let mut t = id3.clone();
            t[3] = major;
            assert_eq!(sniff(&t), Some("audio/mpeg"), "ID3v2.{major}");
        }
        // Two MPEG-1 Layer III frames, the second at the frame length.
        assert_eq!(sniff(&mp3_frames(2)), Some("audio/mpeg"));
        // One whole frame is the whole file: nothing to check after it.
        assert_eq!(sniff(&mp3_frames(1)), Some("audio/mpeg"));
        // With padding the second frame is a byte later.
        let mut padded = vec![0u8; 193];
        padded[..4].copy_from_slice(&[0xFF, 0xFB, 0x56, 0xC4]);
        padded.extend_from_slice(&mp3_frames(1));
        assert_eq!(sniff(&padded), Some("audio/mpeg"));
        // MPEG-2 (24 kHz, 32 kbps): 72 * 32000 / 24000 = 96 bytes.
        let mut mpeg2 = Vec::new();
        for _ in 0..2 {
            let mut f = vec![0u8; 96];
            f[..4].copy_from_slice(&[0xFF, 0xF3, 0x44, 0xC4]);
            mpeg2.extend_from_slice(&f);
        }
        assert_eq!(sniff(&mpeg2), Some("audio/mpeg"));
        // MPEG-2.5 (8 kHz, 8 kbps): 72 * 8000 / 8000 = 72 bytes.
        let mut mpeg25 = Vec::new();
        for _ in 0..2 {
            let mut f = vec![0u8; 72];
            f[..4].copy_from_slice(&[0xFF, 0xE3, 0x18, 0xC4]);
            mpeg25.extend_from_slice(&f);
        }
        assert_eq!(sniff(&mpeg25), Some("audio/mpeg"));

        let none: Vec<Vec<u8>> = vec![
            // One frame header, then garbage at the frame length.
            {
                let mut v = mp3_frames(2);
                v[192] = 0x00;
                v
            },
            // A second header too short to read.
            {
                let mut v = mp3_frames(1);
                v.extend_from_slice(&[0xFF, 0xFB]);
                v
            },
            // Bitrate index 15 ("bad"), and 0 ("free").
            vec![0xFF, 0xFB, 0xF4, 0xC4, 0, 0, 0, 0],
            vec![0xFF, 0xFB, 0x04, 0xC4, 0, 0, 0, 0],
            // Sample-rate index 3 (reserved).
            vec![0xFF, 0xFB, 0x5C, 0xC4, 0, 0, 0, 0],
            // Version bits 01 (reserved).
            vec![0xFF, 0xEB, 0x54, 0xC4, 0, 0, 0, 0],
            // Layer I and Layer II: not MP3.
            vec![0xFF, 0xFF, 0x54, 0xC4, 0, 0, 0, 0],
            vec![0xFF, 0xFD, 0x54, 0xC4, 0, 0, 0, 0],
            // Too short for a header.
            vec![0xFF, 0xFB, 0x54],
            // ID3: a bad major version, a size byte with its top bit set,
            // too short.
            b"ID3\x05\0\0\0\0\0\x0a".to_vec(),
            b"ID3\x01\0\0\0\0\0\x0a".to_vec(),
            b"ID3\x03\0\0\0\x80\0\x0a".to_vec(),
            b"ID3\x03\0\0\0\0\0".to_vec(),
        ];
        for bytes in none {
            assert_eq!(sniff(&bytes), None, "{bytes:?}");
        }
    }

    #[test]
    fn visual_media() {
        assert!(is_visual_media("image/png"));
        assert!(is_visual_media("video/mp4"));
        assert!(!is_visual_media("application/pdf"));
        assert!(!is_visual_media("application/octet-stream"));
    }
}

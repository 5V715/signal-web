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
    ftyp(bytes)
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
mod tests {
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

    #[test]
    fn visual_media() {
        assert!(is_visual_media("image/png"));
        assert!(is_visual_media("video/mp4"));
        assert!(!is_visual_media("application/pdf"));
        assert!(!is_visual_media("application/octet-stream"));
    }
}

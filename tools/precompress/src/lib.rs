// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic precompressed siblings of the bundle's files, for the relay.
//!
//! `precompress <dir>` writes `<file>.br` and `<file>.gz` beside every
//! compressible file of `<dir>` (by extension; dotfiles are skipped), when the
//! sibling is smaller than the original. The output depends on the input bytes
//! only: fixed brotli quality and window, fixed gzip level, and a gzip header
//! with no file name, mtime 0 and OS 255 ("unknown"). Every sibling is decoded
//! again and must equal its original byte for byte, or nothing is written and
//! the tool fails. A directory that already holds a `.br`/`.gz` file, or any
//! symlink, is refused.
//!
//! The signed manifest's hashes are over the original (decoded) bytes; the
//! siblings are not in the manifest and are generated after `signer verify`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Brotli quality 0..=11: the densest.
pub const BROTLI_QUALITY: i32 = 11;
/// Brotli window bits: 2^24 = 16 MiB, the largest without the non-standard
/// large-window mode (every browser decodes it).
pub const BROTLI_LGWIN: i32 = 24;
/// gzip (DEFLATE) level 0..=9: the densest.
pub const GZIP_LEVEL: u32 = 9;

/// Extensions (lowercase) that get siblings. Already compressed formats
/// (png, woff2) and the signature are left alone.
pub const COMPRESSIBLE: [&str; 9] = [
    "html", "js", "mjs", "wasm", "json", "css", "svg", "txt", "map",
];

#[derive(Debug)]
pub enum Error {
    Io(PathBuf, std::io::Error),
    Refused(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(p, e) => write!(f, "{}: {e}", p.display()),
            Error::Refused(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

/// One original and the siblings written for it (`None`: not smaller, so none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// Path relative to the directory, with `/` separators.
    pub path: String,
    pub raw: u64,
    pub br: Option<u64>,
    pub gz: Option<u64>,
}

/// Brotli-compress `data` with the fixed parameters.
pub fn brotli(data: &[u8]) -> Vec<u8> {
    let params = brotli::enc::BrotliEncoderParams {
        quality: BROTLI_QUALITY,
        lgwin: BROTLI_LGWIN,
        // A function of the input only, so the output stays deterministic.
        size_hint: data.len(),
        ..Default::default()
    };
    let mut out = Vec::new();
    brotli::BrotliCompress(&mut &data[..], &mut out, &params)
        .expect("in-memory brotli cannot fail");
    out
}

/// gzip `data` with the fixed level and a header without name or mtime.
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), flate2::Compression::new(GZIP_LEVEL));
    enc.write_all(data).expect("in-memory gzip cannot fail");
    enc.finish().expect("in-memory gzip cannot fail")
}

fn unbrotli(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    brotli::Decompressor::new(b, 64 * 1024)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

fn ungzip(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(b).read_to_end(&mut out).ok()?;
    Some(out)
}

fn is_sibling_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".br") || lower.ends_with(".gz")
}

fn compressible(name: &str) -> bool {
    !name.starts_with('.')
        && Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| COMPRESSIBLE.contains(&e.to_ascii_lowercase().as_str()))
}

/// All regular files under `dir` (relative paths), refusing symlinks, other
/// file types and existing siblings. Dot-directories are not entered.
fn walk(dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut out = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let abs = dir.join(&rel);
        let entries = std::fs::read_dir(&abs).map_err(|e| Error::Io(abs.clone(), e))?;
        for e in entries {
            let e = e.map_err(|e| Error::Io(abs.clone(), e))?;
            let name = e.file_name();
            let Some(name) = name.to_str() else {
                return Err(Error::Refused(format!(
                    "{}: non-UTF-8 file name",
                    abs.display()
                )));
            };
            let r = rel.join(name);
            let t = e.file_type().map_err(|err| Error::Io(e.path(), err))?;
            if t.is_symlink() {
                return Err(Error::Refused(format!("{}: is a symlink", r.display())));
            } else if t.is_dir() {
                if !name.starts_with('.') {
                    stack.push(r);
                }
            } else if !t.is_file() {
                return Err(Error::Refused(format!(
                    "{}: not a regular file",
                    r.display()
                )));
            } else if is_sibling_name(name) {
                return Err(Error::Refused(format!(
                    "{}: a .br/.gz file is already there (stale output?)",
                    r.display()
                )));
            } else {
                out.push(r);
            }
        }
    }
    out.sort();
    Ok(out)
}

struct Planned {
    rel: PathBuf,
    raw: u64,
    br: Option<Vec<u8>>,
    gz: Option<Vec<u8>>,
}

fn plan(dir: &Path, rel: PathBuf) -> Result<Planned, Error> {
    let abs = dir.join(&rel);
    let data = std::fs::read(&abs).map_err(|e| Error::Io(abs.clone(), e))?;
    let (br, gz) = (brotli(&data), gzip(&data));
    if unbrotli(&br).as_deref() != Some(&data[..]) {
        return Err(Error::Refused(format!(
            "{}.br does not decode to the original",
            rel.display()
        )));
    }
    if ungzip(&gz).as_deref() != Some(&data[..]) {
        return Err(Error::Refused(format!(
            "{}.gz does not decode to the original",
            rel.display()
        )));
    }
    let raw = data.len() as u64;
    let smaller = |v: Vec<u8>| (v.len() < data.len()).then_some(v);
    Ok(Planned {
        rel,
        raw,
        br: smaller(br),
        gz: smaller(gz),
    })
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| Error::Io(path.to_path_buf(), e))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| Error::Io(path.to_path_buf(), e))
}

fn sibling(path: &Path, ext: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

/// Write the siblings for every compressible file under `dir`, on up to
/// `available_parallelism()` threads. Everything is compressed and checked
/// before the first sibling is written.
pub fn precompress_dir(dir: &Path) -> Result<Vec<Written>, Error> {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    precompress_dir_with(dir, n)
}

/// [`precompress_dir`] on at most `threads` threads (0 counts as 1). The
/// output does not depend on the thread count.
pub fn precompress_dir_with(dir: &Path, threads: usize) -> Result<Vec<Written>, Error> {
    let files = walk(dir)?;
    let todo: Vec<PathBuf> = files
        .into_iter()
        .filter(|r| {
            r.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(compressible)
        })
        .collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<Result<Planned, Error>>>> =
        todo.iter().map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..threads.clamp(1, todo.len().max(1)) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(rel) = todo.get(i) else { break };
                    let r = plan(dir, rel.clone());
                    *results[i].lock().expect("result slot") = Some(r);
                }
            });
        }
    });
    let planned: Vec<Planned> = results
        .into_iter()
        .map(|m| {
            m.into_inner()
                .expect("result slot")
                .expect("every file planned")
        })
        .collect::<Result<_, _>>()?;
    let mut out = Vec::with_capacity(planned.len());
    for p in planned {
        let abs = dir.join(&p.rel);
        if let Some(b) = &p.br {
            write_new(&sibling(&abs, "br"), b)?;
        }
        if let Some(g) = &p.gz {
            write_new(&sibling(&abs, "gz"), g)?;
        }
        out.push(Written {
            path: p.rel.to_string_lossy().replace('\\', "/"),
            raw: p.raw,
            br: p.br.map(|b| b.len() as u64),
            gz: p.gz.map(|g| g.len() as u64),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn sample() -> Vec<u8> {
        // Compressible but not trivial: repeated text with a counter.
        (0..4000)
            .flat_map(|i| format!("export const v{i} = \"value {}\";\n", i % 37).into_bytes())
            .collect()
    }

    fn unbrotli(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        brotli::Decompressor::new(b, 4096)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    fn ungzip(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(b)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn brotli_and_gzip_are_deterministic_and_round_trip() {
        let s = sample();
        let (b1, b2) = (brotli(&s), brotli(&s));
        assert!(!b1.is_empty() && b1.len() < s.len());
        assert_eq!(b1, b2);
        assert_eq!(unbrotli(&b1), s);
        let (g1, g2) = (gzip(&s), gzip(&s));
        assert!(!g1.is_empty() && g1.len() < s.len());
        assert_eq!(g1, g2);
        assert_eq!(ungzip(&g1), s);
    }

    #[test]
    fn gzip_header_has_no_name_and_no_mtime() {
        let g = gzip(&sample());
        assert_eq!(&g[..3], &[0x1f, 0x8b, 8], "magic, deflate");
        assert_eq!(g[3], 0, "FLG: no name, comment, extra, hcrc");
        assert_eq!(&g[4..8], &[0, 0, 0, 0], "MTIME 0");
        assert_eq!(g[9], 255, "OS unknown");
    }

    fn tree() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        fs::create_dir_all(p.join("core/snippets")).unwrap();
        fs::write(p.join("index.html"), sample()).unwrap();
        fs::write(p.join("core/app_bg.wasm"), sample()).unwrap();
        fs::write(p.join("core/snippets/x.js"), sample()).unwrap();
        fs::write(p.join("tiny.js"), "x").unwrap();
        fs::write(p.join("logo.png"), sample()).unwrap();
        fs::write(p.join("manifest.sig"), [7u8; 64]).unwrap();
        fs::write(p.join(".headers.json"), sample()).unwrap();
        d
    }

    fn files(d: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![d.to_path_buf()];
        while let Some(p) = stack.pop() {
            for e in fs::read_dir(&p).unwrap() {
                let e = e.unwrap().path();
                if e.is_dir() {
                    stack.push(e);
                } else {
                    let rel = e
                        .strip_prefix(d)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.push((rel, fs::read(&e).unwrap()));
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn writes_siblings_for_compressible_files_only() {
        let d = tree();
        let w = precompress_dir(d.path()).unwrap();
        let names: Vec<_> = files(d.path()).into_iter().map(|(n, _)| n).collect();
        assert_eq!(
            names,
            [
                ".headers.json",
                "core/app_bg.wasm",
                "core/app_bg.wasm.br",
                "core/app_bg.wasm.gz",
                "core/snippets/x.js",
                "core/snippets/x.js.br",
                "core/snippets/x.js.gz",
                "index.html",
                "index.html.br",
                "index.html.gz",
                "logo.png",
                "manifest.sig",
                "tiny.js",
            ]
        );
        let s = sample();
        for f in ["index.html", "core/app_bg.wasm", "core/snippets/x.js"] {
            let br = fs::read(d.path().join(format!("{f}.br"))).unwrap();
            let gz = fs::read(d.path().join(format!("{f}.gz"))).unwrap();
            assert_eq!(unbrotli(&br), s, "{f}.br decodes to the original");
            assert_eq!(ungzip(&gz), s, "{f}.gz decodes to the original");
        }
        let wasm = w.iter().find(|x| x.path == "core/app_bg.wasm").unwrap();
        assert_eq!(wasm.raw, s.len() as u64);
        assert!(wasm.br.unwrap() < wasm.gz.unwrap() && wasm.gz.unwrap() < wasm.raw);
        let tiny = w.iter().find(|x| x.path == "tiny.js").unwrap();
        assert_eq!((tiny.br, tiny.gz), (None, None), "not smaller: no sibling");
    }

    #[test]
    fn output_is_deterministic_across_runs() {
        let (a, b) = (tree(), tree());
        precompress_dir(a.path()).unwrap();
        precompress_dir(b.path()).unwrap();
        assert_eq!(files(a.path()), files(b.path()));
    }

    #[test]
    fn output_is_identical_whatever_the_parallelism() {
        let (a, b, c) = (tree(), tree(), tree());
        let wa = precompress_dir_with(a.path(), 1).unwrap();
        let wb = precompress_dir_with(b.path(), 3).unwrap();
        let wc = precompress_dir(c.path()).unwrap();
        assert_eq!(files(a.path()), files(b.path()));
        assert_eq!(files(a.path()), files(c.path()));
        assert_eq!((&wa, &wa), (&wb, &wc));
        assert!(precompress_dir_with(tree().path(), 0).is_ok(), "0 means 1");
    }

    #[test]
    fn brotli_uses_the_input_length_as_size_hint() {
        // The hint is part of the fixed parameters: the output equals an
        // encoder told the exact input length, every time.
        let s = sample();
        let params = brotli::enc::BrotliEncoderParams {
            quality: BROTLI_QUALITY,
            lgwin: BROTLI_LGWIN,
            size_hint: s.len(),
            ..Default::default()
        };
        let mut want = Vec::new();
        brotli::BrotliCompress(&mut &s[..], &mut want, &params).unwrap();
        assert_eq!(brotli(&s), want);
        assert_eq!(brotli(&s), brotli(&s));
    }

    #[test]
    fn refuses_existing_siblings_and_symlinks() {
        let d = tree();
        fs::write(d.path().join("old.js.gz"), "x").unwrap();
        assert!(matches!(precompress_dir(d.path()), Err(Error::Refused(_))));
        assert!(!d.path().join("index.html.br").exists(), "nothing written");
        let d = tree();
        fs::write(d.path().join("Old.JS.BR"), "x").unwrap();
        assert!(matches!(precompress_dir(d.path()), Err(Error::Refused(_))));
        #[cfg(unix)]
        {
            let d = tree();
            std::os::unix::fs::symlink(d.path().join("index.html"), d.path().join("l.js")).unwrap();
            assert!(matches!(precompress_dir(d.path()), Err(Error::Refused(_))));
            assert!(!d.path().join("index.html.br").exists(), "nothing written");
        }
    }

    #[test]
    fn refuses_a_missing_directory() {
        let d = tempfile::tempdir().unwrap();
        assert!(precompress_dir(&d.path().join("absent")).is_err());
    }
}

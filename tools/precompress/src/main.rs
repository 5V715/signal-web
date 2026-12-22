// SPDX-License-Identifier: AGPL-3.0-only
//! `precompress <dir>`: see the library docs. Prints one line per original
//! (relative path and sizes in bytes), and the totals.
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir] = args.as_slice() else {
        eprintln!("usage: precompress <dir>");
        return ExitCode::from(2);
    };
    match precompress::precompress_dir(Path::new(dir)) {
        Ok(written) => {
            let size = |s: Option<u64>| s.map_or_else(|| "-".to_owned(), |n| n.to_string());
            let (mut raw, mut br, mut gz) = (0, 0, 0);
            for w in &written {
                println!(
                    "{}: raw {} gz {} br {}",
                    w.path,
                    w.raw,
                    size(w.gz),
                    size(w.br)
                );
                raw += w.raw;
                gz += w.gz.unwrap_or(w.raw);
                br += w.br.unwrap_or(w.raw);
            }
            println!("total: raw {raw} gz {gz} br {br}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("precompress: {e}");
            ExitCode::FAILURE
        }
    }
}

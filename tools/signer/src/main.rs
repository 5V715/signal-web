// SPDX-License-Identifier: AGPL-3.0-only
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use base64::{Engine, engine::general_purpose::STANDARD};
use signer::{
    Error, MANIFEST, SIGNATURE, build_manifest, generate_keypair, load_signing_key,
    load_verifying_key, sign, verify_dist,
};

const USAGE: &str = "usage:\n  signer keygen <out>\n  signer manifest <dist> --version N\n  signer sign <dist> <key>\n  signer verify <dist> <pub>";

fn run(args: &[String]) -> Result<(), Error> {
    let bad = || Error::Invalid(USAGE.to_string());
    let write = |p: PathBuf, b: &[u8]| {
        fs::write(&p, b).map_err(|e| Error::Io {
            path: p.display().to_string(),
            source: e,
        })
    };
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["keygen", out] => {
            let pk = generate_keypair(&PathBuf::from(out))?;
            println!("{}", STANDARD.encode(pk.to_bytes()));
        }
        ["manifest", dist, "--version", n] => {
            let version: u64 = n.parse().map_err(|_| bad())?;
            let dist = PathBuf::from(dist);
            let m = build_manifest(&dist, version)?;
            write(dist.join(MANIFEST), &m)?;
        }
        ["sign", dist, key] => {
            let dist = PathBuf::from(dist);
            let sk = load_signing_key(&PathBuf::from(key))?;
            let mp = dist.join(MANIFEST);
            let m = fs::read(&mp).map_err(|e| Error::Io {
                path: mp.display().to_string(),
                source: e,
            })?;
            write(dist.join(SIGNATURE), &sign(&m, &sk))?;
        }
        ["verify", dist, pubkey] => {
            let pk = load_verifying_key(&PathBuf::from(pubkey))?;
            verify_dist(&PathBuf::from(dist), &pk)?;
            println!("OK");
        }
        _ => return Err(bad()),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

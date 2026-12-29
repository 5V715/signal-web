// SPDX-License-Identifier: AGPL-3.0-only

//! Generates the protobuf types. None of them derives `Debug`
//! (`skip_debug`): they carry message bodies, names, phone numbers and keys,
//! and a derived `Debug` would print them wherever one reaches a `{:?}`
//! (an error message, a log line, a panic). Instead every generated type
//! gets the redacted `Debug` from [`redact_debug`]: messages and oneofs
//! print only their type name (`Frame { .. }`), enumerations their variant
//! name (no content). This is checked by the compiler: no other `Debug`
//! exists for these types.

use std::path::Path;

const PROTOS: &[&str] = &[
    "proto/Backup.proto",
    "proto/chat_websocket.proto",
    "proto/DeviceMessages.proto",
    "proto/DeviceName.proto",
    "proto/Groups.proto",
    "proto/RingRtcSignaling.proto",
    "proto/SignalService.proto",
    "proto/SignalStorage.proto",
];

fn main() {
    for p in PROTOS {
        println!("cargo:rerun-if-changed={p}");
    }
    prost_build::Config::new()
        .skip_debug(["."])
        .compile_protos(PROTOS, &["proto/"])
        .expect("compile protos (is protoc installed?)");
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    for entry in std::fs::read_dir(&out).expect("read OUT_DIR") {
        let path = entry.expect("OUT_DIR entry").path();
        if path.extension().is_some_and(|e| e == "rs") {
            redact_file(&path);
        }
    }
}

fn redact_file(path: &Path) {
    let src = std::fs::read_to_string(path).expect("read generated file");
    let out = redact_debug(&src);
    std::fs::write(path, out).expect("write generated file");
}

/// `src` (prost output with `skip_debug`) with a redacted `Debug` impl
/// before every type whose `#[derive(..)]` lacks `Debug`. Panics on a type
/// it does not recognise, so a prost change cannot silently leave a type
/// without its impl (it would not compile anyway: `prost::Message` requires
/// `Debug`).
/// `[` minus `]` in `s` (attributes of generated code hold no brackets in
/// strings).
fn bracket_balance(s: &str) -> i32 {
    s.chars()
        .map(|c| match c {
            '[' => 1,
            ']' => -1,
            _ => 0,
        })
        .sum()
}

fn redact_debug(src: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = String::with_capacity(src.len() + src.len() / 4);
    // Index in `out` where the current item's leading docs/attributes begin.
    let mut item_start: Option<usize> = None;
    let mut pending_derive: Option<String> = None;
    // Bracket depth inside a multi-line attribute, and whether it is a derive.
    let mut attr_depth = 0i32;
    let mut in_derive = false;
    for line in &lines {
        let t = line.trim_start();
        let indent = &line[..line.len() - t.len()];
        if attr_depth > 0 || t.starts_with("///") || t.starts_with("#[") {
            if item_start.is_none() {
                item_start = Some(out.len());
            }
            if attr_depth == 0 && t.starts_with("#[derive(") {
                in_derive = true;
                pending_derive = Some(String::new());
            }
            if attr_depth > 0 || t.starts_with("#[") {
                attr_depth += bracket_balance(t);
            }
            if in_derive && let Some(d) = pending_derive.as_mut() {
                d.push_str(t);
            }
            if attr_depth == 0 {
                in_derive = false;
            }
        } else if let Some(derive) = pending_derive.take() {
            let name = t
                .strip_prefix("pub struct ")
                .or_else(|| t.strip_prefix("pub enum "))
                .and_then(|r| r.split([' ', '{', '(']).next())
                .unwrap_or_else(|| panic!("unexpected item after {derive}: {t}"));
            if !derive.contains("Debug") {
                let body = if derive.contains("::Enumeration") {
                    "f.write_str(self.as_str_name())".to_owned()
                } else if derive.contains("::Message") || derive.contains("::Oneof") {
                    format!("f.write_str(\"{name} {{ .. }}\")")
                } else {
                    panic!("unexpected derive without Debug: {derive}");
                };
                let imp = format!(
                    "{indent}impl ::core::fmt::Debug for {name} {{\n\
                     {indent}    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {{\n\
                     {indent}        {body}\n\
                     {indent}    }}\n\
                     {indent}}}\n"
                );
                out.insert_str(item_start.expect("attributes before item"), &imp);
            }
            item_start = None;
        } else {
            item_start = None;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

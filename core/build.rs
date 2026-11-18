// SPDX-License-Identifier: AGPL-3.0-only

fn main() {
    println!("cargo:rerun-if-changed=proto/chat_websocket.proto");
    prost_build::compile_protos(&["proto/chat_websocket.proto"], &["proto/"])
        .expect("compile chat_websocket.proto (is protoc installed?)");
}

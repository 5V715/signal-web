// SPDX-License-Identifier: AGPL-3.0-only

fn main() {
    println!("cargo:rerun-if-changed=proto/Backup.proto");
    println!("cargo:rerun-if-changed=proto/chat_websocket.proto");
    println!("cargo:rerun-if-changed=proto/DeviceMessages.proto");
    println!("cargo:rerun-if-changed=proto/DeviceName.proto");
    println!("cargo:rerun-if-changed=proto/SignalService.proto");
    prost_build::compile_protos(
        &[
            "proto/Backup.proto",
            "proto/chat_websocket.proto",
            "proto/DeviceMessages.proto",
            "proto/DeviceName.proto",
            "proto/SignalService.proto",
        ],
        &["proto/"],
    )
    .expect("compile protos (is protoc installed?)");
}

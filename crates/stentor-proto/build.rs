//! Build script compiling `proto/stentor/v1/stentor.proto` via pure-Rust `protox`.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("../../proto");
    let proto_file = proto_root.join("stentor/v1/stentor.proto");

    println!("cargo:rerun-if-changed={}", proto_file.display());

    let fds = protox::compile([proto_file], [proto_root])?;
    let mut config = prost_build::Config::new();
    config.bytes(["."]);
    config.compile_fds(fds)?;
    Ok(())
}

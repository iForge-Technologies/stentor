//! Workspace automation runner (`cargo run -p xtask -- <task>`).

#![forbid(unsafe_code)]

use std::process::Command;

fn run(program: &str, args: &[&str]) -> anyhow::Result<()> {
    let status = Command::new(program).args(args).status()?;
    if !status.success() {
        anyhow::bail!(
            "command `{program} {}` failed with {status}",
            args.join(" ")
        );
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let task = std::env::args().nth(1).unwrap_or_else(|| "help".into());
    match task.as_str() {
        "ci" => {
            run("cargo", &["fmt", "--all", "--", "--check"])?;
            run(
                "cargo",
                &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            )?;
            run("cargo", &["test", "--workspace"])?;
            run("cargo", &["doc", "--workspace", "--no-deps"])?;
        }
        "wasm-check" => {
            run(
                "cargo",
                &[
                    "check",
                    "-p",
                    "stentor-client-wasm",
                    "--target",
                    "wasm32-unknown-unknown",
                ],
            )?;
        }
        "check-release-cipher-ban" => {
            let status = Command::new("cargo")
                .args([
                    "check",
                    "--release",
                    "-p",
                    "stentor-crypto",
                    "--features",
                    "insecure-test-cipher",
                ])
                .status()?;
            if status.success() {
                anyhow::bail!("SECURITY FAILURE: insecure-test-cipher compiled in release mode!");
            }
            println!("OK: release build rejected insecure-test-cipher.");
        }
        _ => {
            println!("Usage: cargo run -p xtask -- <ci|wasm-check|check-release-cipher-ban>");
        }
    }
    Ok(())
}

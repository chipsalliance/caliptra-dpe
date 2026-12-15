// Licensed under the Apache-2.0 license

use anyhow::{anyhow, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

const UPSTREAM_GIT_URL: &str = "https://github.com/chipsalliance/caliptra-dpe.git";

struct PinnedSimulator {
    label: &'static str,
    minor_version: u16,
    rev: &'static str,
    package: &'static str,
    features: &'static str,
}

/// Pinned historical revisions of the DPE simulator, one per canonical profile
/// minor version (v0.9 through v0.13).
const PINNED_SIMULATORS: &[PinnedSimulator] = &[
    PinnedSimulator {
        label: "v0.9-p256",
        minor_version: 9,
        rev: "f223b11fca7c987f48c553637cb0dbd37ae5b21e",
        package: "simulator",
        features: "dpe_profile_p256_sha256,rustcrypto",
    },
    PinnedSimulator {
        label: "v0.10-p256",
        minor_version: 10,
        rev: "3575e8de1f22ce3486df79e0d95a48af186085e9",
        package: "simulator",
        features: "dpe_profile_p256_sha256,rustcrypto",
    },
    PinnedSimulator {
        label: "v0.11-p256",
        minor_version: 11,
        rev: "44a2307a0649fa9b1ffc26ffca9370f5ea8f7402",
        package: "simulator",
        features: "dpe_profile_p256_sha256,rustcrypto",
    },
    PinnedSimulator {
        label: "v0.12-p256",
        minor_version: 12,
        rev: "315c4c336841acb6ed7a759989c35cd293e1e452",
        package: "simulator",
        features: "dpe_profile_p256_sha256,rustcrypto",
    },
    PinnedSimulator {
        label: "v0.13-p256",
        minor_version: 13,
        rev: "ef8071933dc2e613765622c3b0a4b946fefd6a5a",
        package: "caliptra-dpe-simulator",
        features: "p256,rustcrypto",
    },
    PinnedSimulator {
        label: "v0.13-mldsa87",
        minor_version: 13,
        rev: "ef8071933dc2e613765622c3b0a4b946fefd6a5a",
        package: "caliptra-dpe-simulator",
        features: "ml-dsa,rustcrypto",
    },
];

pub fn run_abi_tests() -> Result<()> {
    let repo_root = std::env::current_dir()?;
    let cache_dir = repo_root.join("target").join("abi-sims");
    std::fs::create_dir_all(&cache_dir)?;

    let mut entries: Vec<String> = Vec::new();

    for sim in PINNED_SIMULATORS {
        let exe = install_pinned_simulator(&repo_root, &cache_dir, sim)?;
        entries.push(format!(
            "{}={}={}",
            sim.label,
            sim.minor_version,
            exe.display()
        ));
    }

    let env_val = entries.join(",");
    println!("Running Go ABI tests against pinned simulators...");
    let status = Command::new("go")
        .args(["test", "-v", "-run", "TestABI"])
        .current_dir("verification/testing")
        .env("DPE_ABI_SIMS", env_val)
        .status()?;
    if !status.success() {
        return Err(anyhow!("Go ABI tests failed"));
    }
    Ok(())
}

fn git_source_for_rev(repo_root: &Path, rev: &str) -> String {
    let has_local = Command::new("git")
        .args(["cat-file", "-e", &format!("{}^{{commit}}", rev)])
        .current_dir(repo_root)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if has_local {
        format!("file://{}", repo_root.display())
    } else {
        UPSTREAM_GIT_URL.to_string()
    }
}

fn install_pinned_simulator(
    repo_root: &Path,
    cache_dir: &Path,
    sim: &PinnedSimulator,
) -> Result<PathBuf> {
    let root = cache_dir.join(format!("{}-{}", sim.label, &sim.rev[..8]));
    let exe = root.join("bin").join(sim.package);
    if exe.exists() {
        println!(
            "Using cached pinned simulator {} ({})",
            sim.label,
            &sim.rev[..8]
        );
        return Ok(exe);
    }

    let git_url = git_source_for_rev(repo_root, sim.rev);
    println!(
        "Building pinned simulator {} (rev {}) via cargo install...",
        sim.label,
        &sim.rev[..8]
    );

    let status = Command::new("cargo")
        .args([
            "install",
            "--debug",
            "--git",
            &git_url,
            "--rev",
            sim.rev,
            "--locked",
            "--no-default-features",
            "--features",
            sim.features,
            "--root",
        ])
        .arg(&root)
        .arg(sim.package)
        // Older revisions trigger newer rustc future-incompat lints (e.g.
        // elided_lifetimes_in_associated_constant); cap lints so they build
        // cleanly under the current toolchain.
        .env("RUSTFLAGS", "--cap-lints allow")
        .status()?;
    if !status.success() {
        return Err(anyhow!(
            "Failed to build pinned simulator {} ({})",
            sim.label,
            sim.rev
        ));
    }
    Ok(exe)
}

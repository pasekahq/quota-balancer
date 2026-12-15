//! Embeds the git revision the binary is built from as `QB_REVISION`, so that `qb --version`
//! tells builds of the same version apart.
//!
//! Order: `QB_BUILD_REVISION` from the environment (for builds without a git checkout, such as a
//! source tarball), else `git rev-parse --short=12 HEAD` of the checkout this crate sits in, else
//! `unknown`. Uncommitted changes are not marked: the build script reruns when HEAD moves, not on
//! every edit. No dependencies.
//!
//! It also links the static musl binary of `x86_64` with its relative relocations packed
//! (`DT_RELR`): the same code at the same randomised addresses, in a file smaller by most of
//! `.rela.dyn`. A static binary relocates itself in the start code of its own musl, so the host has
//! no part in it. musl applies `DT_RELR` since 1.2.4, and the one Rust brings is new enough since
//! [`PACKS_SINCE`]: an older Rust links the binary as before, since a packed one would start with no
//! address relocated. The aarch64 binary is linked at fixed addresses and has nothing to pack.

use std::path::Path;
use std::process::Command;

/// The minor version of the first Rust 1.x whose musl (1.2.5) applies `DT_RELR`.
const PACKS_SINCE: u32 = 93;

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    Some(s.trim().to_owned())
}

/// The revision of the checkout `manifest_dir` belongs to, or `None` when it is not this
/// repository's checkout (no git, no repository, or an unrelated repository around a tarball).
fn revision(manifest_dir: &Path) -> Option<String> {
    let top = git(manifest_dir, &["rev-parse", "--show-toplevel"])?;
    let ours = Path::new(&top).join("crates/qb/Cargo.toml");
    let here = manifest_dir.join("Cargo.toml");
    if ours.canonicalize().ok()? != here.canonicalize().ok()? {
        return None;
    }
    let mut watch = vec!["HEAD".to_owned(), "packed-refs".to_owned()];
    watch.extend(git(manifest_dir, &["symbolic-ref", "-q", "HEAD"]));
    for path in &watch {
        // Relative to `manifest_dir`, which `git -C` made the working directory.
        // A missing file would rerun the script on every build.
        if let Some(p) = git(manifest_dir, &["rev-parse", "--git-path", path])
            .map(|p| manifest_dir.join(p))
            .filter(|p| p.exists())
        {
            println!("cargo:rerun-if-changed={}", p.display());
        }
    }
    git(manifest_dir, &["rev-parse", "--short=12", "HEAD"])
}

/// The minor version of the compiler that builds the binary, from `rustc 1.93.0 (...)`.
fn rust_minor() -> Option<u32> {
    let out = Command::new(std::env::var_os("RUSTC")?)
        .arg("--version")
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let version = text.split_whitespace().nth(1)?;
    version.strip_prefix("1.")?.split('.').next()?.parse().ok()
}

fn main() {
    let target = |key: &str, value: &str| std::env::var(key).as_deref() == Ok(value);
    let packs = target("CARGO_CFG_TARGET_ENV", "musl") && target("CARGO_CFG_TARGET_ARCH", "x86_64");
    if packs && rust_minor().is_some_and(|minor| minor >= PACKS_SINCE) {
        println!("cargo:rustc-link-arg-bin=qb=-Wl,-z,pack-relative-relocs");
    }
    println!("cargo:rerun-if-env-changed=QB_BUILD_REVISION");
    let from_env = std::env::var("QB_BUILD_REVISION")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let rev = from_env.or_else(|| {
        let dir = std::env::var_os("CARGO_MANIFEST_DIR")?;
        revision(Path::new(&dir))
    });
    println!(
        "cargo:rustc-env=QB_REVISION={}",
        rev.as_deref().unwrap_or("unknown")
    );
}

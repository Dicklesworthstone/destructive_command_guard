//! Exposes the product crate's version to the engine as `DCG_VERSION`.
//!
//! The CLI writes its own `CARGO_PKG_VERSION` into every `dcg_version` field.
//! Inside this crate that macro names the engine package, so the version is
//! read from the product manifest instead, where it cannot drift.

use std::fs;

fn main() {
    let manifest = "../../Cargo.toml";
    println!("cargo:rerun-if-changed={manifest}");
    let text = fs::read_to_string(manifest).expect("read the product Cargo.toml");
    let mut in_package = false;
    let mut version = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package
            && let Some(rest) = line.strip_prefix("version")
            && let Some(value) = rest.trim_start().strip_prefix('=')
        {
            version = Some(value.trim().trim_matches('"').to_string());
            break;
        }
    }
    let version = version.expect("the product Cargo.toml names a [package] version");
    println!("cargo:rustc-env=DCG_VERSION={version}");
}

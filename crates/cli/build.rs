//! Captures the resolved `age` crate version from `Cargo.lock` for `keyko audit`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn find_cargo_lock(manifest_dir: &Path) -> Option<PathBuf> {
    [
        manifest_dir.join("Cargo.lock"),
        manifest_dir.join("../..").join("Cargo.lock"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

fn unquote(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed)
}

fn parse_age_version(lock_text: &str) -> Option<String> {
    let mut in_package = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut source: Option<String> = None;

    let mut registry: Option<String> = None;
    let mut fallback: Option<String> = None;

    let flush = |in_pkg: bool,
                 n: &mut Option<String>,
                 v: &mut Option<String>,
                 s: &mut Option<String>,
                 reg: &mut Option<String>,
                 fb: &mut Option<String>| {
        if in_pkg
            && n.as_deref() == Some("age")
            && let Some(ver) = v.take()
        {
            if s.as_deref().is_some_and(|src| src.starts_with("registry+")) {
                *reg = Some(ver);
            } else if fb.is_none() {
                *fb = Some(ver);
            }
        }
        *n = None;
        *v = None;
        *s = None;
    };

    for line in lock_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            flush(
                in_package,
                &mut name,
                &mut version,
                &mut source,
                &mut registry,
                &mut fallback,
            );
            in_package = trimmed == "[[package]]";
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some((k, val)) = trimmed.split_once('=') {
            match k.trim() {
                "name" => name = Some(unquote(val).to_string()),
                "version" => version = Some(unquote(val).to_string()),
                "source" => source = Some(unquote(val).to_string()),
                _ => {}
            }
        }
    }
    flush(
        in_package,
        &mut name,
        &mut version,
        &mut source,
        &mut registry,
        &mut fallback,
    );

    registry.or(fallback)
}

fn main() {
    let version = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .and_then(|dir| find_cargo_lock(&dir))
        .and_then(|lock| {
            println!("cargo:rerun-if-changed={}", lock.display());
            fs::read_to_string(lock).ok()
        })
        .and_then(|text| parse_age_version(&text))
        .unwrap_or_default();

    println!("cargo:rustc-env=KEYKO_AGE_VERSION={version}");
}

// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

//! Compile-time FIPS & zero-shadow-crypto gate for `busbar-admin`.
//!
//! Ensures `fips` and `non-fips` are never active simultaneously and that no banned shadow-crypto
//! crates appear in direct `[dependencies]` or `[build-dependencies]` of `Cargo.toml`.

use std::env;
use std::fs;
use std::path::Path;

const BANNED_DIRECT: &[&str] = &[
    "ring",
    "openssl",
    "openssl-sys",
    "native-tls",
    "boring",
    "boring-sys",
    "libsodium-sys",
    "sodiumoxide",
    "sha1",
    "sha2",
    "sha3",
    "md-5",
    "md5",
    "hmac",
    "aes",
    "aes-gcm",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "digest",
    "hkdf",
    "pbkdf2",
    "p256",
    "p384",
    "p521",
    "rsa",
    "ed25519",
    "ed25519-dalek",
    "curve25519-dalek",
    "x25519-dalek",
    "blake2",
    "blake3",
    "rcgen",
];

fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml");

    let has_fips = env::var_os("CARGO_FEATURE_FIPS").is_some();
    let has_non_fips = env::var_os("CARGO_FEATURE_NON_FIPS").is_some();
    if has_fips && has_non_fips {
        panic!(
            "ZERO-SHADOW-CRYPTO FIPS GATE FAILURE: features `fips` and `non-fips` are mutually \
             exclusive; build FIPS with `--no-default-features --features fips`"
        );
    }

    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let manifest =
        fs::read_to_string(Path::new(&manifest_dir).join("Cargo.toml")).expect("read Cargo.toml");

    let mut in_deps = false;
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = &line[1..line.len() - 1].trim();
            in_deps = *section == "dependencies"
                || *section == "build-dependencies"
                || section.ends_with(".dependencies")
                || section.ends_with(".build-dependencies");
            continue;
        }
        if !in_deps {
            continue;
        }
        if let Some((lhs, _)) = line.split_once('=') {
            let key = lhs.trim().trim_matches('"');
            if BANNED_DIRECT.contains(&key) {
                panic!(
                    "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crypto crate `{key}` \
                     declared directly in Cargo.toml"
                );
            }
            if has_fips && key == "aws-lc-sys" {
                panic!(
                    "ZERO-SHADOW-CRYPTO FIPS GATE FAILURE: non-FIPS `aws-lc-sys` must not be \
                     declared directly under `fips`"
                );
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

//! Compile-time FIPS & zero-shadow-crypto gate for `busbar-admin`.
//!
//! Ensures `fips` and `non-fips` are never active simultaneously and that no banned shadow-crypto
//! crates appear as direct dependencies in `Cargo.toml` (checked by true package identity via
//! structured `cargo metadata --no-deps` across every dependency table, target section,
//! per-dependency table, and rename alias).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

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

enum Json {
    Null,
    Bool,
    Number,
    Str(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    fn as_object(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Json::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> Result<Json, String> {
        let mut parser = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let value = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("trailing bytes at offset {}", parser.pos));
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(format!(
                "expected byte '{}' at offset {}, got {:?}",
                expected as char, self.pos, other
            )),
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Json::Str),
            Some(b't') => self.parse_literal(b"true", Json::Bool),
            Some(b'f') => self.parse_literal(b"false", Json::Bool),
            Some(b'n') => self.parse_literal(b"null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            other => Err(format!(
                "unexpected token {:?} at offset {}",
                other, self.pos
            )),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at offset {start}")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fraction at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid exponent at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(Json::Number)
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(format!("truncated unicode escape at offset {}", self.pos));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| format!("non-utf8 unicode escape at offset {}", self.pos))?;
        self.pos += 4;
        u16::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex escape '{hex}' at offset {}", self.pos))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| format!("unterminated escape at offset {}", self.pos))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(format!("unpaired high surrogate at {}", self.pos));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(format!("invalid low surrogate at {}", self.pos));
                            }
                            let combined = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let ch = char::from_u32(combined)
                                .ok_or_else(|| format!("invalid scalar value at {}", self.pos))?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| format!("invalid unicode scalar at {}", self.pos))?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(format!(
                            "invalid escape '\\{}' at {}",
                            other as char, self.pos
                        ))
                    }
                }
                continue;
            }
            if b < 0x20 {
                return Err(format!("unescaped control byte at offset {}", self.pos));
            }
            let tail = std::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|_| format!("invalid utf8 at offset {}", self.pos))?;
            let ch = tail.chars().next().unwrap();
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err("unterminated JSON string".into())
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                other => {
                    return Err(format!(
                        "expected ',' or ']' at offset {}, got {:?}",
                        self.pos, other
                    ))
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Object(map));
                }
                other => {
                    return Err(format!(
                        "expected ',' or '}}' at offset {}, got {:?}",
                        self.pos, other
                    ))
                }
            }
        }
    }
}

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
    let manifest_path = Path::new(&manifest_dir).join("Cargo.toml");
    let canonical_manifest = fs::canonicalize(&manifest_path).unwrap_or(manifest_path.clone());

    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(&cargo)
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(&manifest_path)
        .output()
        .expect("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: failed to invoke `cargo metadata`");
    assert!(
        output.status.success(),
        "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: `cargo metadata --no-deps` failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout)
        .expect("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: non-UTF-8 `cargo metadata` output");
    let metadata = JsonParser::parse(&stdout).unwrap_or_else(|err| {
        panic!("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: malformed `cargo metadata` JSON: {err}")
    });
    let packages = metadata
        .as_object()
        .and_then(|root| root.get("packages"))
        .and_then(Json::as_array)
        .expect("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: `cargo metadata` missing `packages`");

    let mut matched = false;
    for pkg in packages {
        let Some(pkg_obj) = pkg.as_object() else {
            continue;
        };
        let Some(pkg_manifest_str) = pkg_obj.get("manifest_path").and_then(Json::as_str) else {
            continue;
        };
        let pkg_manifest = fs::canonicalize(pkg_manifest_str)
            .unwrap_or_else(|_| Path::new(pkg_manifest_str).to_path_buf());
        if pkg_manifest != canonical_manifest {
            continue;
        }
        matched = true;

        let deps = pkg_obj
            .get("dependencies")
            .and_then(Json::as_array)
            .expect("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: package missing `dependencies`");
        for dep in deps {
            let dep_obj = dep.as_object().expect(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: dependency entry is not an object",
            );
            let name = dep_obj
                .get("name")
                .and_then(Json::as_str)
                .expect("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: dependency missing `name`");
            if BANNED_DIRECT.contains(&name) {
                panic!(
                    "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crypto crate `{name}` \
                     declared directly in Cargo.toml"
                );
            }
            if has_fips && name == "aws-lc-sys" {
                panic!(
                    "ZERO-SHADOW-CRYPTO FIPS GATE FAILURE: non-FIPS `aws-lc-sys` must not be \
                     declared directly under `fips`"
                );
            }
        }
    }
    assert!(
        matched,
        "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: could not locate manifest `{}` in `cargo metadata`",
        manifest_path.display()
    );
}

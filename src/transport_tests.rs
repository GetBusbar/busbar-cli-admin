use super::*;

#[test]
fn key_ids_cannot_change_the_operation_path() {
    assert_eq!(
        Client::key_path("vk_target/revoke#", "/rotate").unwrap(),
        "/keys/vk_target%2Frevoke%23/rotate"
    );
    assert_eq!(
        Client::key_path("vk_target?x=y", "").unwrap(),
        "/keys/vk_target%3Fx=y"
    );
    assert_eq!(
        Client::key_path("vk_1", "/rotate").unwrap(),
        "/keys/vk_1/rotate"
    );
    for id in ["", ".", "..", ".\t.", ".\r.", ".\n.", "vk_a\tbc"] {
        assert!(Client::key_path(id, "").is_err());
    }
}

#[test]
fn endpoint_and_token_validation_never_echo_secrets() {
    for endpoint in [
        "https://user:secret@localhost",
        "https://localhost?token=secret",
        "https://localhost#secret",
        "file:///secret",
        "http://gateway.example.com:8081",
        "http://10.0.0.5:8081",
        // Near-miss `localhost` names resolve through DNS, so cleartext must be refused.
        "http://localhost.example.com:8081",
        "http://localhostx:8081",
        "http://localhost.evil.test",
        "http://xlocalhost:8081",
    ] {
        let error = Client::new(endpoint, "token", Tls::default())
            .err()
            .unwrap();
        assert!(!format!("{error:#}").contains("secret"));
    }
    for token in ["", "   ", "a\tb", "a\nb", "a\u{7f}b"] {
        assert!(Client::new("http://localhost", token, Tls::default()).is_err());
    }
    assert!(Client::new("http://127.0.0.1:8081", "token", Tls::default()).is_ok());
    assert!(Client::new("http://[::1]:8081", "token", Tls::default()).is_ok());
    assert!(Client::new("https://gateway.example.com:8081", "token", Tls::default()).is_ok());
}

#[test]
fn local_reads_enforce_the_limit_before_accumulating_the_whole_file() {
    let path = std::env::temp_dir().join(format!("busbar-read-limit-{}", std::process::id()));
    std::fs::write(&path, b"123456789").unwrap();
    assert!(read_local(&path, 8, "test input").is_err());
    assert_eq!(
        read_local(&path, 9, "test input").unwrap().as_slice(),
        b"123456789"
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn oversized_response_is_refused_from_headers_without_reading_body() {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = [0; 4096];
        let _ = stream.read(&mut request).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 33554433\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    assert!(client.info().unwrap_err().to_string().contains("32 MiB"));
    worker.join().unwrap();
}

#[test]
fn config_apply_preserves_the_restart_required_planes() {
    let view: ConfigApplyView =
        serde_json::from_str(r#"{"applied":true,"config_version":7,"reload_to_apply":["admin"]}"#)
            .unwrap();
    assert_eq!(view.reload_to_apply, vec!["admin"]);
    assert_eq!(
        serde_json::to_value(view).unwrap()["reload_to_apply"],
        serde_json::json!(["admin"])
    );
}

#[test]
fn streaming_responses_without_length_are_bounded() {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = [0; 4096];
        let _ = stream.read(&mut request).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            .unwrap();
        for _ in 0..513 {
            if stream.write_all(&[b' '; 64 * 1024]).is_err() {
                break;
            }
        }
    });
    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    assert!(client.info().unwrap_err().to_string().contains("32 MiB"));
    worker.join().unwrap();
}

#[test]
fn old_config_apply_responses_do_not_gain_an_empty_restart_field() {
    let view: ConfigApplyView =
        serde_json::from_str(r#"{"applied":true,"config_version":1,"note":"ok"}"#).unwrap();
    assert!(serde_json::to_value(view)
        .unwrap()
        .get("reload_to_apply")
        .is_none());
}

/// The streamed plugin upload body must be the exact bytes the serde route produced
/// (`serde_json::to_vec` of the request struct over a whole-tarball base64 string), across chunk
/// boundaries, padding remainders and names that need JSON escapes.
#[test]
fn streamed_plugin_body_is_byte_identical_to_the_serde_request() {
    use base64::Engine as _;
    let dir = std::env::temp_dir().join(format!("busbar-upload-body-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("plugin.tar.gz");
    let sizes = [
        0,
        1,
        2,
        3,
        4,
        UPLOAD_CHUNK - 1,
        UPLOAD_CHUNK,
        UPLOAD_CHUNK + 1,
        2 * UPLOAD_CHUNK + 2,
    ];
    for size in sizes {
        let bytes: Vec<u8> = (0..size).map(|i| (i * 31 + 7) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        for name in ["plugin.tar.gz", "q\"uo\\te\u{1}\u{7f}é.tar.gz", ""] {
            let expected = serde_json::to_vec(&InstallPluginReq {
                file: name.to_owned(),
                tarball_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
            })
            .unwrap();
            let inspect = serde_json::to_vec(&InspectPluginReq {
                file: name.to_owned(),
                tarball_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
            })
            .unwrap();
            assert_eq!(
                expected, inspect,
                "install and inspect share one wire shape"
            );
            let streamed =
                plugin_upload_body(&path, Some(name), 1 << 20, "plugin tarball").unwrap();
            assert_eq!(streamed, expected, "size {size}, name {name:?}");
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Same refusals, same wording and the same precedence as the whole-file read it replaced: open,
/// then the size limit, and only then the missing file name.
#[test]
fn streamed_plugin_body_keeps_the_read_local_refusals() {
    let dir = std::env::temp_dir().join(format!("busbar-upload-refuse-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let missing = dir.join("absent.tar.gz");
    let error = plugin_upload_body(&missing, None, 8, "plugin tarball").unwrap_err();
    assert!(format!("{error:#}").starts_with("opening plugin tarball "));

    let path = dir.join("big.tar.gz");
    std::fs::write(&path, vec![7u8; UPLOAD_CHUNK + 9]).unwrap();
    for limit in [8, UPLOAD_CHUNK as u64 + 8] {
        let error = plugin_upload_body(&path, None, limit, "plugin tarball").unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("plugin tarball exceeds its {limit}-byte limit")
        );
    }
    assert!(
        plugin_upload_body(&path, Some("x"), UPLOAD_CHUNK as u64 + 9, "plugin tarball").is_ok()
    );
    let error =
        plugin_upload_body(&path, None, UPLOAD_CHUNK as u64 + 9, "plugin tarball").unwrap_err();
    assert_eq!(
        error.to_string(),
        "tarball path has no usable filename; pass --file"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// Plain-`http` and `--insecure` endpoints skip loading the platform's root store; verified `https` loads it.
#[test]
fn only_plain_http_and_insecure_skip_the_root_store() {
    assert!(!skip_built_in_roots("https", false));
    assert!(skip_built_in_roots("https", true));
    assert!(skip_built_in_roots("http", false));
    assert!(skip_built_in_roots("http", true));
}

#[cfg(unix)]
#[test]
fn local_reads_refuse_fifos_without_blocking() {
    let dir = std::env::temp_dir().join(format!("busbar-fifo-refuse-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("blocked.fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    let probe_path = fifo.clone();
    std::thread::spawn(move || {
        let cert_err = read_local(&probe_path, 64, "--ca-cert").unwrap_err();
        let plugin_err =
            plugin_upload_body(&probe_path, Some("p.tar.gz"), 64, "plugin tarball").unwrap_err();
        let _ = tx.send((cert_err.to_string(), plugin_err.to_string()));
    });
    let (cert_msg, plugin_msg) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("opening a FIFO must not block");
    assert!(cert_msg.contains("must be a regular file"), "{cert_msg}");
    assert!(
        plugin_msg.contains("must be a regular file"),
        "{plugin_msg}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// A pre-encoded body goes out with the same `Content-Type` and bytes `RequestBuilder::json`
/// sends, and the response still decodes.
#[test]
fn pre_encoded_json_body_matches_the_json_builder_request() {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        let mut chunk = [0; 4096];
        while !request.ends_with(b"{\"a\":[1,2.50]}") {
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0, "request ended early");
            request.extend_from_slice(&chunk[..n]);
        }
        let body = br#"{"applied":true,"config_version":3}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(body).unwrap();
        String::from_utf8(request).unwrap().to_ascii_lowercase()
    });
    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    let view = client.config_apply(b"{\"a\":[1,2.50]}".to_vec()).unwrap();
    assert!(view.applied);
    assert_eq!(view.config_version, 3);
    let request = worker.join().unwrap();
    assert!(request.starts_with("post /api/v1/admin/config/apply "));
    assert!(request.contains("\r\ncontent-type: application/json\r\n"));
    assert!(request.contains("\r\ncontent-length: 14\r\n"));
}

#[test]
fn collection_envelopes_require_the_collection_but_allow_empty_arrays() {
    for body in ["{}", r#"{"next_cursor":null}"#] {
        assert!(serde_json::from_str::<KeyPage>(body).is_err());
        assert!(serde_json::from_str::<PluginPage>(body).is_err());
        assert!(serde_json::from_str::<HookPage>(body).is_err());
    }
    assert!(serde_json::from_str::<PluginReloadView>("{}").is_err());
    let page = r#"{"items":[]}"#;
    assert!(serde_json::from_str::<KeyPage>(page)
        .unwrap()
        .items
        .is_empty());
    assert!(serde_json::from_str::<PluginPage>(page)
        .unwrap()
        .items
        .is_empty());
    assert!(serde_json::from_str::<HookPage>(page)
        .unwrap()
        .items
        .is_empty());
    assert!(
        serde_json::from_str::<PluginReloadView>(r#"{"plugins":[]}"#)
            .unwrap()
            .plugins
            .is_empty()
    );
}

/// The key exchange groups a ClientHello offers (`supported_groups`, in order) and the group of
/// its first key share. `hello` is the handshake message: type, 3-byte length, then the body.
fn client_hello_groups(hello: &[u8]) -> (Vec<u16>, Option<u16>) {
    let u16_at = |b: &[u8], i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
    assert_eq!(hello[0], 1, "a ClientHello");
    // Handshake header, legacy_version, random.
    let mut i = 4 + 2 + 32;
    i += 1 + usize::from(hello[i]); // legacy_session_id
    i += 2 + usize::from(u16_at(hello, i)); // cipher_suites
    i += 1 + usize::from(hello[i]); // legacy_compression_methods
    let end = i + 2 + usize::from(u16_at(hello, i));
    i += 2;
    let (mut groups, mut first_share) = (Vec::new(), None);
    while i < end {
        let (kind, len) = (u16_at(hello, i), usize::from(u16_at(hello, i + 2)));
        let data = &hello[i + 4..i + 4 + len];
        match kind {
            // supported_groups: a 2-byte list length, then the named groups.
            0x000a => groups = data[2..].chunks(2).map(|g| u16_at(g, 0)).collect(),
            // key_share: a 2-byte list length, then (group, length, key) entries.
            0x0033 => first_share = Some(u16_at(data, 2)),
            _ => {}
        }
        i += 4 + len;
    }
    (groups, first_share)
}

fn accept_within(listener: &std::net::TcpListener, timeout: Duration) -> std::net::TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting {timeout:?} for client connection on {}",
                    listener.local_addr().unwrap()
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("accept failed: {e}"),
        }
    }
}

/// The ClientHello the CLI sends to an `https` endpoint, read off the socket.
fn captured_client_hello() -> Vec<u8> {
    use std::io::Read as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut stream = accept_within(&listener, Duration::from_secs(10));
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut header = [0; 5];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 22, "a TLS handshake record");
        let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        stream.read_exact(&mut hello).unwrap();
        // Dropping the stream ends the handshake; only the offer matters here.
        hello
    });
    let tls = Tls {
        insecure: true,
        ..Tls::default()
    };
    let client = Client::new_no_proxy(&format!("https://{address}"), "token", tls).unwrap();
    let err = client
        .info()
        .expect_err("truncated TLS handshake must fail");
    let hello = worker.join().unwrap();
    assert!(
        !hello.is_empty(),
        "listener received no ClientHello ({err:#})"
    );
    hello
}

/// Verifies ClientHello offers Engine's hybrid PQ groups in policy order
/// (default: X25519MLKEM768 first; `fips`: SecP256r1MLKEM768 first).
#[test]
fn the_client_hello_offers_hybrid_post_quantum_key_exchange_first() {
    #[cfg(not(feature = "fips"))]
    let expected: &[u16] = &[0x11ec, 0x11eb, 0x11ed, 0x001d, 0x0017, 0x0018, 0x0019];
    #[cfg(feature = "fips")]
    let expected: &[u16] = &[0x11eb, 0x11ed, 0x11ec, 0x0018, 0x0017];
    let (groups, first_share) = client_hello_groups(&captured_client_hello());
    assert_eq!(groups, expected, "supported_groups, in order");
    assert_eq!(first_share, Some(expected[0]), "the first key share");
}

/// Ensures `ring` never enters the compiled build graph (Cargo.lock may retain an inactive weak
/// feature entry via rustls-webpki, rust-lang/cargo#10801).
#[test]
fn ring_is_in_no_build_of_the_cli() {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = std::process::Command::new(cargo)
        .args(["tree", "--locked", "--all-features", "--target", "all"])
        .args([
            "--edges",
            "normal,build,dev",
            "--prefix",
            "none",
            "--invert",
            "ring",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Not even in the lockfile: cargo cannot resolve the spec at all.
    if stderr.contains("did not match any packages") {
        return;
    }
    assert!(out.status.success(), "cargo tree failed: {stderr}");
    assert!(
        out.stdout.is_empty(),
        "ring is in the build graph; TLS must come from aws-lc-rs only:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// Single-crypto-module guard: no non-AWS-LC crypto, TLS, or QUIC/chacha20 crate may enter any
/// build of the CLI across any target or feature combination. Covers the full union of
/// `build.rs::BANNED_DIRECT` and `deny.toml`.
#[test]
fn no_non_module_crypto_crates_in_any_build() {
    const BANNED: &[&str] = &[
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
        "quinn",
        "quinn-proto",
        "jsonwebtoken",
    ];
    // Keep the transitive graph policy a superset of build.rs's BANNED_DIRECT list so the two
    // lists cannot silently drift apart.
    let build_rs = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/build.rs"))
        .expect("read build.rs");
    let direct_block = build_rs
        .split("const BANNED_DIRECT: &[&str] = &[")
        .nth(1)
        .and_then(|rest| rest.split("];").next())
        .expect("BANNED_DIRECT array in build.rs");
    for line in direct_block.lines() {
        let trimmed = line.trim().trim_end_matches(',').trim();
        if let Some(name) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            assert!(
                BANNED.contains(&name),
                "build.rs bans `{name}` directly, but transitive graph guard omits it"
            );
        }
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = std::process::Command::new(cargo)
        .args([
            "tree",
            "--locked",
            "--all-features",
            "--target",
            "all",
            "--edges",
            "normal,build,dev",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut hits: Vec<String> = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let pkg = line.split_whitespace().next().unwrap_or("");
        if BANNED.contains(&pkg) && !hits.iter().any(|h| h == line) {
            hits.push(line.to_string());
        }
    }
    assert!(
        hits.is_empty(),
        "non-module crypto crates in build graph (AWS-LC only):\n{}",
        hits.join("\n")
    );
}

#[derive(Debug, PartialEq, Eq)]
enum SpdxTok {
    LParen,
    RParen,
    And,
    Or,
    Ident(String),
}

fn tokenize_spdx(expr: &str) -> Option<Vec<SpdxTok>> {
    let mut raw: Vec<SpdxTok> = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<SpdxTok>| {
        if cur.is_empty() {
            return;
        }
        let word = std::mem::take(cur);
        match word.as_str() {
            "AND" => out.push(SpdxTok::And),
            "OR" => out.push(SpdxTok::Or),
            _ => out.push(SpdxTok::Ident(word)),
        }
    };
    for ch in expr.chars() {
        match ch {
            '(' => {
                flush(&mut cur, &mut raw);
                raw.push(SpdxTok::LParen);
            }
            ')' => {
                flush(&mut cur, &mut raw);
                raw.push(SpdxTok::RParen);
            }
            '/' => {
                flush(&mut cur, &mut raw);
                raw.push(SpdxTok::Or);
            }
            c if c.is_whitespace() => flush(&mut cur, &mut raw),
            c => cur.push(c),
        }
    }
    flush(&mut cur, &mut raw);

    // Fold `A WITH B` into a single `Ident("A WITH B")` atom.
    let mut tokens: Vec<SpdxTok> = Vec::with_capacity(raw.len());
    let mut iter = raw.into_iter();
    while let Some(tok) = iter.next() {
        if matches!(&tok, SpdxTok::Ident(w) if w == "WITH") {
            let Some(SpdxTok::Ident(base)) = tokens.pop() else {
                return None;
            };
            let Some(SpdxTok::Ident(exc)) = iter.next() else {
                return None;
            };
            tokens.push(SpdxTok::Ident(format!("{base} WITH {exc}")));
        } else {
            tokens.push(tok);
        }
    }
    Some(tokens)
}

fn spdx_expr_allowed(expr: &str, allowed: &[String]) -> bool {
    fn parse_or(toks: &[SpdxTok], pos: &mut usize, allowed: &[String]) -> Option<bool> {
        let mut lhs = parse_and(toks, pos, allowed)?;
        while matches!(toks.get(*pos), Some(SpdxTok::Or)) {
            *pos += 1;
            let rhs = parse_and(toks, pos, allowed)?;
            lhs = lhs || rhs;
        }
        Some(lhs)
    }
    fn parse_and(toks: &[SpdxTok], pos: &mut usize, allowed: &[String]) -> Option<bool> {
        let mut lhs = parse_atom(toks, pos, allowed)?;
        while matches!(toks.get(*pos), Some(SpdxTok::And)) {
            *pos += 1;
            let rhs = parse_atom(toks, pos, allowed)?;
            lhs = lhs && rhs;
        }
        Some(lhs)
    }
    fn parse_atom(toks: &[SpdxTok], pos: &mut usize, allowed: &[String]) -> Option<bool> {
        match toks.get(*pos)? {
            SpdxTok::LParen => {
                *pos += 1;
                let inner = parse_or(toks, pos, allowed)?;
                if matches!(toks.get(*pos), Some(SpdxTok::RParen)) {
                    *pos += 1;
                    Some(inner)
                } else {
                    None
                }
            }
            SpdxTok::Ident(id) => {
                *pos += 1;
                Some(allowed.iter().any(|a| a == id))
            }
            _ => None,
        }
    }
    let Some(toks) = tokenize_spdx(expr) else {
        return false;
    };
    if toks.is_empty() {
        return false;
    }
    let mut pos = 0;
    matches!(parse_or(&toks, &mut pos, allowed), Some(true)) && pos == toks.len()
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum TomlVal {
    Str(String),
    Bool(bool),
    Num(String),
    Array(Vec<TomlVal>),
    Table(TomlTable),
}

type TomlTable = std::collections::BTreeMap<String, TomlVal>;

struct TomlParser<'a> {
    src: &'a [u8],
    pos: usize,
    /// Every assignment `parse_document` read, under its full key path with quoted dots kept.
    entries: Vec<(Vec<String>, TomlVal)>,
}

impl<'a> TomlParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            entries: Vec::new(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.pos += 1;
            }
            if self.peek() == Some(b'#') {
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, ch: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == ch => {
                self.pos += 1;
                Ok(())
            }
            other => Err(format!(
                "expected {:?} at byte {}, got {:?}",
                ch as char,
                self.pos,
                other.map(|b| b as char)
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        match self.peek() {
            Some(b'"') => {
                self.pos += 1;
                let mut out = String::new();
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    match b {
                        b'"' => return Ok(out),
                        b'\\' => {
                            let esc = self
                                .peek()
                                .ok_or_else(|| "unterminated escape in TOML string".to_string())?;
                            self.pos += 1;
                            match esc {
                                b'"' => out.push('"'),
                                b'\\' => out.push('\\'),
                                b'n' => out.push('\n'),
                                b'r' => out.push('\r'),
                                b't' => out.push('\t'),
                                other => {
                                    return Err(format!(
                                        "unsupported TOML escape \\{} at byte {}",
                                        other as char, self.pos
                                    ))
                                }
                            }
                        }
                        _ => {
                            let start = self.pos - 1;
                            while let Some(next) = self.peek() {
                                if next == b'"' || next == b'\\' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            let chunk = std::str::from_utf8(&self.src[start..self.pos])
                                .map_err(|e| format!("invalid UTF-8 in TOML string: {e}"))?;
                            out.push_str(chunk);
                        }
                    }
                }
                Err("unterminated TOML basic string".to_string())
            }
            Some(b'\'') => {
                self.pos += 1;
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b == b'\'' {
                        let s = std::str::from_utf8(&self.src[start..self.pos])
                            .map_err(|e| format!("invalid UTF-8 in TOML literal string: {e}"))?;
                        self.pos += 1;
                        return Ok(s.to_string());
                    }
                    self.pos += 1;
                }
                Err("unterminated TOML literal string".to_string())
            }
            _ => Err(format!("expected TOML string at byte {}", self.pos)),
        }
    }

    fn parse_key(&mut self) -> Result<String, String> {
        self.skip_inline_ws();
        if matches!(self.peek(), Some(b'"' | b'\'')) {
            return self.parse_string();
        }
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected TOML key at byte {}", self.pos));
        }
        Ok(std::str::from_utf8(&self.src[start..self.pos])
            .expect("ASCII key")
            .to_string())
    }

    fn parse_value(&mut self) -> Result<TomlVal, String> {
        self.skip_ws_and_comments();
        match self.peek() {
            Some(b'"' | b'\'') => self.parse_string().map(TomlVal::Str),
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(TomlVal::Array(items));
                    }
                    items.push(self.parse_value()?);
                    self.skip_ws_and_comments();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(TomlVal::Array(items));
                        }
                        other => {
                            return Err(format!(
                                "expected ',' or ']' in TOML array at byte {}, got {:?}",
                                self.pos,
                                other.map(|b| b as char)
                            ))
                        }
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut map = std::collections::BTreeMap::new();
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        return Ok(TomlVal::Table(map));
                    }
                    let key = self.parse_key()?;
                    self.skip_inline_ws();
                    self.expect(b'=')?;
                    let val = self.parse_value()?;
                    if map.insert(key.clone(), val).is_some() {
                        return Err(format!("duplicate key `{key}` in TOML inline table"));
                    }
                    self.skip_ws_and_comments();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(TomlVal::Table(map));
                        }
                        other => {
                            return Err(format!(
                                "expected ',' or '}}' in TOML inline table at byte {}, got {:?}",
                                self.pos,
                                other.map(|b| b as char)
                            ))
                        }
                    }
                }
            }
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err(format!("unexpected token in TOML at byte {}", self.pos));
                }
                let raw = std::str::from_utf8(&self.src[start..self.pos]).expect("ASCII bare val");
                match raw {
                    "true" => Ok(TomlVal::Bool(true)),
                    "false" => Ok(TomlVal::Bool(false)),
                    _ if raw.as_bytes()[0].is_ascii_digit()
                        || matches!(raw.as_bytes()[0], b'+' | b'-') =>
                    {
                        Ok(TomlVal::Num(raw.to_string()))
                    }
                    _ => Err(format!("invalid TOML bare value `{raw}` at byte {start}")),
                }
            }
            None => Err("unexpected EOF while parsing TOML value".to_string()),
        }
    }

    fn parse_dotted_key(&mut self) -> Result<Vec<String>, String> {
        let mut parts = vec![self.parse_key()?];
        loop {
            self.skip_inline_ws();
            if self.peek() == Some(b'.') {
                self.pos += 1;
                parts.push(self.parse_key()?);
            } else {
                break;
            }
        }
        Ok(parts)
    }

    fn parse_document(&mut self) -> Result<std::collections::BTreeMap<String, TomlTable>, String> {
        let mut sections: std::collections::BTreeMap<String, TomlTable> =
            std::collections::BTreeMap::new();
        let mut current = String::new();
        let mut current_path: Vec<String> = Vec::new();
        let mut aot_seq = 0usize;
        loop {
            self.skip_ws_and_comments();
            let Some(b) = self.peek() else {
                break;
            };
            if b == b'[' {
                self.pos += 1;
                let is_aot = self.peek() == Some(b'[');
                if is_aot {
                    self.pos += 1;
                }
                let parts = self.parse_dotted_key()?;
                self.skip_inline_ws();
                self.expect(b']')?;
                if is_aot {
                    self.expect(b']')?;
                    aot_seq += 1;
                    current = format!("__aot_{aot_seq}_{}", parts.join("."));
                } else {
                    current = parts.join(".");
                }
                current_path = parts;
                sections.entry(current.clone()).or_default();
                self.skip_inline_ws();
                if matches!(self.peek(), Some(b'#')) {
                    self.skip_ws_and_comments();
                } else if !matches!(self.peek(), None | Some(b'\r' | b'\n')) {
                    return Err(format!(
                        "unexpected trailing token after [{current}] at byte {}",
                        self.pos
                    ));
                }
            } else {
                let parts = self.parse_dotted_key()?;
                let key = parts.join(".");
                self.skip_inline_ws();
                self.expect(b'=')?;
                let val = self.parse_value()?;
                let path = current_path.iter().cloned().chain(parts).collect();
                self.entries.push((path, val.clone()));
                let table = sections.entry(current.clone()).or_default();
                if table.insert(key.clone(), val).is_some() {
                    return Err(format!("duplicate TOML key `{current}.{key}`"));
                }
                self.skip_inline_ws();
                if matches!(self.peek(), Some(b'#')) {
                    self.skip_ws_and_comments();
                } else if !matches!(self.peek(), None | Some(b'\r' | b'\n')) {
                    return Err(format!(
                        "unexpected trailing token after `{key}` at byte {}",
                        self.pos
                    ));
                }
            }
        }
        Ok(sections)
    }
}

fn toml_str_list(val: &TomlVal, ctx: &str) -> Result<Vec<String>, String> {
    let TomlVal::Array(items) = val else {
        return Err(format!("{ctx} must be an array of strings"));
    };
    items
        .iter()
        .map(|item| match item {
            TomlVal::Str(s) => Ok(s.clone()),
            _ => Err(format!("{ctx} contains a non-string entry: {item:?}")),
        })
        .collect()
}

fn version_matches_prefix(version: &str, prefix: &str) -> bool {
    version == prefix
        || version
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.'))
}

struct DenyPolicy {
    allowed_licenses: Vec<String>,
    banned_crates: Vec<(String, Option<String>, Vec<String>)>,
    denied_features: Vec<(String, Vec<String>)>,
    skip_versions: Vec<(String, String)>,
    allowed_registries: Vec<String>,
    allowed_git: Vec<String>,
    multiple_versions: String,
    wildcards: String,
    unknown_registry: String,
    unknown_git: String,
}

fn parse_deny_toml(raw: &str) -> Result<DenyPolicy, String> {
    let sections = TomlParser::new(raw).parse_document()?;
    for sec in sections.keys() {
        if !matches!(sec.as_str(), "advisories" | "licenses" | "bans" | "sources") {
            return Err(format!(
                "unsupported or unenforced deny.toml section [{sec}]"
            ));
        }
    }
    let advisories = sections
        .get("advisories")
        .ok_or_else(|| "deny.toml missing [advisories] section".to_string())?;
    for key in advisories.keys() {
        if !matches!(key.as_str(), "version" | "ignore") {
            return Err(format!(
                "unsupported/unenforced [advisories].{key} in deny.toml"
            ));
        }
    }
    if !matches!(advisories.get("ignore"), Some(TomlVal::Array(_))) {
        return Err("deny.toml missing [advisories].ignore array".to_string());
    }
    let licenses = sections
        .get("licenses")
        .ok_or_else(|| "deny.toml missing [licenses] section".to_string())?;
    for key in licenses.keys() {
        if !matches!(key.as_str(), "version" | "allow" | "confidence-threshold") {
            return Err(format!(
                "unsupported/unenforced [licenses].{key} in deny.toml"
            ));
        }
    }
    let allowed_licenses = toml_str_list(
        licenses
            .get("allow")
            .ok_or_else(|| "deny.toml missing [licenses].allow".to_string())?,
        "[licenses].allow",
    )?;

    let bans = sections
        .get("bans")
        .ok_or_else(|| "deny.toml missing [bans] section".to_string())?;
    for key in bans.keys() {
        if !matches!(
            key.as_str(),
            "multiple-versions"
                | "wildcards"
                | "allow-wildcard-paths"
                | "deny"
                | "features"
                | "skip"
        ) {
            return Err(format!("unsupported/unenforced [bans].{key} in deny.toml"));
        }
    }
    let req_str = |table: &std::collections::BTreeMap<String, TomlVal>,
                   key: &str,
                   ctx: &str|
     -> Result<String, String> {
        match table.get(key) {
            Some(TomlVal::Str(s)) => Ok(s.clone()),
            _ => Err(format!("{ctx} missing string key `{key}`")),
        }
    };
    let multiple_versions = req_str(bans, "multiple-versions", "[bans]")?;
    let wildcards = req_str(bans, "wildcards", "[bans]")?;

    let mut banned_crates = Vec::new();
    let TomlVal::Array(deny_items) = bans
        .get("deny")
        .ok_or_else(|| "deny.toml missing [bans].deny".to_string())?
    else {
        return Err("[bans].deny must be an array".to_string());
    };
    for (idx, item) in deny_items.iter().enumerate() {
        let TomlVal::Table(tbl) = item else {
            return Err(format!("[bans].deny[{idx}] must be an inline table"));
        };
        let spec = req_str(tbl, "crate", &format!("[bans].deny[{idx}]"))?;
        let (name, ver) = match spec.split_once('@') {
            Some((n, v)) => (n.to_string(), Some(v.to_string())),
            None => (spec, None),
        };
        let wrappers = match tbl.get("wrappers") {
            Some(v) => toml_str_list(v, &format!("[bans].deny[{idx}].wrappers"))?,
            None => Vec::new(),
        };
        banned_crates.push((name, ver, wrappers));
    }

    let mut denied_features = Vec::new();
    let TomlVal::Array(feat_items) = bans
        .get("features")
        .ok_or_else(|| "deny.toml missing [bans].features".to_string())?
    else {
        return Err("[bans].features must be an array".to_string());
    };
    for (idx, item) in feat_items.iter().enumerate() {
        let TomlVal::Table(tbl) = item else {
            return Err(format!("[bans].features[{idx}] must be an inline table"));
        };
        let name = req_str(tbl, "crate", &format!("[bans].features[{idx}]"))?;
        let denied = toml_str_list(
            tbl.get("deny")
                .ok_or_else(|| format!("[bans].features[{idx}] missing `deny` array"))?,
            &format!("[bans].features[{idx}].deny"),
        )?;
        if denied.is_empty() {
            return Err(format!("[bans].features[{idx}].deny must not be empty"));
        }
        denied_features.push((name, denied));
    }

    let mut skip_versions = Vec::new();
    if let Some(skip_val) = bans.get("skip") {
        let TomlVal::Array(skip_items) = skip_val else {
            return Err("[bans].skip must be an array".to_string());
        };
        for (idx, item) in skip_items.iter().enumerate() {
            let TomlVal::Table(tbl) = item else {
                return Err(format!("[bans].skip[{idx}] must be an inline table"));
            };
            let spec = req_str(tbl, "crate", &format!("[bans].skip[{idx}]"))?;
            let (name, ver) = spec
                .split_once('@')
                .ok_or_else(|| format!("[bans].skip[{idx}].crate must be crate@version"))?;
            skip_versions.push((name.to_string(), ver.to_string()));
        }
    }

    let sources = sections
        .get("sources")
        .ok_or_else(|| "deny.toml missing [sources] section".to_string())?;
    for key in sources.keys() {
        if !matches!(
            key.as_str(),
            "unknown-registry" | "unknown-git" | "allow-registry" | "allow-git"
        ) {
            return Err(format!(
                "unsupported/unenforced [sources].{key} in deny.toml"
            ));
        }
    }
    let unknown_registry = req_str(sources, "unknown-registry", "[sources]")?;
    let unknown_git = req_str(sources, "unknown-git", "[sources]")?;
    let allowed_registries = toml_str_list(
        sources
            .get("allow-registry")
            .ok_or_else(|| "deny.toml missing [sources].allow-registry".to_string())?,
        "[sources].allow-registry",
    )?;
    let allowed_git = toml_str_list(
        sources
            .get("allow-git")
            .ok_or_else(|| "deny.toml missing [sources].allow-git".to_string())?,
        "[sources].allow-git",
    )?;

    Ok(DenyPolicy {
        allowed_licenses,
        banned_crates,
        denied_features,
        skip_versions,
        allowed_registries,
        allowed_git,
        multiple_versions,
        wildcards,
        unknown_registry,
        unknown_git,
    })
}

fn check_source_allowed(source: Option<&str>, policy: &DenyPolicy) -> bool {
    let Some(src) = source else {
        return false;
    };
    if let Some(reg) = src.strip_prefix("registry+") {
        return policy.allowed_registries.iter().any(|a| a == reg);
    }
    if let Some(git) = src.strip_prefix("git+") {
        return policy
            .allowed_git
            .iter()
            .any(|a| git.starts_with(a.as_str()));
    }
    false
}

/// Whether `path` is where Cargo reads a dependency's version requirement: `<table>.<name>` or
/// `<table>.<name>.version`, at the root, under `target.<spec>` or under `workspace`.
fn is_dependency_version(path: &[&str]) -> bool {
    let table = match path {
        ["target", _, rest @ ..] | ["workspace", rest @ ..] => rest,
        root => root,
    };
    matches!(
        table,
        [
            "dependencies" | "dev-dependencies" | "build-dependencies",
            _
        ] | [
            "dependencies" | "dev-dependencies" | "build-dependencies",
            _,
            "version"
        ]
    )
}

fn holds_wildcard_dependency<'v>(path: &mut Vec<&'v str>, val: &'v TomlVal) -> bool {
    match val {
        TomlVal::Str(s) => s.trim() == "*" && is_dependency_version(path),
        TomlVal::Table(inner) => inner.iter().any(|(key, val)| {
            path.push(key);
            let found = holds_wildcard_dependency(path, val);
            path.pop();
            found
        }),
        _ => false,
    }
}

fn manifest_has_wildcard_dependency(raw: &str) -> Result<bool, String> {
    let mut parser = TomlParser::new(raw);
    parser.parse_document()?;
    Ok(parser.entries.iter().any(|(path, val)| {
        let mut path = path.iter().map(String::as_str).collect();
        holds_wildcard_dependency(&mut path, val)
    }))
}

/// Enforces every section of `deny.toml` (`[licenses]`, `[bans]`, `[sources]`) directly during
/// `cargo test --locked` against `Cargo.toml`, `Cargo.lock`, `cargo tree`, and `cargo metadata`
/// for both default and FIPS builds (including workspace dev-dependencies compiled by `cargo test`).
#[test]
fn deny_toml_policy_is_enforced_across_all_builds() {
    let deny_raw =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/deny.toml")).unwrap();
    let policy = parse_deny_toml(&deny_raw).expect("parse deny.toml");
    assert_eq!(policy.unknown_registry, "deny");
    assert_eq!(policy.unknown_git, "deny");
    assert_eq!(policy.multiple_versions, "deny");
    assert_eq!(policy.wildcards, "deny");
    assert!(!policy.allowed_licenses.is_empty());
    assert!(!policy.banned_crates.is_empty());
    assert!(!policy.denied_features.is_empty());
    assert!(!policy.allowed_registries.is_empty());
    assert!(policy.allowed_git.is_empty());

    // [bans].wildcards = "deny": refuse wildcard version requirements in Cargo.toml regardless of
    // TOML whitespace, quoting, or table style.
    let cargo_toml =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    assert!(
        !manifest_has_wildcard_dependency(&cargo_toml).expect("parse Cargo.toml"),
        "Cargo.toml contains a wildcard dependency version"
    );

    // [sources]: every sourced package in Cargo.lock (even optional/inactive entries) must come
    // from an allowed registry (never git+ or an unapproved registry).
    let cargo_lock =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).unwrap();
    for line in cargo_lock.lines() {
        if let Some(rest) = line.trim().strip_prefix("source = \"") {
            let src = rest.trim_end_matches('"');
            assert!(
                check_source_allowed(Some(src), &policy),
                "Cargo.lock contains disallowed dependency source: {src}"
            );
        }
    }

    // Evaluate [sources], [licenses], and [bans] against the compiled graph (`cargo tree` +
    // `cargo metadata --locked`) for both default and FIPS-only feature sets.
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let feature_sets: &[&[&str]] = &[&[], &["--no-default-features", "--features", "fips"]];
    for extra in feature_sets {
        let mut tree_args = vec![
            "tree",
            "--locked",
            "--target",
            "all",
            "--edges",
            "normal,build,dev",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ];
        tree_args.extend_from_slice(extra);
        let tree_out = std::process::Command::new(&cargo)
            .args(&tree_args)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap();
        assert!(
            tree_out.status.success(),
            "cargo {:?} failed: {}",
            tree_args,
            String::from_utf8_lossy(&tree_out.stderr)
        );
        let mut compiled: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        for line in String::from_utf8_lossy(&tree_out.stdout).lines() {
            let mut parts = line.split_whitespace();
            let Some(name) = parts.next() else {
                continue;
            };
            let Some(ver_raw) = parts.next() else {
                continue;
            };
            let ver = ver_raw.strip_prefix('v').unwrap_or(ver_raw);
            compiled.insert((name.to_string(), ver.to_string()));
        }
        assert!(!compiled.is_empty(), "cargo tree returned no packages");
        if extra.contains(&"fips") {
            assert!(
                compiled.iter().any(|(name, _)| name == "aws-lc-fips-sys"),
                "FIPS feature build must compile aws-lc-fips-sys"
            );
        } else {
            assert!(
                !compiled.iter().any(|(name, _)| name == "aws-lc-fips-sys"),
                "default non-fips build must not pull in aws-lc-fips-sys"
            );
        }

        let mut meta_args = vec!["metadata", "--locked", "--format-version", "1"];
        meta_args.extend_from_slice(extra);
        let out = std::process::Command::new(&cargo)
            .args(&meta_args)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cargo {:?} failed: {}",
            meta_args,
            String::from_utf8_lossy(&out.stderr)
        );
        let meta: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("valid cargo metadata JSON");
        let packages: std::collections::BTreeMap<&str, &serde_json::Value> = meta["packages"]
            .as_array()
            .expect("packages array")
            .iter()
            .map(|p| (p["id"].as_str().expect("pkg id"), p))
            .collect();
        let pkg_by_nv: std::collections::BTreeMap<(&str, &str), &str> = packages
            .iter()
            .map(|(&id, p)| {
                (
                    (
                        p["name"].as_str().expect("pkg name"),
                        p["version"].as_str().expect("pkg version"),
                    ),
                    id,
                )
            })
            .collect();
        let resolve = &meta["resolve"];
        let root_id = resolve["root"].as_str().expect("resolve.root");
        // [bans].wildcards again, on the requirements Cargo itself resolved.
        for dep in packages[root_id]["dependencies"]
            .as_array()
            .expect("root package dependencies")
        {
            assert!(
                !dep["source"].is_string() || dep["req"] != "*",
                "wildcard dependency requirement: {}",
                dep["name"]
            );
        }
        let nodes: std::collections::BTreeMap<&str, &serde_json::Value> = resolve["nodes"]
            .as_array()
            .expect("resolve.nodes")
            .iter()
            .map(|n| (n["id"].as_str().expect("node id"), n))
            .collect();

        let active: std::collections::BTreeSet<&str> = compiled
            .iter()
            .map(|(n, v)| {
                *pkg_by_nv
                    .get(&(n.as_str(), v.as_str()))
                    .unwrap_or_else(|| panic!("compiled crate {n}@{v} missing from cargo metadata"))
            })
            .collect();
        let mut parents: std::collections::BTreeMap<&str, Vec<&str>> =
            std::collections::BTreeMap::new();
        for &id in &active {
            let parent_name = packages[id]["name"].as_str().expect("pkg name");
            if let Some(deps) = nodes[id]["dependencies"].as_array() {
                for dep in deps {
                    let dep_id = dep.as_str().expect("dep id");
                    if active.contains(dep_id) {
                        parents.entry(dep_id).or_default().push(parent_name);
                    }
                }
            }
        }

        let mut versions_by_name: std::collections::BTreeMap<&str, Vec<&str>> =
            std::collections::BTreeMap::new();
        for &id in &active {
            let pkg = packages[id];
            let name = pkg["name"].as_str().expect("pkg name");
            let version = pkg["version"].as_str().expect("pkg version");
            versions_by_name.entry(name).or_default().push(version);

            if id != root_id {
                let source = pkg["source"].as_str();
                assert!(
                    check_source_allowed(source, &policy),
                    "active package {name}@{version} has disallowed source {source:?}"
                );
                let license = pkg["license"].as_str().unwrap_or("");
                assert!(
                    spdx_expr_allowed(license, &policy.allowed_licenses),
                    "active package {name}@{version} license {license:?} violates deny.toml [licenses].allow"
                );
            }

            // [bans].deny + wrappers
            for (banned_name, banned_ver, wrappers) in &policy.banned_crates {
                if name == banned_name
                    && banned_ver
                        .as_deref()
                        .is_none_or(|p| version_matches_prefix(version, p))
                {
                    if wrappers.is_empty() {
                        panic!("banned crate {name}@{version} present in active graph ({extra:?})");
                    }
                    let direct_parents = parents.get(id).map(Vec::as_slice).unwrap_or(&[]);
                    for &parent in direct_parents {
                        assert!(
                            wrappers.iter().any(|w| w == parent),
                            "crate {name}@{version} depended on by `{parent}`, outside deny.toml wrappers {wrappers:?}"
                        );
                    }
                }
            }

            // [bans].features
            let enabled: Vec<&str> = nodes[id]["features"]
                .as_array()
                .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            for (feat_crate, denied_feats) in &policy.denied_features {
                if name == feat_crate {
                    for feat in denied_feats {
                        assert!(
                            !enabled.contains(&feat.as_str()),
                            "crate {name}@{version} enabled denied feature `{feat}` ({extra:?})"
                        );
                    }
                }
            }
        }

        // [bans].multiple-versions = "deny" (honoring deny.toml skip list)
        for (name, mut vers) in versions_by_name {
            vers.sort_unstable();
            vers.dedup();
            if vers.len() > 1 {
                let unskipped: Vec<&str> = vers
                    .iter()
                    .copied()
                    .filter(|v| {
                        !policy
                            .skip_versions
                            .iter()
                            .any(|(sn, sv)| sn == name && version_matches_prefix(v, sv))
                    })
                    .collect();
                assert!(
                    unskipped.len() <= 1,
                    "duplicate crate `{name}` versions {vers:?} not covered by deny.toml skip ({extra:?})"
                );
            }
        }
    }
}

#[test]
fn deny_toml_policy_evaluators_reject_violations() {
    let deny_raw =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/deny.toml")).unwrap();
    let policy = parse_deny_toml(&deny_raw).expect("parse deny.toml");

    // Compact/reformatted TOML (no spaces around `=`, single quotes, inline arrays) must parse
    // identically without silently dropping any rule, and malformed entries must fail closed.
    let compact = r#"
[advisories]
version=2
ignore=[]
[licenses]
allow=['MIT',"Apache-2.0"]
[bans]
multiple-versions="deny"
wildcards='deny'
deny=[{crate="ring",reason="no ring"},{crate='aws-lc-rs',wrappers=['busbar-admin']}]
features=[{crate="reqwest",deny=["http3",'default-tls']}]
skip=[{crate="syn@2"}]
[sources]
unknown-registry="deny"
unknown-git='deny'
allow-registry=["https://github.com/rust-lang/crates.io-index"]
allow-git=[]
"#;
    let parsed_compact = parse_deny_toml(compact).expect("compact valid TOML must parse");
    assert_eq!(parsed_compact.allowed_licenses, vec!["MIT", "Apache-2.0"]);
    assert_eq!(parsed_compact.banned_crates.len(), 2);
    assert_eq!(parsed_compact.banned_crates[0].0, "ring");
    assert_eq!(parsed_compact.banned_crates[1].2, vec!["busbar-admin"]);
    assert_eq!(
        parsed_compact.denied_features,
        vec![(
            "reqwest".to_string(),
            vec!["http3".to_string(), "default-tls".to_string()]
        )]
    );
    assert!(
        parse_deny_toml(&compact.replace(r#"crate="ring""#, r#"name="ring""#)).is_err(),
        "malformed [bans].deny entry missing `crate` must fail closed instead of dropping the ban"
    );
    assert!(
        parse_deny_toml(&compact.replace(r#"deny=["http3",'default-tls']"#, "deny=[]")).is_err(),
        "empty [bans].features deny list must fail closed"
    );
    assert!(
        parse_deny_toml(&format!("{compact}\n[output]\nfeature-depth=1\n")).is_err(),
        "unenforced section in deny.toml must fail closed"
    );
    assert!(
        parse_deny_toml(&compact.replace("ignore=[]", "unknown=[]")).is_err(),
        "unsupported key in [advisories] must fail closed"
    );

    // Sources: crates.io allowed; git and unknown registries refused.
    assert!(check_source_allowed(
        Some("registry+https://github.com/rust-lang/crates.io-index"),
        &policy
    ));
    assert!(!check_source_allowed(
        Some("git+https://github.com/example/crate#deadbeef"),
        &policy
    ));
    assert!(!check_source_allowed(
        Some("registry+https://evil.example/index"),
        &policy
    ));
    assert!(!check_source_allowed(None, &policy));

    // SPDX license evaluator: valid compound expressions pass; copyleft/unlisted fail.
    assert!(spdx_expr_allowed(
        "MIT OR Apache-2.0",
        &policy.allowed_licenses
    ));
    assert!(spdx_expr_allowed(
        "Apache-2.0/MIT",
        &policy.allowed_licenses
    ));
    assert!(spdx_expr_allowed(
        "Apache-2.0 WITH LLVM-exception OR MIT",
        &policy.allowed_licenses
    ));
    assert!(spdx_expr_allowed(
        "(MIT OR Apache-2.0) AND Unicode-3.0",
        &policy.allowed_licenses
    ));
    assert!(!spdx_expr_allowed("GPL-3.0-only", &policy.allowed_licenses));
    assert!(!spdx_expr_allowed(
        "MIT AND GPL-3.0-only",
        &policy.allowed_licenses
    ));
    assert!(!spdx_expr_allowed("", &policy.allowed_licenses));
    assert!(!spdx_expr_allowed("(MIT", &policy.allowed_licenses));

    // Version prefix matching does not bleed across digits.
    assert!(version_matches_prefix("0.22.1", "0.22"));
    assert!(!version_matches_prefix("0.220.0", "0.22"));
    assert!(version_matches_prefix("2.0.119", "2"));

    // Wildcard detection parses full TOML: arbitrary whitespace, quoted keys, dotted keys, and
    // target-scoped dependency tables are all handled without missing a wildcard.
    assert!(manifest_has_wildcard_dependency("[dependencies]\nfoo=\"*\"\n").unwrap());
    assert!(manifest_has_wildcard_dependency(
        "[dev-dependencies]\nfoo={version=\"*\",features=[\"a\"]}\n"
    )
    .unwrap());
    assert!(
        manifest_has_wildcard_dependency("[dependencies]\nfoo = { \"version\" = \"*\" }\n")
            .unwrap()
    );
    assert!(manifest_has_wildcard_dependency(
        "[target.'cfg(unix)'.dependencies]\nbar = { 'version' = '*' }\n"
    )
    .unwrap());
    assert!(manifest_has_wildcard_dependency("[dependencies]\nfoo.version = \"*\"\n").unwrap());
    assert!(manifest_has_wildcard_dependency("[dependencies.foo]\n\"version\"='*'\n").unwrap());
    assert!(!manifest_has_wildcard_dependency(
        "[dependencies]\nfoo = \"1\"\nbar = { version = \"2.0\" }\n"
    )
    .unwrap());

    // Dependency tables written as dotted keys or inline tables, at any legal position.
    for (version, wildcard) in [("*", true), ("1", false)] {
        for manifest in [
            "dependencies.foo = \"V\"\n",
            "dependencies = { foo = \"V\" }\n",
            "dependencies = { foo = { version = \"V\" } }\n",
            "dependencies.foo.version = \"V\"\n",
            "dependencies.\"foo.bar\" = \"V\"\n",
            "[target.'cfg(unix)']\ndependencies.foo = \"V\"\n",
            "[target.'cfg(unix)']\nbuild-dependencies = { foo = \"V\" }\n",
            "[workspace]\ndependencies.foo = \"V\"\n",
            "[workspace.dependencies]\nfoo = \"V\"\n",
        ] {
            let manifest = manifest.replace('V', version);
            assert_eq!(
                manifest_has_wildcard_dependency(&manifest),
                Ok(wildcard),
                "{manifest}"
            );
        }
    }
    assert_eq!(
        manifest_has_wildcard_dependency("[package.metadata]\nfoo = \"*\"\n"),
        Ok(false)
    );
    assert_eq!(
        manifest_has_wildcard_dependency("[package.metadata.dependencies]\nfoo = \"*\"\n"),
        Ok(false)
    );
}

#[test]
fn plane_grant_fields_rejects_oversized_cursor() {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0; 4096];
        let _ = stream.read(&mut buf);
        let huge_cursor = "c".repeat(4097);
        let body = format!(
            r#"{{"items":[{{"kind":"llm","category":"plane","grant_field":"allowed_models"}}],"next_cursor":"{huge_cursor}"}}"#
        );
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(reply.as_bytes()).unwrap();
    });
    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    let err = client
        .plane_grant_fields()
        .expect_err("oversized pagination cursor must be rejected");
    assert!(
        err.to_string().contains("4096 bytes"),
        "unexpected error: {err}"
    );
    worker.join().unwrap();

    // Grant field names are also strictly length-bounded so a gateway cannot exhaust memory via
    // multi-megabyte `allowed_...` identifiers.
    let valid_128 = format!("allowed_{}", "a".repeat(120));
    let invalid_129 = format!("allowed_{}", "a".repeat(121));
    assert!(is_plane_grant_field(&valid_128));
    assert!(!is_plane_grant_field(&invalid_129));
}

#[test]
fn plane_grant_fields_fails_closed_on_oversized_grant_field() {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0; 4096];
        let _ = stream.read(&mut buf);
        let huge_field = format!("allowed_{}", "a".repeat(121));
        let body = format!(
            r#"{{"items":[{{"kind":"llm","category":"plane","grant_field":"allowed_models"}},{{"kind":"x","category":"plane","grant_field":"{huge_field}"}}],"next_cursor":null}}"#
        );
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(reply.as_bytes()).unwrap();
    });
    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    let err = client.plane_grant_fields().expect_err(
        "oversized plane grant_field must fail closed rather than silently dropping a plane",
    );
    assert!(
        err.to_string()
            .contains("invalid or oversized plane grant_field"),
        "unexpected error: {err}"
    );
    worker.join().unwrap();
}

#[test]
fn tls_option_validation_rejects_contradictory_and_incomplete_flags() {
    let pem_path = std::env::temp_dir().join(format!("busbar-bad-pem-{}", std::process::id()));
    std::fs::write(&pem_path, b"not a pem").unwrap();

    // --insecure + --ca-cert must be refused instead of silently disabling CA verification.
    let err = Client::new(
        "https://localhost:8081",
        "token",
        Tls {
            insecure: true,
            ca_cert: Some(&pem_path),
            client_cert: None,
            client_key: None,
        },
    )
    .err()
    .expect("--insecure + --ca-cert must fail");
    assert!(err.to_string().contains("--ca-cert"), "{err:#}");

    // Invalid PEM in --ca-cert must fail locally.
    let err = Client::new(
        "https://localhost:8081",
        "token",
        Tls {
            insecure: false,
            ca_cert: Some(&pem_path),
            client_cert: None,
            client_key: None,
        },
    )
    .err()
    .expect("invalid --ca-cert PEM must fail");
    assert!(err.to_string().contains("PEM"), "{err:#}");

    // Half-paired mTLS flags must fail locally.
    for (cert, key) in [
        (Some(pem_path.as_path()), None),
        (None, Some(pem_path.as_path())),
    ] {
        let err = Client::new(
            "https://localhost:8081",
            "token",
            Tls {
                insecure: false,
                ca_cert: None,
                client_cert: cert,
                client_key: key,
            },
        )
        .err()
        .expect("half-paired mTLS must fail");
        assert!(err.to_string().contains("provided together"), "{err:#}");
    }

    let _ = std::fs::remove_file(&pem_path);
}

#[test]
fn tls_handshake_error_reports_tls_failure_not_unreachable() {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut stream = accept_within(&listener, Duration::from_secs(10));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        // Drain the full hybrid PQ ClientHello (~2.6 KiB) before replying so the kernel never
        // sends a TCP RST on close.
        let mut hello = [0u8; 8192];
        let _ = stream.read(&mut hello);
        // TLS fatal handshake_failure(40) alert record.
        let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        let _ = stream.flush();
        let _ = stream.read(&mut hello);
    });
    let client =
        Client::new_no_proxy(&format!("https://{address}"), "token", Tls::default()).unwrap();
    let err = client
        .info()
        .expect_err("TLS alert on https endpoint must fail TLS handshake");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("TLS handshake with"),
        "expected distinct TLS handshake error, got: {msg}"
    );
    assert!(
        msg.contains("HandshakeFailure") || msg.contains("alert"),
        "expected underlying rustls alert detail, got: {msg}"
    );
    assert!(
        !msg.contains("no gateway reachable"),
        "TLS handshake failure must not be misreported as unreachable: {msg}"
    );
    worker.join().unwrap();
}

#[test]
fn plane_grant_fields_stops_on_repeated_cursor() {
    use std::io::{Read as _, Write as _};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let requests_bg = Arc::clone(&requests);
    let worker = std::thread::spawn(move || {
        let body = r#"{"items":[{"kind":"llm","category":"plane","grant_field":"allowed_models"}],"next_cursor":"stuck"}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        // Accept up to 2 requests: the client must abort on the 2nd response without looping.
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            requests_bg.fetch_add(1, Ordering::SeqCst);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0; 4096];
            let _ = stream.read(&mut buf);
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });
    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    let err = client
        .plane_grant_fields()
        .expect_err("repeated next_cursor must fail immediately");
    assert!(
        err.to_string().contains("repeated cursor"),
        "unexpected error: {err}"
    );
    worker.join().unwrap();
    assert_eq!(
        requests.load(Ordering::SeqCst),
        2,
        "client should stop on the first repeated cursor (2 requests, not 100)"
    );
}

#[test]
fn idempotency_key_validation_and_mutation_header_semantics() {
    use std::io::{Read as _, Write as _};

    // Invalid keys must be refused locally before any network traffic.
    let too_long = "a".repeat(129);
    for bad in ["", "has space", "bad/slash", "bad\r\nheader", &too_long] {
        let base = Client::new("http://127.0.0.1:1", "token", Tls::default()).unwrap();
        let err = base
            .with_idempotency_key(bad)
            .err()
            .expect("invalid idempotency key must be rejected");
        assert!(err.to_string().contains("--idempotency-key"), "{err}");
    }

    // Boundary lengths (1 and 128 characters) must be accepted.
    let max_len = "a".repeat(128);
    for good in ["a", max_len.as_str()] {
        let base = Client::new("http://127.0.0.1:1", "token", Tls::default()).unwrap();
        assert!(
            base.with_idempotency_key(good).is_ok(),
            "idempotency key of length {} must be accepted",
            good.len()
        );
    }

    // Valid key rides on mutations only (not GETs); uncertain 5xx advises same-key replay.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let responses = [
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 36\r\nConnection: close\r\n\r\n{\"items\":[],\"next_cursor\":null}     ",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 52\r\nConnection: close\r\n\r\n{\"id\":\"vk_1\",\"name\":\"svc\",\"token\":\"bbk_rotated_123\"}",
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ];
        for reply in responses {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end = None;
            let mut content_length = 0usize;
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&chunk[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                let end = pos + 4;
                                header_end = Some(end);
                                let headers = String::from_utf8_lossy(&raw[..end]);
                                for line in headers.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            content_length = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(end) = header_end {
                            if raw.len() >= end + content_length {
                                break;
                            }
                        }
                    }
                }
            }
            seen.push(String::from_utf8_lossy(&raw).to_ascii_lowercase());
            stream.write_all(reply.as_bytes()).unwrap();
        }
        seen
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default())
        .unwrap()
        .with_idempotency_key("op-2026_01:key.1")
        .unwrap();

    // 1. Read-only GET /kinds must NOT carry Idempotency-Key.
    assert!(client.plane_grant_fields().unwrap().is_empty());

    // 2. Mutating POST /keys/{id}/rotate MUST carry Idempotency-Key.
    let rotated = client.rotate_key("vk_1").unwrap();
    assert_eq!(rotated.token.as_ref().unwrap().expose(), "bbk_rotated_123");

    // 3. Uncertain 5xx on a mutation with --idempotency-key must guide safe replay.
    let err = client
        .rotate_key("vk_1")
        .expect_err("503 on rotate must fail");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("retry with the same --idempotency-key"),
        "expected safe replay guidance, got: {rendered}"
    );

    let seen = worker.join().unwrap();
    assert!(
        !seen[0].contains("idempotency-key:"),
        "read-only GET /kinds must not send Idempotency-Key: {}",
        seen[0]
    );
    assert!(
        seen[1].contains("idempotency-key: op-2026_01:key.1"),
        "mutating POST /rotate must send Idempotency-Key: {}",
        seen[1]
    );
    assert!(
        seen[2].contains("idempotency-key: op-2026_01:key.1"),
        "retried mutating POST /rotate must send Idempotency-Key: {}",
        seen[2]
    );
}

#[test]
fn if_match_and_interrupted_body_and_idempotency_conflict_semantics() {
    use std::io::{Read as _, Write as _};

    // Invalid --if-match values must fail locally.
    let too_long = "a".repeat(513);
    for bad in ["", "   ", "bad\r\nheader", "bad\x7fdel", &too_long] {
        let base = Client::new("http://127.0.0.1:1", "token", Tls::default()).unwrap();
        let err = base
            .with_if_match(bad)
            .err()
            .expect("invalid --if-match must fail");
        assert!(err.to_string().contains("--if-match"), "{err}");
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let in_flight = r#"{"code":"BUSBAR-0001","error":{"code":"conflict","reason":"idempotency_in_flight","message":"secret-canary-do-not-echo","request_id":"req_1","retryable":true,"details":{}}}"#;
        let mismatch = r#"{"code":"BUSBAR-0002","error":{"code":"conflict","reason":"idempotency_mismatch","message":"secret-canary-do-not-echo","request_id":"req_2","retryable":false,"details":{}}}"#;
        let stale = r#"{"code":"BUSBAR-0003","error":{"code":"version_conflict","reason":"stale_if_match","message":"secret-canary-do-not-echo","request_id":"req_3","retryable":false,"details":{}}}"#;
        let responses = [
            // 1. Truncated 200 body on rotate_key with --idempotency-key -> must advise replay.
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 52\r\nConnection: close\r\n\r\n{\"id\":\"vk_1\",\"token\":\"bbk_trun".to_string(),
            // 2. 409 idempotency_in_flight with Retry-After -> surface wait interval & retry same key.
            format!(
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nRetry-After: 5\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                in_flight.len(),
                in_flight
            ),
            // 3. 409 idempotency_mismatch -> must NOT advise blind retry with same key.
            format!(
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                mismatch.len(),
                mismatch
            ),
            // 4. DELETE with stale --if-match receives Busbar 1.6.0's 409 version_conflict (NOT uncertain).
            format!(
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                stale.len(),
                stale
            ),
            // 5. POST /config/apply with stale --if-match receives 409 version_conflict.
            format!(
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                stale.len(),
                stale
            ),
            // 6. DELETE receiving 428 Precondition Required.
            "HTTP/1.1 428 Precondition Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            // 7. GET /config returning ETag header verbatim.
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"dep_0123456789abcdef0123456789abcdef.7\"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
        ];
        for reply in responses {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end = None;
            let mut content_length = 0usize;
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&chunk[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                let end = pos + 4;
                                header_end = Some(end);
                                let headers = String::from_utf8_lossy(&raw[..end]);
                                for line in headers.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            content_length = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(end) = header_end {
                            if raw.len() >= end + content_length {
                                break;
                            }
                        }
                    }
                }
            }
            seen.push(String::from_utf8_lossy(&raw).to_ascii_lowercase());
            stream.write_all(reply.as_bytes()).unwrap();
        }
        seen
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default())
        .unwrap()
        .with_idempotency_key("op-2026_01:key.2")
        .unwrap()
        .with_if_match("\"gen-7\"")
        .unwrap();

    // 1. Truncated 200 body on keyed rotate advises same-key replay.
    let err = client.rotate_key("vk_1").expect_err("truncated body fails");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("retry with the same --idempotency-key"),
        "interrupted body must advise replay: {rendered}"
    );
    assert!(!rendered.contains("bbk_trun"), "secret leaked: {rendered}");

    // 2. 409 idempotency_in_flight surfaces Retry-After and advises retrying with same key, never echoes body.
    let err = client.rotate_key("vk_1").expect_err("409 in-flight fails");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("still in flight"), "{rendered}");
    assert!(rendered.contains("wait 5s"), "{rendered}");
    assert!(
        rendered.contains("retry with the same --idempotency-key"),
        "{rendered}"
    );
    assert!(!rendered.contains("secret-canary"), "{rendered}");

    // 3. 409 idempotency_mismatch reports mismatch without telling caller to retry same bytes.
    let err = client.rotate_key("vk_1").expect_err("409 mismatch fails");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("different request bytes"), "{rendered}");
    assert!(
        !rendered.contains("retry with the same --idempotency-key"),
        "mismatch must not advise same-key retry: {rendered}"
    );
    assert!(!rendered.contains("secret-canary"), "{rendered}");

    // 4. DELETE with stale --if-match reports definite 409 version_conflict (never uncertain).
    let err = client
        .delete_key("vk_1")
        .expect_err("409 version_conflict must fail");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("version conflict"), "{rendered}");
    assert!(rendered.contains("nothing changed"), "{rendered}");
    assert!(rendered.contains("--if-match"), "{rendered}");
    assert!(
        !rendered.contains("uncertain"),
        "stale 409 must not be reported as uncertain: {rendered}"
    );
    assert!(!rendered.contains("secret-canary"), "{rendered}");

    // 5. POST /config/apply with stale --if-match reports definite 409 version_conflict.
    let err = client
        .config_apply(br#"{"config":{}}"#.to_vec())
        .expect_err("409 version_conflict on config apply must fail");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("version conflict"), "{rendered}");
    assert!(rendered.contains("nothing changed"), "{rendered}");
    assert!(!rendered.contains("secret-canary"), "{rendered}");

    // 6. 428 Precondition Required reports --if-match requirement.
    let err = client.delete_key("vk_1").expect_err("428 must fail");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("requires an --if-match"), "{rendered}");

    // 7. GET /config ETag is returned verbatim.
    let etag = client.config_etag().unwrap();
    assert_eq!(etag, "\"dep_0123456789abcdef0123456789abcdef.7\"");

    let seen = worker.join().unwrap();
    assert!(
        seen[3].contains("if-match: \"gen-7\""),
        "DELETE /keys/vk_1 must send If-Match header: {}",
        seen[3]
    );
    assert!(
        seen[4].contains("if-match: \"gen-7\""),
        "POST /config/apply must send If-Match header: {}",
        seen[4]
    );
    assert!(
        !seen[6].contains("if-match:"),
        "read-only GET /config must not send If-Match: {}",
        seen[6]
    );
}

#[test]
fn read_bounded_enforces_end_to_end_deadline_across_slow_chunks() {
    struct SlowReader(usize);
    impl std::io::Read for SlowReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(Duration::from_millis(15));
            self.0 += 1;
            buf[0] = b'x';
            Ok(1)
        }
    }
    let deadline = std::time::Instant::now() + Duration::from_millis(40);
    let err = read_bounded(SlowReader(0), 1024, 16, Some(deadline))
        .expect_err("slow chunked body exceeding end-to-end deadline must time out");
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn config_etag_rejects_wildcard_and_429_surfaces_retry_after() {
    use std::io::{Read as _, Write as _};
    let in_flight = r#"{"code":"BUSBAR-0001","error":{"code":"conflict","reason":"idempotency_in_flight","message":"hidden","request_id":"req_1","retryable":true,"details":{}}}"#;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let responses = [
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: *\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"bogus\"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]".to_string(),
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 12\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7200\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            format!(
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nRetry-After: 7200\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                in_flight.len(),
                in_flight
            ),
        ];
        for reply in responses {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0; 4096];
            let _ = stream.read(&mut buf);
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });

    let client = Client::new(
        &format!("http://localhost:{}", address.port()),
        "token",
        Tls::default(),
    )
    .unwrap();
    let err = client
        .config_etag()
        .expect_err("wildcard ETag `*` must be refused");
    assert!(err.to_string().contains("wildcard"), "{err}");

    let err = client
        .config_etag()
        .expect_err("non-deployment quoted ETag must be refused");
    assert!(err.to_string().contains("malformed"), "{err}");

    let err = client
        .config()
        .expect_err("non-object JSON array for GET /config must be refused");
    assert!(err.to_string().contains("JSON object"), "{err}");

    let err = client.info().expect_err("429 must fail");
    assert!(err.to_string().contains("wait 12s"), "{err}");

    let err = client.info().expect_err("429 Retry-After: 7200 must fail");
    assert!(err.to_string().contains("wait 7200s"), "{err}");

    let err = client.info().expect_err("429 Retry-After: 0 must fail");
    assert!(err.to_string().contains("wait briefly"), "{err}");

    let keyed = client.with_idempotency_key("op-retry-after-7200").unwrap();
    let err = keyed
        .rotate_key("vk_1")
        .expect_err("409 idempotency_in_flight with Retry-After: 7200 must fail");
    assert!(err.to_string().contains("wait 7200s"), "{err}");

    worker.join().unwrap();
}

#[test]
fn loopback_pin_covers_localhost_variants_and_skips_non_matching_urls() {
    for (raw, expected_host, expected_port) in [
        ("http://localhost", "localhost", 80),
        ("http://localhost:8081", "localhost", 8081),
        ("http://LOCALHOST.:9090", "localhost.", 9090),
    ] {
        let parsed = reqwest::Url::parse(raw).unwrap();
        let (host, addrs) = loopback_pin(&parsed).expect(raw);
        assert_eq!(host, expected_host, "{raw}");
        assert_eq!(
            addrs,
            [
                std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, expected_port)),
                std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, expected_port)),
            ],
            "{raw}"
        );
    }
    for raw in [
        "https://localhost:8081",
        "http://127.0.0.1:8081",
        "http://[::1]:8081",
        "http://localhost.example.com:8081",
    ] {
        let parsed = reqwest::Url::parse(raw).unwrap();
        assert!(loopback_pin(&parsed).is_none(), "{raw} must not be pinned");
    }
}

#[test]
fn client_new_applies_the_localhost_loopback_pin() {
    for (raw, port) in [
        ("http://localhost:8081", 8081),
        ("http://LOCALHOST.:9090", 9090),
        ("http://localhost", 80),
    ] {
        let client = Client::new(raw, "token", Tls::default()).unwrap();
        assert_eq!(
            client.loopback_pin,
            Some([
                std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
                std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
            ]),
            "{raw} must be pinned to loopback by Client::new"
        );
    }
    for raw in [
        "http://127.0.0.1:8081",
        "http://[::1]:8081",
        "https://localhost:8081",
    ] {
        let client = Client::new(raw, "token", Tls::default()).unwrap();
        assert!(client.loopback_pin.is_none(), "{raw} must not be pinned");
    }
}

#[test]
fn config_read_uses_the_large_transfer_deadline_like_config_apply() {
    let client = Client::new("http://127.0.0.1:1", "token", Tls::default()).unwrap();
    let request = client.config_request().build().unwrap();
    assert_eq!(request.method(), Method::GET);
    assert!(request.url().as_str().ends_with("/api/v1/admin/config"));
    assert_eq!(request.timeout(), Some(&LARGE_TRANSFER_TIMEOUT));
}

/// Serve `GET /kinds` pages produced by `page(n)` (n = 0-based request index) until the client
/// stops connecting, returning the number of requests answered.
fn serve_kinds_pages(
    page: impl Fn(usize) -> String + Send + 'static,
) -> (String, std::thread::JoinHandle<usize>) {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut served = 0usize;
        let mut idle_since = std::time::Instant::now();
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut buf = [0; 4096];
                    let _ = stream.read(&mut buf);
                    let body = page(served);
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(reply.as_bytes()).unwrap();
                    served += 1;
                    idle_since = std::time::Instant::now();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if idle_since.elapsed() > Duration::from_secs(2) {
                        return served;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        }
    });
    (format!("http://{address}"), worker)
}

#[test]
fn plane_grant_fields_stops_at_the_page_cap_on_endless_unique_cursors() {
    let (endpoint, worker) = serve_kinds_pages(|n| {
        format!(
            r#"{{"items":[{{"kind":"llm","category":"plane","grant_field":"allowed_models"}}],"next_cursor":"c{n}"}}"#
        )
    });
    let client = Client::new(&endpoint, "token", Tls::default()).unwrap();
    let err = client
        .plane_grant_fields()
        .expect_err("endless unique cursors must hit the page cap");
    assert!(
        err.to_string().contains("exceeded 100 pages"),
        "unexpected error: {err}"
    );
    assert_eq!(worker.join().unwrap(), 100, "exactly 100 pages fetched");
}

#[test]
fn plane_grant_fields_enforces_the_field_cap() {
    let (endpoint, worker) = serve_kinds_pages(|_| {
        let items: Vec<String> = (0..4097)
            .map(|i| {
                format!(r#"{{"kind":"k{i}","category":"plane","grant_field":"allowed_f{i}"}}"#)
            })
            .collect();
        format!(r#"{{"items":[{}],"next_cursor":null}}"#, items.join(","))
    });
    let client = Client::new(&endpoint, "token", Tls::default()).unwrap();
    let err = client
        .plane_grant_fields()
        .expect_err("4097 distinct grant fields must exceed the cap");
    assert!(
        err.to_string()
            .contains("more than 4096 plane grant fields"),
        "unexpected error: {err}"
    );
    assert_eq!(worker.join().unwrap(), 1);
}

#[test]
fn plane_grant_fields_enforces_the_cumulative_budget() {
    // An exhausted budget fails before dispatching any request.
    let client = Client::new("http://127.0.0.1:1", "token", Tls::default()).unwrap();
    let err = client
        .plane_grant_fields_within(Duration::ZERO)
        .expect_err("exhausted budget must fail");
    assert!(
        err.to_string().contains("cumulative timeout"),
        "unexpected error: {err}"
    );

    // A stalled page is cut off by the remaining budget, not the 30 s per-request default.
    use std::io::Read as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut buf = [0; 4096];
        // Never answer; return once the client gives up and closes the connection.
        while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
    });
    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    let started = std::time::Instant::now();
    let err = client
        .plane_grant_fields_within(Duration::from_millis(500))
        .expect_err("stalled page must exceed the budget");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "budget must bound the stalled page (took {elapsed:?}): {err:#}"
    );
    assert!(format!("{err:#}").contains("timed out"), "{err:#}");
    worker.join().unwrap();
}

#[test]
fn large_json_body_surfaces_connect_refused_and_early_401_without_uncertain() {
    use std::io::{Read as _, Write as _};

    // Payload > 8192 bytes so a streaming Reader body would have stalled on the second chunk and
    // hidden the real connection/HTTP failure behind a body-channel error.
    let payload = Zeroizing::new(
        format!("{{\"config\":{{\"pad\":\"{}\"}}}}", "x".repeat(24 * 1024)).into_bytes(),
    );

    let closed_port = [1u16, 7, 9, 19]
        .into_iter()
        .find(|&port| {
            std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
                Duration::from_millis(200),
            )
            .is_err_and(|err| err.kind() == std::io::ErrorKind::ConnectionRefused)
        })
        .expect("expected an unused reserved loopback port that refuses connections");
    let refused_client = Client::new(
        &format!("http://127.0.0.1:{closed_port}"),
        "token",
        Tls::default(),
    )
    .unwrap();
    let err = refused_client
        .config_apply(payload.clone())
        .expect_err("connection refused on large config apply must fail");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("no gateway reachable"), "{rendered}");
    assert!(!rendered.contains("uncertain"), "{rendered}");

    // Early 401 followed by close before draining the >8 KiB body.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut head = Vec::new();
        let mut chunk = [0u8; 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => head.extend_from_slice(&chunk[..n]),
            }
        }
        let _ = stream.write_all(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let _ = stream.flush();
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    let err = client
        .config_apply(payload)
        .expect_err("early 401 on large config apply must fail");
    worker.join().unwrap();
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("admin token rejected (401 Unauthorized)"),
        "{rendered}"
    );
    assert!(!rendered.contains("uncertain"), "{rendered}");
}

#[test]
fn bodiless_posts_send_content_length_zero() {
    use std::io::{Read as _, Write as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let replies = [
            r#"{"id":"vk_1","name":"svc","token":"bbk_1"}"#,
            r#"{"revoked":"vk_1"}"#,
            r#"{"plugins":[]}"#,
        ];
        let mut heads = Vec::new();
        for body in replies {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&chunk[..n]),
                }
            }
            heads.push(String::from_utf8_lossy(&head).to_ascii_lowercase());
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
        heads
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    client.rotate_key("vk_1").unwrap();
    client.revoke_key("vk_1").unwrap();
    client.reload_plugins().unwrap();

    let heads = worker.join().unwrap();
    assert_eq!(heads.len(), 3);
    assert!(heads[0].starts_with("post /api/v1/admin/keys/vk_1/rotate "));
    assert!(heads[1].starts_with("post /api/v1/admin/keys/vk_1/revoke "));
    assert!(heads[2].starts_with("post /api/v1/admin/plugins/reload "));
    for head in &heads {
        assert!(
            head.contains("\r\ncontent-length: 0\r\n"),
            "bodiless POST missing Content-Length: 0:\n{head}"
        );
    }
}

#[test]
fn plane_grant_fields_merges_pages_and_sends_cursor() {
    use std::io::{Read as _, Write as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let pages = [
            r#"{"items":[{"kind":"llm","category":"plane","grant_field":"allowed_models"},{"kind":"auth","category":"auth","grant_field":null}],"next_cursor":"page-2"}"#,
            r#"{"items":[{"kind":"tools","category":"plane","grant_field":"allowed_tools"},{"kind":"llm2","category":"plane","grant_field":"allowed_models"}],"next_cursor":null}"#,
        ];
        let mut request_lines = Vec::new();
        for body in pages {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&chunk[..n]),
                }
            }
            let head_str = String::from_utf8_lossy(&head);
            request_lines.push(head_str.lines().next().unwrap_or("").to_string());
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
        request_lines
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    let fields = client.plane_grant_fields().unwrap();
    let reqs = worker.join().unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(
        reqs[0].starts_with("GET /api/v1/admin/kinds?category=plane "),
        "{:?}",
        reqs
    );
    assert!(
        reqs[1].contains("category=plane") && reqs[1].contains("cursor=page-2"),
        "{:?}",
        reqs
    );
    assert_eq!(
        fields,
        vec!["allowed_models".to_string(), "allowed_tools".to_string()]
    );
}

#[test]
fn tls_verification_ca_cert_insecure_and_mtls_handshake() {
    use rustls::pki_types::pem::PemObject as _;
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;

    const CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBeTCCAR6gAwIBAgIUBp8aLaNq7PlK6rZikM6BDkJnS8cwCgYIKoZIzj0EAwIw\n\
GTEXMBUGA1UEAwwOYnVzYmFyLXRlc3QtY2EwIBcNMjYxMjE3MDk1MjI4WhgPMjEw\n\
MDExMTkwOTUyMjhaMBkxFzAVBgNVBAMMDmJ1c2Jhci10ZXN0LWNhMFkwEwYHKoZI\n\
zj0CAQYIKoZIzj0DAQcDQgAEqFYJ5wd1MzOyqdo0P5XfDep57MJaAs7ThjCOLTA2\n\
Q1pTe4wC9byPUbxgjXsFBWWdDR5ENm369GYaNfQ5ytvDeaNCMEAwDwYDVR0TAQH/\n\
BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFH0rwIni7hwSK6XnquS3\n\
Xa0Sha2rMAoGCCqGSM49BAMCA0kAMEYCIQCkqD8kZ09/sCbqFMbjFtQe388NP1JI\n\
1MmkNtHl4KrTWwIhAIaVtuGdhxM/ydT3NCWqfmuCm0aA6ve7pOctTZOt+jc2\n\
-----END CERTIFICATE-----\n";

    const SRV_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBgzCCASigAwIBAgIUGgLELXpJlyz3uyiRM/N9VomDXj4wCgYIKoZIzj0EAwIw\n\
GTEXMBUGA1UEAwwOYnVzYmFyLXRlc3QtY2EwIBcNMjYxMjE3MDk1MjI4WhgPMjEw\n\
MDExMTkwOTUyMjhaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEG\n\
CCqGSM49AwEHA0IABNylOAoNuREzg2JpkiKzSp80Hval9K4LhJd3eO3bWQZAYGRR\n\
66WfcsgeK0B6IZm6dvQL3VzGSYMt5NHvaHKZ+6KjUTBPMAwGA1UdEwEB/wQCMAAw\n\
DgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGC\n\
CWxvY2FsaG9zdIcEfwAAATAKBggqhkjOPQQDAgNJADBGAiEAykDWSIDSrMmEugG7\n\
mAQXzAx7xkaWjqj9lEmq17APcCoCIQDCnbZdyEQxTPrHRS41O/jo9MOLdXmF3sxg\n\
OC9/OpI78w==\n\
-----END CERTIFICATE-----\n";

    const SRV_KEY: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgaoTwz7OAW18Is+9J\n\
6YVJoXuG4vfIXDNkYKzzAx5qnrWhRANCAATcpTgKDbkRM4NiaZIis0qfNB72pfSu\n\
C4SXd3jt21kGQGBkUeuln3LIHitAeiGZunb0C91cxkmDLeTR72hymfui\n\
-----END PRIVATE KEY-----\n";

    const CLI_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBiTCCAS+gAwIBAgIUGgLELXpJlyz3uyiRM/N9VomDXj8wCgYIKoZIzj0EAwIw\n\
GTEXMBUGA1UEAwwOYnVzYmFyLXRlc3QtY2EwIBcNMjYxMjE3MDk1MjI4WhgPMjEw\n\
MDExMTkwOTUyMjhaMB0xGzAZBgNVBAMMEmJ1c2Jhci10ZXN0LWNsaWVudDBZMBMG\n\
ByqGSM49AgEGCCqGSM49AwEHA0IABDMvAX8ppNq+IYFYYQE1sTBFC8Z9z3/Pr7/x\n\
LIFLdNv/nStUBbguuBQC6jNKSXqL6vYSDFBVrxWtBYVaTAWKM0CjTzBNMAwGA1Ud\n\
EwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMCMBgG\n\
A1UdEQQRMA+CDWJ1c2Jhci1jbGllbnQwCgYIKoZIzj0EAwIDSAAwRQIhAOz47yez\n\
00ISFOqnXoQkg6gK2Y2/2My+NspfEFIsT3ggAiB5jTpP6bj5NIkP9shAZjqEoa0b\n\
yzh1hFzUPPTK52jQbg==\n\
-----END CERTIFICATE-----\n";

    const CLI_KEY: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgb97lEGvOwIMqfARW\n\
ENfR71Sr64CAVSRizy+asoduVEqhRANCAAQzLwF/KaTaviGBWGEBNbEwRQvGfc9/\n\
z6+/8SyBS3Tb/50rVAW4LrgUAuozSkl6i+r2EgxQVa8VrQWFWkwFijNA\n\
-----END PRIVATE KEY-----\n";

    let dir = std::env::temp_dir().join(format!("busbar-tls-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ca_path = dir.join("ca.pem");
    let cli_path = dir.join("cli.pem");
    let cli_key_path = dir.join("cli.key");
    std::fs::write(&ca_path, CA_PEM).unwrap();
    std::fs::write(&cli_path, CLI_PEM).unwrap();
    std::fs::write(&cli_key_path, CLI_KEY).unwrap();

    let ca_der = rustls::pki_types::CertificateDer::from_pem_slice(CA_PEM.as_bytes()).unwrap();
    let srv_der = rustls::pki_types::CertificateDer::from_pem_slice(SRV_PEM.as_bytes()).unwrap();
    let cli_der = rustls::pki_types::CertificateDer::from_pem_slice(CLI_PEM.as_bytes()).unwrap();
    let srv_key = rustls::pki_types::PrivateKeyDer::from_pem_slice(SRV_KEY.as_bytes()).unwrap();

    let provider = Arc::new(crate::tls::provider());
    let server_config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![srv_der.clone(), ca_der.clone()], srv_key.clone_key())
            .unwrap(),
    );
    let mut client_roots = rustls::RootCertStore::empty();
    client_roots.add(ca_der.clone()).unwrap();
    let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let mtls_config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![srv_der, ca_der], srv_key)
            .unwrap(),
    );

    type AcceptedTlsClient = (
        Vec<u8>,
        Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
    );

    fn spawn_tls_once(
        cfg: Arc<rustls::ServerConfig>,
    ) -> (
        std::net::SocketAddr,
        std::thread::JoinHandle<AcceptedTlsClient>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let stream = accept_within(&listener, Duration::from_secs(10));
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let conn = rustls::ServerConnection::new(cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, stream);
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match tls.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req.extend_from_slice(&buf[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let peer_certs = tls.conn.peer_certificates().map(|c| c.to_vec());
            if !req.is_empty() {
                let body = br#"{"version":"1.6.0","build":{}}"#;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(reply.as_bytes());
                let _ = tls.write_all(body);
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.conn.write_tls(&mut tls.sock);
            }
            (req, peer_certs)
        });
        (addr, handle)
    }

    // 1. Default client rejects untrusted server certificate before sending any HTTP bytes.
    let (addr, server) = spawn_tls_once(Arc::clone(&server_config));
    let default_client =
        Client::new_no_proxy(&format!("https://{addr}"), "token", Tls::default()).unwrap();
    let err = default_client
        .info()
        .expect_err("default client must reject untrusted server certificate");
    let (req_bytes, _) = server.join().unwrap();
    let msg = format!("{err:#}");
    assert!(msg.contains("TLS handshake with"), "{msg}");
    assert!(!msg.contains("no gateway reachable"), "{msg}");
    assert!(
        req_bytes.is_empty(),
        "default client must send zero HTTP bytes when cert verification fails"
    );

    // 2. --ca-cert trusts the fixture CA and completes the request.
    let (addr, server) = spawn_tls_once(Arc::clone(&server_config));
    let ca_client = Client::new_no_proxy(
        &format!("https://{addr}"),
        "token",
        Tls {
            insecure: false,
            ca_cert: Some(&ca_path),
            client_cert: None,
            client_key: None,
        },
    )
    .unwrap();
    let info = ca_client.info().expect("--ca-cert client must succeed");
    let (req_bytes, _) = server.join().unwrap();
    assert_eq!(info.version, "1.6.0");
    assert!(!req_bytes.is_empty());

    // 3. --insecure skips verification and completes the request.
    let (addr, server) = spawn_tls_once(server_config);
    let insecure_client = Client::new_no_proxy(
        &format!("https://{addr}"),
        "token",
        Tls {
            insecure: true,
            ca_cert: None,
            client_cert: None,
            client_key: None,
        },
    )
    .unwrap();
    let info = insecure_client
        .info()
        .expect("--insecure client must succeed");
    let (req_bytes, _) = server.join().unwrap();
    assert_eq!(info.version, "1.6.0");
    assert!(!req_bytes.is_empty());

    // 4. mTLS: missing client cert is rejected; matching --client-cert + --client-key is presented.
    let (addr, server) = spawn_tls_once(Arc::clone(&mtls_config));
    let no_mtls_client = Client::new_no_proxy(
        &format!("https://{addr}"),
        "token",
        Tls {
            insecure: false,
            ca_cert: Some(&ca_path),
            client_cert: None,
            client_key: None,
        },
    )
    .unwrap();
    let err = no_mtls_client
        .info()
        .expect_err("mTLS server must reject client without client certificate");
    let (req_bytes, _) = server.join().unwrap();
    assert!(req_bytes.is_empty(), "mTLS rejection must block HTTP bytes");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("TLS handshake with") || msg.contains("request to"),
        "{msg}"
    );

    let (addr, server) = spawn_tls_once(mtls_config);
    let mtls_client = Client::new_no_proxy(
        &format!("https://{addr}"),
        "token",
        Tls {
            insecure: false,
            ca_cert: Some(&ca_path),
            client_cert: Some(&cli_path),
            client_key: Some(&cli_key_path),
        },
    )
    .unwrap();
    let info = mtls_client.info().expect("mTLS client must succeed");
    let (req_bytes, peer_certs) = server.join().unwrap();
    assert_eq!(info.version, "1.6.0");
    assert!(!req_bytes.is_empty());
    let presented = peer_certs.expect("server must receive client certificate for mTLS");
    assert_eq!(
        presented.first(),
        Some(&cli_der),
        "server must receive the configured --client-cert"
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn mutation_rejects_mismatched_key_id_missing_issued_kind_and_unexpected_2xx() {
    use std::io::{Read as _, Write as _};

    fn serve_raw_once(reply: String) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(reply.as_bytes());
        });
        format!("http://{address}")
    }

    // get_key / revoke_key / rotate_key reject mismatched key id.
    let mismatch_get = r#"{"id":"vk_other","name":"n"}"#;
    let ep = serve_raw_once(format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        mismatch_get.len(),
        mismatch_get
    ));
    let err = Client::new(&ep, "token", Tls::default())
        .unwrap()
        .get_key("vk_1")
        .unwrap_err();
    assert!(err.to_string().contains("different key"), "{err}");

    let mismatch_revoke = r#"{"revoked":"vk_other"}"#;
    let ep = serve_raw_once(format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        mismatch_revoke.len(),
        mismatch_revoke
    ));
    let err = Client::new(&ep, "token", Tls::default())
        .unwrap()
        .revoke_key("vk_1")
        .unwrap_err();
    assert!(err.to_string().contains("mismatched key id"), "{err}");

    let mismatch_rotate = r#"{"id":"vk_other","name":"n","token":"bbk_other_secret"}"#;
    let ep = serve_raw_once(format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        mismatch_rotate.len(),
        mismatch_rotate
    ));
    let err = Client::new(&ep, "token", Tls::default())
        .unwrap()
        .rotate_key("vk_1")
        .unwrap_err();
    assert!(err.to_string().contains("mismatched key id"), "{err}");
    assert!(
        err.downcast_ref::<RecoveredMutationError>().is_some(),
        "mismatched rotation must carry recovery payload for file preservation"
    );

    // Missing requested issued kind with valid primary token fails partial-success with recovery.
    let partial_create = r#"{"id":"vk_1","name":"n","token":"bbk_primary","issued":[]}"#;
    let ep = serve_raw_once(format!(
        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        partial_create.len(),
        partial_create
    ));
    let req = CreateKeyReq {
        name: "n",
        grants: Default::default(),
        group: None,
        parent: None,
        expires_in: None,
        expires_at: None,
        labels: Default::default(),
        issue: vec!["sigv4"],
    };
    let err = Client::new(&ep, "token", Tls::default())
        .unwrap()
        .create_key(&req)
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("sigv4") && msg.contains("already occurred"),
        "{msg}"
    );
    assert!(
        err.downcast_ref::<RecoveredMutationError>()
            .is_some_and(|r| r.partial_create),
        "partial create must preserve minted primary token"
    );

    // Unexpected 202 Accepted on create_key / config_apply is classified as unconfirmed.
    let accepted_create = r#"{"id":"vk_1","name":"n","token":"bbk_202_token"}"#;
    let ep = serve_raw_once(format!(
        "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        accepted_create.len(),
        accepted_create
    ));
    let req_no_issue = CreateKeyReq {
        issue: vec![],
        ..req
    };
    let err = Client::new(&ep, "token", Tls::default())
        .unwrap()
        .create_key(&req_no_issue)
        .unwrap_err();
    assert!(err.to_string().contains("202 Accepted"), "{err}");
    assert!(
        err.downcast_ref::<RecoveredMutationError>()
            .is_some_and(|r| !r.partial_create),
        "unexpected 202 with credential must carry recovery without marking confirmed"
    );

    let accepted_apply = r#"{"applied":true,"config_version":7}"#;
    let ep = serve_raw_once(format!(
        "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        accepted_apply.len(),
        accepted_apply
    ));
    let err = Client::new(&ep, "token", Tls::default())
        .unwrap()
        .config_apply(br#"{"config":{}}"#.to_vec())
        .unwrap_err();
    assert!(
        err.to_string().contains("202 Accepted") && err.to_string().contains("not confirmed"),
        "{err}"
    );
}

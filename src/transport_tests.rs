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
    for id in ["", ".", ".."] {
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

/// A plain-`http` endpoint skips the root store only; `https` always loads it.
#[test]
fn only_plain_http_can_skip_the_root_store() {
    assert!(!skip_built_in_roots("https"));
    assert!(skip_built_in_roots("http"));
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

/// The ClientHello the CLI sends to an `https` endpoint, read off the socket.
fn captured_client_hello() -> Vec<u8> {
    use std::io::Read as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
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
    let client = Client::new(&format!("https://{address}"), "token", tls).unwrap();
    assert!(client.info().is_err());
    worker.join().unwrap()
}

/// Owner ruling (4 Dec 2026): the CLI uses Engine's crypto provider and policy (AWS-LC), so it
/// offers Engine's hybrid post-quantum key exchange first: X25519MLKEM768, SecP256r1MLKEM768,
/// SecP384r1MLKEM1024, then the classical X25519, P-256, P-384 and P-521. Its first key share is
/// X25519MLKEM768, so a PQ-capable gateway or proxy negotiates ML-KEM with no extra round trip. A
/// `fips` build offers SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519MLKEM768, P-384 and P-256.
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

/// ring has no ML-KEM (rustls deprecates its provider for that), and it is not Engine's provider:
/// it must be in no build of the CLI, on any target, with any feature. Cargo.lock may still list it
/// (a weak `ring?/...` feature of rustls-webpki keeps it there, rust-lang/cargo#10801), so this asks
/// cargo for the build graph itself.
#[test]
fn ring_is_in_no_build_of_the_cli() {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = std::process::Command::new(cargo)
        .args(["tree", "--locked", "--all-features", "--target", "all"])
        .args([
            "--edges",
            "normal,build",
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
            "normal,build",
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

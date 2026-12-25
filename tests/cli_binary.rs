use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

fn spawn_http_sequence_status(
    replies: Vec<(&'static str, &'static str)>,
) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        for (status, body) in replies {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&chunk[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                let end = pos + 4;
                                header_end = Some(end);
                                let headers = String::from_utf8_lossy(&raw[..pos]);
                                for line in headers.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(end) = header_end {
                            if raw.len() >= end + content_len {
                                break;
                            }
                        }
                    }
                }
            }
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });
    (format!("http://{addr}"), handle)
}

fn spawn_http_sequence(replies: Vec<&'static str>) -> (String, std::thread::JoinHandle<()>) {
    spawn_http_sequence_status(replies.into_iter().map(|body| ("200 OK", body)).collect())
}

#[cfg(unix)]
#[test]
fn shared_fd1_and_fd2_secret_sinks_behave_as_documented() {
    use std::process::Stdio;

    let (endpoint, server) = spawn_http_sequence_status(vec![
        (
            "201 Created",
            r#"{"id":"vk_1","name":"svc","state":"active","enabled":true,"created_at":0,"token":"bbk_shared_1","expires_at":7}"#,
        ),
        (
            "201 Created",
            r#"{"id":"vk_2","name":"svc","state":"active","enabled":true,"created_at":0,"token":"bbk_shared_2","expires_at":7}"#,
        ),
        (
            "201 Created",
            r#"{"id":"vk_3","name":"svc","state":"active","enabled":true,"created_at":0,"token":"bbk_shared_3","expires_at":7}"#,
        ),
    ]);

    // 1. --json --output-secret-to /dev/fd/1: exactly one JSON document on stdout, empty stderr.
    let out1 = Command::new(env!("CARGO_BIN_EXE_busbar-admin"))
        .env("BUSBAR_ADMIN_TOKEN", "adm")
        .args([
            "--endpoint",
            &endpoint,
            "--json",
            "keys",
            "create",
            "svc",
            "--output-secret-to",
            "/dev/fd/1",
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "fd/1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        out1.stderr.is_empty(),
        "expected empty stderr on /dev/fd/1, got: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let doc1: serde_json::Value =
        serde_json::from_slice(&out1.stdout).expect("stdout must contain exactly one JSON doc");
    assert_eq!(doc1["token"], "bbk_shared_1");

    // 2. --token adm --output-secret-to /dev/fd/2: token warning suppressed, one JSON doc on stderr.
    let out2 = Command::new(env!("CARGO_BIN_EXE_busbar-admin"))
        .args([
            "--endpoint",
            &endpoint,
            "--token",
            "adm",
            "keys",
            "create",
            "svc",
            "--output-secret-to",
            "/dev/fd/2",
        ])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "fd/2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        !stderr2.contains("warning:"),
        "argv token warning must be suppressed when sharing stderr: {stderr2}"
    );
    let doc2: serde_json::Value =
        serde_json::from_slice(&out2.stderr).expect("stderr must contain exactly one JSON doc");
    assert_eq!(doc2["token"], "bbk_shared_2");
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains("(written to /dev/fd/2)"), "{stdout2}");
    assert!(!stdout2.contains("bbk_shared_2"), "{stdout2}");

    // 3. --output-secret-to /dev/fd/2 when stdout summary fails: fixed stderr line & exit 1.
    let (read_fd, write_fd) = nix::unistd::pipe().unwrap();
    drop(read_fd);
    let out3 = Command::new(env!("CARGO_BIN_EXE_busbar-admin"))
        .args([
            "--endpoint",
            &endpoint,
            "--token",
            "adm",
            "keys",
            "create",
            "svc",
            "--output-secret-to",
            "/dev/fd/2",
        ])
        .stdout(Stdio::from(write_fd))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out3.status.success(), "broken summary stdout must exit 1");
    let stderr3 = String::from_utf8(out3.stderr).unwrap();
    let suffix = "error: credential delivered to stderr; summary output failed\n";
    assert!(
        stderr3.ends_with(suffix),
        "expected fixed stderr line, got:\n{stderr3}"
    );
    let json_part = stderr3.strip_suffix(suffix).unwrap();
    let doc3: serde_json::Value =
        serde_json::from_str(json_part).expect("credential JSON must precede the fixed error line");
    assert_eq!(doc3["token"], "bbk_shared_3");

    server.join().unwrap();
}

#[test]
fn unsupported_flags_fail_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let secret_path = std::env::temp_dir()
        .join(format!("busbar-unused-sink-{}.json", std::process::id()))
        .to_string_lossy()
        .into_owned();

    let if_match_cases: [&[&str]; 6] = [
        &["--if-match", "\"v1\"", "info"],
        &["--if-match", "\"v1\"", "keys", "create", "svc"],
        &["--if-match", "\"v1\"", "keys", "rotate", "vk_1"],
        &["--if-match", "\"v1\"", "keys", "revoke", "vk_1"],
        &["--if-match", "\"v1\"", "plugins", "install", "p.tar.gz"],
        &["--if-match", "\"v1\"", "config", "etag"],
    ];
    for args in if_match_cases {
        let out = Command::new(env!("CARGO_BIN_EXE_busbar-admin"))
            .args(["--endpoint", &endpoint, "--token", "adm"])
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected failure for {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--if-match is only valid with"),
            "{args:?}: {stderr}"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "must not connect for {args:?}"
        );
    }

    let idem_cases: [&[&str]; 8] = [
        &["--idempotency-key", "op-1", "info"],
        &["--idempotency-key", "op-1", "keys", "list"],
        &["--idempotency-key", "op-1", "keys", "get", "vk_1"],
        &["--idempotency-key", "op-1", "hooks", "list"],
        &["--idempotency-key", "op-1", "plugins", "list"],
        &["--idempotency-key", "op-1", "config", "version"],
        &["--idempotency-key", "op-1", "config", "etag"],
        &["--idempotency-key", "op-1", "config", "show"],
    ];
    for args in idem_cases {
        let out = Command::new(env!("CARGO_BIN_EXE_busbar-admin"))
            .args(["--endpoint", &endpoint, "--token", "adm"])
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected failure for {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--idempotency-key is only valid with"),
            "{args:?}: {stderr}"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "must not connect for {args:?}"
        );
    }

    let sink_cases: [&[&str]; 8] = [
        &["--output-secret-to", &secret_path, "info"],
        &["--output-secret-to", &secret_path, "keys", "list"],
        &["--output-secret-to", &secret_path, "keys", "get", "vk_1"],
        &["--output-secret-to", &secret_path, "keys", "revoke", "vk_1"],
        &["--output-secret-to", &secret_path, "keys", "delete", "vk_1"],
        &["--output-secret-to", &secret_path, "hooks", "list"],
        &["--output-secret-to", &secret_path, "plugins", "list"],
        &["--output-secret-to", &secret_path, "config", "version"],
    ];
    for args in sink_cases {
        let out = Command::new(env!("CARGO_BIN_EXE_busbar-admin"))
            .args(["--endpoint", &endpoint, "--token", "adm"])
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected failure for {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--output-secret-to is only valid with"),
            "{args:?}: {stderr}"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "must not connect for {args:?}"
        );
    }
}

#[test]
fn list_commands_report_more_pages_notice_when_next_cursor_is_present() {
    let (endpoint, server) = spawn_http_sequence(vec![
        // keys list: populated + next_cursor, empty + next_cursor, populated + null
        r#"{"items":[{"id":"vk_1","name":"k1","state":"active","enabled":true,"created_at":1}],"next_cursor":"c2"}"#,
        r#"{"items":[],"next_cursor":"c2"}"#,
        r#"{"items":[{"id":"vk_1","name":"k1","state":"active","enabled":true,"created_at":1}],"next_cursor":null}"#,
        // hooks list: populated + next_cursor, empty + next_cursor, populated + null
        r#"{"items":[{"name":"h1","kind":"gate","transport":{"kind":"plugin","target":"p"}}],"next_cursor":"c2"}"#,
        r#"{"items":[],"next_cursor":"c2"}"#,
        r#"{"items":[{"name":"h1","kind":"gate","transport":{"kind":"plugin","target":"p"}}],"next_cursor":null}"#,
        // plugins list: populated + next_cursor, empty + next_cursor, populated + null
        r#"{"items":[{"name":"p1","type":"store","loader":"plugin"}],"next_cursor":"c2"}"#,
        r#"{"items":[],"next_cursor":"c2"}"#,
        r#"{"items":[{"name":"p1","type":"store","loader":"plugin"}],"next_cursor":null}"#,
    ]);

    let run = |args: &[&str]| -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_busbar-admin"))
            .args(["--endpoint", &endpoint, "--token", "adm"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    let keys_pop = run(&["keys", "list"]);
    assert!(keys_pop.contains("vk_1"), "{keys_pop}");
    assert!(
        keys_pop.contains(
            "(more keys available; pass --cursor c2 for the next page, or --all to fetch all pages)"
        ),
        "{keys_pop}"
    );
    let keys_empty = run(&["keys", "list"]);
    assert!(
        keys_empty.contains(
            "(no virtual keys on this page; pass --cursor c2 for the next page, or --all to fetch all pages)"
        ),
        "{keys_empty}"
    );
    let keys_last = run(&["keys", "list"]);
    assert!(!keys_last.contains("more keys available"), "{keys_last}");

    let hooks_pop = run(&["hooks", "list"]);
    assert!(hooks_pop.contains("h1"), "{hooks_pop}");
    assert!(
        hooks_pop.contains(
            "(more hooks available; pass --cursor c2 for the next page, or --all to fetch all pages)"
        ),
        "{hooks_pop}"
    );
    let hooks_empty = run(&["hooks", "list"]);
    assert!(
        hooks_empty.contains(
            "(no hooks on this page; pass --cursor c2 for the next page, or --all to fetch all pages)"
        ),
        "{hooks_empty}"
    );
    let hooks_last = run(&["hooks", "list"]);
    assert!(!hooks_last.contains("more hooks available"), "{hooks_last}");

    let plugins_pop = run(&["plugins", "list"]);
    assert!(plugins_pop.contains("p1"), "{plugins_pop}");
    assert!(
        plugins_pop.contains(
            "(more store plugins available; pass --cursor c2 for the next page, or --all to fetch all pages)"
        ),
        "{plugins_pop}"
    );
    let plugins_empty = run(&["plugins", "list"]);
    assert!(
        plugins_empty.contains(
            "(no store plugins on this page; pass --cursor c2 for the next page, or --all to fetch all pages)"
        ),
        "{plugins_empty}"
    );
    let plugins_last = run(&["plugins", "list"]);
    assert!(
        !plugins_last.contains("more store plugins available"),
        "{plugins_last}"
    );

    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn partial_create_error_survives_a_stderr_sink_and_a_closed_stdout() {
    use std::process::Stdio;

    const PARTIAL: &str = r#"{"id":"vk_1","name":"svc","state":"active","enabled":true,"created_at":0,"token":"bbk_partial","expires_at":7}"#;
    let (endpoint, server) =
        spawn_http_sequence_status(vec![("201 Created", PARTIAL), ("201 Created", PARTIAL)]);
    for closed_stdout in [false, true] {
        let stdout = if closed_stdout {
            let (read_fd, write_fd) = nix::unistd::pipe().unwrap();
            drop(read_fd);
            Stdio::from(write_fd)
        } else {
            Stdio::piped()
        };
        let out = Command::new(env!("CARGO_BIN_EXE_busbar-admin"))
            .env("BUSBAR_ADMIN_TOKEN", "adm")
            .args([
                "--endpoint",
                &endpoint,
                "keys",
                "create",
                "svc",
                "--issue",
                "sigv4",
                "--output-secret-to",
                "/dev/fd/2",
            ])
            .stdout(stdout)
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "closed_stdout={closed_stdout}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        let (json, error) = stderr
            .split_once("error: ")
            .expect("an error line must follow the credential JSON");
        let doc: serde_json::Value =
            serde_json::from_str(json).expect("stderr must begin with the credential JSON");
        assert_eq!(doc["token"], "bbk_partial");
        assert!(
            error.contains("requested issued credential(s) (sigv4) were missing"),
            "closed_stdout={closed_stdout}: {error}"
        );
        assert!(
            !error.contains("credential delivered to stderr; summary output failed"),
            "closed_stdout={closed_stdout}: {error}"
        );
        assert!(!error.contains("bbk_partial"), "{error}");
    }
    server.join().unwrap();
}

#[test]
fn replayed_create_keeps_the_rotated_credential_in_the_output_file() {
    let (endpoint, server) = spawn_http_sequence_status(vec![
        (
            "201 Created",
            r#"{"id":"vk_1","name":"svc","token":"bbk_created","expires_at":7}"#,
        ),
        (
            "200 OK",
            r#"{"id":"vk_1","name":"svc","state":"active","enabled":true,"token":"bbk_rotated","expires_at":8,"rotation":{"generation":"1","rotated_at":1,"count":"1"}}"#,
        ),
        (
            "201 Created",
            r#"{"id":"vk_1","name":"svc","token":"bbk_created","expires_at":7}"#,
        ),
    ]);
    let dir = std::env::temp_dir().join(format!("busbar-create-replay-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("cred.json");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_busbar-admin"))
            .env("BUSBAR_ADMIN_TOKEN", "adm")
            .args(["--endpoint", &endpoint, "--output-secret-to"])
            .arg(&target)
            .args(args)
            .output()
            .unwrap()
    };
    let create = ["--idempotency-key", "mint-1", "keys", "create", "svc"];
    for args in [&create[..], &["keys", "rotate", "vk_1"][..]] {
        let out = run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let replay = run(&create);
    server.join().unwrap();
    let saved = std::fs::read_to_string(&target).unwrap();
    let recovered = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".busbar-recovery-stale-create-")
        })
        .count();
    std::fs::remove_dir_all(&dir).unwrap();

    let stderr = String::from_utf8_lossy(&replay.stderr);
    assert_eq!(replay.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("refusing to overwrite"), "{stderr}");
    assert!(!stderr.contains("bbk_"), "{stderr}");
    let saved: serde_json::Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(saved["token"], "bbk_rotated");
    assert_eq!(recovered, 1);
}

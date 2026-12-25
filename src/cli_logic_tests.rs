use super::*;

#[test]
fn parse_labels_splits_on_first_equals_only() {
    // A value containing '=' (a URL query string, a base64 pad) must survive intact — the
    // split is on the FIRST '=', not all of them.
    let pairs = ["url=http://x?a=b".into(), "team=platform".into()];
    let m = parse_labels(&pairs, &mut std::io::sink()).unwrap();
    assert_eq!(m.get("url").copied(), Some("http://x?a=b"));
    assert_eq!(m.get("team").copied(), Some("platform"));
}

#[test]
fn parse_labels_rejects_a_pair_with_no_equals() {
    assert!(parse_labels(&["novalue".into()], &mut std::io::sink()).is_err());
}

#[test]
fn parse_labels_allows_empty_value() {
    let pairs = ["k=".into()];
    let m = parse_labels(&pairs, &mut std::io::sink()).unwrap();
    assert_eq!(m.get("k").copied(), Some(""));
}

// Calls the `#[cfg(test)]` `resolve_plane_grants` wrapper (which delegates to
// `resolve_plane_grants_opt(..., Some(declared_fields))`), plus direct `None` tests below.
#[test]
fn plane_grants_opt_validates_syntax_and_non_empty_items_with_and_without_discovery() {
    let declared = vec!["allowed_pools".to_string(), "allowed_tools".to_string()];

    for fields in [None, Some(declared.as_slice())] {
        let empty_err =
            resolve_plane_grants_opt(false, false, &[], &["allowed_pools=".to_string()], fields)
                .unwrap_err();
        assert!(
            empty_err
                .to_string()
                .contains("--grant allowed_pools= requires a non-empty item"),
            "unexpected empty-item error: {empty_err:#}"
        );

        let bad_field_err =
            resolve_plane_grants_opt(false, false, &[], &["Allowed-x=y".to_string()], fields)
                .unwrap_err();
        assert!(
            bad_field_err
                .to_string()
                .contains("invalid plane grant field"),
            "unexpected malformed-field error: {bad_field_err:#}"
        );
    }

    // Production explicit-grant path passes `None` (no discovery needed).
    let explicit =
        resolve_plane_grants_opt(false, false, &[], &["allowed_pools=p1".to_string()], None)
            .unwrap();
    assert_eq!(explicit.get("allowed_pools"), Some(&vec!["p1".to_string()]));
}
#[test]
fn plane_grants_follow_v1_6_0_semantics_and_declared_fields() {
    let declared = vec!["allowed_models".to_string(), "allowed_tools".to_string()];

    // Omitting all grant flags grants nothing (1.6.0 least privilege: absent = none).
    let default_grants = resolve_plane_grants(false, false, &[], &[], &declared).unwrap();
    assert!(default_grants.is_empty());

    // --allow-all sends explicit ["*"] on every declared plane grant field.
    let all_grants = resolve_plane_grants(true, false, &[], &[], &declared).unwrap();
    assert_eq!(all_grants.get("allowed_models"), Some(&vec!["*".into()]));
    assert_eq!(all_grants.get("allowed_tools"), Some(&vec!["*".into()]));

    // --no-pools sends explicit [] on ALL declared plane grant fields (even when allowed_pools is
    // one of multiple declared fields), without inventing undeclared names.
    let none_grants = resolve_plane_grants(false, true, &[], &[], &declared).unwrap();
    assert_eq!(none_grants.get("allowed_models"), Some(&vec![]));
    assert_eq!(none_grants.get("allowed_tools"), Some(&vec![]));
    assert!(!none_grants.contains_key("allowed_pools"));

    let mixed_declared = vec!["allowed_pools".to_string(), "allowed_tools".to_string()];
    let none_mixed = resolve_plane_grants(false, true, &[], &[], &mixed_declared).unwrap();
    assert_eq!(none_mixed.get("allowed_pools"), Some(&vec![]));
    assert_eq!(none_mixed.get("allowed_tools"), Some(&vec![]));

    // --grant FIELD=ITEM validates against declared fields and rejects undeclared fields.
    let raw = vec![
        "allowed_models=gpt-4".to_string(),
        "allowed_tools=*".to_string(),
    ];
    let explicit = resolve_plane_grants(false, false, &[], &raw, &declared).unwrap();
    assert_eq!(explicit.get("allowed_models"), Some(&vec!["gpt-4".into()]));
    assert_eq!(explicit.get("allowed_tools"), Some(&vec!["*".into()]));
    assert!(resolve_plane_grants(
        false,
        false,
        &[],
        &["allowed_bogus=x".to_string()],
        &declared
    )
    .is_err());

    // --allowed-pool maps cleanly when a single plane grant field is declared, and refuses ambiguity.
    let single = vec!["allowed_models".to_string()];
    let mapped = resolve_plane_grants(false, false, &["m1".to_string()], &[], &single).unwrap();
    assert_eq!(mapped.get("allowed_models"), Some(&vec!["m1".into()]));
    assert!(resolve_plane_grants(false, false, &["m1".to_string()], &[], &declared).is_err());
}

#[test]
fn key_readback_renders_absent_and_null_grants_as_none_never_all() {
    let k: KeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"n","state":"active","enabled":true,"created_at":1}"#,
    )
    .unwrap();
    let mut out = Vec::new();
    write_key_view(&k, false, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("grants:     (none)"), "{rendered}");
    assert!(!rendered.contains("(all)"), "{rendered}");
    assert_eq!(grants_summary(&k.grants).to_string(), "(none)");

    let wildcard: KeyView = serde_json::from_str(
        r#"{"id":"vk_2","name":"all","allowed_models":["*"],"state":"active","enabled":true,"created_at":2}"#,
    )
    .unwrap();
    let mut out = Vec::new();
    write_key_view(&wildcard, false, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("allowed_models: * (all)"), "{rendered}");
    assert_eq!(grants_summary(&wildcard.grants).to_string(), "models:*");

    // An explicit `null` grant is no access, exactly like an absent field.
    let null_grant: KeyView = serde_json::from_str(
        r#"{"id":"vk_3","name":"null","allowed_models":null,"state":"active","enabled":true,"created_at":3}"#,
    )
    .unwrap();
    let mut out = Vec::new();
    write_key_view(&null_grant, false, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("allowed_models: (none)"), "{rendered}");
    assert!(!rendered.contains("(all)"), "{rendered}");
    assert_eq!(key_grants_summary(&null_grant).to_string(), "(none)");

    let mixed: KeyView = serde_json::from_str(
        r#"{"id":"vk_4","name":"mixed","allowed_models":null,"allowed_tools":["t1"],"state":"active","enabled":true,"created_at":4}"#,
    )
    .unwrap();
    let mut out = Vec::new();
    write_key_view(&mixed, false, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("allowed_models: (none)"), "{rendered}");
    assert!(rendered.contains("allowed_tools: t1"), "{rendered}");
    assert!(!rendered.contains("(all)"), "{rendered}");
    assert_eq!(key_grants_summary(&mixed).to_string(), "tools:t1");
}

// ── credential output (CREDENTIAL-LOCKDOWN H11) ──────────────────────────────────────────

const CANARY: &str = "bbk_CANARY_9f3c1e_do_not_print";

fn created() -> CreatedKeyView {
    serde_json::from_str(
        r#"{"id":"vk_1","name":"svc","token":"bbk_CANARY_9f3c1e_do_not_print","expires_at":7,
            "aws_access_key_id":"AKIA1","aws_secret_access_key":"bbk_CANARY_9f3c1e_do_not_print"}"#,
    )
    .unwrap()
}

fn rotated() -> RotatedKeyView {
    serde_json::from_str(
        r#"{"id":"vk_1","name":"svc","token":"bbk_CANARY_9f3c1e_do_not_print","expires_at":7}"#,
    )
    .unwrap()
}

struct TempPath {
    dir: std::path::PathBuf,
    path: std::path::PathBuf,
}

impl std::ops::Deref for TempPath {
    type Target = std::path::Path;
    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl AsRef<std::path::Path> for TempPath {
    fn as_ref(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if self.path.is_dir() {
                let _ =
                    std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o700));
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn tmp(name: &str) -> TempPath {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("busbar-admin-test-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    TempPath { dir, path }
}

#[test]
fn default_create_output_is_byte_identical() {
    let mut out = Vec::new();
    render_created(&created(), false, None, &mut out).unwrap();
    let want = [
        "created key vk_1 (svc)".to_string(),
        "  expires_at: 7 (unix seconds)".into(),
        String::new(),
        "  ┌─────────────────────────────────────────────────────────────┐".into(),
        "  │  TOKEN (shown once — store it now, it cannot be retrieved)  │".into(),
        "  └─────────────────────────────────────────────────────────────┘".into(),
        format!("  token: {CANARY}"),
        "  aws_access_key_id:     AKIA1".into(),
        format!("  aws_secret_access_key: {CANARY}  (shown once)"),
        String::new(),
    ]
    .join("\n");
    assert_eq!(String::from_utf8(out).unwrap(), want);

    let mut out = Vec::new();
    render_created(&created(), true, None, &mut out).unwrap();
    let want = format!("{}\n", serde_json::to_string_pretty(&created()).unwrap());
    assert_eq!(String::from_utf8(out).unwrap(), want);
}

#[test]
fn default_rotate_output_is_byte_identical() {
    let mut out = Vec::new();
    render_rotated(&rotated(), false, None, &mut out).unwrap();
    let want = [
        "rotated key vk_1 (svc)".to_string(),
        String::new(),
        "  ┌─────────────────────────────────────────────────────────────────┐".into(),
        "  │  NEW CREDENTIAL (shown once — the old one no longer resolves)  │".into(),
        "  └─────────────────────────────────────────────────────────────────┘".into(),
        format!("  token: {CANARY}"),
        "  expires_at: 7 (unix seconds)".into(),
        String::new(),
    ]
    .join("\n");
    assert_eq!(String::from_utf8(out).unwrap(), want);
}

#[test]
fn output_secret_to_keeps_every_credential_off_stdout() {
    for json in [false, true] {
        let sink = tmp(&format!("create-{json}.json"));
        let _ = std::fs::remove_file(&sink);
        let mut out = Vec::new();
        render_created(
            &created(),
            json,
            Some(&mut SecretSink::open(&sink).unwrap()),
            &mut out,
        )
        .unwrap();
        let shown = String::from_utf8(out).unwrap();
        assert!(
            !shown.contains(CANARY),
            "stdout carried the credential: {shown}"
        );
        let file = std::fs::read_to_string(&sink).unwrap();
        let v: serde_json::Value = serde_json::from_str(&file).unwrap();
        assert_eq!(v["token"], CANARY);
        assert_eq!(v["aws_secret_access_key"], CANARY);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&sink).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the secret sink must be owner-only");
        }

        let sink = tmp(&format!("rotate-{json}.json"));
        let _ = std::fs::remove_file(&sink);
        let mut out = Vec::new();
        render_rotated(
            &rotated(),
            json,
            Some(&mut SecretSink::open(&sink).unwrap()),
            &mut out,
        )
        .unwrap();
        let shown = String::from_utf8(out).unwrap();
        assert!(
            !shown.contains(CANARY),
            "stdout carried the credential: {shown}"
        );
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&sink).unwrap()).unwrap();
        assert_eq!(v["token"], CANARY);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&sink).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn existing_permissive_secret_sinks_are_secured_for_both_renderers() {
    use std::os::unix::fs::PermissionsExt as _;

    for json in [false, true] {
        for rotate in [false, true] {
            let sink = tmp(&format!("existing-{rotate}-{json}.json"));
            std::fs::write(&sink, "old contents that must be replaced".repeat(100)).unwrap();
            std::fs::set_permissions(&sink, std::fs::Permissions::from_mode(0o644)).unwrap();
            let mut out = Vec::new();
            if rotate {
                render_rotated(
                    &rotated(),
                    json,
                    Some(&mut SecretSink::open(&sink).unwrap()),
                    &mut out,
                )
                .unwrap();
            } else {
                render_created(
                    &created(),
                    json,
                    Some(&mut SecretSink::open(&sink).unwrap()),
                    &mut out,
                )
                .unwrap();
            }
            assert_eq!(
                std::fs::metadata(&sink).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let view: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&sink).unwrap()).unwrap();
            assert_eq!(view["token"], CANARY);
            assert!(!String::from_utf8(out).unwrap().contains(CANARY));
        }
    }
}

#[cfg(unix)]
#[test]
fn inherited_secret_descriptors_are_neither_chmodded_nor_truncated() {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::PermissionsExt as _;

    for rotate in [false, true] {
        let sink = tmp(&format!("inherited-{rotate}.json"));
        std::fs::write(&sink, "x".repeat(8192)).unwrap();
        std::fs::set_permissions(&sink, std::fs::Permissions::from_mode(0o640)).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&sink).unwrap();
        let fd_path = std::path::PathBuf::from(format!("/dev/fd/{}", file.as_raw_fd()));
        let mut out = Vec::new();
        if rotate {
            render_rotated(
                &rotated(),
                true,
                Some(&mut SecretSink::open(&fd_path).unwrap()),
                &mut out,
            )
            .unwrap();
        } else {
            render_created(
                &created(),
                true,
                Some(&mut SecretSink::open(&fd_path).unwrap()),
                &mut out,
            )
            .unwrap();
        }
        let metadata = file.metadata().unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o640);
        assert_eq!(
            metadata.len(),
            8192,
            "an inherited sink must not be truncated"
        );
        assert!(std::fs::read_to_string(&sink).unwrap().contains(CANARY));
        assert!(!String::from_utf8(out).unwrap().contains(CANARY));
    }
}

#[cfg(unix)]
#[test]
fn inherited_secret_descriptor_shares_seek_offset() {
    use std::io::{Seek, SeekFrom};
    use std::os::fd::AsRawFd as _;
    let path = tmp("inherited-offset.json");
    std::fs::write(&path, b"prefix:").unwrap();
    let mut original = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    original.seek(SeekFrom::End(0)).unwrap();
    let descriptor = std::path::PathBuf::from(format!("/dev/fd/{}", original.as_raw_fd()));
    let mut sink = SecretSink::open(&descriptor).unwrap();
    sink.write(&serde_json::json!({"token": CANARY})).unwrap();
    let contents = std::fs::read(&path).unwrap();
    assert!(contents.starts_with(b"prefix:"));
    assert_eq!(original.stream_position().unwrap(), contents.len() as u64);
    drop(sink);
    original.write_all(b"tail").unwrap();
    assert!(std::fs::read(&path).unwrap().ends_with(b"tail"));
}

#[cfg(unix)]
#[test]
fn inherited_secret_descriptor_preserves_append_mode() {
    use std::io::{Seek, SeekFrom};
    use std::os::fd::AsRawFd as _;
    let path = tmp("inherited-append.json");
    std::fs::write(&path, b"prefix:").unwrap();
    let mut original = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    original.seek(SeekFrom::Start(0)).unwrap();
    let descriptor = std::path::PathBuf::from(format!("/dev/fd/{}", original.as_raw_fd()));
    SecretSink::open(&descriptor)
        .unwrap()
        .write(&serde_json::json!({"token": CANARY}))
        .unwrap();
    let contents = std::fs::read(&path).unwrap();
    assert!(contents.starts_with(b"prefix:"));
    assert_eq!(original.stream_position().unwrap(), contents.len() as u64);
}

#[cfg(unix)]
#[test]
fn inherited_secret_descriptor_cannot_upgrade_read_only_access() {
    use std::os::fd::AsRawFd as _;
    let path = tmp("inherited-read-only.json");
    std::fs::write(&path, b"unchanged").unwrap();
    let original = std::fs::File::open(&path).unwrap();
    let descriptor = std::path::PathBuf::from(format!("/dev/fd/{}", original.as_raw_fd()));
    assert!(SecretSink::open(&descriptor).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"unchanged");
}

#[test]
fn token_file_is_read_and_its_contents_never_reach_an_error() {
    let f = tmp("token");
    std::fs::write(&f, format!("{CANARY}\n")).unwrap();
    let (t, argv) = resolve_token(None, None, Some(&f)).unwrap();
    assert_eq!(t.as_str(), CANARY);
    assert!(!argv);

    let e = resolve_token(Some("x".into()), Some(ValueSource::CommandLine), Some(&f)).unwrap_err();
    assert!(!format!("{e:#}").contains(CANARY));

    let missing = tmp("absent-token");
    let e = resolve_token(None, None, Some(&missing)).unwrap_err();
    assert!(format!("{e:#}").contains("--token-file"));

    let invalid = tmp("invalid-utf8-token");
    let mut invalid_bytes = CANARY.as_bytes().to_vec();
    invalid_bytes.push(0xff);
    std::fs::write(&invalid, &invalid_bytes).unwrap();
    let e = resolve_token(None, None, Some(&invalid)).unwrap_err();
    let rendered = format!("{e:#}");
    assert!(rendered.contains("UTF-8"), "{rendered}");
    assert!(!rendered.contains(CANARY), "{rendered}");
    assert!(!format!("{e:?}").contains(CANARY), "{e:?}");
}

#[test]
fn token_file_wins_over_the_env_token() {
    let f = tmp("token-env");
    std::fs::write(&f, "from-file\r\n").unwrap();
    let (t, _) = resolve_token(
        Some("from-env".into()),
        Some(ValueSource::EnvVariable),
        Some(&f),
    )
    .unwrap();
    assert_eq!(t.as_str(), "from-file");
}

#[test]
fn only_an_argv_token_is_flagged_for_the_warning() {
    let m = Cli::command()
        .try_get_matches_from(["busbar-admin", "--token", "t", "info"])
        .unwrap();
    let (_, argv) = resolve_token(Some("t".into()), m.value_source("token"), None).unwrap();
    assert!(argv, "--token on argv must warn");

    let m = Cli::command()
        .try_get_matches_from(["busbar-admin", "info", "--token", "t"])
        .unwrap();
    assert_eq!(m.value_source("token"), Some(ValueSource::CommandLine));

    let (_, argv) = resolve_token(Some("t".into()), Some(ValueSource::EnvVariable), None).unwrap();
    assert!(!argv, "the env token must not warn");
}

#[cfg(unix)]
#[test]
fn replacing_a_secret_sink_does_not_disclose_to_existing_readers() {
    use std::io::Read as _;
    let path = tmp("old-reader.json");
    std::fs::write(&path, "old-public-content").unwrap();
    let mut old_reader = std::fs::File::open(&path).unwrap();
    let mut sink = SecretSink::open(&path).unwrap();
    sink.write(&created()).unwrap();
    let mut old = String::new();
    old_reader.read_to_string(&mut old).unwrap();
    assert_eq!(old, "old-public-content");
    assert!(std::fs::read_to_string(&path).unwrap().contains(CANARY));
}

#[test]
fn invalid_secret_destination_prevents_rotation_request() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let client = Client::new(
        &format!("http://{}", listener.local_addr().unwrap()),
        "token",
        Tls::default(),
    )
    .unwrap();
    let missing = tmp("missing-parent").join("secret.json");
    assert!(cmd_keys_rotate(&client, "vk_1", true, Some(&missing)).is_err());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[cfg(unix)]
#[test]
fn malformed_secret_suffixes_prevent_rotation_requests() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let client = Client::new(
        &format!("http://{}", listener.local_addr().unwrap()),
        "token",
        Tls::default(),
    )
    .unwrap();
    let file = tmp("malformed-secret-suffix.json");
    std::fs::write(&file, "old").unwrap();
    // Path components normalize these suffixes away; validate the literal spelling.
    for spelling in [
        format!("{}/", file.display()),
        format!("{}/.", file.display()),
        "/".into(),
        ".".into(),
        "/dev/fd/1/".into(),
        "/dev/fd/1/.".into(),
    ] {
        let error = cmd_keys_rotate(&client, "vk_1", true, Some(Path::new(&spelling))).unwrap_err();
        assert!(
            format!("{error:#}").contains("requires a filename"),
            "malformed path {spelling:?} was not rejected as a destination: {error:#}"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    assert_eq!(std::fs::read_to_string(file).unwrap(), "old");
}

#[cfg(unix)]
#[test]
fn secret_publication_preserves_write_only_parent_support_and_private_mode() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tmp("write-only-secret-parent");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o300)).unwrap();
    let path = directory.join("secret.json");
    let outcome = (|| {
        let mut sink = SecretSink::open(&path)?;
        let temporary = sink.temporary.clone().unwrap();
        sink.write(&created())?;
        Ok::<_, anyhow::Error>(temporary)
    })();
    // Restore traversal/read access before assertions, even on publication failure.
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let assert_published = |temporary: std::path::PathBuf| {
        assert!(!temporary.exists());
        assert!(std::fs::read_to_string(&path).unwrap().contains(CANARY));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    };
    if SinkDirectory::search_handle_flag() != 0 {
        assert_published(outcome.unwrap());
    } else {
        // Targets without O_PATH/O_SEARCH open the parent directory with read access, so a
        // non-readable 0o300 parent fails cleanly with PermissionDenied for unprivileged callers.
        match outcome {
            Ok(temporary) => assert_published(temporary),
            Err(err) => {
                assert!(
                    err.chain().any(|cause| {
                        cause
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
                    }),
                    "expected PermissionDenied on write-only parent without search-only handles: {err:#}"
                );
                assert!(!path.exists());
                let mut sink = SecretSink::open(&path).unwrap();
                let temporary = sink.temporary.clone().unwrap();
                sink.write(&created()).unwrap();
                assert_published(temporary);
            }
        }
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn unused_secret_sink_preserves_previous_contents() {
    let path = tmp("untouched-secret.json");
    std::fs::write(&path, "old").unwrap();
    let sink = SecretSink::open(&path).unwrap();
    let temporary = sink.temporary.clone().unwrap();
    drop(sink);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
    assert!(!temporary.exists());
}

#[test]
fn competing_secret_writers_fail_before_minting() {
    let path = tmp("competing-secret.json");
    let first = SecretSink::open(&path).unwrap();
    assert!(SecretSink::open(&path).is_err());
    drop(first);
    assert!(SecretSink::open(&path).is_ok());
}

#[test]
fn human_output_escapes_terminal_controls_and_preserves_valid_text() {
    let mut out = Vec::new();
    write_terminal_line(&mut out, format_args!("normal café")).unwrap();
    write_terminal_line(&mut out, format_args!("name\n\u{1b}[2J\r")).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "normal café\nname\\n\\u{1b}[2J\\r\n"
    );
    let mut value = created();
    value.name = "\u{1b}]52;clipboard\u{7}".into();
    let mut output = Vec::new();
    render_created(&value, false, None, &mut output).unwrap();
    assert!(!output.contains(&0x1b));
    assert!(!output.contains(&7));
}

#[test]
fn json_output_propagates_broken_pipe_without_panicking() {
    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let error = write_json(&serde_json::json!({"a":1}), &mut Closed).unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

#[test]
fn failed_credential_write_retains_private_recovery_file() {
    let path = tmp("failed-write.json");
    let mut sink = SecretSink::open(&path).unwrap();
    let temporary = sink.temporary.clone().unwrap();
    std::fs::write(&temporary, "partial credential bytes").unwrap();
    sink.file = std::fs::File::open(&temporary).unwrap();
    let error = sink.write(&created()).unwrap_err();
    assert!(format!("{error:#}").contains("may be incomplete"));
    drop(sink);
    assert_eq!(
        std::fs::read_to_string(&temporary).unwrap(),
        "partial credential bytes"
    );
    std::fs::remove_file(temporary).unwrap();
}

// ── allocation-free renderers vs. the String-building originals ──────────────────────────

fn old_truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

fn old_grants_summary(pools: &Option<Vec<String>>) -> String {
    match pools {
        None => "(none)".into(),
        Some(p) if p.is_empty() => "(none)".into(),
        Some(p) => p.join(","),
    }
}

#[test]
fn borrowed_cells_render_exactly_as_the_strings_they_replace() {
    let texts = [
        "",
        "a",
        "exactly-twenty-chars",
        "twenty-one-characters",
        "héllo wörld ünïcödé ñ and more",
        "日本語のテキストはとても長いです本当に",
        "日本語のテキストはとても長いです本当に長い",
        "\u{1b}[31mred\u{7}",
    ];
    for t in texts {
        for max in [0, 1, 12, 16, 20] {
            assert_eq!(truncate(t, max).to_string(), old_truncate(t, max));
            assert_eq!(
                format!("[{:<20}]", truncate(t, max)),
                format!("[{:<20}]", old_truncate(t, max))
            );
            assert_eq!(
                format!("[{:>7}]", truncate(t, max)),
                format!("[{:>7}]", old_truncate(t, max))
            );
        }
    }
    let pools = [
        None,
        Some(vec![]),
        Some(vec!["a".to_string()]),
        Some(vec!["pool-a".to_string(), "pool-b".to_string()]),
        Some(vec!["abcdef".to_string(), "ghijk".to_string()]),
        Some(vec!["abcdef".to_string(), "ghijkl".to_string()]),
        Some(vec![
            "ünï".to_string(),
            "日本語".to_string(),
            "x".to_string(),
            "".to_string(),
        ]),
    ];
    for p in &pools {
        let mut grants = PlaneGrants::default();
        if let Some(items) = p {
            grants.insert("allowed_pools".into(), Some(items.clone()));
        }
        assert_eq!(
            format!("[{:<12}]", grants_summary(&grants)),
            format!("[{:<12}]", old_grants_summary(p))
        );
    }
    for v in [None, Some(true), Some(false)] {
        let old = v.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
        assert_eq!(format!("[{:<8}]", opt(v)), format!("[{old:<8}]"));
    }
}

#[test]
fn streamed_terminal_lines_match_escaping_the_formatted_line() {
    for t in [
        "plain",
        "café",
        "a\nb\r\u{1b}[2J\u{7}\u{0}\u{9b}z",
        "",
        "\u{7f}",
    ] {
        let mut out = Vec::new();
        write_terminal_line(&mut out, format_args!("{:<12}|{t}|{}", t, 7)).unwrap();
        let line = format!("{:<12}|{t}|{}", t, 7);
        let mut expected = String::new();
        for c in line.chars() {
            if c.is_control() {
                expected.extend(c.escape_default());
            } else {
                expected.push(c);
            }
        }
        expected.push('\n');
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }
}

#[test]
fn streamed_json_matches_the_pretty_string_it_replaces() {
    let big: Vec<String> = (0..20_000).map(|i| format!("value-{i}")).collect();
    let long = "x".repeat(3 * 64 * 1024);
    for value in [
        serde_json::json!({"a": 1}),
        serde_json::json!({"items": big, "long": long, "n": 1.50}),
        serde_json::to_value(created()).unwrap(),
    ] {
        let mut out = Vec::new();
        write_json(&value, &mut out).unwrap();
        let expected = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
        assert_eq!(out, expected.as_bytes());
    }
}

// ── round-1 audit regressions ────────────────────────────────────────────────────────────

#[test]
fn parse_labels_warns_when_a_key_repeats() {
    let pairs = ["team=a".into(), "team=b".into(), "env=prod".into()];
    let mut warning: Vec<u8> = Vec::new();
    let m = parse_labels(&pairs, &mut warning).unwrap();
    assert_eq!(m.get("team").copied(), Some("b"));
    let warning = String::from_utf8(warning).unwrap();
    assert!(
        warning.contains("--label team given more than once"),
        "{warning}"
    );
    assert!(!warning.contains("env"));

    let mut quiet: Vec<u8> = Vec::new();
    parse_labels(&["a=1".into(), "b=2".into()], &mut quiet).unwrap();
    assert!(quiet.is_empty());
}

#[test]
fn aws_only_mint_prints_no_empty_token_line() {
    let value: CreatedKeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"svc","expires_at":7,
            "aws_access_key_id":"AKIA1","aws_secret_access_key":"bbk_CANARY_9f3c1e_do_not_print"}"#,
    )
    .unwrap();
    let mut out = Vec::new();
    render_created(&value, false, None, &mut out).unwrap();
    let shown = String::from_utf8(out).unwrap();
    assert!(!shown.contains("  token: "), "{shown}");
    assert!(shown.contains(&format!("  aws_secret_access_key: {CANARY}")));

    let value: RotatedKeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"svc","token":"","secret":"bbk_CANARY_9f3c1e_do_not_print"}"#,
    )
    .unwrap();
    let mut out = Vec::new();
    render_rotated(&value, false, None, &mut out).unwrap();
    let shown = String::from_utf8(out).unwrap();
    assert!(!shown.contains("  token: "), "{shown}");
    assert!(shown.contains(&format!("  secret: {CANARY}")));
}

#[test]
fn undelivered_credentials_report_the_committed_mutation() {
    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    for json in [false, true] {
        let error = render_created(&created(), json, None, &mut Closed).unwrap_err();
        assert!(error.to_string().contains("committed"), "{error:#}");
        assert!(!format!("{error:#}").contains(CANARY));
        let error = render_rotated(&rotated(), json, None, &mut Closed).unwrap_err();
        assert!(error.to_string().contains("committed"), "{error:#}");
        assert!(!format!("{error:#}").contains(CANARY));
    }
}

#[cfg(unix)]
#[test]
fn secret_sinks_refuse_symlinks_and_nonregular_paths() {
    let target = tmp("symlink-target.json");
    std::fs::write(&target, "old").unwrap();
    let link = tmp("symlink-sink.json");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let error = SecretSink::open(&link).err().unwrap();
    assert!(format!("{error:#}").contains("regular file"), "{error:#}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");

    let directory = tmp("directory-sink");
    std::fs::create_dir_all(&directory).unwrap();
    let error = SecretSink::open(&directory).err().unwrap();
    assert!(format!("{error:#}").contains("regular file"), "{error:#}");
    std::fs::remove_file(link).unwrap();
}

#[test]
fn invalid_secret_destination_prevents_mint_request() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let client = Client::new(
        &format!("http://{}", listener.local_addr().unwrap()),
        "token",
        Tls::default(),
    )
    .unwrap();
    let args = KeyCreateArgs {
        name: "svc".into(),
        group: None,
        parent: None,
        expires_in: None,
        expires_at: None,
        labels: Vec::new(),
        grants: Vec::new(),
        allow_all: false,
        allowed_pools: Vec::new(),
        no_pools: false,
        issue: Vec::new(),
        issue_aws_credential: true,
    };
    let missing = tmp("missing-mint-parent").join("secret.json");
    assert!(cmd_keys_create(&client, &args, true, Some(&missing)).is_err());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn competing_secret_writer_error_names_the_lock_file() {
    let path = tmp("named-lock-secret.json");
    let _first = SecretSink::open(&path).unwrap();
    let error = SecretSink::open(&path).err().unwrap();
    assert!(
        format!("{error:#}").contains(".named-lock-secret.json.busbar-lock"),
        "{error:#}"
    );
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    use std::io::Read as _;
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
    String::from_utf8_lossy(&raw).into_owned()
}

#[test]
fn render_created_and_rotated_flush_failure_reports_undelivered_credential() {
    struct FailOnFlushWriter {
        buf: Vec<u8>,
    }
    impl std::io::Write for FailOnFlushWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "broken pipe on flush",
            ))
        }
    }

    let created: CreatedKeyView = serde_json::from_value(serde_json::json!({
        "id": "vk_flush_1",
        "name": "ci-bot",
        "token": "bbk_secret_flush_1",
        "expires_at": 2_000_000_000u64,
    }))
    .unwrap();
    let mut w = FailOnFlushWriter { buf: Vec::new() };
    let err = render_created(&created, false, None, &mut w)
        .expect_err("flush error in human render_created must fail with UNDELIVERED_CREDENTIAL");
    assert!(
        format!("{err:#}").contains(UNDELIVERED_CREDENTIAL),
        "missing UNDELIVERED_CREDENTIAL context: {err:#}"
    );

    let rotated: RotatedKeyView = serde_json::from_value(serde_json::json!({
        "id": "vk_flush_1",
        "name": "ci-bot",
        "state": "active",
        "enabled": true,
        "token": "bbk_secret_flush_2",
    }))
    .unwrap();
    let mut w2 = FailOnFlushWriter { buf: Vec::new() };
    let err2 = render_rotated(&rotated, false, None, &mut w2)
        .expect_err("flush error in human render_rotated must fail with UNDELIVERED_CREDENTIAL");
    assert!(
        format!("{err2:#}").contains(UNDELIVERED_CREDENTIAL),
        "missing UNDELIVERED_CREDENTIAL context: {err2:#}"
    );
}

/// Answer one request with a 200 JSON `body`, draining the full request headers and body before replying.
fn serve_json_once(body: &'static str) -> String {
    serve_status_json_once("200 OK", body)
}

fn serve_status_json_once(status: &'static str, body: &'static str) -> String {
    use std::io::Read as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut socket, _)) = listener.accept() {
            let _ = socket.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut req = Vec::new();
            let mut chunk = [0u8; 1024];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                match socket.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req.extend_from_slice(&chunk[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                                let end = pos + 4;
                                header_end = Some(end);
                                let headers = String::from_utf8_lossy(&req[..end]);
                                for line in headers.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(end) = header_end {
                            if req.len() >= end + content_len {
                                break;
                            }
                        }
                    }
                }
            }
            let _ = write!(
                socket,
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.shutdown(std::net::Shutdown::Write);
            while let Ok(n) = socket.read(&mut chunk) {
                if n == 0 {
                    break;
                }
            }
        }
    });
    format!("http://{address}")
}

#[test]
fn config_apply_not_applied_is_an_error() {
    let file = tmp("not-applied.json");
    std::fs::write(&file, r#"{"config":{},"providers":{}}"#).unwrap();
    for json in [false, true] {
        let client = Client::new(
            &serve_json_once(r#"{"applied":false,"config_version":3,"note":"locked"}"#),
            "token",
            Tls::default(),
        )
        .unwrap();
        let error = cmd_config_apply(&client, &file, json).unwrap_err();
        assert!(error.to_string().contains("did NOT apply"), "{error:#}");
        assert!(error.to_string().contains("locked"), "{error:#}");
    }
}

#[test]
fn config_apply_missing_config_version_fails_decode_instead_of_fabricating_zero() {
    let file = tmp("missing-version-apply.json");
    std::fs::write(&file, r#"{"config":{},"providers":{}}"#).unwrap();
    let client = Client::new(
        &serve_json_once(r#"{"applied":true}"#),
        "token",
        Tls::default(),
    )
    .unwrap();
    let error = cmd_config_apply(&client, &file, false).unwrap_err();
    let msg = format!("{error:#}");
    assert!(
        msg.contains("decoding the gateway response") && msg.contains("acknowledged the operation"),
        "missing config_version must surface the mutation decode error instead of version 0: {msg}"
    );
}

#[test]
fn human_duration_renders_each_unit() {
    assert_eq!(HumanDuration(0).to_string(), "0s");
    assert_eq!(HumanDuration(59).to_string(), "59s");
    assert_eq!(HumanDuration(72).to_string(), "1m 12s");
    assert_eq!(HumanDuration(3600).to_string(), "1h 0s");
    assert_eq!(HumanDuration(86_400 + 3_661).to_string(), "1d 1h 1m 1s");
}

#[test]
fn summary_failure_after_a_saved_credential_names_where_it_went() {
    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let path = tmp("saved-then-summary-failed.json");
    let _ = std::fs::remove_file(&path);
    let mut sink = SecretSink::open(&path).unwrap();
    let error = render_created(&created(), false, Some(&mut sink), &mut Closed).unwrap_err();
    drop(sink);
    let top = error.to_string();
    assert!(top.contains("credential was written to"), "{error:#}");
    assert!(!top.contains("could not be delivered"), "{error:#}");
    assert!(std::fs::read_to_string(&path).unwrap().contains(CANARY));
    std::fs::remove_file(path).unwrap();
}

#[cfg(unix)]
#[test]
fn sink_directory_refuses_names_that_leave_the_directory() {
    let base = tmp("sink-confine");
    let inner = base.join("inner");
    std::fs::create_dir_all(&inner).unwrap();
    let directory = SinkDirectory::open(&inner).unwrap();
    let victim = base.join("victim.json");
    std::fs::write(&victim, "keep").unwrap();
    for name in [
        "../escape.json",
        "sub/escape.json",
        "/abs-escape.json",
        "..",
        ".",
        "",
    ] {
        assert!(EntryName::new(name).is_err(), "{name} must be refused");
    }
    assert!(!base.join("escape.json").exists());
    assert!(EntryName::new("../victim.json").is_err());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
    let entry = EntryName::new("inside.json").unwrap();
    assert_eq!(entry.as_path(), Path::new("inside.json"));
    let (_file, lock) = directory.create(&entry).unwrap();
    assert!(inner.join("inside.json").exists());
    drop(lock);
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn resolve_issued_kinds_maps_legacy_aws_flag_to_sigv4() {
    assert_eq!(
        resolve_issued_kinds(&[], false).unwrap(),
        Vec::<&str>::new()
    );
    assert_eq!(resolve_issued_kinds(&[], true).unwrap(), vec!["sigv4"]);
    assert_eq!(
        resolve_issued_kinds(&["sigv4".into()], true).unwrap(),
        vec!["sigv4"],
        "combining --issue sigv4 and --issue-aws-credential must not duplicate sigv4"
    );
    assert_eq!(
        resolve_issued_kinds(&["custom".into()], false).unwrap(),
        vec!["custom"]
    );
    let err = resolve_issued_kinds(&["custom".into()], true)
        .expect_err("minting two distinct issued credential kinds must be rejected locally");
    assert!(err.to_string().contains("at most one"), "{err}");
}

#[test]
fn write_info_renders_v1_6_0_and_v1_5_5_cleanly() {
    let v160: InfoView = serde_json::from_value(serde_json::json!({
        "version": "1.6.0",
        "api_revision": 1,
        "build": { "auth_modules": ["keys"], "hook_plugins": [], "weighted_floor": false },
        "started_at_ms": 1_700_000_000_000_u64,
        "config_generation": 4_u64,
        "config_digest": "abcd",
        "node_id": "node_1234",
        "deployment_id": "dep_5678",
        "readiness": { "ready": false, "reasons": [{ "code": "BUSBAR-3001", "since_ms": 1 }] }
    }))
    .unwrap();
    let mut out = Vec::new();
    write_info(&v160, false, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("busbar 1.6.0"), "{rendered}");
    assert!(rendered.contains("api revision:     1"), "{rendered}");
    assert!(rendered.contains("config gen:       4"), "{rendered}");
    assert!(
        rendered.contains("readiness:        not ready (BUSBAR-3001)"),
        "{rendered}"
    );
    assert!(!rendered.contains("topology:"), "{rendered}");

    let v155: InfoView = serde_json::from_value(serde_json::json!({
        "version": "1.5.5",
        "build": { "auth_modules": [], "hook_plugins": [], "weighted_floor": false },
        "uptime_seconds": 65,
        "topology": { "pools": 2, "models": 3, "providers": 1 },
        "config_persistence": true,
        "config_version": 9
    }))
    .unwrap();
    let mut out = Vec::new();
    write_info(&v155, false, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(
        rendered.contains("topology:         2 pools, 3 models, 1 providers"),
        "{rendered}"
    );
    assert!(rendered.contains("config version:   9"), "{rendered}");
}

#[test]
fn output_secret_to_keeps_v1_6_0_issued_secret_off_stdout() {
    let value: CreatedKeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"svc","token":"bbk_CANARY_9f3c1e_do_not_print","expires_at":7,
            "issued":[{"kind":"sigv4","public_id":"AKIA1","secret":"bbk_CANARY_9f3c1e_do_not_print"}]}"#,
    )
    .unwrap();
    for json in [false, true] {
        let sink = tmp(&format!("issued-{json}.json"));
        let _ = std::fs::remove_file(&sink);
        let mut out = Vec::new();
        render_created(
            &value,
            json,
            Some(&mut SecretSink::open(&sink).unwrap()),
            &mut out,
        )
        .unwrap();
        let shown = String::from_utf8(out).unwrap();
        assert!(
            !shown.contains(CANARY),
            "stdout carried an issued credential: {shown}"
        );
        let saved: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&sink).unwrap()).unwrap();
        assert_eq!(saved["issued"][0]["secret"], CANARY);
    }
}

#[test]
fn sigv4_cli_flag_path_emits_contract_valid_create_key_req() {
    let parsed = Cli::try_parse_from([
        "busbar-admin",
        "keys",
        "create",
        "my-service",
        "--group",
        "team-a",
        "--expires-in",
        "30d",
        "--label",
        "team=platform",
        "--grant",
        "allowed_models=*",
        "--issue-aws-credential",
    ])
    .expect("README keys create example must parse");
    let Command::Keys(KeysCmd::Create(args)) = parsed.command else {
        panic!("expected keys create command");
    };
    let mut warnings = Vec::new();
    let declared = vec!["allowed_models".to_string()];
    let req = build_create_key_req(&args, &declared, &mut warnings).expect("build CreateKeyReq");
    let wire = serde_json::to_value(&req).expect("serialize CreateKeyReq");
    assert_eq!(wire["issue"], serde_json::json!(["sigv4"]));
    assert_eq!(wire["allowed_models"], serde_json::json!(["*"]));
    assert!(
        wire.get("issue_aws_credential").is_none(),
        "retired issue_aws_credential must never be emitted: {wire}"
    );
    client::spec_contract_tests::assert_request_matches(
        client::spec_contract_tests::spec(),
        "CreateKeyReq",
        &req,
    );
}

#[test]
fn config_version_json_preserves_durable_generation_without_conflating_process_version() {
    let v160: InfoView = serde_json::from_value(serde_json::json!({
        "version": "1.6.0",
        "api_revision": 1,
        "build": { "auth_modules": ["keys"], "hook_plugins": [], "weighted_floor": false },
        "started_at_ms": 1_700_000_000_000_u64,
        "config_generation": 17_u64,
        "config_digest": "abcd"
    }))
    .unwrap();
    let mut out = Vec::new();
    write_config_version(&v160, true, &mut out).unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(doc["config_generation"], 17);
    assert_eq!(doc["config_digest"], "abcd");
    assert!(
        doc.get("config_version").is_none(),
        "1.6.0 config version --json must not alias durable config_generation as process-local config_version: {doc}"
    );
}

#[test]
fn config_show_preserves_opaque_serde_internal_keys_and_exact_numbers() {
    let raw = r#"{"version":2,"config_generation":11,"planes":{"custom":{"settings":{"$serde_json::private::Number":"123"},"exact":9007199254740993,"dec":2.50}}}"#;
    let client = Client::new(&serve_json_once(raw), "token", Tls::default()).unwrap();
    let fetched = client.config().unwrap();
    let mut rendered = Vec::new();
    write_pretty_raw_json(&fetched, &mut rendered).unwrap();
    let text = String::from_utf8(rendered).unwrap();
    assert!(
        text.contains(r#""$serde_json::private::Number": "123""#),
        "config show collapsed opaque object into number:\n{text}"
    );
    assert!(text.contains("9007199254740993"), "{text}");
    assert!(text.contains("2.50"), "{text}");
    assert!(serde_json::from_str::<serde::de::IgnoredAny>(&text).is_ok());

    // Deeply nested JSON must stay linearly bounded rather than expanding quadratically.
    let deep = format!("{}{}", "[".repeat(500), "]".repeat(500));
    let mut deep_out = Vec::new();
    write_pretty_raw_json(&deep, &mut deep_out).unwrap();
    assert!(
        deep_out.len() <= deep.len() + 1,
        "deeply nested config output expanded beyond linear bound: {} vs {}",
        deep_out.len(),
        deep.len()
    );
    assert!(serde_json::from_slice::<serde::de::IgnoredAny>(&deep_out).is_ok());

    // Shallow-but-wide JSON (depth 13 <= 64) that would exceed the 2x+4096 whitespace budget must
    // also fall back to verbatim linear output.
    let wide_inner = vec!["1"; 400].join(",");
    let wide = format!("{}[{}]{}", "[".repeat(12), wide_inner, "]".repeat(12));
    assert!(
        !should_pretty_print_raw_json(&wide),
        "shallow wide array exceeding 2x+4096 whitespace budget must trigger verbatim fallback"
    );
    let mut wide_out = Vec::new();
    write_pretty_raw_json(&wide, &mut wide_out).unwrap();
    assert!(
        wide_out.len() <= wide.len() + 1,
        "shallow wide config expanded beyond linear bound: {} vs {}",
        wide_out.len(),
        wide.len()
    );
    assert!(serde_json::from_slice::<serde::de::IgnoredAny>(&wide_out).is_ok());
}

#[test]
fn config_apply_forwards_exact_bytes_without_corrupting_serde_internal_keys() {
    use std::io::Read as _;

    let payload = br#"{"config":{"settings":{"$serde_json::private::Number":"123"},"exact":9007199254740993,"dec":2.50},"providers":{}}"#;
    let file = tmp("config-apply-verbatim.json");
    std::fs::write(&file, payload).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            let n = socket.read(&mut chunk).unwrap();
            assert!(n > 0, "request ended before headers");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
        let content_len: usize = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .expect("content-length header")
            .trim()
            .parse()
            .unwrap();
        while buf.len() - header_end < content_len {
            let n = socket.read(&mut chunk).unwrap();
            assert!(n > 0, "request ended before body completed");
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = br#"{"applied":true,"config_version":4}"#;
        let _ = write!(
            socket,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        let _ = socket.write_all(body);
        buf[header_end..header_end + content_len].to_vec()
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    cmd_config_apply(&client, &file, true).unwrap();
    let received = worker.join().unwrap();
    assert_eq!(
        received, payload,
        "config apply must forward the exact validated JSON bytes without mutating opaque objects"
    );

    // Invalid JSON must still be refused locally before contacting the gateway.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let no_connect_client = Client::new(
        &format!("http://{}", listener.local_addr().unwrap()),
        "token",
        Tls::default(),
    )
    .unwrap();
    for bad in [
        br#"{"broken":"#.as_slice(),
        br#"{} trailing"#.as_slice(),
        b"{\"bad_utf8\":\"\xff\"}".as_slice(),
    ] {
        let bad_file = tmp("config-apply-bad.json");
        std::fs::write(&bad_file, bad).unwrap();
        let err = cmd_config_apply(&no_connect_client, &bad_file, true).unwrap_err();
        assert!(err.to_string().contains("JSON"), "{err:#}");
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn write_pretty_raw_json_escapes_del_c1_and_bidi_controls() {
    let raw = "{\"note\":\"ok\u{007f}del\u{009b}c1\u{202e}rlo\"}";
    let mut pretty = Vec::new();
    write_pretty_raw_json(raw, &mut pretty).unwrap();
    let pretty_str = String::from_utf8(pretty).unwrap();
    assert!(!pretty_str.contains('\u{007f}'));
    assert!(!pretty_str.contains('\u{009b}'));
    assert!(!pretty_str.contains('\u{202e}'));
    assert!(pretty_str.contains("\\u007f"));
    assert!(pretty_str.contains("\\u009b"));
    assert!(pretty_str.contains("\\u202e"));
    let parsed: serde_json::Value = serde_json::from_str(&pretty_str).unwrap();
    assert_eq!(parsed["note"], "ok\u{007f}del\u{009b}c1\u{202e}rlo");

    // Deep nesting fallback path must also sanitize DEL/C1/bidi controls.
    let deep = format!(
        "{}\"\u{007f}\u{009b}\u{202e}\"{}",
        "[".repeat(80),
        "]".repeat(80)
    );
    let mut fallback = Vec::new();
    write_pretty_raw_json(&deep, &mut fallback).unwrap();
    let fallback_str = String::from_utf8(fallback).unwrap();
    assert!(!fallback_str.contains('\u{007f}'));
    assert!(!fallback_str.contains('\u{009b}'));
    assert!(!fallback_str.contains('\u{202e}'));
    assert!(fallback_str.contains("\\u007f\\u009b\\u202e"));
}

#[cfg(unix)]
#[test]
fn secret_sink_non_eexist_error_does_not_blame_stale_lock() {
    let dir = tmp("sink-enametoolong");
    std::fs::create_dir_all(&dir).unwrap();
    // 250-byte target filename makes `.NAME.busbar-lock` 263 bytes (> 255 NAME_MAX), triggering
    // ENAMETOOLONG rather than EEXIST.
    let long_target = dir.join("a".repeat(250));
    let err = SecretSink::open(&long_target).err().unwrap();
    let msg = format!("{err:#}");
    assert!(
        !msg.contains("stale lock"),
        "ENAMETOOLONG must not misreport a stale lock: {msg}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn write_json_and_terminal_line_escape_c1_del_and_bidi_controls() {
    // Typed --json output must escape DEL, C1 (e.g. 8-bit OSC U+009D), and bidi overrides while
    // remaining valid JSON that decodes back to the exact original string.
    let payload = serde_json::json!({
        "name": "svc\u{007f}del\u{009d}osc\u{202e}rlo\u{2066}iso\u{200b}zw\u{feff}bom\u{180e}mvs\u{2061}fa\u{fff9}ia\u{e0020}tag"
    });
    let mut json_out = Vec::new();
    write_json(&payload, &mut json_out).unwrap();
    let json_str = String::from_utf8(json_out).unwrap();
    assert!(!json_str.contains('\u{007f}'));
    assert!(!json_str.contains('\u{009d}'));
    assert!(!json_str.contains('\u{202e}'));
    assert!(!json_str.contains('\u{2066}'));
    assert!(!json_str.contains('\u{200b}'));
    assert!(!json_str.contains('\u{feff}'));
    assert!(!json_str.contains('\u{180e}'));
    assert!(!json_str.contains('\u{2061}'));
    assert!(!json_str.contains('\u{fff9}'));
    assert!(!json_str.contains('\u{e0020}'));
    assert!(json_str.contains("\\u007f"));
    assert!(json_str.contains("\\u009d"));
    assert!(json_str.contains("\\u202e"));
    assert!(json_str.contains("\\u2066"));
    assert!(json_str.contains("\\u200b"));
    assert!(json_str.contains("\\ufeff"));
    assert!(json_str.contains("\\u180e"));
    assert!(json_str.contains("\\u2061"));
    assert!(json_str.contains("\\ufff9"));
    assert!(json_str.contains("\\udb40\\udc20"));
    let decoded: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(decoded, payload);

    // Streaming writer must also handle a multi-byte bidi char split across write() boundaries.
    let mut split_out = Vec::new();
    {
        let mut writer = JsonSanitizingWriter::new(ZeroizingBufWriter::new(&mut split_out));
        let raw = "\"a\u{202e}b\"";
        for byte in raw.as_bytes() {
            writer.write_all(&[*byte]).unwrap();
        }
        writer.flush().unwrap();
    }
    assert_eq!(String::from_utf8(split_out).unwrap(), "\"a\\u202eb\"");

    // Human terminal output must also escape bidi override/isolate controls.
    let mut human_out = Vec::new();
    write_terminal_line(&mut human_out, format_args!("name=\u{202e}spoof")).unwrap();
    let human_str = String::from_utf8(human_out).unwrap();
    assert!(!human_str.contains('\u{202e}'));
    assert!(human_str.contains("\\u{202e}"), "{human_str}");

    // SecretSink JSON output must apply the same DEL/C1/bidi escaping as --json stdout.
    let sink_path = tmp("sink-sanitized.json");
    let _ = std::fs::remove_file(&sink_path);
    let mut sink = SecretSink::open(&sink_path).unwrap();
    sink.write(&payload).unwrap();
    let sink_str = std::fs::read_to_string(&sink_path).unwrap();
    assert!(!sink_str.contains('\u{007f}'));
    assert!(!sink_str.contains('\u{009d}'));
    assert!(!sink_str.contains('\u{202e}'));
    assert!(sink_str.contains("\\u202e"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&sink_str).unwrap(),
        payload
    );
    let _ = std::fs::remove_file(&sink_path);
}

#[test]
fn grants_summary_prefixes_single_non_pool_plane_grant() {
    let models_only: KeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"a","allowed_models":["*"],"state":"active","enabled":true}"#,
    )
    .unwrap();
    let tools_only: KeyView = serde_json::from_str(
        r#"{"id":"vk_2","name":"b","allowed_tools":["*"],"state":"active","enabled":true}"#,
    )
    .unwrap();
    assert_eq!(grants_summary(&models_only.grants).to_string(), "models:*");
    assert_eq!(grants_summary(&tools_only.grants).to_string(), "tools:*");
}

#[test]
fn idempotency_key_cli_flag_allowed_only_on_mutating_commands() {
    for argv in [
        &[
            "busbar-admin",
            "--idempotency-key",
            "op-1",
            "keys",
            "create",
            "svc",
        ][..],
        &[
            "busbar-admin",
            "keys",
            "rotate",
            "vk_1",
            "--idempotency-key",
            "op-2",
        ][..],
        &[
            "busbar-admin",
            "keys",
            "revoke",
            "vk_1",
            "--idempotency-key",
            "op-3",
        ][..],
        &[
            "busbar-admin",
            "keys",
            "delete",
            "vk_1",
            "--idempotency-key",
            "op-4",
        ][..],
        &[
            "busbar-admin",
            "config",
            "apply",
            "cfg.json",
            "--idempotency-key",
            "op-5",
        ][..],
        &[
            "busbar-admin",
            "plugins",
            "install",
            "p.tar.gz",
            "--idempotency-key",
            "op-6",
        ][..],
        &[
            "busbar-admin",
            "plugins",
            "inspect",
            "p.tar.gz",
            "--idempotency-key",
            "op-7",
        ][..],
        &[
            "busbar-admin",
            "plugins",
            "reload",
            "--idempotency-key",
            "op-8",
        ][..],
    ] {
        let cli = Cli::try_parse_from(argv).expect("idempotent command should parse");
        assert!(cli.global.idempotency_key.is_some());
        assert!(
            command_supports_idempotency_key(&cli.command),
            "expected command to support --idempotency-key: {argv:?}"
        );
    }

    for argv in [
        &["busbar-admin", "--idempotency-key", "op-1", "info"][..],
        &["busbar-admin", "keys", "list", "--idempotency-key", "op-1"][..],
        &[
            "busbar-admin",
            "keys",
            "get",
            "vk_1",
            "--idempotency-key",
            "op-1",
        ][..],
        &["busbar-admin", "hooks", "list", "--idempotency-key", "op-1"][..],
        &[
            "busbar-admin",
            "config",
            "version",
            "--idempotency-key",
            "op-1",
        ][..],
        &[
            "busbar-admin",
            "config",
            "show",
            "--idempotency-key",
            "op-1",
        ][..],
        &[
            "busbar-admin",
            "plugins",
            "list",
            "--idempotency-key",
            "op-1",
        ][..],
    ] {
        let cli = Cli::try_parse_from(argv).expect("read-only command should parse");
        assert!(
            !command_supports_idempotency_key(&cli.command),
            "read-only command must reject --idempotency-key: {argv:?}"
        );
    }
}

#[test]
fn if_match_cli_flag_allowed_only_on_config_apply_and_keys_delete() {
    for argv in [
        &[
            "busbar-admin",
            "--if-match",
            "\"gen-1\"",
            "config",
            "apply",
            "cfg.json",
        ][..],
        &[
            "busbar-admin",
            "keys",
            "delete",
            "vk_1",
            "--if-match",
            "\"k-1\"",
        ][..],
    ] {
        let cli = Cli::try_parse_from(argv).expect("conditional command should parse");
        assert!(cli.global.if_match.is_some());
        assert!(
            command_supports_if_match(&cli.command),
            "expected command to support --if-match: {argv:?}"
        );
    }

    for argv in [
        &["busbar-admin", "--if-match", "\"v1\"", "info"][..],
        &[
            "busbar-admin",
            "keys",
            "create",
            "svc",
            "--if-match",
            "\"v1\"",
        ][..],
        &[
            "busbar-admin",
            "keys",
            "rotate",
            "vk_1",
            "--if-match",
            "\"v1\"",
        ][..],
        &[
            "busbar-admin",
            "keys",
            "revoke",
            "vk_1",
            "--if-match",
            "\"v1\"",
        ][..],
        &[
            "busbar-admin",
            "plugins",
            "install",
            "p.tar.gz",
            "--if-match",
            "\"v1\"",
        ][..],
        &["busbar-admin", "config", "etag", "--if-match", "\"v1\""][..],
    ] {
        let cli = Cli::try_parse_from(argv).expect("non-conditional command should parse");
        assert!(
            !command_supports_if_match(&cli.command),
            "command must reject --if-match: {argv:?}"
        );
    }

    let cli =
        Cli::try_parse_from(["busbar-admin", "config", "etag"]).expect("config etag should parse");
    assert!(!command_supports_idempotency_key(&cli.command));

    let k: KeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"svc","state":"active","enabled":true,"created_at":1,"etag":"\"k-1\""}"#,
    )
    .unwrap();
    let mut human = Vec::new();
    write_key_view(&k, false, &mut human).unwrap();
    assert!(
        String::from_utf8(human)
            .unwrap()
            .contains("etag:       \"k-1\""),
        "keys get must display etag"
    );
    let mut json_out = Vec::new();
    write_key_view(&k, true, &mut json_out).unwrap();
    let decoded: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
    assert_eq!(decoded["etag"], "\"k-1\"");
}

#[cfg(unix)]
#[test]
fn secret_sink_refuses_publish_if_staging_entry_was_replaced() {
    let path = tmp("replaced-staging.json");
    let mut sink = SecretSink::open(&path).unwrap();
    let staged_path = sink.temporary.clone().expect("regular staging file");
    // Simulate another principal replacing the staging name with a different inode before publish.
    std::fs::remove_file(&staged_path).unwrap();
    std::fs::write(&staged_path, "decoy-file").unwrap();
    let err = sink
        .write(&created())
        .expect_err("swapped staging inode must be refused before rename");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("replaced before publication"),
        "unexpected error: {rendered}"
    );
    assert!(
        !rendered.contains("recovery file retained"),
        "replaced staging pathname must never be reported as a retained recovery file: {rendered}"
    );
    assert!(
        !path.exists(),
        "decoy file must never be published to the destination path"
    );
}

#[cfg(unix)]
#[test]
fn secret_sink_reports_error_when_parent_directory_moved_before_publish() {
    let base = tmp("moved-parent-base");
    let orig_dir = base.join("orig");
    let moved_dir = base.join("moved");
    std::fs::create_dir_all(&orig_dir).unwrap();
    let orig_path = orig_dir.join("cred.json");
    let mut sink = SecretSink::open(&orig_path).unwrap();
    // Move the parent directory during the gateway call; publication still lands in moved_dir,
    // so write() must fail rather than falsely reporting success at orig_path.
    std::fs::rename(&orig_dir, &moved_dir).unwrap();
    let err = sink
        .write(&created())
        .expect_err("moving parent directory must fail instead of reporting stale orig_path");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("now resolves elsewhere"),
        "unexpected error: {rendered}"
    );
    assert!(
        !rendered.contains("no verified recovery file"),
        "already-published moved directory must not contradict itself with staging-absent replay advice: {rendered}"
    );
    assert!(
        moved_dir.join("cred.json").exists(),
        "credential must still have been published safely in the original directory handle"
    );
}

#[cfg(unix)]
#[test]
fn secret_sink_reports_renamed_credential_when_post_rename_verification_fails() {
    let path = tmp("post-rename-verify.json");
    let mut sink = SecretSink::open(&path).unwrap();
    FAIL_POST_RENAME_VERIFICATION.with(|fail| fail.set(true));
    let result = sink.write(&created());
    FAIL_POST_RENAME_VERIFICATION.with(|fail| fail.set(false));
    let err = result.expect_err("post-rename verification failure must fail the write");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("renamed onto") && rendered.contains("inspect that path"),
        "renamed credential must be reported at the target path: {rendered}"
    );
    assert!(
        !rendered.contains("no verified recovery file"),
        "a credential already renamed onto the target must not be reported as lost: {rendered}"
    );
    assert!(
        std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()),
        "credential must remain at the --output-secret-to path"
    );
}

#[test]
fn raw_json_fallback_normalizes_carriage_return_whitespace() {
    // Deeply nested JSON (> 64 levels) triggers the fallback path; raw CR whitespace must never
    // reach the terminal.
    let mut deep = String::new();
    for _ in 0..70 {
        deep.push_str("{\r\"a\":");
    }
    deep.push('1');
    for _ in 0..70 {
        deep.push('}');
    }
    let mut out = Vec::new();
    write_pretty_raw_json(&deep, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(!rendered.contains('\r'), "raw CR leaked: {rendered:?}");
    let decoded: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert!(decoded.is_object());
}

#[test]
fn grantless_keys_create_sends_1_6_issue_field_without_kinds_preflight() {
    use std::io::Write as _;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let worker = std::thread::spawn(move || {
        let mut seen = Vec::new();
        while !stop_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let req = read_http_request(&mut stream);
                    let reply = if req.starts_with("POST /api/v1/admin/keys") {
                        // Simulate a pre-1.6.0 gateway rejecting unknown field `issue` with 400.
                        if req.contains("\"issue\":[]") {
                            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        } else {
                            "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        }
                    } else {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = stream.write_all(reply.as_bytes());
                    seen.push(req);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("mock listener accept failed: {e}"),
            }
        }
        seen
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default())
        .unwrap()
        .with_idempotency_key("replay-grantless-1")
        .unwrap();
    let args = KeyCreateArgs {
        name: "svc".into(),
        group: None,
        parent: None,
        expires_in: None,
        expires_at: None,
        labels: Vec::new(),
        grants: Vec::new(),
        allowed_pools: Vec::new(),
        allow_all: false,
        no_pools: false,
        issue: Vec::new(),
        issue_aws_credential: false,
    };
    let secret_path = tmp("grantless-create-secret.json");
    let err = cmd_keys_create(&client, &args, true, Some(&secret_path))
        .expect_err("pre-1.6.0 gateway rejecting 1.6.0 `issue` field must fail closed");
    assert!(err.to_string().contains("400"), "{err:#}");
    stop.store(true, Ordering::SeqCst);
    let seen = worker.join().unwrap();
    assert_eq!(
        seen.len(),
        1,
        "grantless keys create must go directly to POST /keys without GET /kinds: {seen:?}"
    );
    assert!(seen[0].starts_with("POST /api/v1/admin/keys"));
    assert!(
        seen[0].contains("\"issue\":[]"),
        "POST /keys body must always include 1.6.0 `issue` field: {}",
        seen[0]
    );
}

#[test]
fn action_in_flight_409_is_reported_non_retryable_even_on_rotate() {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0; 4096];
        let _ = stream.read(&mut buf);
        let body = r#"{"error":{"code":"conflict","reason":"action_in_flight","retryable":false,"message":"secret-should-not-echo"}}"#;
        let resp = format!(
            "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default())
        .unwrap()
        .with_idempotency_key("rot-1")
        .unwrap();
    let err = client
        .rotate_key("vk_1")
        .expect_err("409 action_in_flight must return an error");
    worker.join().unwrap();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("not retryable"),
        "expected non-retryable action_in_flight error, got: {msg}"
    );
    assert!(
        !msg.contains("secret-should-not-echo"),
        "error body must never be echoed: {msg}"
    );
    assert!(
        !msg.contains("retry with the same --idempotency-key"),
        "action_in_flight must never suggest idempotency retry: {msg}"
    );
}

#[test]
fn key_view_preserves_and_renders_allow_caller_credential_without_plane_grants() {
    let raw = r#"{"id":"vk_pt","name":"passthrough","state":"active","enabled":true,"created_at":0,"allow_caller_credential":["openai"]}"#;
    let view: KeyView = serde_json::from_str(raw).unwrap();
    assert_eq!(
        view.allow_caller_credential.as_deref(),
        Some(&["openai".to_string()][..])
    );
    let reencoded: serde_json::Value = serde_json::to_value(&view).unwrap();
    assert_eq!(
        reencoded["allow_caller_credential"],
        serde_json::json!(["openai"])
    );
    assert_ne!(
        key_grants_summary(&view).to_string(),
        "(none)",
        "keys list GRANTS column must surface passthrough allow_caller_credential"
    );
    assert!(
        key_grants_summary(&view)
            .to_string()
            .starts_with("caller:open"),
        "expected caller:open... in GRANTS column, got {}",
        key_grants_summary(&view)
    );

    let mut rendered = Vec::new();
    write_key_view(&view, false, &mut rendered).unwrap();
    let text = String::from_utf8(rendered).unwrap();
    assert!(
        text.contains("allow_caller_credential: openai"),
        "expected allow_caller_credential in text output, got:\n{text}"
    );
    assert!(
        !text.contains("grants:     (none)"),
        "passthrough-only key must not report grants: (none):\n{text}"
    );
}

#[test]
fn admin_key_view_and_rotated_view_preserve_admin_and_passthrough_grants() {
    let raw = r#"{"id":"vk_adm","name":"ops-admin","state":"active","enabled":true,"created_at":0,"admin":{"scope":"full","verbs":[],"verbs_all":true}}"#;
    let view: KeyView = serde_json::from_str(raw).unwrap();
    let reencoded: serde_json::Value = serde_json::to_value(&view).unwrap();
    assert_eq!(reencoded["admin"]["scope"], "full");
    assert_eq!(reencoded["admin"]["verbs_all"], true);
    assert_eq!(key_grants_summary(&view).to_string(), "admin:full");

    let mut rendered = Vec::new();
    write_key_view(&view, false, &mut rendered).unwrap();
    let text = String::from_utf8(rendered).unwrap();
    assert!(
        text.contains("admin:      full (all verbs)"),
        "expected admin grant in keys get output, got:\n{text}"
    );
    assert!(
        !text.contains("grants:     (none)"),
        "admin key must not report grants: (none):\n{text}"
    );

    let rot_raw = r#"{"id":"vk_rot","name":"rot","state":"active","enabled":true,"created_at":0,"token":"bbk_x","expires_at":1,"allow_caller_credential":["*"],"admin":{"scope":"read-only","verbs":["get_info"],"verbs_all":false}}"#;
    let rot: RotatedKeyView = serde_json::from_str(rot_raw).unwrap();
    let rot_json: serde_json::Value = serde_json::to_value(&rot).unwrap();
    assert_eq!(
        rot_json["allow_caller_credential"],
        serde_json::json!(["*"])
    );
    assert_eq!(rot_json["admin"]["scope"], "read-only");
}

#[test]
fn idempotent_keys_create_refuses_discovery_dependent_shorthands() {
    let client = Client::new("http://127.0.0.1:1", "token", Tls::default())
        .unwrap()
        .with_idempotency_key("det-1")
        .unwrap();
    for (allow_all, no_pools, allowed_pools) in [
        (true, false, vec![]),
        (false, true, vec![]),
        (false, false, vec!["p1".to_string()]),
    ] {
        let args = KeyCreateArgs {
            name: "svc".into(),
            group: None,
            parent: None,
            expires_in: None,
            expires_at: None,
            labels: Vec::new(),
            grants: Vec::new(),
            allowed_pools,
            allow_all,
            no_pools,
            issue: Vec::new(),
            issue_aws_credential: false,
        };
        let secret_path = tmp(&format!("idempotent-shorthand-{allow_all}-{no_pools}.json"));
        let err = cmd_keys_create(&client, &args, true, Some(&secret_path))
            .expect_err("discovery-dependent shorthand with --idempotency-key must be refused");
        assert!(
            err.to_string().contains("discovery-dependent"),
            "unexpected error: {err:#}"
        );
    }
}

#[cfg(unix)]
#[test]
fn inherited_non_regular_sink_times_out_without_emitting_bytes_after_deadline() {
    use nix::fcntl::OFlag;
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let fifo = tmp("stalled-sink.fifo");
    nix::unistd::mkfifo(&*fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let mut filler = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OFlag::O_NONBLOCK.bits())
        .open(&fifo)
        .unwrap();
    let block = [b'a'; 4096];
    let mut filled = 0usize;
    while let Ok(n) = filler.write(&block) {
        if n == 0 {
            break;
        }
        filled += n;
    }
    while let Ok(n) = filler.write(b"b") {
        if n == 0 {
            break;
        }
        filled += n;
    }
    let mut blocking_writer = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    let start = std::time::Instant::now();
    let mut bounded = DeadlineWriter::new(
        &mut blocking_writer,
        start + std::time::Duration::from_millis(80),
        "credential to inherited descriptor",
    );
    let err = bounded
        .write_all(b"{\"token\":\"canary\"}\n")
        .expect_err("full pipe with stalled reader must time out instead of blocking forever");
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err:#}");
    assert!(
        err.to_string().contains("timed out writing credential"),
        "unexpected error: {err:#}"
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "timeout must return promptly"
    );
    // Drain the pipe after timeout: no background writer exists, so zero canary bytes may arrive.
    let mut drained = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = filler.read(&mut chunk) {
        if n == 0 {
            break;
        }
        drained.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(
        drained.len(),
        filled,
        "no bytes may be emitted after timeout"
    );
    assert!(
        !drained.windows(6).any(|w| w == b"canary"),
        "credential bytes must never arrive after timeout"
    );
}

#[cfg(unix)]
#[test]
fn deadline_writer_never_mutates_shared_fd_nonblock_flag() {
    use nix::fcntl::{fcntl, FcntlArg, OFlag};
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let fifo = tmp("shared-flags.fifo");
    nix::unistd::mkfifo(&*fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let mut reader = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OFlag::O_NONBLOCK.bits())
        .open(&fifo)
        .unwrap();
    let mut blocking_writer = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    let shared_dup = blocking_writer.try_clone().unwrap();
    let shared_fd = shared_dup.as_raw_fd();
    let before = OFlag::from_bits_retain(fcntl(shared_fd, FcntlArg::F_GETFL).unwrap());
    assert!(!before.contains(OFlag::O_NONBLOCK));

    let mut bounded = DeadlineWriter::new(
        &mut blocking_writer,
        std::time::Instant::now() + std::time::Duration::from_secs(2),
        "shared fifo",
    );
    #[cfg(target_os = "linux")]
    {
        let private = bounded
            .private_nonblock
            .as_ref()
            .expect("Linux /proc/self/fd reopen must acquire a private O_NONBLOCK handle");
        let private_flags =
            OFlag::from_bits_retain(fcntl(private.as_raw_fd(), FcntlArg::F_GETFL).unwrap());
        assert!(private_flags.contains(OFlag::O_NONBLOCK));
    }
    let during = OFlag::from_bits_retain(fcntl(shared_fd, FcntlArg::F_GETFL).unwrap());
    assert!(
        !during.contains(OFlag::O_NONBLOCK),
        "DeadlineWriter must never set O_NONBLOCK on the shared open file description"
    );
    bounded.write_all(b"hello-shared\n").unwrap();
    drop(bounded);

    let after = OFlag::from_bits_retain(fcntl(shared_fd, FcntlArg::F_GETFL).unwrap());
    assert!(
        !after.contains(OFlag::O_NONBLOCK),
        "shared open file description must stay blocking after DeadlineWriter finishes"
    );
    let mut out = [0u8; 32];
    let n = reader.read(&mut out).unwrap();
    assert_eq!(&out[..n], b"hello-shared\n");
}

#[cfg(unix)]
#[test]
fn interruptible_write_bounds_blocked_shared_fd_without_mutating_flags() {
    use nix::fcntl::{fcntl, FcntlArg, OFlag};
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let fifo = tmp("raced-post-poll.fifo");
    nix::unistd::mkfifo(&*fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let mut filler = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OFlag::O_NONBLOCK.bits())
        .open(&fifo)
        .unwrap();
    let block = [b'a'; 4096];
    let mut filled = 0usize;
    while let Ok(n) = filler.write(&block) {
        if n == 0 {
            break;
        }
        filled += n;
    }
    while let Ok(n) = filler.write(b"b") {
        if n == 0 {
            break;
        }
        filled += n;
    }
    let blocking_writer = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    let shared_dup = blocking_writer.try_clone().unwrap();
    let shared_fd = shared_dup.as_raw_fd();
    assert!(
        !OFlag::from_bits_retain(fcntl(shared_fd, FcntlArg::F_GETFL).unwrap())
            .contains(OFlag::O_NONBLOCK)
    );
    // Bypass poll(POLLOUT) and call write_once_interruptible directly on a full blocking FIFO to
    // simulate another writer filling the pipe between poll() and write(2).
    let start = std::time::Instant::now();
    let err = write_once_interruptible(
        &blocking_writer,
        b"canary-post-poll",
        start + std::time::Duration::from_millis(80),
        "raced fifo",
    )
    .expect_err("blocking write on full FIFO must abort at deadline via SIGUSR2");
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err:#}");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "interruptible write must return promptly at deadline"
    );
    assert!(
        !OFlag::from_bits_retain(fcntl(shared_fd, FcntlArg::F_GETFL).unwrap())
            .contains(OFlag::O_NONBLOCK),
        "interruptible write must never set O_NONBLOCK on the shared open file description"
    );
    let mut drained = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = filler.read(&mut chunk) {
        if n == 0 {
            break;
        }
        drained.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(
        drained.len(),
        filled,
        "no bytes may be emitted after interruptible write timeout"
    );
    assert!(
        !drained.windows(6).any(|w| w == b"canary"),
        "credential bytes must never arrive after timeout"
    );
}

#[cfg(unix)]
#[test]
fn stderr_diagnostic_write_times_out_on_stalled_pipe() {
    use nix::fcntl::OFlag;
    use std::os::unix::fs::OpenOptionsExt as _;
    let fifo = tmp("stalled-stderr.fifo");
    nix::unistd::mkfifo(&*fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let mut filler = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OFlag::O_NONBLOCK.bits())
        .open(&fifo)
        .unwrap();
    let block = [b'a'; 4096];
    while filler.write(&block).is_ok_and(|n| n > 0) {}
    while filler.write(b"b").is_ok_and(|n| n > 0) {}
    let stalled_stderr = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    let start = std::time::Instant::now();
    let err = write_bytes_to_fd_bounded(
        &stalled_stderr,
        b"error: credential sink timed out\n",
        std::time::Duration::from_millis(80),
        "stderr",
    )
    .expect_err("diagnostic write to a stalled /dev/fd/2 pipe must time out");
    assert!(
        format!("{err:#}").contains("timed out writing stderr"),
        "unexpected error: {err:#}"
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "stderr timeout must return promptly"
    );
}

#[cfg(unix)]
#[test]
fn non_secret_bounded_stdout_allows_dev_null_while_secret_mode_rejects_it() {
    use std::os::fd::AsFd as _;
    let dev_null = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let non_secret = BoundedStdout::prepare_fd(dev_null.as_fd(), false)
        .expect("non-secret mutation summary must accept /dev/null stdout");
    non_secret
        .with_writer(|out| {
            writeln!(out, "ok")?;
            Ok(())
        })
        .unwrap();
    let err = BoundedStdout::prepare_fd(dev_null.as_fd(), true)
        .err()
        .expect("secret-bearing stdout must still reject /dev/null");
    assert!(
        format!("{err:#}").contains("once-shown credential"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn explicit_grant_keys_create_skips_kinds_without_idempotency_key() {
    use std::io::{Read as _, Write as _};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);
    let worker = std::thread::spawn(move || {
        let mut seen = Vec::new();
        while !stop_worker.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                        .unwrap();
                    let mut req_bytes = Vec::new();
                    let mut buf = [0u8; 4096];
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    loop {
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        req_bytes.extend_from_slice(&buf[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                                let end = pos + 4;
                                header_end = Some(end);
                                let headers = String::from_utf8_lossy(&req_bytes[..pos]);
                                for line in headers.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(end) = header_end {
                            if req_bytes.len() >= end + content_len {
                                break;
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&req_bytes).into_owned();
                    let body = r#"{"id":"vk_1","name":"svc","state":"active","enabled":true,"created_at":0,"token":"bbk_x","expires_at":7,"allowed_pools":["p1"]}"#;
                    let reply = if req.starts_with("POST /api/v1/admin/keys") {
                        format!(
                            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    };
                    let _ = stream.write_all(reply.as_bytes());
                    seen.push(req);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("mock listener accept failed: {e}"),
            }
        }
        seen
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
    let args = KeyCreateArgs {
        name: "svc".into(),
        group: None,
        parent: None,
        expires_in: None,
        expires_at: None,
        labels: Vec::new(),
        grants: vec!["allowed_pools=p1".into()],
        allowed_pools: Vec::new(),
        allow_all: false,
        no_pools: false,
        issue: Vec::new(),
        issue_aws_credential: false,
    };
    let secret_path = tmp("explicit-grant-secret.json");
    cmd_keys_create(&client, &args, true, Some(&secret_path)).unwrap();
    stop.store(true, Ordering::SeqCst);
    let seen = worker.join().unwrap();
    assert_eq!(
        seen.len(),
        1,
        "explicit --grant must go directly to POST /keys without GET /kinds: {seen:?}"
    );
    assert!(seen[0].starts_with("POST /api/v1/admin/keys"));
    assert!(
        seen[0].contains("\"allowed_pools\":[\"p1\"]"),
        "POST /keys must include explicit grant: {}",
        seen[0]
    );
}

#[test]
fn write_rotated_warns_when_rotated_key_is_not_active_or_enabled() {
    let revoked: RotatedKeyView = serde_json::from_str(
        r#"{"id":"vk_r","name":"rev","state":"revoked","enabled":false,"created_at":0,"token":"bbk_x","expires_at":7}"#,
    )
    .unwrap();
    let mut out = Vec::new();
    write_rotated(&revoked, false, None, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("warning: key is permanently revoked (enabled: false)"),
        "expected permanent-revocation warning for revoked key, got:\n{text}"
    );

    let disabled: RotatedKeyView = serde_json::from_str(
        r#"{"id":"vk_d","name":"dis","state":"active","enabled":false,"created_at":0,"token":"bbk_x","expires_at":7}"#,
    )
    .unwrap();
    let mut out = Vec::new();
    write_rotated(&disabled, false, None, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("warning: key remains active (enabled: false)"),
        "expected unusable-key warning for disabled key, got:\n{text}"
    );

    let active: RotatedKeyView = serde_json::from_str(
        r#"{"id":"vk_a","name":"act","state":"active","enabled":true,"created_at":0,"token":"bbk_x","expires_at":7}"#,
    )
    .unwrap();
    let mut out = Vec::new();
    write_rotated(&active, false, None, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.contains("warning: key remains"),
        "active enabled key must not emit unusable warning:\n{text}"
    );
}

#[test]
fn key_view_and_hook_view_preserve_expires_at_aud_and_attachments() {
    let raw = r#"{"id":"vk_exp","name":"exp","state":"active","enabled":true,"created_at":0,"expires_at":1800000000,"aud":"https://api.example"}"#;
    let view: KeyView = serde_json::from_str(raw).unwrap();
    assert_eq!(view.expires_at, Some(1_800_000_000));
    assert_eq!(view.aud.as_deref(), Some("https://api.example"));
    let mut rendered = Vec::new();
    write_key_view(&view, false, &mut rendered).unwrap();
    let text = String::from_utf8(rendered).unwrap();
    assert!(
        text.contains("expires_at: 1800000000 (unix seconds)"),
        "expected expires_at in keys get output, got:\n{text}"
    );
    assert!(
        text.contains("aud:        https://api.example"),
        "expected aud in keys get output, got:\n{text}"
    );

    let hook_raw = r#"{"name":"h1","kind":"gate","transport":{"kind":"plugin","target":"p"},"attachments":[{"target":"pools.default","instance":null,"position":2}]}"#;
    let hook: client::HookView = serde_json::from_str(hook_raw).unwrap();
    assert_eq!(hook.attachments.len(), 1);
    assert_eq!(hook.attachments[0].target, "pools.default");
    assert_eq!(hook.attachments[0].position, 2);
    let reencoded: serde_json::Value = serde_json::to_value(&hook).unwrap();
    assert_eq!(reencoded["attachments"][0]["target"], "pools.default");
    assert_eq!(reencoded["attachments"][0]["position"], 2);

    // Long plane grant + passthrough must not be truncated so caller:* stays visible.
    let combo: KeyView = serde_json::from_str(
        r#"{"id":"vk_c","name":"combo","state":"active","enabled":true,"created_at":0,"allowed_models":["very-long-model-name"],"allow_caller_credential":["*"]}"#,
    )
    .unwrap();
    let summary = key_grants_summary(&combo).to_string();
    assert!(
        summary.contains("caller:*"),
        "long plane grant must not hide passthrough caller:* grant: {summary}"
    );

    // Plugin inventory renderer must surface ABI validation failures (`valid: false`, `error`).
    let bad_plugin: client::PluginView = serde_json::from_str(
        r#"{"name":"bad-plug","type":"provider","loader":"dylib","active":false,"valid":false,"error":"abi mismatch","file":"bad.so"}"#,
    )
    .unwrap();
    let mut pout = Vec::new();
    write_plugin_rows(&[bad_plugin], &mut pout).unwrap();
    let ptext = String::from_utf8(pout).unwrap();
    assert!(
        ptext.contains("false") && ptext.contains("abi mismatch"),
        "plugin rows must surface valid=false and error: {ptext}"
    );
}

#[test]
fn cmd_keys_create_allow_all_and_no_pools_send_discovered_grants_in_post_body() {
    use std::io::{Read as _, Write as _};

    for (allow_all, no_pools, expected_val) in [
        (true, false, serde_json::json!(["*"])),
        (false, true, serde_json::json!([])),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let mut post_body = None;
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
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
                let head_end = header_end.unwrap();
                let req_head = String::from_utf8_lossy(&raw[..head_end]);
                if req_head.starts_with("GET /api/v1/admin/kinds") {
                    let body = r#"{"items":[{"kind":"llm","category":"plane","grant_field":"allowed_models"},{"kind":"tools","category":"plane","grant_field":"allowed_tools"}],"next_cursor":null}"#;
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(reply.as_bytes()).unwrap();
                } else if req_head.starts_with("POST /api/v1/admin/keys") {
                    post_body = Some(String::from_utf8(raw[head_end..].to_vec()).unwrap());
                    let body = r#"{"id":"vk_1","name":"svc","state":"active","enabled":true,"created_at":0,"token":"bbk_x","expires_at":7}"#;
                    let reply = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(reply.as_bytes()).unwrap();
                } else {
                    panic!("unexpected request: {req_head}");
                }
            }
            post_body.expect("POST /keys must be sent")
        });

        let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();
        let args = KeyCreateArgs {
            name: "svc".into(),
            group: None,
            parent: None,
            expires_in: None,
            expires_at: None,
            labels: Vec::new(),
            grants: Vec::new(),
            allowed_pools: Vec::new(),
            allow_all,
            no_pools,
            issue: Vec::new(),
            issue_aws_credential: false,
        };
        let secret_path = tmp(&format!("discovered-grants-{allow_all}-{no_pools}.json"));
        cmd_keys_create(&client, &args, true, Some(&secret_path)).unwrap();
        let post_json: serde_json::Value = serde_json::from_str(&worker.join().unwrap()).unwrap();
        assert_eq!(post_json["allowed_models"], expected_val);
        assert_eq!(post_json["allowed_tools"], expected_val);
        assert_eq!(post_json["issue"], serde_json::json!([]));
    }
}

#[test]
fn undelivered_credential_advises_same_key_replay_when_idempotency_key_configured() {
    let err_with_key = summary_failure(anyhow::anyhow!("broken pipe"), None, Some("op-replay-1"));
    let rendered = format!("{err_with_key:#}");
    assert!(
        rendered.contains("retry with the same --idempotency-key and identical request bytes"),
        "{rendered}"
    );
    assert!(
        rendered.contains("--idempotency-key op-replay-1"),
        "{rendered}"
    );
    assert!(rendered.contains("replay window"), "{rendered}");

    let err_without_key = summary_failure(anyhow::anyhow!("broken pipe"), None, None);
    let rendered_no_key = format!("{err_without_key:#}");
    assert!(
        rendered_no_key.contains(UNDELIVERED_CREDENTIAL),
        "{rendered_no_key}"
    );
    assert!(
        !rendered_no_key.contains("--idempotency-key"),
        "{rendered_no_key}"
    );

    // save_credential also carries the replay hint when sink.write fails.
    let path = tmp("undelivered-replay.json");
    let mut sink = SecretSink::open(&path).unwrap();
    let staged = sink.temporary.clone().unwrap();
    std::fs::remove_file(&staged).unwrap();
    std::fs::write(&staged, "decoy").unwrap();
    let err = save_credential(&created(), Some(&mut sink), Some("op-replay-2")).unwrap_err();
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("retry with the same --idempotency-key and identical request bytes"),
        "{rendered}"
    );
    assert!(
        rendered.contains("--idempotency-key op-replay-2"),
        "{rendered}"
    );
}

#[cfg(unix)]
#[test]
fn config_apply_json_stdout_failure_preserves_applied_false_and_note() {
    use std::os::fd::AsFd as _;
    let (read_fd, write_fd) = nix::unistd::pipe().unwrap();
    drop(read_fd);
    let bounded = BoundedStdout::prepare_fd(write_fd.as_fd(), false).unwrap();
    let resp = client::ConfigApplyView {
        applied: false,
        reload_to_apply: vec![],
        config_version: 3,
        note: "locked".into(),
    };
    let err = deliver_config_apply(&resp, true, bounded)
        .expect_err("applied=false with broken stdout must fail");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("gateway did NOT apply the config (applied=false): locked"),
        "{rendered}"
    );
}

#[test]
fn stale_rotation_replay_never_overwrites_newer_generation_and_saves_recovery_h1() {
    let path = tmp("rotate-generation-guard.json");
    let _ = std::fs::remove_file(&path);
    let gen2: RotatedKeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"svc","state":"active","enabled":true,"created_at":0,"token":"bbk_gen_2_current","expires_at":200,"rotation":{"generation":"2","rotated_at":200,"count":"2"}}"#,
    )
    .unwrap();
    let gen1: RotatedKeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"svc","state":"active","enabled":true,"created_at":0,"token":"bbk_gen_1_stale","expires_at":100,"rotation":{"generation":"1","rotated_at":100,"count":"1"}}"#,
    )
    .unwrap();

    let mut sink2 = SecretSink::open(&path).unwrap();
    save_rotated_credential(&gen2, Some(&mut sink2), None).unwrap();

    let mut sink1 = SecretSink::open(&path).unwrap();
    let err = save_rotated_credential(&gen1, Some(&mut sink1), Some("op-stale-1"))
        .expect_err("older replayed rotation generation must not overwrite newer credential");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("refusing to overwrite newer rotation generation 2"),
        "{rendered}"
    );
    assert!(
        rendered.contains(".busbar-recovery-stale-gen-1-"),
        "{rendered}"
    );

    let retained: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(retained["token"], "bbk_gen_2_current");
    assert_eq!(retained["rotation"]["generation"], "2");

    // Verify stale replay was preserved in the recovery file.
    let recovery_dir = path.parent().unwrap();
    let recovery_entry = std::fs::read_dir(recovery_dir)
        .unwrap()
        .filter_map(std::result::Result::ok)
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".busbar-recovery-stale-gen-1-")
        })
        .expect("stale replay recovery file must exist");
    let recovered: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(recovery_entry.path()).unwrap()).unwrap();
    assert_eq!(recovered["token"], "bbk_gen_1_stale");
    assert_eq!(recovered["rotation"]["generation"], "1");
}

#[test]
fn missing_config_metadata_fails_instead_of_fabricating_zero_m6() {
    let minimal: InfoView = serde_json::from_str(r#"{"version":"1.6.0","build":{}}"#).unwrap();
    assert_eq!(minimal.config_generation, None);
    assert_eq!(minimal.config_version, None);
    assert_eq!(minimal.config_persistence, None);

    let mut out = Vec::new();
    let err = write_config_version(&minimal, true, &mut out)
        .expect_err("omitted generation and legacy metadata must fail");
    assert!(err.to_string().contains("omitted"), "{err}");

    let mut info_out = Vec::new();
    write_info(&minimal, false, &mut info_out).unwrap();
    let info_text = String::from_utf8(info_out).unwrap();
    assert!(
        !info_text.contains("config version:   0"),
        "info must not fabricate version 0: {info_text}"
    );
    assert!(
        !info_text.contains("off (mutations locked)"),
        "info must not fabricate disabled persistence: {info_text}"
    );
}

#[test]
fn created_key_absent_expires_at_does_not_fabricate_zero_l3() {
    let view: CreatedKeyView =
        serde_json::from_str(r#"{"id":"vk_1","name":"svc","token":"bbk_no_exp"}"#).unwrap();
    assert_eq!(view.expires_at, None);

    let mut text_out = Vec::new();
    render_created(&view, false, None, &mut text_out).unwrap();
    let text = String::from_utf8(text_out).unwrap();
    assert!(
        text.contains("expires_at: unavailable (omitted by gateway)"),
        "{text}"
    );
    assert!(text.contains("token: bbk_no_exp"), "{text}");

    let mut json_out = Vec::new();
    render_created(&view, true, None, &mut json_out).unwrap();
    let json_val: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
    assert!(
        json_val.get("expires_at").is_none(),
        "omitted expires_at must not serialize as 0: {json_val}"
    );
    assert_eq!(json_val["token"], "bbk_no_exp");
}

#[test]
fn sink_lock_release_returns_cleanup_error_l1() {
    let dir = tmp("sink-lock-release");
    std::fs::create_dir_all(&dir).unwrap();
    let sdir = SinkDirectory::open(&dir).unwrap();
    let lock_name = EntryName::new(".cred.json.busbar-lock").unwrap();
    let (_, lock) = sdir.create(&lock_name).unwrap();
    // Replacing the lock file entry with a non-empty directory causes unlinkat(..., NoRemoveDir) to fail.
    std::fs::remove_file(dir.join(".cred.json.busbar-lock")).unwrap();
    std::fs::create_dir_all(dir.join(".cred.json.busbar-lock/nested")).unwrap();
    let err = lock
        .release()
        .expect_err("SinkLock::release must return lock cleanup failure");
    assert!(err.to_string().contains("removing"), "{err}");
    std::fs::remove_dir_all(dir.join(".cred.json.busbar-lock")).unwrap();
}

#[cfg(unix)]
#[test]
fn deadline_writer_reuses_worker_across_large_pipe_write_l2() {
    use std::io::Read as _;
    let fifo = tmp("worker-reuse.fifo");
    nix::unistd::mkfifo(&*fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let read_path = fifo.to_path_buf();
    let reader_handle = std::thread::spawn(move || {
        let mut reader = std::fs::OpenOptions::new()
            .read(true)
            .open(&read_path)
            .unwrap();
        let mut received = Vec::new();
        reader.read_to_end(&mut received).unwrap();
        received
    });
    let mut writer = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    let payload = vec![b'x'; 128 * 1024];
    {
        let mut bounded = DeadlineWriter::new(
            &mut writer,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            "large pipe write",
        );
        bounded.write_all(&payload).unwrap();
    }
    drop(writer);
    let received = reader_handle.join().unwrap();
    assert_eq!(received.len(), payload.len());
}

#[cfg(unix)]
#[test]
fn config_apply_replay_renders_historical_notice_and_current_state_m5() {
    use std::os::fd::AsFd as _;
    for json in [false, true] {
        let (read_fd, write_fd) = nix::unistd::pipe().unwrap();
        let mut reader = std::fs::File::from(read_fd);
        let bounded = BoundedStdout::prepare_fd(write_fd.as_fd(), false).unwrap();
        drop(write_fd);
        let resp = client::ConfigApplyView {
            applied: true,
            reload_to_apply: vec![],
            config_version: 2,
            note: String::new(),
        };
        let current: InfoView = serde_json::from_value(serde_json::json!({
            "version": "1.6.0",
            "build": { "auth_modules": ["keys"], "hook_plugins": [], "weighted_floor": false },
            "config_generation": 15_u64,
            "config_digest": "beef"
        }))
        .unwrap();
        deliver_config_apply_with_replay(&resp, json, Some("true"), Some(&current), bounded)
            .unwrap();
        let mut out = String::new();
        std::io::Read::read_to_string(&mut reader, &mut out).unwrap();
        if json {
            let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(doc["idempotent_replayed"], true);
            assert_eq!(doc["historical_config_version"], 2);
            assert_eq!(doc["current_config_generation"], 15);
            assert_eq!(doc["current_config_digest"], "beef");
        } else {
            assert!(out.contains("idempotent-replayed"), "{out}");
            assert!(out.contains("historical version 2"), "{out}");
            assert!(out.contains("current config generation: 15"), "{out}");
        }
    }
}

fn bare_create_args() -> KeyCreateArgs {
    KeyCreateArgs {
        name: "svc".into(),
        group: None,
        parent: None,
        expires_in: None,
        expires_at: None,
        labels: Vec::new(),
        grants: Vec::new(),
        allowed_pools: Vec::new(),
        allow_all: false,
        no_pools: false,
        issue: Vec::new(),
        issue_aws_credential: false,
    }
}

fn save_create_response(path: &std::path::Path, body: &str) -> Result<()> {
    let created: CreatedKeyView = serde_json::from_str(body).unwrap();
    let mut sink = SecretSink::open(path).unwrap();
    render_created(&created, false, Some(&mut sink), &mut std::io::sink())
}

fn saved_json(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

const CREATE_VK_1: &str = r#"{"id":"vk_1","name":"svc","token":"bbk_original","expires_at":100}"#;

#[test]
fn replayed_create_never_overwrites_a_rotated_credential_and_saves_recovery() {
    let path = tmp("create-replay-after-rotate.json");
    let rotated: RotatedKeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"svc","token":"bbk_rotated","expires_at":200,"rotation":{"generation":"1","rotated_at":200,"count":"1"}}"#,
    )
    .unwrap();
    let mut sink = SecretSink::open(&path).unwrap();
    save_rotated_credential(&rotated, Some(&mut sink), None).unwrap();
    drop(sink);

    let err = save_create_response(&path, CREATE_VK_1)
        .expect_err("a replayed create must not replace the rotated credential");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("refusing to overwrite"), "{rendered}");
    assert!(
        rendered.contains(".busbar-recovery-stale-create-"),
        "{rendered}"
    );
    assert!(!rendered.contains("bbk_"), "{rendered}");
    assert_eq!(saved_json(&path)["token"], "bbk_rotated");

    let recovery = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .filter_map(std::result::Result::ok)
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".busbar-recovery-stale-create-")
        })
        .expect("the replayed response must be kept in a recovery file");
    assert_eq!(saved_json(&recovery.path())["token"], "bbk_original");
}

#[test]
fn replayed_create_refuses_any_superseding_credential_for_the_same_key() {
    for existing in [
        // A rotation object is enough, even when its generation does not parse.
        r#"{"id":"vk_1","name":"svc","token":"bbk_original","rotation":{"generation":"unknown"}}"#,
        // Gateways that report no rotation object still return a different credential.
        r#"{"id":"vk_1","name":"svc","token":"bbk_rotated"}"#,
        r#"{"id":"vk_1","name":"svc","token":null,"secret":"bbk_rotated"}"#,
    ] {
        let path = tmp("create-replay-superseded.json");
        std::fs::write(&path, existing).unwrap();
        let err = save_create_response(&path, CREATE_VK_1).expect_err(existing);
        assert!(
            format!("{err:#}").contains("refusing to overwrite"),
            "{err:#}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), existing);
    }
}

#[test]
fn create_still_writes_missing_identical_and_other_key_targets() {
    let path = tmp("create-replay-allowed.json");
    save_create_response(&path, CREATE_VK_1).expect("a missing target must be written");
    save_create_response(&path, CREATE_VK_1).expect("an identical replay must succeed");
    assert_eq!(saved_json(&path)["token"], "bbk_original");
    save_create_response(
        &path,
        r#"{"id":"vk_2","name":"other","token":"bbk_other","expires_at":100}"#,
    )
    .expect("a different key must replace the previous one");
    assert_eq!(saved_json(&path)["token"], "bbk_other");

    let issued = r#"{"id":"vk_3","name":"svc","token":"bbk_t","aws_access_key_id":"AKIA1","aws_secret_access_key":"bbk_aws","issued":[{"kind":"sigv4","public_id":"AKIA1","secret":"bbk_issued"}]}"#;
    save_create_response(&path, issued).unwrap();
    save_create_response(&path, issued).expect("an identical issued-credential replay succeeds");
}

/// Occupy every recovery file name this process could pick, so that writing one always fails.
fn exhaust_recovery_names(target: &std::path::Path, tag: &str) {
    let directory = target.parent().unwrap();
    let pid = std::process::id();
    for serial in 0..1024 {
        std::fs::write(
            directory.join(format!(".busbar-recovery-{tag}-{pid}-{serial}")),
            "",
        )
        .unwrap();
    }
}

fn assert_keeps_primary_and_recovery_failure(error: &anyhow::Error, primary: &[&str]) {
    let rendered = format!("{error:#}");
    for part in primary {
        assert!(rendered.contains(part), "missing {part:?}: {rendered}");
    }
    assert!(
        rendered.contains("cannot allocate a private recovery credential file"),
        "{rendered}"
    );
    assert!(!rendered.contains("bbk_"), "{rendered}");
}

#[test]
fn failed_recovery_write_keeps_the_unconfirmed_mutation_error() {
    let path = tmp("rotate-recovery-fails.json");
    exhaust_recovery_names(&path, "unconfirmed");
    let endpoint = serve_status_json_once(
        "202 Accepted",
        r#"{"id":"vk_1","name":"svc","token":"bbk_unconfirmed","expires_at":7}"#,
    );
    let client = Client::new(&endpoint, "token", Tls::default()).unwrap();
    let err = cmd_keys_rotate(&client, "vk_1", true, Some(&path)).unwrap_err();
    assert_keeps_primary_and_recovery_failure(
        &err,
        &["key rotation not confirmed", "do not retry blindly"],
    );

    let path = tmp("create-recovery-fails.json");
    exhaust_recovery_names(&path, "unconfirmed");
    let endpoint = serve_json_once(CREATE_VK_1);
    let client = Client::new(&endpoint, "token", Tls::default()).unwrap();
    let err = cmd_keys_create(&client, &bare_create_args(), true, Some(&path)).unwrap_err();
    assert_keeps_primary_and_recovery_failure(
        &err,
        &["key creation not confirmed", "do not retry blindly"],
    );
}

#[test]
fn failed_recovery_write_keeps_the_stale_rotation_refusal() {
    let current: RotatedKeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"svc","token":"bbk_current","rotation":{"generation":"2","count":"2"}}"#,
    )
    .unwrap();
    for (tag, stale) in [
        (
            "stale-gen-1",
            r#"{"id":"vk_1","name":"svc","token":"bbk_stale","rotation":{"generation":"1","count":"1"}}"#,
        ),
        (
            "stale-unknown-gen",
            r#"{"id":"vk_1","name":"svc","token":"bbk_stale"}"#,
        ),
    ] {
        let path = tmp("stale-recovery-fails.json");
        let mut sink = SecretSink::open(&path).unwrap();
        save_rotated_credential(&current, Some(&mut sink), None).unwrap();
        drop(sink);
        exhaust_recovery_names(&path, tag);
        let stale: RotatedKeyView = serde_json::from_str(stale).unwrap();
        let mut sink = SecretSink::open(&path).unwrap();
        let err = save_rotated_credential(&stale, Some(&mut sink), Some("op-stale-2")).unwrap_err();
        assert_keeps_primary_and_recovery_failure(
            &err,
            &["refusing to overwrite", "preserved newer credential"],
        );
        assert_eq!(saved_json(&path)["token"], "bbk_current");
    }
}

#[test]
fn list_commands_parse_pagination_and_filter_flags() {
    let keys_cli = Cli::try_parse_from([
        "busbar-admin",
        "keys",
        "list",
        "--all",
        "--limit",
        "50",
        "--cursor",
        "cur_1",
        "--enabled",
        "true",
        "--prefix",
        "vk_",
        "--group",
        "team-a",
        "--include",
        "tombstoned",
    ])
    .expect("keys list flags should parse");
    match keys_cli.command {
        Command::Keys(KeysCmd::List(a)) => {
            assert!(a.all);
            assert_eq!(a.limit, Some(50));
            assert_eq!(a.cursor.as_deref(), Some("cur_1"));
            assert_eq!(a.enabled, Some(true));
            assert_eq!(a.prefix.as_deref(), Some("vk_"));
            assert_eq!(a.group.as_deref(), Some("team-a"));
            assert_eq!(a.include.as_deref(), Some("tombstoned"));
        }
        _ => panic!("expected KeysCmd::List"),
    }

    let hooks_cli = Cli::try_parse_from([
        "busbar-admin",
        "hooks",
        "list",
        "--all",
        "--limit",
        "100",
        "--cursor",
        "cur_h",
    ])
    .expect("hooks list flags should parse");
    match hooks_cli.command {
        Command::Hooks(HooksCmd::List(a)) => {
            assert!(a.all);
            assert_eq!(a.limit, Some(100));
            assert_eq!(a.cursor.as_deref(), Some("cur_h"));
        }
        _ => panic!("expected HooksCmd::List"),
    }

    let plugins_cli = Cli::try_parse_from([
        "busbar-admin",
        "plugins",
        "list",
        "--type",
        "hooks",
        "--all",
        "--limit",
        "25",
        "--cursor",
        "cur_p",
    ])
    .expect("plugins list flags should parse");
    match plugins_cli.command {
        Command::Plugins(PluginsCmd::List { plugin_type, page }) => {
            assert_eq!(plugin_type, "hooks");
            assert!(page.all);
            assert_eq!(page.limit, Some(25));
            assert_eq!(page.cursor.as_deref(), Some("cur_p"));
        }
        _ => panic!("expected PluginsCmd::List"),
    }

    for bad_limit in ["0", "1001"] {
        assert!(
            Cli::try_parse_from(["busbar-admin", "keys", "list", "--limit", bad_limit]).is_err(),
            "keys list --limit {bad_limit} must be rejected"
        );
        assert!(
            Cli::try_parse_from(["busbar-admin", "hooks", "list", "--limit", bad_limit]).is_err(),
            "hooks list --limit {bad_limit} must be rejected"
        );
        assert!(
            Cli::try_parse_from(["busbar-admin", "plugins", "list", "--limit", bad_limit]).is_err(),
            "plugins list --limit {bad_limit} must be rejected"
        );
    }
}

#[test]
fn list_keys_hooks_plugins_pagination_and_cycle_detection() {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let replies = vec![
        r#"{"items":[{"id":"vk_1","name":"k1","state":"active","enabled":true,"created_at":1}],"next_cursor":"c2"}"#,
        r#"{"items":[{"id":"vk_2","name":"k2","state":"active","enabled":true,"created_at":2}],"next_cursor":null}"#,
        r#"{"items":[{"name":"h1","kind":"pre","transport":{"kind":"http"},"prompt":"user","global":true}],"next_cursor":"hc2"}"#,
        r#"{"items":[{"name":"h2","kind":"post","transport":{"kind":"http"},"prompt":"user","global":false}],"next_cursor":null}"#,
        r#"{"items":[{"name":"p1","type":"store","loader":"builtin"}],"next_cursor":"pc2"}"#,
        r#"{"items":[{"name":"p2","type":"store","loader":"dynamic"}],"next_cursor":null}"#,
        // Cycle detection test: repeated cursor on keys list --all.
        r#"{"items":[{"id":"vk_loop","name":"loop","state":"active","enabled":true,"created_at":1}],"next_cursor":"loop_cur"}"#,
        r#"{"items":[{"id":"vk_loop2","name":"loop2","state":"active","enabled":true,"created_at":2}],"next_cursor":"loop_cur"}"#,
    ];
    let expected_requests = replies.len();
    let worker = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for body in replies {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req.lines().next().unwrap_or_default().to_string();
            seen.push(first_line);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
        seen
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default()).unwrap();

    let keys = client
        .list_keys_all(&ListKeysQuery {
            enabled: Some(true),
            prefix: Some("vk_"),
            group: Some("eng"),
            limit: Some(1),
            cursor: None,
            include: Some("tombstoned"),
        })
        .unwrap();
    assert_eq!(keys.items.len(), 2);
    assert_eq!(keys.items[0].id, "vk_1");
    assert_eq!(keys.items[1].id, "vk_2");
    assert_eq!(keys.next_cursor, None);

    let hooks = client
        .list_hooks_all(&ListPageQuery {
            limit: Some(1),
            cursor: None,
        })
        .unwrap();
    assert_eq!(hooks.items.len(), 2);
    assert_eq!(hooks.items[0].name, "h1");
    assert_eq!(hooks.items[1].name, "h2");
    assert_eq!(hooks.next_cursor, None);

    let plugins = client
        .list_plugins_all(
            "store",
            &ListPageQuery {
                limit: Some(1),
                cursor: None,
            },
        )
        .unwrap();
    assert_eq!(plugins.items.len(), 2);
    assert_eq!(plugins.items[0].name, "p1");
    assert_eq!(plugins.items[1].name, "p2");
    assert_eq!(plugins.next_cursor, None);

    let loop_err = client
        .list_keys_all(&ListKeysQuery::default())
        .expect_err("repeated cursor must fail closed");
    assert!(
        loop_err.to_string().contains("repeated cursor"),
        "unexpected error: {loop_err:#}"
    );

    let seen = worker.join().unwrap();
    assert_eq!(seen.len(), expected_requests);
    assert!(seen[0].contains("enabled=true"), "{}", seen[0]);
    assert!(seen[0].contains("prefix=vk_"), "{}", seen[0]);
    assert!(seen[0].contains("group=eng"), "{}", seen[0]);
    assert!(seen[0].contains("limit=1"), "{}", seen[0]);
    assert!(seen[0].contains("include=tombstoned"), "{}", seen[0]);
    assert!(seen[1].contains("cursor=c2"), "{}", seen[1]);
    assert!(seen[2].contains("limit=1"), "{}", seen[2]);
    assert!(seen[3].contains("cursor=hc2"), "{}", seen[3]);
    assert!(seen[4].contains("type=store"), "{}", seen[4]);
    assert!(seen[5].contains("cursor=pc2"), "{}", seen[5]);
}

#[test]
fn auto_generated_idempotency_key_sent_and_surfaced_on_uncertain_failure() {
    use std::io::{Read as _, Write as _};
    let k1 = client::generate_idempotency_key().unwrap();
    let k2 = client::generate_idempotency_key().unwrap();
    assert_eq!(k1.len(), 36);
    assert!(client::is_valid_idempotency_key(&k1));
    assert!(client::is_valid_idempotency_key(&k2));
    assert_ne!(k1, k2);

    // Verify which commands auto-generate an idempotency key.
    for argv in [
        &["busbar-admin", "keys", "create", "svc"][..],
        &["busbar-admin", "keys", "rotate", "vk_1"][..],
        &["busbar-admin", "config", "apply", "cfg.json"][..],
        &["busbar-admin", "plugins", "install", "p.tar.gz"][..],
        &["busbar-admin", "plugins", "reload"][..],
    ] {
        let cli = Cli::try_parse_from(argv).unwrap();
        assert!(
            command_auto_generates_idempotency_key(&cli.command),
            "expected auto idempotency key for {argv:?}"
        );
    }
    for argv in [
        &["busbar-admin", "keys", "revoke", "vk_1"][..],
        &["busbar-admin", "keys", "delete", "vk_1"][..],
        &["busbar-admin", "plugins", "inspect", "p.tar.gz"][..],
        &["busbar-admin", "keys", "list"][..],
        &["busbar-admin", "info"][..],
    ] {
        let cli = Cli::try_parse_from(argv).unwrap();
        assert!(
            !command_auto_generates_idempotency_key(&cli.command),
            "unexpected auto idempotency key for {argv:?}"
        );
    }

    // Wire test: auto-generated key is sent on keys rotate and printed when 503 leaves outcome uncertain.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let resp =
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(resp.as_bytes()).unwrap();
        req
    });

    let client = Client::new(&format!("http://{address}"), "token", Tls::default())
        .unwrap()
        .with_auto_idempotency_key(&k1)
        .unwrap();
    assert!(!client.has_explicit_idempotency_key());
    assert_eq!(client.idempotency_key(), Some(k1.as_str()));

    let err = client
        .rotate_key("vk_1")
        .expect_err("503 on rotate must return uncertain mutation error");
    let raw_req = worker.join().unwrap();
    let lower_req = raw_req.to_ascii_lowercase();
    assert!(
        lower_req.contains(&format!("idempotency-key: {}", k1.to_ascii_lowercase())),
        "expected Idempotency-Key header in request:\n{raw_req}"
    );
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains(&format!("--idempotency-key {k1}")),
        "uncertain failure must print the auto-generated key for safe replay: {rendered}"
    );
}

use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;

const CANARY: &str = "bbk_CANARY_9f3c1e_do_not_print";

/// A one-shot HTTP/1.1 server answering every request with `200` and `body`.
fn serve_once(body: &'static str) -> String {
    serve_status("200 OK", body)
}

fn serve_status(status: &'static str, body: impl Into<String>) -> String {
    let body = body.into();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            // Drain any unread request body before closing: closing a socket with unread
            // input sends RST, which can discard the response before the client reads it.
            let _ = s.shutdown(std::net::Shutdown::Write);
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            while let Ok(n) = s.read(&mut chunk) {
                if n == 0 {
                    break;
                }
            }
        }
    });
    format!("http://{addr}")
}

fn client(endpoint: &str) -> Client {
    Client::new(endpoint, "admin-token", Tls::default()).unwrap()
}

fn assert_no_canary(what: &str, e: &anyhow::Error) {
    for rendered in [format!("{e}"), format!("{e:#}"), format!("{e:?}")] {
        assert!(
            !rendered.contains(CANARY),
            "{what}: the minted credential reached the error text: {rendered}"
        );
    }
}

#[test]
fn a_mint_body_that_fails_to_decode_never_echoes_the_token() {
    // Version skew: token decodes, sibling field has wrong type; error must not echo body.
    let ep = serve_status(
        "201 Created",
        r#"{"id":"vk_1","name":"n","token":"bbk_CANARY_9f3c1e_do_not_print","expires_at":"soon"}"#,
    );
    let req = CreateKeyReq {
        name: "n",
        grants: Default::default(),
        group: None,
        parent: None,
        expires_in: None,
        expires_at: None,
        labels: Default::default(),
        issue: vec![],
    };
    let e = client(&ep).create_key(&req).unwrap_err();
    assert_no_canary("create_key decode error", &e);
    assert!(format!("{e:#}").contains("decoding the gateway response"));
}

#[test]
fn a_decode_error_on_the_credential_itself_never_echoes_it() {
    // serde's own message quotes the offending value (`invalid type: string "…"`), so the
    // fix cannot simply drop the body and keep serde's Display.
    let ep = serve_once(
        r#"{"id":"vk_1","name":"n","token":"t","expires_at":"bbk_CANARY_9f3c1e_do_not_print"}"#,
    );
    let e = client(&ep).rotate_key("vk_1").unwrap_err();
    assert_no_canary("rotate_key decode error", &e);
}

#[test]
fn debug_of_a_minted_view_redacts_every_credential() {
    let c: CreatedKeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"n","token":"bbk_CANARY_9f3c1e_do_not_print",
            "aws_access_key_id":"AKIA1","aws_secret_access_key":"bbk_CANARY_9f3c1e_do_not_print",
            "issued":[{"kind":"sigv4","public_id":"AKIA1","secret":"bbk_CANARY_9f3c1e_do_not_print"}]}"#,
    )
    .unwrap();
    let r: RotatedKeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"n","token":"bbk_CANARY_9f3c1e_do_not_print",
            "secret":"bbk_CANARY_9f3c1e_do_not_print"}"#,
    )
    .unwrap();
    for d in [
        format!("{c:?}"),
        format!("{c:#?}"),
        format!("{r:?}"),
        format!("{r:#?}"),
    ] {
        assert!(
            !d.contains(CANARY),
            "Debug printed a minted credential: {d}"
        );
    }
}

#[test]
fn json_output_still_carries_the_minted_credential_verbatim() {
    // `--json` is the documented way to capture the once-shown secret; redaction must be
    // confined to Debug and errors and leave the wire shape byte-identical.
    let raw = r#"{"id":"vk_1","name":"n","token":"bbk_CANARY_9f3c1e_do_not_print"}"#;
    let c: CreatedKeyView = serde_json::from_str(raw).unwrap();
    let v = serde_json::to_value(&c).unwrap();
    assert_eq!(v["token"], CANARY);
}

#[test]
fn error_responses_never_echo_credentials_or_terminal_controls() {
    for body in [
        CANARY,
        r#"{"error":{"code":"bbk_CANARY_9f3c1e_do_not_print","message":"bbk_CANARY_9f3c1e_do_not_print"}}"#,
    ] {
        let endpoint = serve_status("502 Bad Gateway", body);
        let error = client(&endpoint).info().unwrap_err();
        assert_no_canary("HTTP error", &error);
        assert!(error.to_string().contains("502"));
    }
    let raw = format!("\u{1b}]52;c;AAAA\u{7}\u{1b}[2J\u{9b}31m{CANARY}");
    let envelope = format!(
        r#"{{"error":{{"code":"\u001b]52;c;AAAA\u0007{CANARY}","message":"\u001b[2J\u009b31m{CANARY}"}}}}"#
    );
    for body in [raw, envelope] {
        let endpoint = serve_status("502 Bad Gateway", body.clone());
        let read_error = client(&endpoint).info().unwrap_err();
        assert!(read_error.to_string().contains("502"));
        // A mutating 409 parses the body to classify the conflict.
        let endpoint = serve_status("409 Conflict", body);
        let conflict = client(&endpoint).create_key(&mint_request()).unwrap_err();
        assert!(conflict.to_string().contains("409"), "{conflict:#}");
        for error in [read_error, conflict] {
            assert_no_canary("HTTP error with terminal controls", &error);
            for rendered in [format!("{error}"), format!("{error:#}")] {
                assert!(!rendered.contains(char::is_control), "{rendered:?}");
            }
            let debug = format!("{error:?}");
            assert!(
                !debug.contains(|c: char| c.is_control() && c != '\n'),
                "{debug:?}"
            );
        }
    }
}

fn mint_request() -> CreateKeyReq<'static> {
    CreateKeyReq {
        name: "n",
        grants: Default::default(),
        group: None,
        parent: None,
        expires_in: None,
        expires_at: None,
        labels: Default::default(),
        issue: vec![],
    }
}

#[test]
fn deletion_requires_confirmed_no_content() {
    for status in ["200 OK", "202 Accepted", "205 Reset Content"] {
        let endpoint = serve_status(status, "");
        let error = client(&endpoint).delete_key("vk_1").unwrap_err();
        assert!(error.to_string().contains("deletion not confirmed"));
    }
    let endpoint = serve_status("204 No Content", "");
    client(&endpoint).delete_key("vk_1").unwrap();
}

#[test]
fn acknowledged_malformed_mutations_warn_against_blind_retry() {
    let endpoint = serve_status(
        "201 Created",
        r#"{"token":"bbk_CANARY_9f3c1e_do_not_print"}"#,
    );
    let error = client(&endpoint).create_key(&mint_request()).unwrap_err();
    assert_no_canary("acknowledged create", &error);
    assert!(error.to_string().contains("gateway acknowledged"));
    assert!(error.to_string().contains("do not retry blindly"));
}

#[test]
fn mint_requires_a_credential_but_preserves_usable_aws_recovery() {
    for body in [
        r#"{"id":"vk_1","name":"n"}"#,
        r#"{"id":"vk_1","name":"n","token":""}"#,
        r#"{"id":"vk_1","name":"n","token":"","aws_access_key_id":"AKIA1","aws_secret_access_key":""}"#,
        r#"{"id":"vk_1","name":"n","token":"","aws_secret_access_key":"bbk_CANARY_9f3c1e_do_not_print"}"#,
    ] {
        let endpoint = serve_status("201 Created", body);
        let error = client(&endpoint).create_key(&mint_request()).unwrap_err();
        assert_no_canary("unusable mint", &error);
        assert!(error.to_string().contains("do not retry blindly"));
    }
    for body in [
        r#"{"id":"vk_1","name":"n","token":"","aws_access_key_id":"AKIA1","aws_secret_access_key":"bbk_CANARY_9f3c1e_do_not_print"}"#,
        r#"{"id":"vk_1","name":"n","aws_access_key_id":"AKIA1","aws_secret_access_key":"bbk_CANARY_9f3c1e_do_not_print"}"#,
    ] {
        let endpoint = serve_status("201 Created", body);
        let view = client(&endpoint).create_key(&mint_request()).unwrap();
        assert_eq!(view.aws_secret_access_key.unwrap().expose(), CANARY);
    }
}

#[test]
fn rotation_requires_at_least_one_nonempty_credential() {
    for body in [
        r#"{"id":"vk_1","name":"n"}"#,
        r#"{"id":"vk_1","name":"n","token":"","secret":""}"#,
    ] {
        let endpoint = serve_once(body);
        let error = client(&endpoint).rotate_key("vk_1").unwrap_err();
        assert!(error
            .to_string()
            .contains("previous credential may already be invalid"));
        assert!(error.to_string().contains("do not retry blindly"));
    }
    for body in [
        r#"{"id":"vk_1","name":"n","token":"bbk_CANARY_9f3c1e_do_not_print","secret":""}"#,
        r#"{"id":"vk_1","name":"n","token":"","secret":"bbk_CANARY_9f3c1e_do_not_print"}"#,
    ] {
        let endpoint = serve_once(body);
        client(&endpoint).rotate_key("vk_1").unwrap();
    }
}

fn applied_body(operation: &str, recovery: &str) -> serde_json::Value {
    serde_json::json!({
        "error": {"code": "mutation_applied", "message": CANARY},
        "effect": "applied", "operation": operation, "resource": "key:vk_1",
        "recovery": recovery, "credential_recoverable": false
    })
}

#[test]
fn committed_rotation_and_deletion_have_fixed_actionable_guidance() {
    let endpoint = serve_status(
        "409 Conflict",
        applied_body("key.rotate", "rotate_with_new_action").to_string(),
    );
    let error = client(&endpoint).rotate_key("vk_1").unwrap_err();
    assert_no_canary("committed rotation", &error);
    assert!(error.to_string().contains("committed key rotation"));
    assert!(error.to_string().contains("unrecoverable"));
    assert!(error.to_string().contains("new action"));

    let endpoint = serve_status(
        "409 Conflict",
        applied_body("key.delete", "reread_resource").to_string(),
    );
    let error = client(&endpoint).delete_key("vk_1").unwrap_err();
    assert_no_canary("committed deletion", &error);
    assert!(error.to_string().contains("committed key deletion"));
    assert!(error.to_string().contains("rereading the key"));
}

#[test]
fn conflicts_require_every_committed_discriminator_to_match() {
    for (field, replacement) in [
        ("error", serde_json::json!({"code": CANARY})),
        ("effect", serde_json::json!("unknown")),
        ("operation", serde_json::json!("key.delete")),
        ("resource", serde_json::json!("key:vk_other")),
        ("recovery", serde_json::json!("reread_resource")),
        ("credential_recoverable", serde_json::json!(true)),
    ] {
        let mut body = applied_body("key.rotate", "rotate_with_new_action");
        body[field] = replacement;
        let endpoint = serve_status("409 Conflict", body.to_string());
        let error = client(&endpoint).rotate_key("vk_1").unwrap_err();
        assert_no_canary(field, &error);
        assert!(error.to_string().contains("response body withheld"));
    }
    for body in [CANARY.to_string(), "x".repeat(16 * 1024 + 1)] {
        let endpoint = serve_status("409 Conflict", body);
        let error = client(&endpoint).delete_key("vk_1").unwrap_err();
        assert_no_canary("unrecognized conflict", &error);
        assert!(error.to_string().contains("response body withheld"));
    }
}

#[test]
fn governance_disabled_conflict_on_rotate_and_delete_is_a_definite_refusal() {
    // 409 on DELETE/rotate is `anyOf [Error, MutationAppliedError]`; a well-formed `Error`
    // changed nothing and must not trigger reconciliation guidance.
    let refusal = serde_json::json!({
        "code": "BUSBAR-0409",
        "error": {
            "code": "conflict", "reason": "governance_disabled", "message": CANARY,
            "request_id": "req_1", "retryable": false, "details": {}
        }
    });
    for rotate in [true, false] {
        let endpoint = serve_status("409 Conflict", refusal.to_string());
        let error = if rotate {
            client(&endpoint).rotate_key("vk_1").unwrap_err()
        } else {
            client(&endpoint).delete_key("vk_1").unwrap_err()
        };
        assert_no_canary("definite conflict refusal", &error);
        let rendered = format!("{error:#}");
        assert!(rendered.contains("nothing changed"), "{rendered}");
        assert!(rendered.contains("response body withheld"), "{rendered}");
        assert!(!rendered.contains("uncertain"), "{rendered}");
    }

    // A `mutation_applied` code that fails the committed discriminators, or a body without a
    // well-formed catalog code, stays uncertain.
    let mut applied = applied_body("key.rotate", "rotate_with_new_action");
    applied["code"] = serde_json::json!("BUSBAR-0409");
    applied["credential_recoverable"] = serde_json::json!(true);
    let mut bad_catalog = refusal.clone();
    bad_catalog["code"] = serde_json::json!("BUSBAR-12");
    let mut no_catalog = refusal.clone();
    no_catalog.as_object_mut().unwrap().remove("code");
    for body in [applied, bad_catalog, no_catalog] {
        let endpoint = serve_status("409 Conflict", body.to_string());
        let error = client(&endpoint).rotate_key("vk_1").unwrap_err();
        assert_no_canary("ambiguous conflict", &error);
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("mutation outcome is uncertain"),
            "{rendered}"
        );
        assert!(!rendered.contains("nothing changed"), "{rendered}");
    }
}

#[test]
fn inspect_response_errors_do_not_advise_mutation_recovery() {
    for status in ["200 OK", "409 Conflict"] {
        let endpoint = serve_status(status, CANARY);
        let error = client(&endpoint)
            .inspect_plugin(b"{}".to_vec())
            .unwrap_err();
        assert_no_canary("stateless inspection", &error);
        let text = error.to_string();
        assert!(!text.contains("acknowledged"));
        assert!(!text.contains("retry"));
        assert!(!text.contains("committed"));
    }
}

#[test]
fn dropped_responses_warn_only_for_dispatched_mutations() {
    fn dropped_endpoint() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buffer = [0; 4096];
            let _ = socket.read(&mut buffer);
        });
        format!("http://{address}")
    }
    let error = client(&dropped_endpoint()).rotate_key("vk_1").unwrap_err();
    assert!(error.to_string().contains("mutation outcome is uncertain"));
    let error = client(&dropped_endpoint()).info().unwrap_err();
    assert!(!error.to_string().contains("uncertain"));
    let error = client(&dropped_endpoint())
        .inspect_plugin(b"{}".to_vec())
        .unwrap_err();
    assert!(!error.to_string().contains("uncertain"));

    // Use a reserved low port (<1024) on loopback that refuses connections so no concurrent
    // ephemeral `127.0.0.1:0` test listener can ever claim the same port.
    let closed_port = [1u16, 7, 9, 19]
        .into_iter()
        .find(|&port| {
            std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
                std::time::Duration::from_millis(200),
            )
            .is_err_and(|err| err.kind() == std::io::ErrorKind::ConnectionRefused)
        })
        .expect("expected an unused reserved loopback port that refuses connections");
    let endpoint = format!("http://127.0.0.1:{closed_port}");
    let error = client(&endpoint).rotate_key("vk_1").unwrap_err();
    assert!(!error.to_string().contains("uncertain"));
}

#[test]
fn committed_contract_accepts_escaped_strings_and_requires_a_message_string() {
    let id = "vk_\"\\quoted";
    let mut body = applied_body("key.rotate", "rotate_with_new_action");
    body["resource"] = serde_json::json!(format!("key:{id}"));
    let encoded = body
        .to_string()
        .replace("mutation_applied", r"mutation_\u0061pplied");
    let endpoint = serve_status("409 Conflict", encoded);
    let error = client(&endpoint).rotate_key(id).unwrap_err();
    assert_no_canary("escaped committed contract", &error);
    assert!(error.to_string().contains("committed key rotation"));

    for message in [None, Some(serde_json::json!(42))] {
        let mut body = applied_body("key.rotate", "rotate_with_new_action");
        match message {
            None => {
                body["error"].as_object_mut().unwrap().remove("message");
            }
            Some(value) => {
                body["error"]["message"] = value;
            }
        }
        let endpoint = serve_status("409 Conflict", body.to_string());
        let error = client(&endpoint).rotate_key("vk_1").unwrap_err();
        assert!(error.to_string().contains("response body withheld"));
    }
}

#[test]
fn server_errors_after_dispatched_mutations_warn_against_blind_retry() {
    let endpoint = serve_status("502 Bad Gateway", "");
    let error = client(&endpoint).rotate_key("vk_1").unwrap_err();
    assert!(format!("{error:#}").contains("502"));
    assert!(error.to_string().contains("mutation outcome is uncertain"));

    let endpoint = serve_status("504 Gateway Timeout", "");
    let error = client(&endpoint).create_key(&mint_request()).unwrap_err();
    assert!(error.to_string().contains("mutation outcome is uncertain"));

    // A definite refusal and a read are not uncertain.
    let endpoint = serve_status("400 Bad Request", "");
    let error = client(&endpoint).rotate_key("vk_1").unwrap_err();
    assert!(!format!("{error:#}").contains("uncertain"));
    let endpoint = serve_status("503 Service Unavailable", "");
    let error = client(&endpoint).info().unwrap_err();
    assert!(!format!("{error:#}").contains("uncertain"));
}

/// Accept one connection, record its request head, and answer with `response`.
fn capture_once(response: String) -> (String, std::sync::mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if let Ok((mut socket, _)) = listener.accept() {
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match socket.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = sender.send(String::from_utf8_lossy(&head).into_owned());
            let _ = socket.write_all(response.as_bytes());
        }
    });
    (format!("http://{address}"), receiver)
}

#[test]
fn requests_carry_both_token_headers_and_never_follow_redirects() {
    // The redirect target must never be contacted: it would receive x-admin-token.
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let location = format!("http://{}/api/v1/admin/info", target.local_addr().unwrap());
    let (endpoint, head) = capture_once(format!(
        "HTTP/1.1 307 Temporary Redirect\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    ));
    let error = client(&endpoint).info().unwrap_err();
    assert!(format!("{error:#}").contains("307"), "{error:#}");
    let head = head
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        head.contains("\r\nx-admin-token: admin-token\r\n"),
        "{head}"
    );
    assert!(
        head.contains("\r\nauthorization: bearer admin-token\r\n"),
        "{head}"
    );
    assert_eq!(
        target.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn catalog_shaped_mutation_applied_conflict_is_reported_as_committed() {
    let catalog_applied = serde_json::json!({
        "code": "BUSBAR-0409",
        "error": {
            "code": "conflict",
            "reason": "mutation_applied",
            "message": CANARY,
            "request_id": "req_1",
            "retryable": false,
            "details": {}
        }
    });
    assert!(
        Client::definite_conflict_refusal(catalog_applied.to_string().as_bytes()).is_none(),
        "definite_conflict_refusal must never treat error.reason=mutation_applied as nothing changed"
    );

    let endpoint = serve_status("409 Conflict", catalog_applied.to_string());
    let err = client(&endpoint).rotate_key("vk_1").unwrap_err();
    assert_no_canary("catalog mutation_applied rotate", &err);
    let rendered = format!("{err:#}");
    assert!(rendered.contains("committed key rotation"), "{rendered}");
    assert!(!rendered.contains("nothing changed"), "{rendered}");

    let endpoint = serve_status("409 Conflict", catalog_applied.to_string());
    let err = client(&endpoint).delete_key("vk_1").unwrap_err();
    assert_no_canary("catalog mutation_applied delete", &err);
    let rendered = format!("{err:#}");
    assert!(rendered.contains("committed key deletion"), "{rendered}");
    assert!(!rendered.contains("nothing changed"), "{rendered}");

    let endpoint = serve_status("409 Conflict", catalog_applied.to_string());
    let err = client(&endpoint).create_key(&mint_request()).unwrap_err();
    assert_no_canary("catalog mutation_applied create", &err);
    let rendered = format!("{err:#}");
    assert!(rendered.contains("committed key creation"), "{rendered}");
    assert!(rendered.contains("unrecoverable"), "{rendered}");
    assert!(rendered.contains("delete or rotate"), "{rendered}");

    let endpoint = serve_status("409 Conflict", catalog_applied.to_string());
    let err = client(&endpoint).revoke_key("vk_1").unwrap_err();
    assert_no_canary("catalog mutation_applied revoke", &err);
    let rendered = format!("{err:#}");
    assert!(rendered.contains("committed the mutation"), "{rendered}");

    // Stateless inspection must not emit committed-mutation guidance.
    let endpoint = serve_status("409 Conflict", catalog_applied.to_string());
    let err = client(&endpoint)
        .inspect_plugin(b"{}".to_vec())
        .unwrap_err();
    assert_no_canary("catalog mutation_applied inspect", &err);
    let rendered = format!("{err:#}");
    assert!(!rendered.contains("committed"), "{rendered}");
}

fn serve_409_raw(headers: String, body: String) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut chunk = [0u8; 1024];
            let mut header_end = None;
            let mut content_length = 0usize;
            loop {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&chunk[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                let end = pos + 4;
                                header_end = Some(end);
                                let head_str = String::from_utf8_lossy(&raw[..pos]);
                                for line in head_str.lines().skip(1) {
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
            let _ = write!(
                s,
                "HTTP/1.1 409 Conflict\r\ncontent-type: application/json\r\n{headers}connection: close\r\n\r\n{body}"
            );
            let _ = s.flush();
        }
    });
    format!("http://{addr}")
}

#[test]
fn truncated_or_oversized_409_warns_uncertain_for_every_mutating_endpoint() {
    let truncated_prefix =
        format!(r#"{{"error":{{"reason":"mutation_applied","message":"{CANARY}"#);
    assert!(truncated_prefix.len() < 512);
    let oversized_body = format!("{CANARY}{}", "x".repeat(16 * 1024 + 1));

    let make_truncated = || {
        serve_409_raw(
            "content-length: 512\r\n".to_string(),
            truncated_prefix.clone(),
        )
    };
    let make_oversized_len = || {
        serve_409_raw(
            format!("content-length: {}\r\n", oversized_body.len()),
            oversized_body.clone(),
        )
    };
    let make_oversized_stream = || serve_409_raw(String::new(), oversized_body.clone());

    let modes: [(&str, &dyn Fn() -> String); 3] = [
        ("truncated", &make_truncated),
        ("oversized_len", &make_oversized_len),
        ("oversized_stream", &make_oversized_stream),
    ];

    for (label, spawn_ep) in modes {
        let err = client(&spawn_ep()).create_key(&mint_request()).unwrap_err();
        assert_no_canary(&format!("{label} 409 create_key"), &err);
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("mutation outcome is uncertain"),
            "{label} create_key must warn uncertain: {rendered}"
        );
        assert!(rendered.contains("response body withheld"), "{rendered}");

        let err = client(&spawn_ep()).revoke_key("vk_1").unwrap_err();
        assert_no_canary(&format!("{label} 409 revoke_key"), &err);
        assert!(
            format!("{err:#}").contains("mutation outcome is uncertain"),
            "{label} revoke_key must warn uncertain"
        );

        let err = client(&spawn_ep())
            .config_apply(br#"{"config":{}}"#.to_vec())
            .unwrap_err();
        assert_no_canary(&format!("{label} 409 config_apply"), &err);
        assert!(
            format!("{err:#}").contains("mutation outcome is uncertain"),
            "{label} config_apply must warn uncertain"
        );

        let err = client(&spawn_ep())
            .install_plugin(br#"{"file":"p.tar.gz","tarball_b64":""}"#.to_vec())
            .unwrap_err();
        assert_no_canary(&format!("{label} 409 install_plugin"), &err);
        assert!(
            format!("{err:#}").contains("mutation outcome is uncertain"),
            "{label} install_plugin must warn uncertain"
        );

        let err = client(&spawn_ep()).reload_plugins().unwrap_err();
        assert_no_canary(&format!("{label} 409 reload_plugins"), &err);
        assert!(
            format!("{err:#}").contains("mutation outcome is uncertain"),
            "{label} reload_plugins must warn uncertain"
        );

        // Non-mutating inspect_plugin must not emit uncertain-mutation guidance on truncated/oversized 409.
        let err = client(&spawn_ep())
            .inspect_plugin(b"{}".to_vec())
            .unwrap_err();
        assert_no_canary(&format!("{label} 409 inspect_plugin"), &err);
        assert!(
            !format!("{err:#}").contains("uncertain"),
            "{label} inspect_plugin must not warn uncertain"
        );
    }

    // Complete non-committed 409 body on POST /keys must still report a definite refusal without uncertain.
    let ep_refusal = serve_status(
        "409 Conflict",
        format!(
            r#"{{"code":"BUSBAR-0409","error":{{"code":"conflict","reason":"already_exists","message":"{CANARY}"}}}}"#
        ),
    );
    let err = client(&ep_refusal).create_key(&mint_request()).unwrap_err();
    assert_no_canary("complete non-committed 409 create_key", &err);
    let rendered = format!("{err:#}");
    assert!(rendered.contains("response body withheld"), "{rendered}");
    assert!(
        !rendered.contains("uncertain"),
        "complete non-committed 409 on create_key must not warn uncertain: {rendered}"
    );

    // Incomplete or unrecognized 409 bodies on rotate_key/delete_key must never assert "nothing changed".
    let incomplete_missing_fields = serde_json::json!({
        "code": "BUSBAR-0409",
        "error": {
            "code": "conflict",
            "reason": "governance_disabled",
            "message": CANARY
        }
    });
    let unknown_reason = serde_json::json!({
        "code": "BUSBAR-0409",
        "error": {
            "code": "conflict",
            "reason": "unrecognized_conflict_reason",
            "message": CANARY,
            "request_id": "req_1",
            "retryable": false,
            "details": {}
        }
    });
    let null_reason = serde_json::json!({
        "code": "BUSBAR-0409",
        "error": {
            "code": "conflict",
            "reason": null,
            "message": CANARY,
            "request_id": "req_1",
            "retryable": false,
            "details": {}
        }
    });
    for body in [incomplete_missing_fields, unknown_reason, null_reason] {
        let ep = serve_status("409 Conflict", body.to_string());
        let err = client(&ep).rotate_key("vk_1").unwrap_err();
        assert_no_canary("incomplete/unknown 409", &err);
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("mutation outcome is uncertain"),
            "incomplete or unrecognized 409 must stay uncertain: {rendered}"
        );
        assert!(!rendered.contains("nothing changed"), "{rendered}");
    }
}

#[test]
fn replayed_secret_conflict_is_reported_as_already_applied() {
    // Applied before a gateway restart: the once-shown secret cannot be answered again.
    let replayed = serde_json::json!({
        "code": "BUSBAR-0409",
        "error": {
            "code": "conflict", "reason": "idempotency_replayed", "message": CANARY,
            "request_id": "req_1", "retryable": false, "details": {}
        }
    });
    for (rotate, committed) in [
        (false, "committed key creation"),
        (true, "committed key rotation"),
    ] {
        let endpoint = serve_status("409 Conflict", replayed.to_string());
        let client = client(&endpoint).with_idempotency_key("op-1").unwrap();
        let error = if rotate {
            client.rotate_key("vk_1").unwrap_err()
        } else {
            client.create_key(&mint_request()).unwrap_err()
        };
        assert_no_canary("replayed secret conflict", &error);
        let rendered = format!("{error:#}");
        assert!(rendered.contains(committed), "{rendered}");
        assert!(rendered.contains("unrecoverable"), "{rendered}");
        assert!(!rendered.contains("uncertain"), "{rendered}");
        assert!(!rendered.contains("same --idempotency-key"), "{rendered}");
    }
}

#[test]
fn uncertain_revoke_and_delete_never_promise_a_replay() {
    for (status, body) in [("503 Service Unavailable", ""), ("200 OK", "{")] {
        let endpoint = serve_status(status, body);
        let revoke = client(&endpoint)
            .with_idempotency_key("op-1")
            .unwrap()
            .revoke_key("vk_1")
            .unwrap_err();
        let rendered = format!("{revoke:#}");
        assert!(!rendered.contains("replay the original"), "{rendered}");
        assert!(rendered.contains("a revoke is idempotent"), "{rendered}");
    }

    let endpoint = serve_status("503 Service Unavailable", "");
    let delete = client(&endpoint)
        .with_idempotency_key("op-1")
        .unwrap()
        .delete_key("vk_1")
        .unwrap_err();
    let rendered = format!("{delete:#}");
    assert!(rendered.contains("outcome is uncertain"), "{rendered}");
    assert!(!rendered.contains("replay the original"), "{rendered}");
    assert!(rendered.contains("--if-match"), "{rendered}");
}

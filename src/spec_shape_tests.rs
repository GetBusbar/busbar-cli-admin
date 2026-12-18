// These lock wire SEMANTICS that a field-name comparison cannot express. `spec_contract_tests`
// above proves the field NAMES match the spec; these prove the meanings do — that in Busbar 1.6.0
// dynamic `allowed_*` plane grants preserve explicit empty `[]` vs absent/null (both granting
// nothing), that the once-shown credential is the signed `token` and not the 1.4.x `secret`, and
// that an all-defaults `CreateKeyReq` serializes to exactly `{name}` against a server that rejects
// unknown fields. A rebase reintroducing a 1.4.x field compiles clean and ships without these.
use super::*;

#[test]
fn key_view_captures_dynamic_plane_grants_and_ignores_unrelated_fields() {
    let k: KeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"n","allowed_models":["*"],"allowed_tools":["t1"],"allowed_pools":null,"state":"active","enabled":true,"etag":"e1","origin":"api"}"#,
    )
    .expect("dynamic allowed_* plane grants must decode");
    assert_eq!(
        k.grants.get("allowed_models"),
        Some(&Some(vec!["*".to_string()]))
    );
    assert_eq!(
        k.grants.get("allowed_tools"),
        Some(&Some(vec!["t1".to_string()]))
    );
    assert_eq!(k.grants.get("allowed_pools"), Some(&None));
    assert!(k.grants.get("etag").is_none());
}

#[test]
fn key_view_empty_plane_grant_stays_empty_vec() {
    let k: KeyView =
        serde_json::from_str(r#"{"id":"vk_1","name":"n","allowed_models":[]}"#).unwrap();
    assert_eq!(
        k.grants.get("allowed_models"),
        Some(&Some(Vec::new())),
        "explicit [] must stay an empty list"
    );
}

#[test]
fn key_view_rejects_oversized_allowed_grant_field_fail_closed() {
    let oversized_field = format!("allowed_{}", "a".repeat(121));
    assert_eq!(oversized_field.len(), 129);
    let body = format!(r#"{{"id":"vk_1","name":"n","{oversized_field}":["*"]}}"#);
    let err = serde_json::from_str::<KeyView>(&body)
        .expect_err("oversized allowed_* grant field must fail closed instead of being ignored");
    assert!(
        err.to_string().contains("refusing to drop grant silently"),
        "expected fail-closed grant error, got: {err}"
    );
}

#[test]
fn created_key_view_carries_signed_token_not_secret() {
    // 1.5.0 credential is `token` (+ expires_at), NOT the 1.4.x `secret`. A revert to a
    // required `secret` field would fail to decode this real-shaped response.
    let c: CreatedKeyView = serde_json::from_str(
        r#"{"id":"vk_1","name":"n","token":"bbk_abc","expires_at":1785772871,"state":"active"}"#,
    )
    .expect("token-shaped CreatedKeyView must decode");
    assert_eq!(c.token.expose(), "bbk_abc");
    assert_eq!(c.expires_at, Some(1785772871_u64));
}

#[test]
fn create_key_req_omits_none_fields_and_never_sends_legacy_budget() {
    // deny_unknown_fields on the server rejects any stray field. This pins the exact minimal
    // body and fails if a 1.4.x budget/rpm/tpm field is ever reintroduced onto the struct.
    let req = CreateKeyReq {
        name: "svc",
        grants: Default::default(),
        group: None,
        parent: None,
        expires_in: None,
        expires_at: None,
        labels: Default::default(),
        issue: vec![],
    };
    let v: serde_json::Value = serde_json::to_value(&req).unwrap();
    let obj = v.as_object().unwrap();
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        vec!["issue", "name"],
        "an all-defaults CreateKeyReq must serialize to exactly {{name, issue: []}} — `issue` \
         guarantees pre-1.6.0 gateways fail closed via deny_unknown_fields, and any other key is \
         either a leaked None or a reintroduced legacy field the server will 400 on"
    );
    assert_eq!(obj["issue"], serde_json::json!([]));
    for banned in [
        "budget",
        "budget_period",
        "rpm_limit",
        "tpm_limit",
        "max_budget_cents",
    ] {
        assert!(
            !obj.contains_key(banned),
            "legacy field {banned} must never serialize"
        );
    }
}

#[test]
fn create_key_req_empty_plane_grant_serializes_as_empty_array() {
    let req = CreateKeyReq {
        name: "svc",
        grants: [("allowed_models".to_string(), vec![])]
            .into_iter()
            .collect(),
        group: None,
        parent: None,
        expires_in: None,
        expires_at: None,
        labels: Default::default(),
        issue: vec![],
    };
    let v: serde_json::Value = serde_json::to_value(&req).unwrap();
    assert_eq!(v["allowed_models"], serde_json::json!([]));
}

#[test]
fn rotated_key_view_token_and_secret_are_both_optional() {
    // The doc invariant is "exactly one of token or secret"; the type models both as optional
    // so a token-only rotate decodes without a phantom `secret`.
    let r: RotatedKeyView =
        serde_json::from_str(r#"{"id":"vk_1","name":"n","token":"bbk_new"}"#).unwrap();
    assert_eq!(r.token.as_ref().map(Secret::expose), Some("bbk_new"));
    assert_eq!(r.secret, None);
}

#[test]
fn inspect_view_carries_manifest_preview_shape() {
    // 1.5.2 added POST /plugins/inspect — a stateless preview whose body is the PluginSchemaView
    // shape plus version/kind. This pins the fields busbar-admin renders so a future spec resync
    // that drops/renames one (e.g. `trust`, `schema_error`, or the new `version`) fails loudly.
    let v: InspectView = serde_json::from_str(
        r#"{"name":"acme-store","version":"1.2.3","kind":"store","trust":"unverified",
            "source":"manifest","restart_required_default":true,
            "schema":{"type":"object"},"schema_error":null}"#,
    )
    .expect("inspect preview must decode");
    assert_eq!(v.name, "acme-store");
    assert_eq!(v.version.as_deref(), Some("1.2.3"));
    assert_eq!(v.kind.as_deref(), Some("store"));
    assert_eq!(v.trust.verdict(), "unverified");
    assert_eq!(v.restart_required_default, Some(true));
    assert!(v.schema.is_some());
    assert_eq!(v.schema_error, None);
}

#[test]
fn inspect_view_tolerates_null_kind_and_absent_version() {
    // An unresolvable candidate reports kind/version/restart_required_default as null; the CLI
    // must still decode (never refuse) so it can render the `trust`/`schema_error` verdict.
    let v: InspectView = serde_json::from_str(
        r#"{"name":"bad","kind":null,"trust":"rejected","source":"manifest","schema":null,
            "schema_error":"settings_schema is not valid JSON"}"#,
    )
    .expect("a rejected/unresolvable candidate must still decode");
    assert_eq!(v.kind, None);
    assert_eq!(v.version, None);
    assert_eq!(v.trust.verdict(), "rejected");
    assert_eq!(
        v.schema_error.as_deref(),
        Some("settings_schema is not valid JSON")
    );
}

#[test]
fn inspect_view_preserves_schema_marker_keys_and_exact_large_numbers() {
    let raw = r#"{"name":"p","trust":{"signature_present":true,"key_fingerprint":"SHA256:x","verdict":"trusted","keys_doc_version":1},"source":"manifest","schema":{"type":"object","properties":{"$serde_json::private::Number":{"type":"integer","maximum":18446744073709551617}}},"schema_error":null}"#;
    let v: InspectView = serde_json::from_str(raw)
        .expect("valid JSON Schema with marker property and >u64::MAX bound must decode");
    let schema = v.schema.as_deref().expect("schema present").get();
    assert!(
        schema.contains(r#""$serde_json::private::Number""#),
        "marker key lost: {schema}"
    );
    assert!(
        schema.contains("18446744073709551617"),
        "exact integer > u64::MAX lost on decode: {schema}"
    );
    let reencoded = serde_json::to_string(&v).expect("InspectView must serialize");
    assert!(
        reencoded.contains("18446744073709551617"),
        "exact integer > u64::MAX lost on re-serialization: {reencoded}"
    );
}

#[test]
fn info_view_preserves_process_identity_and_reads_older_servers() {
    let base = serde_json::json!({
        "version": "1.6.0", "build": {},
        "topology": {"pools": 0, "models": 0, "providers": 0}
    });
    let old: InfoView = serde_json::from_value(base.clone()).expect("older info still decodes");
    assert_eq!(old.process_boot_nonce, None);
    let mut current = base;
    let nonce = "0123456789abcdef0123456789abcdef";
    current["process_boot_nonce"] = serde_json::json!(nonce);
    let view: InfoView = serde_json::from_value(current).expect("process identity decodes");
    assert_eq!(view.process_boot_nonce.as_deref(), Some(nonce));
    assert_eq!(
        serde_json::to_value(view).unwrap()["process_boot_nonce"],
        nonce
    );
}

#[test]
fn plugin_readback_preserves_archive_identity_without_inventing_it() {
    let digest = "a".repeat(64);
    let plugin: PluginView = serde_json::from_value(serde_json::json!({
        "name": "p", "type": "hook", "loader": "plugin", "archive_sha256": digest
    }))
    .unwrap();
    assert_eq!(plugin.archive_sha256.as_deref(), Some(digest.as_str()));
    assert_eq!(
        serde_json::to_value(plugin).unwrap()["archive_sha256"],
        digest
    );
    let old: PluginView =
        serde_json::from_str(r#"{"name":"p","type":"hook","loader":"plugin"}"#).unwrap();
    assert!(serde_json::to_value(old)
        .unwrap()
        .get("archive_sha256")
        .is_none());
    let inspected: InspectView = serde_json::from_value(serde_json::json!({
        "name": "p", "trust": "trusted", "source": "installed_archive",
        "file": "p.tar.gz", "archive_sha256": digest, "schema_state": "absent",
        "schema": null, "schema_error": null
    }))
    .unwrap();
    let wire = serde_json::to_value(inspected).unwrap();
    assert_eq!(wire["file"], "p.tar.gz");
    assert_eq!(wire["archive_sha256"], digest);
    assert_eq!(wire["schema_state"], "absent");
}

#[test]
fn response_probes_omit_each_optional_property_individually() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "required": {"type": "string"},
            "first": {"type": "string"},
            "second": {"type": "string"}
        },
        "required": ["required"]
    });
    let probes = super::spec_contract_tests::schema_probes(&serde_json::json!({}), &schema, 0);
    assert!(probes.iter().any(|v| v.get("first").is_none()));
    assert!(probes.iter().any(|v| v.get("second").is_none()));
    assert!(probes.iter().all(|v| v.get("required").is_some()));
    assert!(probes.iter().all(|v| v.as_object().unwrap().len() >= 2));
    // One base, one value per property, and one omission per optional property.
    assert_eq!(probes.len(), 6);

    #[derive(serde::Deserialize)]
    struct RequiredClientField {
        #[serde(rename = "first")]
        _first: String,
    }
    assert!(probes
        .into_iter()
        .any(|v| serde_json::from_value::<RequiredClientField>(v).is_err()));
}

#[test]
fn create_request_contract_checks_allowed_pool_item_types() {
    let mut document = serde_json::json!({"components": {"schemas": {"CreateKeyReq": {
        "type": "object",
        "additionalProperties": false,
        "patternProperties": {
            "^allowed_[a-z][a-z0-9_]*$": {"type": ["array", "null"], "items": {"type": "string"}}
        },
        "properties": {
            "name": {"type": "string"},
            "group": {"type": "string"},
            "parent": {"type": "string"},
            "expires_in": {"type": "string"},
            "expires_at": {"type": "integer"},
            "labels": {"type": "object", "additionalProperties": {"type": "string"}},
            "issue": {"type": "array", "items": {"type": "string"}}
        },
        "required": ["name"]
    }}}});
    super::spec_contract_tests::assert_create_key_request_matches(&document);
    document["components"]["schemas"]["CreateKeyReq"]["patternProperties"]
        ["^allowed_[a-z][a-z0-9_]*$"]["items"] = serde_json::json!({"type": "integer"});
    assert!(std::panic::catch_unwind(|| {
        super::spec_contract_tests::assert_create_key_request_matches(&document);
    })
    .is_err());
}

#[test]
fn info_view_decodes_v1_6_0_without_topology() {
    let payload = serde_json::json!({
        "version": "1.6.0",
        "api_revision": 1,
        "build": {
            "auth_modules": ["admin-tokens", "keys"],
            "hook_plugins": [],
            "weighted_floor": false,
            "arch": "aarch64",
            "plugins_loaded": 0,
            "executable_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        },
        "incarnation": "0123456789abcdef0123456789abcdef",
        "node_id": "node_0123456789abcdef",
        "deployment_id": "dep_0123456789abcdef0123456789abcdef",
        "started_at_ms": 1_700_000_000_000_u64,
        "config_generation": 7_u64,
        "config_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "warnings": [],
        "readiness": { "ready": true, "reasons": [] },
        "crypto": { "fips": false }
    });
    let info: InfoView =
        serde_json::from_value(payload).expect("1.6.0 InfoView without topology must decode");
    assert_eq!(info.version, "1.6.0");
    assert_eq!(info.api_revision, Some(1));
    assert!(info.topology.is_none());
    assert_eq!(info.config_generation, Some(7));
    assert_eq!(info.started_at_ms, Some(1_700_000_000_000));
    assert_eq!(info.node_id.as_deref(), Some("node_0123456789abcdef"));
    assert_eq!(
        info.deployment_id.as_deref(),
        Some("dep_0123456789abcdef0123456789abcdef")
    );
    assert!(info.readiness.as_ref().is_some_and(|r| r.ready));
}

#[test]
fn create_key_req_and_view_support_v1_6_0_issued_credentials() {
    let req = CreateKeyReq {
        name: "svc",
        grants: Default::default(),
        group: None,
        parent: None,
        expires_in: None,
        expires_at: None,
        labels: Default::default(),
        issue: vec!["sigv4"],
    };
    let wire = serde_json::to_value(&req).unwrap();
    assert_eq!(wire, serde_json::json!({"name": "svc", "issue": ["sigv4"]}));
    assert!(wire.get("issue_aws_credential").is_none());

    let view: CreatedKeyView = serde_json::from_value(serde_json::json!({
        "id": "vk_1",
        "name": "svc",
        "token": "bbk_tok",
        "expires_at": 1_785_772_871_u64,
        "issued": [
            { "kind": "sigv4", "public_id": "AKIA12345", "secret": "sigv4_secret" }
        ]
    }))
    .expect("1.6.0 CreatedKeyView with issued credentials must decode");
    assert_eq!(view.issued.len(), 1);
    assert_eq!(view.issued[0].kind, "sigv4");
    assert_eq!(view.issued[0].public_id, "AKIA12345");
    assert_eq!(view.issued[0].secret.expose(), "sigv4_secret");
}

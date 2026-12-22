use super::*;
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Fields modeled for 1.5.x server compatibility that are intentionally absent from the 1.6.0
/// OpenAPI schema. Listing them explicitly here lets the contract samples populate every field
/// (so `skip_serializing_if` never hides a typo on a live 1.6.0 field) while still pinning the
/// exact legacy compat surface.
const COMPAT_LEGACY_FIELDS: &[(&str, &str, &str)] = &[
    ("InfoView", "uptime_seconds", "1.5.x compat field"),
    ("InfoView", "started_at", "1.5.x compat field"),
    (
        "InfoView",
        "process_boot_nonce",
        "1.5.x compat field replaced by incarnation",
    ),
    (
        "InfoView",
        "topology",
        "1.5.x compat field replaced by GET /kinds",
    ),
    ("InfoView", "config_persistence", "1.5.x compat field"),
    (
        "InfoView",
        "config_version",
        "1.5.x compat field replaced by config_generation",
    ),
    (
        "CreatedKeyView",
        "aws_access_key_id",
        "1.5.x compat field replaced by issued",
    ),
    (
        "CreatedKeyView",
        "aws_secret_access_key",
        "1.5.x compat field replaced by issued",
    ),
];

/// Fields a schema marks REQUIRED that this CLI deliberately does not model, each with the
/// reason it is safe to ignore. Entries are `(schema, field, why)`. Anything not listed here
/// that core marks required will fail the test — the point is that dropping a required field
/// becomes a recorded decision instead of a silent one.
const DELIBERATELY_UNRENDERED: &[(&str, &str, &str)] = &[
    // InfoView: warnings and crypto posture are surfaced on dedicated status/readiness checks
    // rather than the concise `busbar-admin info` summary.
    ("InfoView", "warnings", "not rendered in concise info view"),
    ("InfoView", "crypto", "not rendered in concise info view"),
    // BuildInfo: arch and plugins_loaded are build diagnostics omitted from the summary table.
    ("BuildInfo", "arch", "not rendered in concise info view"),
    (
        "BuildInfo",
        "plugins_loaded",
        "not rendered in concise info view",
    ),
    // Key views (KeyView / CreatedKeyView / RotatedKeyView): audit/lifecycle metadata is
    // intentionally omitted from the compact CLI key tables and views.
    ("KeyView", "minted_by", "audit provenance not rendered"),
    ("KeyView", "minted_via", "audit provenance not rendered"),
    (
        "KeyView",
        "idp_subject",
        "IdP subject metadata not rendered",
    ),
    (
        "KeyView",
        "binding_mode",
        "binding mode metadata not rendered",
    ),
    ("KeyView", "revocation", "revocation detail not rendered"),
    ("KeyView", "deleted_at", "tombstone timestamp not rendered"),
    ("KeyView", "rotation", "rotation metadata not rendered"),
    (
        "KeyView",
        "credentials",
        "credential inventory not rendered",
    ),
    ("KeyView", "origin", "origin metadata not rendered"),
    (
        "CreatedKeyView",
        "etag",
        "optimistic concurrency token not rendered",
    ),
    (
        "CreatedKeyView",
        "minted_by",
        "audit provenance not rendered",
    ),
    (
        "CreatedKeyView",
        "minted_via",
        "audit provenance not rendered",
    ),
    (
        "CreatedKeyView",
        "idp_subject",
        "IdP subject metadata not rendered",
    ),
    (
        "CreatedKeyView",
        "binding_mode",
        "binding mode metadata not rendered",
    ),
    (
        "CreatedKeyView",
        "revocation",
        "revocation detail not rendered",
    ),
    (
        "CreatedKeyView",
        "deleted_at",
        "tombstone timestamp not rendered",
    ),
    (
        "CreatedKeyView",
        "rotation",
        "rotation metadata not rendered",
    ),
    (
        "CreatedKeyView",
        "credentials",
        "credential inventory not rendered",
    ),
    ("CreatedKeyView", "origin", "origin metadata not rendered"),
    (
        "RotatedKeyView",
        "etag",
        "optimistic concurrency token not rendered",
    ),
    (
        "RotatedKeyView",
        "minted_by",
        "audit provenance not rendered",
    ),
    (
        "RotatedKeyView",
        "minted_via",
        "audit provenance not rendered",
    ),
    (
        "RotatedKeyView",
        "idp_subject",
        "IdP subject metadata not rendered",
    ),
    (
        "RotatedKeyView",
        "binding_mode",
        "binding mode metadata not rendered",
    ),
    (
        "RotatedKeyView",
        "revocation",
        "revocation detail not rendered",
    ),
    (
        "RotatedKeyView",
        "deleted_at",
        "tombstone timestamp not rendered",
    ),
    (
        "RotatedKeyView",
        "credentials",
        "credential inventory not rendered",
    ),
    ("RotatedKeyView", "origin", "origin metadata not rendered"),
    // KindRow (KindsPage.items[]): display/descriptor/etag metadata is omitted from the
    // plane grant discovery row.
    ("KindRow", "display", "kind display metadata not rendered"),
    (
        "KindRow",
        "instance_count",
        "kind instance count not rendered",
    ),
    ("KindRow", "views", "kind view descriptors not rendered"),
    (
        "KindRow",
        "record_attributes",
        "kind record schema not rendered",
    ),
    (
        "KindRow",
        "descriptors_uniform",
        "kind descriptor flag not rendered",
    ),
    ("KindRow", "etag", "kind row etag not rendered"),
];

pub(crate) fn spec() -> &'static serde_json::Value {
    static SPEC: OnceLock<serde_json::Value> = OnceLock::new();
    SPEC.get_or_init(|| {
        let path = std::env::var("BUSBAR_SPEC")
            .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json").to_string());
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("reading the OpenAPI document at {path}: {e}"));
        serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("parsing the OpenAPI document at {path}: {e}"))
    })
}

fn pattern_matches(pattern: &str, key: &str) -> bool {
    match pattern {
        "^allowed_[a-z][a-z0-9_]*$" => key.strip_prefix("allowed_").is_some_and(|rest| {
            let mut chars = rest.chars();
            chars.next().is_some_and(|c| c.is_ascii_lowercase())
                && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        }),
        r"^allowed_[\s\S]+$" => key
            .strip_prefix("allowed_")
            .is_some_and(|rest| !rest.is_empty()),
        other => panic!("unhandled patternProperties regex {other}"),
    }
}

fn extract_schema_fields(s: &serde_json::Value) -> (BTreeSet<&str>, BTreeSet<&str>, Vec<&str>) {
    let props = s
        .get("properties")
        .and_then(|p| p.as_object())
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let required = s
        .get("required")
        .and_then(|r| r.as_array())
        .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();
    let patterns = s
        .get("patternProperties")
        .and_then(|p| p.as_object())
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    (props, required, patterns)
}

fn schema_accepts(
    spec: &serde_json::Value,
    schema: &serde_json::Value,
    value: &serde_json::Value,
) -> bool {
    use serde_json::Value;
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        return schema_accepts(
            spec,
            spec.pointer(reference.strip_prefix('#').expect("local ref"))
                .expect("schema"),
            value,
        );
    }
    if let Some(variants) = schema.get("anyOf").and_then(Value::as_array) {
        return variants
            .iter()
            .any(|variant| schema_accepts(spec, variant, value));
    }
    if let Some(variants) = schema.get("oneOf").and_then(Value::as_array) {
        return variants
            .iter()
            .filter(|variant| schema_accepts(spec, variant, value))
            .count()
            == 1;
    }
    if let Some(variants) = schema.get("allOf").and_then(Value::as_array) {
        return variants
            .iter()
            .all(|variant| schema_accepts(spec, variant, value));
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.contains(value) {
            return false;
        }
    }
    if let Some(expected) = schema.get("const") {
        if value != expected {
            return false;
        }
    }
    if let Some(types) = schema.get("type").and_then(Value::as_array) {
        return types.iter().any(|kind| {
            let mut variant = schema.clone();
            variant["type"] = kind.clone();
            schema_accepts(spec, &variant, value)
        });
    }
    match schema.get("type").and_then(Value::as_str) {
        None => true,
        Some("null") => value.is_null(),
        Some("boolean") => value.is_boolean(),
        Some("string") => value.as_str().is_some_and(|s| {
            let char_len = s.chars().count() as u64;
            let min_ok = schema
                .get("minLength")
                .and_then(Value::as_u64)
                .is_none_or(|min| char_len >= min);
            let max_ok = schema
                .get("maxLength")
                .and_then(Value::as_u64)
                .is_none_or(|max| char_len <= max);
            min_ok && max_ok
        }),
        Some("integer") => {
            if let Some(v) = value.as_i64() {
                let min_ok = schema
                    .get("minimum")
                    .and_then(Value::as_i64)
                    .is_none_or(|min| v >= min);
                let max_ok = schema
                    .get("maximum")
                    .and_then(Value::as_i64)
                    .is_none_or(|max| v <= max);
                min_ok && max_ok
            } else if let Some(v) = value.as_u64() {
                let min_ok = schema
                    .get("minimum")
                    .and_then(Value::as_u64)
                    .is_none_or(|min| v >= min);
                let max_ok = schema
                    .get("maximum")
                    .and_then(Value::as_u64)
                    .is_none_or(|max| v <= max);
                min_ok && max_ok
            } else {
                false
            }
        }
        Some("number") => value.is_number(),
        Some("array") => value.as_array().is_some_and(|values| {
            values.iter().all(|v| {
                schema
                    .get("items")
                    .is_none_or(|items| schema_accepts(spec, items, v))
            })
        }),
        Some("object") => value.as_object().is_some_and(|values| {
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for req in required.iter().filter_map(Value::as_str) {
                    if !values.contains_key(req) {
                        return false;
                    }
                }
            }
            let additional_allowed = schema
                .get("additionalProperties")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            values.iter().all(|(key, v)| {
                if let Some(property) = schema
                    .get("properties")
                    .and_then(|properties| properties.get(key))
                {
                    return schema_accepts(spec, property, v);
                }
                if let Some(patterns) = schema.get("patternProperties").and_then(Value::as_object) {
                    let mut matched = false;
                    for (pat, prop_schema) in patterns {
                        if pattern_matches(pat, key) {
                            matched = true;
                            if !schema_accepts(spec, prop_schema, v) {
                                return false;
                            }
                        }
                    }
                    if matched {
                        return true;
                    }
                }
                match schema.get("additionalProperties") {
                    Some(property) if property.is_object() => schema_accepts(spec, property, v),
                    Some(Value::Bool(false)) => false,
                    _ => additional_allowed,
                }
            })
        }),
        Some(kind) => panic!("unhandled schema type {kind}"),
    }
}

pub(crate) fn assert_request_matches<T: Serialize>(
    spec: &serde_json::Value,
    schema: &str,
    instance: &T,
) {
    let wire = serde_json::to_value(instance).expect("a contract struct must serialize");
    assert_fields_match(spec, schema, &wire);
    assert!(
        schema_accepts(spec, &spec["components"]["schemas"][schema], &wire),
        "{schema}: serialized field types do not match the contract"
    );
}

/// Compare the fields a struct serializes against one schema object, in both directions.
fn assert_schema_fields_match(
    schema_doc: &serde_json::Value,
    label: &str,
    wire: &serde_json::Value,
) {
    let modelled: BTreeSet<_> = wire
        .as_object()
        .expect("a contract struct must serialize to a JSON object")
        .keys()
        .map(String::as_str)
        .collect();
    let (props, required, patterns) = extract_schema_fields(schema_doc);

    let phantom: Vec<_> = modelled
        .iter()
        .copied()
        .filter(|field| {
            !props.contains(field)
                && !patterns.iter().any(|pat| pattern_matches(pat, field))
                && !COMPAT_LEGACY_FIELDS
                    .iter()
                    .any(|(s, f, _)| *s == label && f == field)
        })
        .collect();
    assert!(
        phantom.is_empty(),
        "{label}: this client models {phantom:?}, which the spec does NOT have — a renamed \
         or removed field. The client is speaking a language the gateway no longer accepts."
    );

    let ignored: Vec<_> = required
        .difference(&modelled)
        .copied()
        .filter(|f| {
            !DELIBERATELY_UNRENDERED
                .iter()
                .any(|(s, field, _)| *s == label && field == f)
        })
        .collect();
    assert!(
        ignored.is_empty(),
        "{label}: the spec marks {ignored:?} REQUIRED but this client does not model them. \
         Either model them or record why not in DELIBERATELY_UNRENDERED."
    );
}

/// Compare the fields a struct serializes against one named component schema, in both directions.
fn assert_fields_match(spec: &serde_json::Value, schema: &str, wire: &serde_json::Value) {
    let schema_doc = spec
        .pointer(&format!("/components/schemas/{schema}"))
        .unwrap_or_else(|| panic!("schema {schema} is absent from the OpenAPI document"));
    assert_schema_fields_match(schema_doc, schema, wire);
}

/// Exercise every advertised JSON type (including nullable alternatives) against the real
/// response deserializer. Each object probe varies or omits one field at a time to avoid a Cartesian product.
pub(super) fn schema_probes(
    spec: &serde_json::Value,
    schema: &serde_json::Value,
    depth: usize,
) -> Vec<serde_json::Value> {
    use serde_json::{json, Value};
    assert!(
        depth < 32,
        "recursive schema requires an explicit bounded fixture"
    );
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        return schema_probes(
            spec,
            spec.pointer(reference.strip_prefix('#').expect("local schema ref"))
                .expect("referenced schema"),
            depth + 1,
        );
    }
    for keyword in ["anyOf", "oneOf"] {
        if let Some(variants) = schema.get(keyword).and_then(Value::as_array) {
            return variants
                .iter()
                .flat_map(|variant| schema_probes(spec, variant, depth + 1))
                .collect();
        }
    }
    if let Some(variants) = schema.get("allOf").and_then(Value::as_array) {
        assert_eq!(
            variants.len(),
            1,
            "multi-part allOf requires a dedicated fixture"
        );
        return schema_probes(spec, &variants[0], depth + 1);
    }
    if let Some(types) = schema.get("type").and_then(Value::as_array) {
        return types
            .iter()
            .flat_map(|kind| {
                let mut variant = schema.clone();
                variant["type"] = kind.clone();
                schema_probes(spec, &variant, depth + 1)
            })
            .collect();
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return values.clone();
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("null") | None => vec![Value::Null],
        Some("boolean") => vec![json!(true), json!(false)],
        Some("string") => vec![json!("sample")],
        Some("integer") => vec![json!(0)],
        Some("number") => vec![json!(0.5)],
        Some("array") => {
            let mut values = vec![json!([])];
            if let Some(items) = schema.get("items") {
                values.extend(
                    schema_probes(spec, items, depth + 1)
                        .into_iter()
                        .map(|item| json!([item])),
                );
            }
            values
        }
        Some("object") => {
            let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
                return match schema.get("additionalProperties").filter(|s| s.is_object()) {
                    Some(property) => schema_probes(spec, property, depth + 1)
                        .into_iter()
                        .map(|v| json!({"sample":v}))
                        .collect(),
                    None => vec![json!({})],
                };
            };
            let fields: Vec<_> = properties
                .iter()
                .map(|(name, property)| (name, schema_probes(spec, property, depth + 1)))
                .collect();
            let base: serde_json::Map<String, Value> = fields
                .iter()
                .map(|(name, values)| {
                    (
                        (*name).clone(),
                        values.first().expect("schema probe").clone(),
                    )
                })
                .collect();
            let mut values = vec![Value::Object(base.clone())];
            let required: BTreeSet<_> = schema
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            for (name, probes) in fields {
                if !required.contains(name.as_str()) {
                    let mut object = base.clone();
                    object.remove(name);
                    values.push(Value::Object(object));
                }
                for probe in probes {
                    let mut object = base.clone();
                    object.insert(name.clone(), probe);
                    values.push(Value::Object(object));
                }
            }
            values
        }
        Some(kind) => panic!("unhandled schema type {kind}"),
    }
}

fn assert_schema_matches<T: Serialize + DeserializeOwned>(
    spec: &serde_json::Value,
    schema_doc: &serde_json::Value,
    label: &str,
    instance: &T,
) {
    let wire = serde_json::to_value(instance).expect("a contract struct must serialize");
    assert_schema_fields_match(schema_doc, label, &wire);
    for value in schema_probes(spec, schema_doc, 0) {
        let encoded = serde_json::to_vec(&value).expect("schema probe must serialize");
        assert!(
            serde_json::from_slice::<T>(&encoded).is_ok(),
            "{label}: an advertised JSON type or nullable alternative cannot decode in this client"
        );
    }
}

fn assert_matches<T: Serialize + DeserializeOwned>(
    spec: &serde_json::Value,
    schema: &str,
    instance: &T,
) {
    let document = spec
        .pointer(&format!("/components/schemas/{schema}"))
        .unwrap_or_else(|| panic!("schema {schema} is absent from the OpenAPI document"));
    assert_schema_matches(spec, document, schema, instance);
}

#[test]
fn spec_contract_rejects_changed_type_and_nullability() {
    let mut document = spec().clone();
    for property in [
        serde_json::json!({"type":"string"}),
        serde_json::json!({"type":["boolean","null"]}),
    ] {
        document["components"]["schemas"]["ConfigApplyView"]["properties"]["applied"] = property;
        let value = ConfigApplyView {
            applied: true,
            config_version: 0,
            note: String::new(),
            reload_to_apply: vec!["admin".into()],
        };
        assert!(
            std::panic::catch_unwind(|| assert_matches(&document, "ConfigApplyView", &value))
                .is_err()
        );
    }
}

// ── Instances. Every field is populated so nothing is `skip_serializing_if`-omitted; the
//    compiler forces this list to track the structs, which is the point.

fn sample_key_view() -> KeyView {
    let mut grants = PlaneGrants::default();
    grants.insert("allowed_models".into(), Some(vec!["*".into()]));
    KeyView {
        id: "vk_1".into(),
        name: "n".into(),
        group: None,
        labels: Default::default(),
        state: "active".into(),
        enabled: true,
        created_at: 0,
        expires_at: Some(1_800_000_000),
        aud: Some("https://api.example".into()),
        etag: Some("\"k-1\"".into()),
        admin: Some(KeyAdminView {
            scope: "read-only".into(),
            verbs: vec!["get_info".into()],
            verbs_all: false,
        }),
        allow_caller_credential: Some(vec!["*".into()]),
        grants,
    }
}

#[test]
fn info_shapes_match_the_spec() {
    let spec = spec();
    assert_matches(
        spec,
        "InfoView",
        &InfoView {
            version: "1.6.0".into(),
            api_revision: Some(1),
            build: BuildInfo {
                auth_modules: vec![],
                hook_plugins: vec![],
                weighted_floor: false,
            },
            uptime_seconds: Some(42),
            started_at: Some(1_700_000_000),
            started_at_ms: Some(0),
            process_boot_nonce: Some("legacy-nonce".into()),
            incarnation: Some("0123456789abcdef0123456789abcdef".into()),
            node_id: Some("node_1".into()),
            deployment_id: Some("dep_1".into()),
            topology: Some(TopologyInfo {
                pools: 1,
                models: 1,
                providers: 1,
            }),
            config_persistence: Some(true),
            config_version: Some(1),
            config_generation: Some(0),
            config_digest: Some("a".repeat(64)),
            readiness: Some(InfoReadiness {
                ready: true,
                reasons: vec![],
            }),
        },
    );
    assert_matches(
        spec,
        "BuildInfo",
        &BuildInfo {
            auth_modules: vec![],
            hook_plugins: vec![],
            weighted_floor: false,
        },
    );
    assert_matches(
        spec,
        "InfoReadiness",
        &InfoReadiness {
            ready: false,
            reasons: vec![InfoReadinessReason {
                code: "BUSBAR-0001".into(),
                since_ms: 0,
            }],
        },
    );
    assert_matches(
        spec,
        "InfoReadinessReason",
        &InfoReadinessReason {
            code: "BUSBAR-0001".into(),
            since_ms: 0,
        },
    );
}

pub(super) fn assert_create_key_request_matches(spec: &serde_json::Value) {
    // Test `expires_in` and `expires_at` in separate payloads because OpenAPI declares them
    // mutually exclusive.
    assert_request_matches(
        spec,
        "CreateKeyReq",
        &CreateKeyReq {
            name: "svc",
            grants: [("allowed_pools".to_string(), vec!["pool-a".to_string()])]
                .into_iter()
                .collect(),
            group: Some("g"),
            parent: Some("p"),
            expires_in: Some("7d"),
            expires_at: None,
            labels: [("k", "v")].into_iter().collect(),
            issue: vec!["sigv4"],
        },
    );
    assert_request_matches(
        spec,
        "CreateKeyReq",
        &CreateKeyReq {
            name: "svc",
            grants: [("allowed_pools".to_string(), vec!["pool-a".to_string()])]
                .into_iter()
                .collect(),
            group: Some("g"),
            parent: Some("p"),
            expires_in: None,
            expires_at: Some(0),
            labels: [("k", "v")].into_iter().collect(),
            issue: vec!["sigv4"],
        },
    );
}

#[test]
fn create_key_request_rejects_retired_issue_aws_credential_field() {
    let retired = serde_json::json!({"name": "svc", "issue_aws_credential": true});
    assert!(
        !schema_accepts(
            spec(),
            &spec()["components"]["schemas"]["CreateKeyReq"],
            &retired,
        ),
        "1.6.0 CreateKeyReq schema must reject retired issue_aws_credential field"
    );
}

fn sample_kind_row() -> KindRow {
    KindRow {
        kind: "llm".into(),
        category: "plane".into(),
        grant_field: Some("allowed_models".into()),
        root_term: Some("models".into()),
        served: Some(true),
    }
}

fn assert_kind_row_fields_match(spec: &serde_json::Value) {
    let item_schema = spec
        .pointer("/components/schemas/KindsPage/properties/items/items")
        .expect("KindsPage items.items schema");
    assert_schema_matches(spec, item_schema, "KindRow", &sample_kind_row());
}

fn assert_issued_credential_fields_match(spec: &serde_json::Value) {
    let item_schema = spec
        .pointer("/components/schemas/CreatedKeyView/properties/issued/items")
        .expect("CreatedKeyView issued.items schema");
    assert_schema_matches(
        spec,
        item_schema,
        "IssuedCredentialView",
        &IssuedCredentialView {
            kind: "sigv4".into(),
            public_id: "AKIA1".into(),
            secret: "sec".into(),
        },
    );
}

#[test]
fn key_shapes_match_the_spec() {
    let spec = spec();
    assert_matches(spec, "KeyView", &sample_key_view());
    assert_matches(
        spec,
        "KeyAdminView",
        &KeyAdminView {
            scope: "read-only".into(),
            verbs: vec!["get_info".into()],
            verbs_all: false,
        },
    );
    assert_matches(
        spec,
        "KeyPageView",
        &KeyPage {
            items: vec![],
            next_cursor: None,
        },
    );
    assert_matches(
        spec,
        "KindsPage",
        &KindsPage {
            items: vec![sample_kind_row()],
            next_cursor: None,
        },
    );
    assert_kind_row_fields_match(spec);
    assert_issued_credential_fields_match(spec);
    assert_create_key_request_matches(spec);
    assert_matches(
        spec,
        "CreatedKeyView",
        &CreatedKeyView {
            id: "vk_1".into(),
            name: "n".into(),
            group: None,
            labels: Default::default(),
            state: "active".into(),
            enabled: true,
            created_at: 0,
            token: "bbk".into(),
            expires_at: Some(0),
            aud: Some("https://api.example".into()),
            group_provisioned: false,
            aws_access_key_id: Some("AKIA1".into()),
            aws_secret_access_key: Some("sec".into()),
            issued: vec![IssuedCredentialView {
                kind: "sigv4".into(),
                public_id: "AKIA1".into(),
                secret: "sec".into(),
            }],
            admin: Some(KeyAdminView {
                scope: "full".into(),
                verbs: vec![],
                verbs_all: true,
            }),
            allow_caller_credential: Some(vec!["*".into()]),
            grants: PlaneGrants::default(),
        },
    );
    assert_matches(
        spec,
        "RotatedKeyView",
        &RotatedKeyView {
            id: "vk_1".into(),
            name: "n".into(),
            group: None,
            labels: Default::default(),
            state: "active".into(),
            enabled: true,
            created_at: 0,
            token: None,
            expires_at: None,
            aud: Some("https://api.example".into()),
            secret: None,
            admin: Some(KeyAdminView {
                scope: "full".into(),
                verbs: vec![],
                verbs_all: true,
            }),
            allow_caller_credential: Some(vec!["*".into()]),
            rotation: Some(KeyRotationView {
                generation: "1".into(),
                rotated_at: Some(1_700_000_000),
                count: "1".into(),
            }),
            grants: PlaneGrants::default(),
        },
    );
    assert_matches(
        spec,
        "KeyRotationView",
        &KeyRotationView {
            generation: "1".into(),
            rotated_at: Some(1_700_000_000),
            count: "1".into(),
        },
    );
    assert_matches(
        spec,
        "RevokeView",
        &RevokeView {
            revoked: "vk_1".into(),
        },
    );
}

fn sample_plugin_trust() -> PluginTrustView {
    PluginTrustView {
        signature_present: true,
        key_fingerprint: Some("SHA256:abc".into()),
        verdict: "trusted".into(),
        keys_doc_version: Some(1),
    }
}

fn sample_plugin_view() -> PluginView {
    PluginView {
        name: "p".into(),
        plugin_type: "hooks".into(),
        loader: "plugin".into(),
        active: Some(true),
        target: Some("p".into()),
        file: Some("p.tar.gz".into()),
        archive_sha256: Some("a".repeat(64)),
        interface_version: Some(1),
        version: Some("1.0.0".into()),
        publisher: Some("acme".into()),
        trust: Some(PluginTrust::Structured(sample_plugin_trust())),
        valid: Some(true),
        error: None,
        has_schema: true,
    }
}

#[test]
fn plugin_shapes_match_the_spec() {
    let spec = spec();
    assert_matches(spec, "PluginTrustView", &sample_plugin_trust());
    assert_matches(spec, "PluginView", &sample_plugin_view());
    assert_matches(
        spec,
        "Page_PluginView",
        &PluginPage {
            items: vec![],
            next_cursor: None,
        },
    );
    assert_request_matches(
        spec,
        "InstallPluginReq",
        &InstallPluginReq {
            file: "p.tar.gz".into(),
            tarball_b64: "AA==".into(),
        },
    );
    assert_request_matches(
        spec,
        "InspectPluginReq",
        &InspectPluginReq {
            file: "p.tar.gz".into(),
            tarball_b64: "AA==".into(),
        },
    );
    assert_matches(
        spec,
        "PluginInstallView",
        &PluginInstallView {
            file: "p.tar.gz".into(),
            name: "p".into(),
            interface_version: Some(1),
            version: Some("1.0.0".into()),
            publisher: Some("acme".into()),
            trust: PluginTrust::Structured(sample_plugin_trust()),
            note: String::new(),
        },
    );
    assert_matches(
        spec,
        "PluginSchemaView",
        &InspectView {
            name: "p".into(),
            version: Some("1.0.0".into()),
            kind: Some("store".into()),
            trust: PluginTrust::Structured(sample_plugin_trust()),
            source: "installed_archive".into(),
            file: Some("p.tar.gz".into()),
            archive_sha256: Some("a".repeat(64)),
            schema_state: Some("absent".into()),
            restart_required_default: Some(true),
            schema: None,
            schema_error: None,
        },
    );
    assert_matches(
        spec,
        "PluginReloadView",
        &PluginReloadView {
            plugins: vec![],
            note: String::new(),
        },
    );
}

#[test]
fn hook_shapes_match_the_spec() {
    let spec = spec();
    assert_matches(
        spec,
        "HookView",
        &HookView {
            name: "h".into(),
            kind: "gate".into(),
            transport: HookTransportView {
                kind: "plugin".into(),
                target: Some("t".into()),
            },
            prompt: "ro".into(),
            user: "no".into(),
            priority: 0,
            on_error: "reject".into(),
            on_empty: Some("first".into()),
            signals: vec![],
            default: false,
            timeout_ms: 0,
            settings_keys: vec!["api_key".into()],
            global: false,
            phase: vec!["request".into()],
            fires_at: vec!["request".into()],
            groups: vec![],
            attachments: vec![HookAttachmentView {
                target: "pools.default".into(),
                instance: None,
                position: 0,
            }],
        },
    );
    assert_matches(
        spec,
        "HookAttachment",
        &HookAttachmentView {
            target: "pools.default".into(),
            instance: Some("main".into()),
            position: 1,
        },
    );
    assert_matches(
        spec,
        "HookTransportView",
        &HookTransportView {
            kind: "plugin".into(),
            target: Some("t".into()),
        },
    );
    assert_matches(
        spec,
        "Page_HookView",
        &HookPage {
            items: vec![],
            next_cursor: None,
        },
    );
}

#[test]
fn config_shapes_match_the_spec() {
    assert_matches(
        spec(),
        "ConfigApplyView",
        &ConfigApplyView {
            reload_to_apply: vec!["admin".into()],
            applied: true,
            config_version: 0,
            note: String::new(),
        },
    );
}

struct QueryParam {
    name: &'static str,
    always_sent: bool,
    samples: &'static [&'static str],
}

enum RequestBodyKind {
    None,
    SchemaRef(&'static str),
    InlineObject {
        required_props: &'static [&'static str],
        optional_props: &'static [&'static str],
    },
}

struct ClientOperation {
    method: &'static str,
    path: &'static str,
    req_body: RequestBodyKind,
    resp_status: &'static str,
    resp_schema: Option<&'static str>,
    query_params: &'static [QueryParam],
    idempotency_key: bool,
    if_match: bool,
}

const CLIENT_OPERATIONS: &[ClientOperation] = &[
    ClientOperation {
        method: "get",
        path: "/api/v1/admin/info",
        req_body: RequestBodyKind::None,
        resp_status: "200",
        resp_schema: Some("InfoView"),
        query_params: &[],
        idempotency_key: false,
        if_match: false,
    },
    ClientOperation {
        method: "get",
        path: "/api/v1/admin/keys",
        req_body: RequestBodyKind::None,
        resp_status: "200",
        resp_schema: Some("KeyPageView"),
        query_params: &[],
        idempotency_key: false,
        if_match: false,
    },
    ClientOperation {
        method: "post",
        path: "/api/v1/admin/keys",
        req_body: RequestBodyKind::SchemaRef("CreateKeyReq"),
        resp_status: "201",
        resp_schema: Some("CreatedKeyView"),
        query_params: &[],
        idempotency_key: true,
        if_match: false,
    },
    ClientOperation {
        method: "get",
        path: "/api/v1/admin/keys/{id}",
        req_body: RequestBodyKind::None,
        resp_status: "200",
        resp_schema: Some("KeyView"),
        query_params: &[],
        idempotency_key: false,
        if_match: false,
    },
    ClientOperation {
        method: "post",
        path: "/api/v1/admin/keys/{id}/rotate",
        req_body: RequestBodyKind::None,
        resp_status: "200",
        resp_schema: Some("RotatedKeyView"),
        query_params: &[],
        idempotency_key: true,
        if_match: false,
    },
    ClientOperation {
        method: "post",
        path: "/api/v1/admin/keys/{id}/revoke",
        req_body: RequestBodyKind::None,
        resp_status: "200",
        resp_schema: Some("RevokeView"),
        query_params: &[],
        idempotency_key: true,
        if_match: false,
    },
    ClientOperation {
        method: "delete",
        path: "/api/v1/admin/keys/{id}",
        req_body: RequestBodyKind::None,
        resp_status: "204",
        resp_schema: None,
        query_params: &[],
        idempotency_key: true,
        if_match: true,
    },
    ClientOperation {
        method: "get",
        path: "/api/v1/admin/hooks",
        req_body: RequestBodyKind::None,
        resp_status: "200",
        resp_schema: Some("Page_HookView"),
        query_params: &[],
        idempotency_key: false,
        if_match: false,
    },
    ClientOperation {
        method: "get",
        path: "/api/v1/admin/plugins",
        req_body: RequestBodyKind::None,
        resp_status: "200",
        resp_schema: Some("Page_PluginView"),
        query_params: &[QueryParam {
            name: "type",
            always_sent: true,
            samples: &[
                "store",
                "auth",
                "hooks",
                "secret",
                "export",
                "plane",
                "transport",
            ],
        }],
        idempotency_key: false,
        if_match: false,
    },
    ClientOperation {
        method: "post",
        path: "/api/v1/admin/plugins",
        req_body: RequestBodyKind::SchemaRef("InstallPluginReq"),
        resp_status: "201",
        resp_schema: Some("PluginInstallView"),
        query_params: &[],
        idempotency_key: true,
        if_match: false,
    },
    ClientOperation {
        method: "post",
        path: "/api/v1/admin/plugins/inspect",
        req_body: RequestBodyKind::SchemaRef("InspectPluginReq"),
        resp_status: "200",
        resp_schema: Some("PluginSchemaView"),
        query_params: &[],
        idempotency_key: true,
        if_match: false,
    },
    ClientOperation {
        method: "post",
        path: "/api/v1/admin/plugins/reload",
        req_body: RequestBodyKind::None,
        resp_status: "200",
        resp_schema: Some("PluginReloadView"),
        query_params: &[],
        idempotency_key: true,
        if_match: false,
    },
    ClientOperation {
        method: "get",
        path: "/api/v1/admin/kinds",
        req_body: RequestBodyKind::None,
        resp_status: "200",
        resp_schema: Some("KindsPage"),
        query_params: &[
            QueryParam {
                name: "category",
                always_sent: true,
                samples: &["plane"],
            },
            QueryParam {
                name: "cursor",
                always_sent: false,
                samples: &["cursor-1"],
            },
        ],
        idempotency_key: false,
        if_match: false,
    },
    ClientOperation {
        method: "get",
        path: "/api/v1/admin/config",
        req_body: RequestBodyKind::None,
        resp_status: "200",
        resp_schema: Some("EffectiveConfigView"),
        query_params: &[],
        idempotency_key: false,
        if_match: false,
    },
    ClientOperation {
        method: "post",
        path: "/api/v1/admin/config/apply",
        req_body: RequestBodyKind::InlineObject {
            required_props: &["config"],
            optional_props: &["providers"],
        },
        resp_status: "200",
        resp_schema: Some("ConfigApplyView"),
        query_params: &[],
        idempotency_key: true,
        if_match: true,
    },
];

fn check_client_operations(spec: &serde_json::Value) -> Result<(), String> {
    let paths = spec["paths"]
        .as_object()
        .ok_or_else(|| "OpenAPI spec missing `paths` object".to_string())?;
    for op in CLIENT_OPERATIONS {
        let item = paths
            .get(op.path)
            .and_then(|v| v.as_object())
            .ok_or_else(|| format!("missing path {}", op.path))?;
        let method_obj = item
            .get(op.method)
            .and_then(|v| v.as_object())
            .ok_or_else(|| format!("missing operation {} {}", op.method.to_uppercase(), op.path))?;
        match op.req_body {
            RequestBodyKind::None => {
                if method_obj
                    .get("requestBody")
                    .and_then(|b| b.get("required"))
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    return Err(format!(
                        "{} {}: spec requires a requestBody that this client does not send",
                        op.method.to_uppercase(),
                        op.path
                    ));
                }
            }
            RequestBodyKind::SchemaRef(req_name) => {
                let expected = format!("#/components/schemas/{req_name}");
                let actual = method_obj
                    .get("requestBody")
                    .and_then(|b| b.pointer("/content/application~1json/schema/$ref"))
                    .and_then(|v| v.as_str());
                if actual != Some(expected.as_str()) {
                    return Err(format!(
                        "{} {}: requestBody schema mismatch (expected {expected}, got {actual:?})",
                        op.method.to_uppercase(),
                        op.path
                    ));
                }
            }
            RequestBodyKind::InlineObject {
                required_props,
                optional_props,
            } => {
                let schema = method_obj
                    .get("requestBody")
                    .and_then(|b| b.pointer("/content/application~1json/schema"))
                    .ok_or_else(|| {
                        format!(
                            "{} {}: missing inline application/json requestBody schema",
                            op.method.to_uppercase(),
                            op.path
                        )
                    })?;
                if schema.get("type").and_then(|v| v.as_str()) != Some("object") {
                    return Err(format!(
                        "{} {}: inline requestBody schema must be type `object`",
                        op.method.to_uppercase(),
                        op.path
                    ));
                }
                let props = schema
                    .get("properties")
                    .and_then(|p| p.as_object())
                    .ok_or_else(|| {
                        format!(
                            "{} {}: inline requestBody schema missing `properties`",
                            op.method.to_uppercase(),
                            op.path
                        )
                    })?;
                for &prop in required_props.iter().chain(optional_props.iter()) {
                    let prop_schema = props.get(prop).ok_or_else(|| {
                        format!(
                            "{} {}: inline requestBody missing property `{prop}`",
                            op.method.to_uppercase(),
                            op.path
                        )
                    })?;
                    if !schema_accepts(spec, prop_schema, &serde_json::json!({})) {
                        return Err(format!(
                            "{} {}: inline requestBody property `{prop}` rejects JSON object",
                            op.method.to_uppercase(),
                            op.path
                        ));
                    }
                }
                if let Some(req_arr) = schema.get("required").and_then(|r| r.as_array()) {
                    for req_prop in req_arr.iter().filter_map(|v| v.as_str()) {
                        if !required_props.contains(&req_prop) {
                            return Err(format!(
                                "{} {}: inline requestBody requires unexpected property `{req_prop}`",
                                op.method.to_uppercase(),
                                op.path
                            ));
                        }
                    }
                }
            }
        }
        let resp = method_obj
            .get("responses")
            .and_then(|r| r.get(op.resp_status))
            .ok_or_else(|| {
                format!(
                    "{} {}: missing {} response",
                    op.method.to_uppercase(),
                    op.path,
                    op.resp_status
                )
            })?;
        if op.path == "/api/v1/admin/config" && op.method == "get" {
            let etag_header = resp.pointer("/headers/ETag/schema").ok_or_else(|| {
                "GET /api/v1/admin/config (200): missing ETag response header".to_string()
            })?;
            if !schema_accepts(
                spec,
                etag_header,
                &serde_json::Value::String("\"dep_0123456789abcdef0123456789abcdef.1\"".into()),
            ) {
                return Err(
                    "GET /api/v1/admin/config (200): ETag response header schema rejects quoted string".to_string(),
                );
            }
            if let Some(pattern) = etag_header.get("pattern").and_then(|v| v.as_str()) {
                if pattern != r#"^"dep_[0-9a-f]{32}\.[0-9]+"$"# {
                    return Err(format!(
                        "GET /api/v1/admin/config (200): ETag header pattern `{pattern}` diverged from expected deployment ETag pattern"
                    ));
                }
            }
        }
        if let Some(resp_name) = op.resp_schema {
            let expected = format!("#/components/schemas/{resp_name}");
            let actual = resp
                .pointer("/content/application~1json/schema/$ref")
                .and_then(|v| v.as_str());
            if actual != Some(expected.as_str()) {
                return Err(format!(
                    "{} {} ({}): response schema mismatch (expected {expected}, got {actual:?})",
                    op.method.to_uppercase(),
                    op.path,
                    op.resp_status
                ));
            }
        }
        let all_params: Vec<&serde_json::Value> = item
            .get("parameters")
            .and_then(|p| p.as_array())
            .into_iter()
            .flatten()
            .chain(
                method_obj
                    .get("parameters")
                    .and_then(|p| p.as_array())
                    .into_iter()
                    .flatten(),
            )
            .map(|p| {
                p.get("$ref")
                    .and_then(|v| v.as_str())
                    .and_then(|r| r.strip_prefix('#'))
                    .and_then(|ptr| spec.pointer(ptr))
                    .unwrap_or(p)
            })
            .collect();
        for p in &all_params {
            if p.get("required").and_then(|v| v.as_bool()) != Some(true) {
                continue;
            }
            let loc = p.get("in").and_then(|v| v.as_str()).unwrap_or("");
            let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
            match loc {
                "path" => {}
                "query" => {
                    if !op
                        .query_params
                        .iter()
                        .any(|q| q.name == name && q.always_sent)
                    {
                        return Err(format!(
                            "{} {}: spec requires query parameter `{name}` that this client does not always send",
                            op.method.to_uppercase(),
                            op.path
                        ));
                    }
                }
                other => {
                    return Err(format!(
                        "{} {}: spec requires {other} parameter `{name}` that this client does not send",
                        op.method.to_uppercase(),
                        op.path
                    ));
                }
            }
        }
        if op.idempotency_key {
            let header_param = all_params
                .iter()
                .copied()
                .find(|p| {
                    p.get("in").and_then(|v| v.as_str()) == Some("header")
                        && p.get("name").and_then(|v| v.as_str()) == Some("Idempotency-Key")
                })
                .ok_or_else(|| {
                    format!(
                        "{} {}: missing optional header parameter `Idempotency-Key`",
                        op.method.to_uppercase(),
                        op.path
                    )
                })?;
            let header_schema = header_param.get("schema").ok_or_else(|| {
                format!(
                    "{} {}: header parameter `Idempotency-Key` missing schema",
                    op.method.to_uppercase(),
                    op.path
                )
            })?;
            if !schema_accepts(
                spec,
                header_schema,
                &serde_json::Value::String("op-2026_01:key.1".into()),
            ) {
                return Err(format!(
                    "{} {}: header parameter `Idempotency-Key` schema rejects valid client key",
                    op.method.to_uppercase(),
                    op.path
                ));
            }
            if let Some(min_len) = header_schema.get("minLength").and_then(|v| v.as_u64()) {
                if min_len > 1 {
                    return Err(format!(
                        "{} {}: `Idempotency-Key` minLength={min_len} rejects valid 1-byte client keys",
                        op.method.to_uppercase(),
                        op.path
                    ));
                }
            }
            if let Some(max_len) = header_schema.get("maxLength").and_then(|v| v.as_u64()) {
                if max_len < 128 {
                    return Err(format!(
                        "{} {}: `Idempotency-Key` maxLength={max_len} rejects valid 128-byte client keys",
                        op.method.to_uppercase(),
                        op.path
                    ));
                }
            }
            if let Some(pattern) = header_schema.get("pattern").and_then(|v| v.as_str()) {
                if pattern != "^[A-Za-z0-9._:-]+$" {
                    return Err(format!(
                        "{} {}: `Idempotency-Key` pattern `{pattern}` diverged from client validation `^[A-Za-z0-9._:-]+$`",
                        op.method.to_uppercase(),
                        op.path
                    ));
                }
            }
        }
        if op.if_match {
            let header_param = all_params
                .iter()
                .copied()
                .find(|p| {
                    p.get("in").and_then(|v| v.as_str()) == Some("header")
                        && p.get("name").and_then(|v| v.as_str()) == Some("If-Match")
                })
                .ok_or_else(|| {
                    format!(
                        "{} {}: missing optional header parameter `If-Match`",
                        op.method.to_uppercase(),
                        op.path
                    )
                })?;
            let header_schema = header_param.get("schema").ok_or_else(|| {
                format!(
                    "{} {}: header parameter `If-Match` missing schema",
                    op.method.to_uppercase(),
                    op.path
                )
            })?;
            if !schema_accepts(
                spec,
                header_schema,
                &serde_json::Value::String("\"v1\"".into()),
            ) {
                return Err(format!(
                    "{} {}: header parameter `If-Match` schema rejects valid ETag",
                    op.method.to_uppercase(),
                    op.path
                ));
            }
        }
        for qp in op.query_params {
            let param = qp.name;
            let samples = qp.samples;
            let param_obj = all_params
                .iter()
                .copied()
                .find(|p| {
                    p.get("in").and_then(|v| v.as_str()) == Some("query")
                        && p.get("name").and_then(|v| v.as_str()) == Some(param)
                })
                .ok_or_else(|| {
                    format!(
                        "{} {}: missing query parameter `{param}`",
                        op.method.to_uppercase(),
                        op.path
                    )
                })?;
            let param_schema = param_obj.get("schema").ok_or_else(|| {
                format!(
                    "{} {}: query parameter `{param}` missing schema",
                    op.method.to_uppercase(),
                    op.path
                )
            })?;
            for &sample in samples {
                if !schema_accepts(
                    spec,
                    param_schema,
                    &serde_json::Value::String(sample.into()),
                ) {
                    return Err(format!(
                        "{} {}: query parameter `{param}` schema rejects client value `{sample}`",
                        op.method.to_uppercase(),
                        op.path
                    ));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn all_client_operations_are_bound_in_openapi_paths() {
    if let Err(err) = check_client_operations(spec()) {
        panic!("OpenAPI operation binding check failed: {err}");
    }
}

#[test]
fn spec_contract_rejects_removed_plugins_inspect_operation() {
    // Removing POST /api/v1/admin/plugins/inspect while keeping InspectPluginReq and
    // PluginSchemaView in components.schemas must fail the contract gate.
    let mut mutated = spec().clone();
    mutated["paths"]
        .as_object_mut()
        .expect("paths object")
        .remove("/api/v1/admin/plugins/inspect");
    assert!(
        mutated["components"]["schemas"]["InspectPluginReq"].is_object()
            && mutated["components"]["schemas"]["PluginSchemaView"].is_object(),
        "fixture must keep component schemas present"
    );
    let err = check_client_operations(&mutated)
        .expect_err("removed /api/v1/admin/plugins/inspect operation must fail contract gate");
    assert!(
        err.contains("/api/v1/admin/plugins/inspect"),
        "unexpected error: {err}"
    );
}

#[test]
fn spec_contract_rejects_incompatible_kinds_category_enum() {
    let mut mutated = spec().clone();
    let params = mutated["paths"]["/api/v1/admin/kinds"]["get"]["parameters"]
        .as_array_mut()
        .expect("kinds parameters");
    let category = params
        .iter_mut()
        .find(|p| p["name"] == "category")
        .expect("category parameter");
    category["schema"]["enum"] = serde_json::json!(["auth", "store"]);
    let err = check_client_operations(&mutated)
        .expect_err("removing `plane` from GET /kinds category enum must fail contract gate");
    assert!(err.contains("plane"), "unexpected error: {err}");
}

#[test]
fn spec_contract_rejects_new_required_query_parameter() {
    let mut mutated = spec().clone();
    mutated["paths"]["/api/v1/admin/kinds"]["get"]["parameters"]
        .as_array_mut()
        .expect("kinds parameters")
        .push(serde_json::json!({
            "in": "query",
            "name": "tenant",
            "required": true,
            "schema": { "type": "string" }
        }));
    let err = check_client_operations(&mutated)
        .expect_err("adding a new required query parameter must fail contract gate");
    assert!(err.contains("tenant"), "unexpected error: {err}");

    // Marking an optional-on-page-1 query parameter (`cursor`) required must also fail.
    let mut req_cursor = spec().clone();
    let params = req_cursor["paths"]["/api/v1/admin/kinds"]["get"]["parameters"]
        .as_array_mut()
        .expect("kinds parameters");
    let cursor = params
        .iter_mut()
        .find(|p| p["name"] == "cursor")
        .expect("cursor parameter");
    cursor["required"] = serde_json::json!(true);
    let err = check_client_operations(&req_cursor)
        .expect_err("requiring optional query parameter `cursor` must fail contract gate");
    assert!(err.contains("cursor"), "unexpected error: {err}");
}

#[test]
fn spec_contract_rejects_broken_config_apply_inline_body_and_missing_idempotency_key() {
    let mut no_apply_body = spec().clone();
    no_apply_body["paths"]["/api/v1/admin/config/apply"]["post"]
        .as_object_mut()
        .expect("config apply op")
        .remove("requestBody");
    let err = check_client_operations(&no_apply_body)
        .expect_err("removing config apply inline requestBody must fail contract gate");
    assert!(err.contains("/api/v1/admin/config/apply"), "{err}");

    let mut no_idem = spec().clone();
    let params = no_idem["paths"]["/api/v1/admin/keys"]["post"]["parameters"]
        .as_array_mut()
        .expect("post keys parameters");
    params.retain(|p| p["name"] != "Idempotency-Key");
    let err = check_client_operations(&no_idem)
        .expect_err("removing Idempotency-Key from POST /keys must fail contract gate");
    assert!(err.contains("Idempotency-Key"), "{err}");

    let mut bad_pattern = spec().clone();
    let apply_params = bad_pattern["paths"]["/api/v1/admin/config/apply"]["post"]["parameters"]
        .as_array_mut()
        .expect("config apply parameters");
    let idem = apply_params
        .iter_mut()
        .find(|p| p["name"] == "Idempotency-Key")
        .expect("Idempotency-Key parameter");
    idem["schema"]["pattern"] = serde_json::json!("^[0-9]+$");
    let err = check_client_operations(&bad_pattern)
        .expect_err("tightening Idempotency-Key pattern must fail contract gate");
    assert!(err.contains("pattern"), "{err}");

    let mut no_if_match = spec().clone();
    let del_params = no_if_match["paths"]["/api/v1/admin/keys/{id}"]["delete"]["parameters"]
        .as_array_mut()
        .expect("delete key parameters");
    del_params.retain(|p| p["name"] != "If-Match");
    let err = check_client_operations(&no_if_match)
        .expect_err("removing If-Match from DELETE /keys/{id} must fail contract gate");
    assert!(err.contains("If-Match"), "{err}");
}

#[test]
fn spec_contract_rejects_renamed_kind_row_grant_field() {
    let mut mutated = spec().clone();
    let props = mutated["components"]["schemas"]["KindsPage"]["properties"]["items"]["items"]
        ["properties"]
        .as_object_mut()
        .expect("KindsPage item properties");
    let schema = props.remove("grant_field").expect("grant_field property");
    props.insert("grant_fields".into(), schema);
    assert!(
        std::panic::catch_unwind(|| assert_kind_row_fields_match(&mutated)).is_err(),
        "renaming KindsPage item grant_field must fail the contract gate"
    );
}

#[test]
fn spec_contract_rejects_unmodeled_required_fields_on_inline_schemas() {
    let mut mutated_kind = spec().clone();
    mutated_kind["components"]["schemas"]["KindsPage"]["properties"]["items"]["items"]["required"]
        .as_array_mut()
        .expect("KindsPage item required")
        .push(serde_json::json!("new_required_field"));
    assert!(
        std::panic::catch_unwind(|| assert_kind_row_fields_match(&mutated_kind)).is_err(),
        "adding an unmodeled required field to KindsPage.items.items must fail the contract gate"
    );

    let mut mutated_issued = spec().clone();
    mutated_issued["components"]["schemas"]["CreatedKeyView"]["properties"]["issued"]["items"]
        ["required"]
        .as_array_mut()
        .expect("issued item required")
        .push(serde_json::json!("expires_at"));
    assert!(
        std::panic::catch_unwind(|| assert_issued_credential_fields_match(&mutated_issued))
            .is_err(),
        "adding an unmodeled required field to CreatedKeyView.issued[] must fail the contract gate"
    );
}

#[test]
fn every_client_method_matches_its_client_operations_entry() {
    use std::collections::BTreeMap;
    use std::io::{Read as _, Write as _};

    struct CapturedRequest {
        method: String,
        path: String,
        query: String,
        headers: BTreeMap<String, String>,
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut captured = Vec::new();
        for _ in 0..16 {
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
            let head_end = header_end.expect("complete HTTP headers");
            let head_str = String::from_utf8_lossy(&raw[..head_end - 4]);
            let mut lines = head_str.lines();
            let req_line = lines.next().expect("HTTP request line");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().expect("method").to_string();
            let target = parts.next().expect("target");
            let (path, query) = target
                .split_once('?')
                .map_or((target.to_string(), String::new()), |(p, q)| {
                    (p.to_string(), q.to_string())
                });
            let mut headers = BTreeMap::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }

            let (status, extra_headers, body) = match (method.as_str(), path.as_str()) {
                ("GET", "/api/v1/admin/info") => {
                    ("200 OK", "", r#"{"version":"1.6.0","build":{}}"#)
                }
                ("GET", "/api/v1/admin/keys") => ("200 OK", "", r#"{"items":[]}"#),
                ("POST", "/api/v1/admin/keys") => (
                    "201 Created",
                    "",
                    r#"{"id":"vk_1","name":"svc","token":"bbk_1"}"#,
                ),
                ("GET", "/api/v1/admin/keys/vk_1") => {
                    ("200 OK", "", r#"{"id":"vk_1","name":"svc"}"#)
                }
                ("POST", "/api/v1/admin/keys/vk_1/rotate") => (
                    "200 OK",
                    "",
                    r#"{"id":"vk_1","name":"svc","token":"bbk_2"}"#,
                ),
                ("POST", "/api/v1/admin/keys/vk_1/revoke") => {
                    ("200 OK", "", r#"{"revoked":"vk_1"}"#)
                }
                ("DELETE", "/api/v1/admin/keys/vk_1") => ("204 No Content", "", ""),
                ("GET", "/api/v1/admin/hooks") => ("200 OK", "", r#"{"items":[]}"#),
                ("GET", "/api/v1/admin/plugins") => ("200 OK", "", r#"{"items":[]}"#),
                ("POST", "/api/v1/admin/plugins") => {
                    ("201 Created", "", r#"{"file":"p.tar.gz","name":"p"}"#)
                }
                ("POST", "/api/v1/admin/plugins/inspect") => {
                    ("200 OK", "", r#"{"name":"p","trust":"trusted"}"#)
                }
                ("POST", "/api/v1/admin/plugins/reload") => ("200 OK", "", r#"{"plugins":[]}"#),
                ("GET", "/api/v1/admin/kinds") => {
                    ("200 OK", "", r#"{"items":[],"next_cursor":null}"#)
                }
                ("GET", "/api/v1/admin/config") => (
                    "200 OK",
                    "ETag: \"dep_0123456789abcdef0123456789abcdef.1\"\r\n",
                    "{}",
                ),
                ("POST", "/api/v1/admin/config/apply") => {
                    ("200 OK", "", r#"{"applied":true,"config_version":1}"#)
                }
                (m, p) => panic!("unexpected wire call: {m} {p}"),
            };

            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).unwrap();
            captured.push(CapturedRequest {
                method,
                path,
                query,
                headers,
            });
        }
        captured
    });

    let etag = "\"dep_0123456789abcdef0123456789abcdef.1\"";
    let idem = "op-wire-1";
    let keyed = Client::new(&format!("http://{address}"), "token", Tls::default())
        .unwrap()
        .with_idempotency_key(idem)
        .unwrap();
    let conditional = Client::new(&format!("http://{address}"), "token", Tls::default())
        .unwrap()
        .with_idempotency_key(idem)
        .unwrap()
        .with_if_match(etag)
        .unwrap();

    keyed.info().unwrap();
    keyed.list_keys().unwrap();
    keyed
        .create_key(&CreateKeyReq {
            name: "svc",
            grants: Default::default(),
            group: None,
            parent: None,
            expires_in: None,
            expires_at: None,
            labels: Default::default(),
            issue: vec![],
        })
        .unwrap();
    keyed.get_key("vk_1").unwrap();
    keyed.rotate_key("vk_1").unwrap();
    keyed.revoke_key("vk_1").unwrap();
    conditional.delete_key("vk_1").unwrap();
    keyed.list_hooks().unwrap();
    keyed.list_plugins("store").unwrap();
    keyed.install_plugin(b"{}".to_vec()).unwrap();
    conditional.inspect_plugin(b"{}".to_vec()).unwrap();
    keyed.reload_plugins().unwrap();
    keyed.plane_grant_fields().unwrap();
    conditional.config().unwrap();
    assert_eq!(conditional.config_etag().unwrap(), etag);
    conditional
        .config_apply(br#"{"config":{}}"#.to_vec())
        .unwrap();

    let captured = worker.join().unwrap();
    let mut matched_ops = BTreeSet::new();
    for req in &captured {
        let idx = CLIENT_OPERATIONS
            .iter()
            .position(|op| {
                op.method.eq_ignore_ascii_case(&req.method)
                    && op.path.replace("{id}", "vk_1") == req.path
            })
            .unwrap_or_else(|| {
                panic!(
                    "captured wire request {} {} has no CLIENT_OPERATIONS entry",
                    req.method, req.path
                )
            });
        matched_ops.insert(idx);
        let op = &CLIENT_OPERATIONS[idx];

        let query_pairs: Vec<(&str, &str)> = if req.query.is_empty() {
            Vec::new()
        } else {
            req.query
                .split('&')
                .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
                .collect()
        };
        for qp in op.query_params {
            if qp.always_sent {
                let val = query_pairs
                    .iter()
                    .find(|(k, _)| *k == qp.name)
                    .map(|(_, v)| *v)
                    .unwrap_or_else(|| {
                        panic!(
                            "{} {} missing query param {}",
                            req.method, req.path, qp.name
                        )
                    });
                assert!(
                    qp.samples.contains(&val),
                    "{} {} sent unexpected value {val:?} for query {}",
                    req.method,
                    req.path,
                    qp.name
                );
            }
        }
        for (k, _) in &query_pairs {
            assert!(
                op.query_params.iter().any(|qp| qp.name == *k),
                "{} {} sent undeclared query param {k:?}",
                req.method,
                req.path
            );
        }

        let got_idem = req.headers.get("idempotency-key").map(String::as_str);
        assert_eq!(
            got_idem,
            if op.idempotency_key { Some(idem) } else { None },
            "{} {} Idempotency-Key mismatch",
            req.method,
            req.path
        );
        let got_if_match = req.headers.get("if-match").map(String::as_str);
        assert_eq!(
            got_if_match,
            if op.if_match { Some(etag) } else { None },
            "{} {} If-Match mismatch",
            req.method,
            req.path
        );
    }
    assert_eq!(
        matched_ops.len(),
        CLIENT_OPERATIONS.len(),
        "every CLIENT_OPERATIONS entry must be exercised by a Client method"
    );
}

#[test]
fn schema_accepts_enforces_required_object_properties_and_exclusive_one_of() {
    let empty_doc = serde_json::json!({});
    let obj_schema = serde_json::json!({
        "type": "object",
        "required": ["id", "generation"],
        "properties": {
            "id": {"type": "string"},
            "generation": {"type": "string"}
        }
    });
    assert!(
        !schema_accepts(&empty_doc, &obj_schema, &serde_json::json!({})),
        "empty object must fail when required properties are declared"
    );
    assert!(
        !schema_accepts(&empty_doc, &obj_schema, &serde_json::json!({"id": "vk_1"})),
        "object missing a required property must be rejected"
    );
    assert!(
        schema_accepts(
            &empty_doc,
            &obj_schema,
            &serde_json::json!({"id": "vk_1", "generation": "2"})
        ),
        "object with all required properties must pass"
    );

    let one_of_schema = serde_json::json!({
        "oneOf": [
            {"type": "string", "minLength": 1},
            {"type": "string", "maxLength": 5}
        ]
    });
    assert!(
        !schema_accepts(&empty_doc, &one_of_schema, &serde_json::json!("abc")),
        "overlapping oneOf alternatives must be rejected when more than one variant matches"
    );
    assert!(
        schema_accepts(&empty_doc, &one_of_schema, &serde_json::json!("abcdef")),
        "exactly one matching oneOf variant must pass"
    );
    assert!(
        schema_accepts(&empty_doc, &one_of_schema, &serde_json::json!("")),
        "exactly one matching oneOf variant for empty string must pass"
    );
}

fn operations(spec: &serde_json::Value) -> std::collections::BTreeMap<&str, &serde_json::Value> {
    spec["paths"]
        .as_object()
        .expect("paths object")
        .values()
        .filter_map(serde_json::Value::as_object)
        .flat_map(|item| item.values())
        .filter_map(|op| Some((op.get("operationId")?.as_str()?, op)))
        .collect()
}

fn text<'a>(value: &'a serde_json::Value, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
}

fn parameter<'a>(op: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
    op.get("parameters")?
        .as_array()?
        .iter()
        .find(|p| text(p, "name") == name)
}

fn declares_header(op: &serde_json::Value, status: &str, header: &str) -> bool {
    op["responses"][status]["headers"].get(header).is_some()
}

#[test]
fn spec_three_state_key_fields_declare_no_default() {
    let properties = &spec()["components"]["schemas"]["UpdateKeyReq"]["properties"];
    for field in ["expires_at", "group"] {
        assert!(
            properties[field].is_object(),
            "UpdateKeyReq.{field} missing"
        );
        assert!(
            properties[field].get("default").is_none(),
            "UpdateKeyReq.{field} declares a default, but null clears it and absent keeps it"
        );
    }
}

#[test]
fn spec_money_and_pricing_text_matches_the_schemas() {
    let spec = spec();
    let ops = operations(spec);
    let view = &spec["components"]["schemas"]["GroupUsageView"];
    let usage = ops["GetGroupsNameUsage"];
    for described in [
        text(view, "description"),
        text(usage, "summary"),
        text(usage, "description"),
    ] {
        assert!(!described.contains("CURRENT rate card"), "{described}");
    }
    let money = text(&spec["info"]["x-busbar-marks"], "money");
    assert!(!money.is_empty(), "money mark missing");
    assert!(
        !money.contains("spend_cents and spend_micros are JSON integers"),
        "UnitRecord.spend_micros is a decimal string: {money}"
    );
}

#[test]
fn spec_refusal_statuses_do_not_contradict_each_other() {
    for (id, op) in operations(spec()) {
        let forbidden = text(&op["responses"]["403"], "description");
        for clause in ["rate class is exhausted", "still in flight"] {
            assert!(!forbidden.contains(clause), "{id} 403: {forbidden}");
        }
    }
}

#[test]
fn spec_operations_declare_the_inputs_and_headers_they_describe() {
    let ops = operations(spec());
    for (id, op) in &ops {
        let bad_request = text(&op["responses"]["400"], "description");
        let conflict = text(&op["responses"]["409"], "description");
        if bad_request.contains("If-Match") || conflict.contains("If-Match") {
            assert!(parameter(op, "If-Match").is_some(), "{id}: no If-Match");
        }
        if bad_request.contains("expires_in") || bad_request.contains("expires_at") {
            assert!(op.get("requestBody").is_some(), "{id}: no requestBody");
        }
        for param in op["parameters"].as_array().into_iter().flatten() {
            if text(param, "in") == "query" && text(param, "description").contains("repeatable") {
                let name = text(param, "name");
                assert_eq!(param["schema"]["type"], "array", "{id}: {name}");
                assert_eq!(param["explode"], true, "{id}: {name}");
            }
        }
        if text(op, "description").contains("classifies every answer") {
            for status in op["responses"].as_object().expect("responses").keys() {
                assert!(
                    declares_header(op, status, "x-busbar-trust-effect"),
                    "{id} {status}: no x-busbar-trust-effect"
                );
            }
        }
    }

    let tree = ops["GetConfigTree"];
    assert!(
        tree["responses"]["403"].is_object(),
        "GetConfigTree: no 403"
    );
    assert!(
        declares_header(tree, "200", "ETag"),
        "GetConfigTree: no ETag"
    );
    for id in [
        "PutHooksNameAttachmentsTarget",
        "DeleteHooksNameAttachmentsTarget",
    ] {
        assert!(declares_header(ops[id], "200", "ETag"), "{id}: no ETag");
    }
    let group_body = &ops["PostGroups"]["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(group_body["additionalProperties"], false);

    for id in ["PostGroups", "DeleteGroupsName", "PostKeysIdRevoke"] {
        let op = ops[id];
        let key = parameter(op, "Idempotency-Key").expect(id);
        if text(key, "description").contains("idempotency_in_flight") {
            let conflict = text(&op["responses"]["409"], "description");
            for reason in ["idempotency_mismatch", "idempotency_in_flight"] {
                assert!(conflict.contains(reason), "{id} 409: {conflict}");
            }
            assert!(
                declares_header(op, "409", "Retry-After"),
                "{id} 409: no Retry-After"
            );
        }
    }
}

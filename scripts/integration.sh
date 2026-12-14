#!/usr/bin/env bash
# End-to-end integration test: boot a REAL busbar gateway and exercise keys, read-only inspection,
# and config apply, asserting real effects against the supplied engine.
# Release qualification passes the binary built from its paired core checkout.
#
# Usage: integration.sh <busbar-binary> <busbar-admin-binary>
# Both must be executable. Uses ports 19080/19081 on localhost; override with BUSBAR_ITEST_PORT /
# BUSBAR_ITEST_ADMIN_PORT if those clash.
set -euo pipefail

BUSBAR_BIN=${1:?path to the busbar gateway binary}
ADM=${2:?path to the busbar-admin binary}
# Ensure slashless names resolve against the working directory (matching `[ -x ]`) rather than PATH.
[[ "$BUSBAR_BIN" == */* ]] || BUSBAR_BIN="./$BUSBAR_BIN"
[[ "$ADM" == */* ]] || ADM="./$ADM"
[ -x "$BUSBAR_BIN" ] || { echo "busbar binary not executable: $BUSBAR_BIN" >&2; exit 1; }
[ -x "$ADM" ] || { echo "busbar-admin binary not executable: $ADM" >&2; exit 1; }

PORT=${BUSBAR_ITEST_PORT:-19080}
ADMIN_PORT=${BUSBAR_ITEST_ADMIN_PORT:-19081}
WORK=$(mktemp -d)
BUSBAR_PID=
cleanup() {
  local ec=$?
  trap - EXIT
  if [ "$ec" -ne 0 ] && [ -f "$WORK/busbar.log" ]; then
    echo "=== busbar log ===" >&2
    cat "$WORK/busbar.log" >&2
  fi
  if [ -n "$BUSBAR_PID" ]; then
    kill "$BUSBAR_PID" 2>/dev/null || true
    # Poll in this shell: no watchdog helper is left sleeping after ordinary exits.
    for _ in {1..20}; do
      kill -0 "$BUSBAR_PID" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$BUSBAR_PID" 2>/dev/null; then
      kill -KILL "$BUSBAR_PID" 2>/dev/null || true
    fi
    wait "$BUSBAR_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
  exit "$ec"
}
trap cleanup EXIT
export BUSBAR_ADMIN_TOKEN="itest-$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
export MOCK_KEY="not-a-real-key"
export BUSBAR_ENDPOINT="http://127.0.0.1:${ADMIN_PORT}"
export BUSBAR_CONFIG="$WORK/config.yaml"
export BUSBAR_PROVIDERS="$WORK/providers.yaml"

sha256_hex() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  else
    shasum -a 256 | awk '{print $1}'
  fi
}

cat > "$BUSBAR_PROVIDERS" <<EOF
mock:
  protocol: anthropic
  base_url: "http://127.0.0.1:9"
  api_key: { env: MOCK_KEY }
EOF
# 1.5.1: the built-in `keys` verifier requires an explicit signing key — busbar no longer
# auto-generates one. Mint a real ed25519 secret via the shipping command (secret -> stdout,
# guidance -> stderr) into a file and reference it as a {file:} secret ref, as an operator would.
if ! "$BUSBAR_BIN" --generate-signing-key > "$WORK/signing.key" 2>"$WORK/signing.err"; then
  echo "--generate-signing-key failed:" >&2
  cat "$WORK/signing.err" >&2
  exit 1
fi
[ -s "$WORK/signing.key" ] || { echo "--generate-signing-key produced no key" >&2; exit 1; }
# ── admin-auth config grammar ─────────────────────────────────────────────────────────────────
# The admin-token provider is defined once under top-level `identity-providers:` and referenced by
# BARE NAME from `auth.admin_auth:` (1.5.3 and later). The pre-1.5.3 inline form is not supported.
# From 1.6.0 the version IS the discriminator (see "Which grammar" below). The 1.6.0 operator
# credential is still `token:` on the `admin-tokens` definition, but ONLY a distribution that links
# the admin-tokens plugin knows that word: core's bare composition root (no plugins) reads the
# operator words as empty and rejects `token:` as meaningless (BUSBAR-3015). So the 1.6.0 fixture
# must be run against the default distribution (dist/default), which release qualification builds when present.
write_config() { # $1 = grammar: v1.6.0 | modern (1.5.3-1.5.5)
  # JSON is also YAML. Keep the ORIGINAL operator document available for config apply: the
  # redacted GET /config view is a topology projection, never a round-trippable deploy config.
  local grammar=$1
  jq -n \
    --arg listen "127.0.0.1:${PORT}" \
    --arg admin_listen "127.0.0.1:${ADMIN_PORT}" \
    --arg signing_key "${WORK}/signing.key" \
    '{
      listen: $listen,
      admin_listen: $admin_listen,
      auth: {chain: ["keys"], signing_key: {file: $signing_key}, admin_auth: ["admin-tokens"]},
      providers: {mock: {api_key: {env: "MOCK_KEY"}}},
      models: {m: {provider: "mock"}},
      "identity-providers": {"admin-tokens": {module: "admin-tokens", token: {env: "BUSBAR_ADMIN_TOKEN"}}},
      store: {module: "memory"}
    }' > "$BUSBAR_CONFIG"
  # A visible topology change proves the returned acknowledgement was actually installed.
  jq -n \
    --slurpfile cfg "$BUSBAR_CONFIG" \
    --arg grammar "$grammar" \
    '{
      config: ($cfg[0] | .models["apply-proof"] = {provider: "mock"}),
      providers: {
        mock: (
          {protocol: "anthropic", base_url: "http://127.0.0.1:9"} +
          (if $grammar == "v1.6.0" then {api_key: {env: "MOCK_KEY"}} else {api_key_env: "MOCK_KEY"} end)
        )
      }
    }' > "$WORK/apply.json"
}

# ── Which grammar: picked from the core's REPORTED version ─────────────────────────────────────
# `busbar --version` prints `busbar <semver>`. A core at or past 1.6.0 gets the 1.6.0 fixture and
# it is held STRICT: `--validate` must accept it, with no fallback to an older grammar (a 1.6.0
# core that rejects its own fixture is a real failure, never a vintage difference). An older core
# gets the 1.5.x identity-providers grammar.
CORE_VERSION=$("$BUSBAR_BIN" --version | awk '{print $2}')
[ -n "$CORE_VERSION" ] || { echo "could not read a version from '$BUSBAR_BIN --version'" >&2; exit 1; }
# `sort -V` puts the smaller of the two first; the core is >= 1.6.0 iff 1.6.0 sorts first (or ties).
# A pre-release (1.6.0-dev.1) sorts BEFORE 1.6.0 under -V, so the pre-release suffix is cut first:
# a 1.6.0 pre-release speaks the 1.6.0 grammar.
CORE_BASE=${CORE_VERSION%%-*}
if [ "$(printf '%s\n%s\n' 1.6.0 "$CORE_BASE" | sort -V | head -n1)" = 1.6.0 ]; then
  GRAMMAR=v1.6.0
  write_config v1.6.0
  if ! "$BUSBAR_BIN" --validate > "$WORK/validate.log" 2>&1; then
    echo "the 1.6.0 config fixture was rejected by busbar $CORE_VERSION --validate:" >&2
    cat "$WORK/validate.log" >&2
    exit 1
  fi
else
  GRAMMAR=modern
  write_config modern
  if ! "$BUSBAR_BIN" --validate > "$WORK/validate.log" 2>&1; then
    echo "config fixture rejected by busbar --validate:" >&2
    cat "$WORK/validate.log" >&2
    exit 1
  fi
fi
echo "admin_auth config grammar: $GRAMMAR ($("$BUSBAR_BIN" --version))"

"$BUSBAR_BIN" > "$WORK/busbar.log" 2>&1 &
BUSBAR_PID=$!

# Wait for the admin listener (`info --json` reporting ready, or absent readiness on 1.5.x)
# under a shared 60s wall-clock deadline.
ready=0
ready_deadline=$(( $(date +%s) + 60 ))
for _ in $(seq 1 60); do
  [ "$(date +%s)" -lt "$ready_deadline" ] || break
  kill -0 "$BUSBAR_PID" 2>/dev/null || { echo "busbar exited before readiness" >&2; exit 1; }
  if "$ADM" info --json >"$WORK/ready.json" 2>"$WORK/ready.err"; then
    kill -0 "$BUSBAR_PID" 2>/dev/null || { echo "busbar exited during readiness" >&2; exit 1; }
    [ "$(date +%s)" -le "$ready_deadline" ] || break
    if jq -e '(.readiness == null) or (.readiness.ready == true)' "$WORK/ready.json" >/dev/null 2>&1; then
      ready=1
      break
    fi
    printf 'gateway info reported readiness.ready=false\n' >"$WORK/ready.err"
  fi
  [ "$(date +%s)" -lt "$ready_deadline" ] || break
  sleep 0.5
done
[ "$ready" = 1 ] || {
  echo "busbar admin API never became ready on ${ADMIN_PORT}; last busbar-admin info error:" >&2
  cat "$WORK/ready.err" >&2
  exit 1
}

pass() { echo "  ok: $1"; }
fail() { echo "  FAIL: $1" >&2; exit 1; }

# ── info ──────────────────────────────────────────────────────────────────────────────────────
"$ADM" info > "$WORK/info.out" || fail "info exited nonzero"
grep -q "^busbar " "$WORK/info.out" || fail "info did not report a busbar version"
pass "info"

# ── keys: create → get → list → rotate → revoke ────────────────────────────────────────────────
# Retain only the ID and a digest, never the once-shown token itself.
"$ADM" keys create svc-b --json > "$WORK/create-resp.json"
if ! jq -e '(.token | type == "string") and ((.token | gsub("^[ \t\r\n]+|[ \t\r\n]+$"; "") | length) > 0)' "$WORK/create-resp.json" >/dev/null; then
  rm -f "$WORK/create-resp.json"
  echo "keys create returned no signed token" >&2
  exit 1
fi
KID=$(jq -er '.id' "$WORK/create-resp.json")
created_digest=$(jq -j '.token' "$WORK/create-resp.json" | sha256_hex)
rm -f "$WORK/create-resp.json"
jq -n --arg id "$KID" --arg digest "$created_digest" '{id: $id, digest: $digest}' > "$WORK/created-key.json"
unset created_digest
[ -n "$KID" ] || fail "keys create returned no id"
pass "keys create ($KID)"

"$ADM" keys get "$KID" --json | jq -e '.state == "active"' >/dev/null \
  || fail "keys get: new key is not active"
pass "keys get (active)"

# The --no-pools fail-open-on-privilege fix: an explicit empty allow-list must survive as []
# (no items granted) on mint AND on subsequent GET/list readback, NEVER as null or non-empty,
# matching every plane grant field declared by the gateway independently of the mint response.
discover_plane_grant_fields() {
  local cursor="" page=0 seen_file="$WORK/kinds-cursors.txt" fields_file="$WORK/kinds-fields.txt"
  : > "$seen_file"
  : > "$fields_file"
  while :; do
    page=$((page + 1))
    [ "$page" -le 100 ] || fail "GET /kinds pagination exceeded 100 pages"
    local url="${BUSBAR_ENDPOINT}/api/v1/admin/kinds?category=plane"
    if [ -n "$cursor" ]; then
      local encoded
      encoded=$(jq -rn --arg c "$cursor" '$c | @uri')
      url="${url}&cursor=${encoded}"
    fi
    if ! printf 'header = "x-admin-token: %s"\n' "$BUSBAR_ADMIN_TOKEN" |
         curl -fsS --noproxy '*' --connect-timeout 10 --max-time 30 --config - "$url" > "$WORK/kinds-plane.json"; then
      rm -f "$WORK/kinds-plane.json" "$seen_file" "$fields_file"
      fail "failed to discover plane grant fields from GET /api/v1/admin/kinds?category=plane"
    fi
    if ! jq -er '(.items | type) == "array"' "$WORK/kinds-plane.json" >/dev/null 2>&1; then
      rm -f "$WORK/kinds-plane.json" "$seen_file" "$fields_file"
      fail "invalid JSON from GET /api/v1/admin/kinds?category=plane"
    fi
    jq -r '.items[]?.grant_field | select(type == "string" and test("^allowed_[a-z][a-z0-9_]*$"))' \
      "$WORK/kinds-plane.json" >> "$fields_file"
    local next_cursor
    next_cursor=$(jq -r '.next_cursor // empty' "$WORK/kinds-plane.json")
    rm -f "$WORK/kinds-plane.json"
    if [ -z "$next_cursor" ]; then
      break
    fi
    if grep -Fqx -- "$next_cursor" "$seen_file"; then
      rm -f "$seen_file" "$fields_file"
      fail "GET /kinds pagination repeated cursor: $next_cursor"
    fi
    printf '%s\n' "$next_cursor" >> "$seen_file"
    cursor="$next_cursor"
  done
  local result
  result=$(jq -Rsc 'split("\n") | map(select(length > 0)) | unique | sort | map({key: ., value: []}) | from_entries' "$fields_file")
  rm -f "$seen_file" "$fields_file"
  [ "$result" != "{}" ] || fail "GET /api/v1/admin/kinds?category=plane returned no plane grant fields"
  printf '%s\n' "$result"
}

EXPECTED_NP_GRANTS=""
if [ -n "${BUSBAR_EXPECTED_GRANT_FIELDS:-}" ]; then
  EXPECTED_NP_GRANTS=$(
    printf '%s\n' "$BUSBAR_EXPECTED_GRANT_FIELDS" |
      jq -Rc 'split(",") | map(gsub("^[ \t]+|[ \t]+$"; "") | select(length > 0)) | sort | map({key: ., value: []}) | from_entries'
  )
  [ "$EXPECTED_NP_GRANTS" != "{}" ] || fail "BUSBAR_EXPECTED_GRANT_FIELDS resolved to no grant fields"
elif [ "$GRAMMAR" = "v1.6.0" ]; then
  EXPECTED_NP_GRANTS=$(discover_plane_grant_fields)
else
  EXPECTED_NP_GRANTS='{"allowed_pools":[]}'
fi

"$ADM" keys create audit-only --no-pools --json > "$WORK/no-pools.json"
NP_GRANTS=$(jq -c '[to_entries[] | select(.key | test("^allowed_[a-z][a-z0-9_]*$"))] | sort_by(.key) | from_entries' "$WORK/no-pools.json")
if [ "$NP_GRANTS" != "$EXPECTED_NP_GRANTS" ]; then
  rm -f "$WORK/no-pools.json"
  fail "keys create --no-pools produced grants=$NP_GRANTS (expected $EXPECTED_NP_GRANTS — missing or non-empty grants are a privilege/completeness failure)"
fi
NP_ID=$(jq -er '.id' "$WORK/no-pools.json")
rm -f "$WORK/no-pools.json"
"$ADM" keys get "$NP_ID" --json | jq -e --argjson expected "$EXPECTED_NP_GRANTS" '
  ([to_entries[] | select(.key | test("^allowed_[a-z][a-z0-9_]*$"))] | sort_by(.key) | from_entries) == $expected
' >/dev/null || fail "keys get for --no-pools key lost explicit empty allow-lists"
"$ADM" keys list --json | jq -e --arg id "$NP_ID" --argjson expected "$EXPECTED_NP_GRANTS" '
  (.items | map(select(.id == $id)) | first) as $k |
  ($k != null) and
  (([$k | to_entries[] | select(.key | test("^allowed_[a-z][a-z0-9_]*$"))] | sort_by(.key) | from_entries) == $expected)
' >/dev/null || fail "keys list for --no-pools key lost explicit empty allow-lists"
pass "keys create --no-pools (explicit empty allow-lists persisted on mint, get, and list)"

"$ADM" keys list --json | jq -e --arg id "$KID" 'any(.items[]; .id == $id)' >/dev/null \
  || fail "keys list did not contain the created key"
pass "keys list"

"$ADM" keys rotate "$KID" --json > "$WORK/rotate-resp.json"
if ! jq -e '(.token | type == "string") and ((.token | gsub("^[ \t\r\n]+|[ \t\r\n]+$"; "") | length) > 0)' "$WORK/rotate-resp.json" >/dev/null; then
  rm -f "$WORK/rotate-resp.json"
  fail "keys rotate did not return a fresh credential"
fi
rotated_digest=$(jq -j '.token' "$WORK/rotate-resp.json" | sha256_hex)
rm -f "$WORK/rotate-resp.json"
created_digest=$(jq -er '.digest' "$WORK/created-key.json")
[ "$rotated_digest" != "$created_digest" ] || fail "keys rotate did not return a fresh credential"
unset rotated_digest created_digest
pass "keys rotate"

"$ADM" keys revoke "$KID" > "$WORK/revoke.out" || fail "keys revoke exited nonzero"
grep -qi "revoked" "$WORK/revoke.out" || fail "keys revoke did not confirm"
"$ADM" keys get "$KID" --json | jq -e '.state == "revoked"' >/dev/null \
  || fail "keys revoke: key is not revoked"
pass "keys revoke (revoked state persisted)"

# ── keys delete (tombstone) ────────────────────────────────────────────────────────────────────
TID=$("$ADM" keys create throwaway --json | jq -er '.id')
"$ADM" keys list --json | jq -e --arg id "$TID" 'any(.items[]; .id == $id)' >/dev/null \
  || fail "throwaway key did not appear in list before deletion"
"$ADM" keys delete "$TID" > "$WORK/delete.out" || fail "keys delete exited nonzero"
grep -qi "tombstone" "$WORK/delete.out" || fail "keys delete did not confirm a tombstone"
"$ADM" keys list --json | jq -e --arg id "$TID" 'all(.items[]; .id != $id)' >/dev/null \
  || fail "deleted key still appears in the list"
if "$ADM" keys get "$TID" --json > "$WORK/deleted-get.json" 2>"$WORK/deleted-get.err"; then
  jq -e '.state == "tombstoned"' "$WORK/deleted-get.json" >/dev/null \
    || fail "deleted key remained readable without tombstoned state"
else
  grep -Eq '404' "$WORK/deleted-get.err" \
    || fail "deleted key readback failed with non-404 error: $(cat "$WORK/deleted-get.err")"
fi
rm -f "$WORK/deleted-get.json" "$WORK/deleted-get.err"
pass "keys delete (tombstoned, hidden from list)"

# ── read-only inspects: must exit 0 against a real gateway ─────────────────────────────────────
"$ADM" hooks list >/dev/null || fail "hooks list errored"
pass "hooks list"
for t in store auth hooks; do
  "$ADM" plugins list --type "$t" >/dev/null || fail "plugins list --type $t errored"
done
pass "plugins list (store/auth/hooks)"
"$ADM" config version >/dev/null || fail "config version errored"
"$ADM" config show >/dev/null || fail "config show errored"
pass "config version + show"

# ── config apply: submit operator input and prove the new generation is installed ──────────────
# Exercises the mutating path AND the `applied` in-band success check (a 200/applied=false must be
# a nonzero exit, never a silent "applied").
"$ADM" config version --json > "$WORK/version-before.json"
"$ADM" config show --json > "$WORK/config-before.json"
if [ "$GRAMMAR" = "v1.6.0" ]; then
  jq -e '
    def has_apply_proof:
      (.planes | type == "object") and
      any(.planes[];
        if (.models | type) == "object" then
          (.models["apply-proof"].provider? == "mock")
        elif (.models | type) == "array" then
          any(.models[]; .model == "apply-proof" and .provider == "mock")
        else false end
      );
    (.planes | type == "object") and (has_apply_proof | not)
  ' "$WORK/config-before.json" >/dev/null \
    || fail "apply-proof model was already present (or planes missing) before config apply"
else
  jq -e '(.models | type == "array") and all(.models[]; .model != "apply-proof")' "$WORK/config-before.json" >/dev/null \
    || fail "apply-proof model was already present before config apply"
fi
if ! "$ADM" config apply "$WORK/apply.json" --json >"$WORK/applied.json" 2>"$WORK/apply.err"; then
  cat "$WORK/apply.err" >&2
  fail "config apply failed"
fi
"$ADM" config version --json > "$WORK/version-after.json"
"$ADM" config show --json > "$WORK/config-after.json"
jq -e '.applied == true' "$WORK/applied.json" >/dev/null \
  || fail "config apply did not acknowledge applied=true"

if [ "$GRAMMAR" = "v1.6.0" ]; then
  # 1.6.0 separates durable config_generation (from /info and GET /config) from the process-local
  # config_version counter (from POST /config/apply and GET /config.version); verify each independently.
  jq -en \
    --slurpfile vbefore "$WORK/version-before.json" \
    --slurpfile cbefore "$WORK/config-before.json" \
    --slurpfile applied "$WORK/applied.json" \
    --slurpfile vafter "$WORK/version-after.json" \
    --slurpfile cafter "$WORK/config-after.json" \
    '($vbefore[0].config_generation | type == "number") and
     ($cbefore[0].config_generation | type == "number") and
     ($cbefore[0].version | type == "number") and
     ($applied[0].config_version | type == "number") and
     ($vafter[0].config_generation | type == "number") and
     ($cafter[0].config_generation | type == "number") and
     ($cafter[0].version | type == "number") and
     ($cbefore[0].config_generation == $vbefore[0].config_generation) and
     ($vafter[0].config_generation > $vbefore[0].config_generation) and
     ($cafter[0].config_generation == $vafter[0].config_generation) and
     ($applied[0].config_version > $cbefore[0].version) and
     ($cafter[0].version == $applied[0].config_version)' >/dev/null \
    || fail "config apply did not advance and install the new durable generation and process version"
  jq -e '
    (.planes | type == "object") and
    any(.planes[];
      if (.models | type) == "object" then
        (.models["apply-proof"].provider? == "mock")
      elif (.models | type) == "array" then
        any(.models[]; .model == "apply-proof" and .provider == "mock")
      else false end
    )
  ' "$WORK/config-after.json" >/dev/null \
    || fail "the applied model is absent from the running planes config"
else
  jq -en \
    --slurpfile before "$WORK/version-before.json" \
    --slurpfile applied "$WORK/applied.json" \
    --slurpfile after "$WORK/version-after.json" \
    --slurpfile config "$WORK/config-after.json" \
    '($before[0].config_version | type == "number") and
     ($applied[0].config_version | type == "number") and
     ($after[0].config_version | type == "number") and
     ($config[0].version | type == "number") and
     ($applied[0].config_version > $before[0].config_version) and
     ($after[0].config_version == $applied[0].config_version) and
     ($config[0].version == $applied[0].config_version)' >/dev/null \
    || fail "config apply did not advance and install the new generation"
  jq -e '(.models | type == "array") and any(.models[]; .model == "apply-proof" and .provider == "mock")' "$WORK/config-after.json" >/dev/null \
    || fail "the applied model is absent from the running config"
fi
pass "config apply (applied=true, version advanced, model installed)"

echo "INTEGRATION OK: keys, inspection, and config apply drove a real busbar ${BUSBAR_BIN##*/} end to end"

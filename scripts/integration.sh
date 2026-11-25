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
export BUSBAR_ADMIN_TOKEN="itest-$$-$RANDOM"
export MOCK_KEY="not-a-real-key"
export BUSBAR_ENDPOINT="http://127.0.0.1:${ADMIN_PORT}"
export BUSBAR_CONFIG="$WORK/config.yaml"
export BUSBAR_PROVIDERS="$WORK/providers.yaml"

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
  python3 - "$1" "$WORK" "$PORT" "$ADMIN_PORT" "$BUSBAR_CONFIG" <<'PY'
import json, pathlib, sys
grammar, work, port, admin_port, target = sys.argv[1:]
config = {
    'listen': f'127.0.0.1:{port}',
    'admin_listen': f'127.0.0.1:{admin_port}',
    'auth': {'chain': ['keys'], 'signing_key': {'file': f'{work}/signing.key'}},
    'providers': {'mock': {'api_key': {'env': 'MOCK_KEY'}}},
    'models': {'m': {'provider': 'mock'}},
}
token = {'token': {'env': 'BUSBAR_ADMIN_TOKEN'}}
config['identity-providers'] = {'admin-tokens': {'module': 'admin-tokens', **token}}
config['auth']['admin_auth'] = ['admin-tokens']
config['store'] = {'module': 'memory'}
pathlib.Path(target).write_text(json.dumps(config))
# A visible topology change proves the returned acknowledgement was actually installed.
config['models']['apply-proof'] = {'provider': 'mock'}
providers = {'mock': {'protocol': 'anthropic', 'base_url': 'http://127.0.0.1:9',
                      **({'api_key': {'env': 'MOCK_KEY'}} if grammar == 'v1.6.0' else
                         {'api_key_env': 'MOCK_KEY'})}}
pathlib.Path(work, 'apply.json').write_text(json.dumps({'config': config, 'providers': providers}))
PY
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

# Wait for the admin listener (a clean `info` is the readiness signal).
ready=0
for _ in $(seq 1 60); do
  kill -0 "$BUSBAR_PID" 2>/dev/null || { echo "busbar exited before readiness" >&2; exit 1; }
  if "$ADM" info >/dev/null 2>"$WORK/ready.err"; then
    kill -0 "$BUSBAR_PID" 2>/dev/null || { echo "busbar exited during readiness" >&2; exit 1; }
    ready=1
    break
  fi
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
"$ADM" info | grep "^busbar " >/dev/null || fail "info did not report a busbar version"
pass "info"

# ── keys: create → get → list → rotate → revoke ────────────────────────────────────────────────
# Retain only the ID and a digest, never the once-shown token itself.
KID=$("$ADM" keys create svc-b --json | python3 -c '
import hashlib, json, sys
value = json.load(sys.stdin)
token = value.get("token")
if not isinstance(token, str) or not token.strip():
    sys.exit("keys create returned no signed token")
with open(sys.argv[1], "w") as target:
    json.dump({"id": value["id"], "digest": hashlib.sha256(token.encode()).hexdigest()}, target)
print(value["id"])
' "$WORK/created-key.json")
[ -n "$KID" ] || fail "keys create returned no id"
pass "keys create ($KID)"

"$ADM" keys get "$KID" --json | python3 -c "import sys,json;assert json.load(sys.stdin)['state']=='active'" \
  || fail "keys get: new key is not active"
pass "keys get (active)"

# The --no-pools fail-open-on-privilege fix: an explicit empty allow-list must survive as [] (NO
# pools), NEVER collapse to all-pools. This is the whole reason the flag exists.
NP=$("$ADM" keys create audit-only --no-pools --json | python3 -c "import sys,json;print(json.dumps(json.load(sys.stdin).get('allowed_pools')))")
[ "$NP" = "[]" ] || fail "keys create --no-pools produced allowed_pools=$NP (expected [] — a NON-empty/null value is a privilege fail-open)"
pass "keys create --no-pools (allowed_pools=[])"

"$ADM" keys list --json | python3 -c "import sys,json;ids=[k['id'] for k in json.load(sys.stdin)['items']];assert sys.argv[1] in ids" "$KID" \
  || fail "keys list did not contain the created key"
pass "keys list"

"$ADM" keys rotate "$KID" --json | python3 -c '
import hashlib, json, sys
value = json.load(sys.stdin)
with open(sys.argv[1]) as source:
    created = json.load(source)
token = value.get("token")
sys.exit(0 if isinstance(token, str) and token.strip()
         and hashlib.sha256(token.encode()).hexdigest() != created["digest"] else 1)
' "$WORK/created-key.json" || fail "keys rotate did not return a fresh credential"
pass "keys rotate"

"$ADM" keys revoke "$KID" | grep -i "revoked" >/dev/null || fail "keys revoke did not confirm"
"$ADM" keys get "$KID" --json | python3 -c "import sys,json;assert json.load(sys.stdin)['state']=='revoked'" \
  || fail "keys revoke: key is not revoked"
pass "keys revoke (revoked state persisted)"

# ── keys delete (tombstone) ────────────────────────────────────────────────────────────────────
TID=$("$ADM" keys create throwaway --json | python3 -c "import sys,json;print(json.load(sys.stdin)['id'])")
"$ADM" keys delete "$TID" | grep -i "tombstone" >/dev/null || fail "keys delete did not confirm a tombstone"
"$ADM" keys list --json | python3 -c "import sys,json;ids=[k['id'] for k in json.load(sys.stdin)['items']];assert sys.argv[1] not in ids" "$TID" \
  || fail "deleted key still appears in the list"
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
python3 - "$WORK/config-before.json" <<'PY'
import json, sys
assert all(m['model'] != 'apply-proof' for m in json.load(open(sys.argv[1]))['models'])
PY
if ! "$ADM" config apply "$WORK/apply.json" --json >"$WORK/applied.json" 2>"$WORK/apply.err"; then
  cat "$WORK/apply.err" >&2
  fail "config apply failed"
fi
"$ADM" config version --json > "$WORK/version-after.json"
"$ADM" config show --json > "$WORK/config-after.json"
python3 - "$WORK" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
def read(name):
    return json.loads((root / name).read_text())
before = read('version-before.json')['config_version']
applied = read('applied.json')
after = read('version-after.json')['config_version']
config = read('config-after.json')
assert applied['applied'] is True, 'config apply did not acknowledge applied=true'
assert applied['config_version'] > before, 'config apply did not advance the generation'
assert after == applied['config_version'] == config['version'], 'applied generation is not live'
assert any(m['model'] == 'apply-proof' and m['provider'] == 'mock' for m in config['models']), \
    'the applied model is absent from the running config'
PY
pass "config apply (applied=true, version advanced, model installed)"

echo "INTEGRATION OK: keys, inspection, and config apply drove a real busbar ${BUSBAR_BIN##*/} end to end"

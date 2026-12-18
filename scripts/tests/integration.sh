#!/usr/bin/env bash
# Exercise the shipping integration caller against a deterministic 1.6.0 CLI fixture. Refusal,
# a stale process version, a stale durable generation, and an acknowledgement without the
# installed plane effect must all fail the suite.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
cleanup() {
  local ec=$?
  trap - EXIT
  rm -rf "$WORK"
  exit "$ec"
}
trap cleanup EXIT
cat > "$WORK/busbar" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  --version) echo 'busbar 1.6.0' ;;
  --generate-signing-key) echo 'fixture-signing-key' ;;
  --validate) exit 0 ;;
  '')
    echo "$$" > "$CALLER_STATE.pid"
    if [ "$CALLER_CASE" = exited ]; then exit 23; fi
    if [ "$CALLER_CASE" = term-stubborn ]; then
      while [ ! -f "$CALLER_STATE.probe_ready" ]; do sleep 0.01; done
      exit 23
    fi
    if [ "$CALLER_CASE" = stubborn ]; then
      # Ignore TERM with no child processes, and announce readiness only after installing the trap
      # so cleanup cannot win a startup race.
      mkfifo "$CALLER_STATE.fifo"
      trap '' TERM
      : > "$CALLER_STATE.ready"
      exec 3<>"$CALLER_STATE.fifo"
      read -r <&3 || true
      exit 0
    fi
    exec sleep 120 ;;
  *) exit 2 ;;
esac
SH
cat > "$WORK/admin" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
emit_padding() {
  awk 'BEGIN { for (i = 0; i < 8192; i++) printf "fixture detail"; print "" }'
}
case "$1 ${2:-}" in
  'info '|'info --json')
    # Synchronize the simulated old listener with the newly launched child exiting.
    if [ "$CALLER_CASE" = exited ]; then
      while [ ! -f "$CALLER_STATE.pid" ]; do sleep 0.01; done
      while kill -0 "$(cat "$CALLER_STATE.pid")" 2>/dev/null; do sleep 0.01; done
    elif [ "$CALLER_CASE" = stubborn ]; then
      while [ ! -f "$CALLER_STATE.ready" ]; do sleep 0.01; done
    fi
    if [ "${2:-}" = "--json" ]; then
      echo '{"version":"1.6.0","readiness":{"ready":true}}'
    else
      echo 'busbar 1.6.0'
      # A pipe buffer's worth of trailing output reliably exposes early-closing grep.
      emit_padding
    fi
    ;;
  'keys create')
    case "$3" in
      throwaway)
        touch "$CALLER_STATE.throwaway"
        echo '{"id":"key2"}' ;;
      audit-only)
        if [ "$CALLER_CASE" = no-pools-null ]; then echo '{"id":"audit","allowed_models":null,"allowed_tools":[]}';
        elif [ "$CALLER_CASE" = mint-lost-grants ] || [ "$CALLER_CASE" = discover-missing-p2 ]; then echo '{"id":"audit","allowed_models":[]}';
        else echo '{"id":"audit","allowed_models":[],"allowed_tools":[]}'; fi ;;
      *) [ "$CALLER_CASE" != no-token ] || { echo '{"id":"key1"}'; exit 0; }
        printf '{"id":"key'\''1","token":"fixture-original-credential"}\n' ;;
    esac ;;
  'keys get')
    if [ "${3:-}" = key2 ]; then
      if [ "$CALLER_CASE" = delete-decode-404 ]; then
        echo 'error: decoding the gateway response: expected value at line 1 column 1 (404 bytes; the body is withheld because it may contain credentials)' >&2
        exit 1
      elif [ -f "$CALLER_STATE.deleted" ]; then
        echo 'error: gateway returned 404 Not Found; response body withheld because it may contain credentials' >&2
        exit 1
      else
        echo '{"id":"key2","state":"active"}'
      fi
    elif [ "${3:-}" = audit ]; then
      # Drop only one of two explicit grant fields to prove partial loss is caught.
      if [ "$CALLER_CASE" = get-lost-grants ] || [ "$CALLER_CASE" = mint-lost-grants ] || [ "$CALLER_CASE" = discover-missing-p2 ]; then echo '{"id":"audit","state":"active","allowed_models":[]}';
      else echo '{"id":"audit","state":"active","allowed_models":[],"allowed_tools":[]}'; fi
    elif [ -f "$CALLER_STATE.revoked" ]; then echo '{"state":"revoked"}';
    else echo '{"state":"active"}'; fi ;;
  'keys list')
    audit_item='{"id":"audit","allowed_models":[],"allowed_tools":[]}'
    if [ "$CALLER_CASE" = list-lost-grants ] || [ "$CALLER_CASE" = mint-lost-grants ] || [ "$CALLER_CASE" = discover-missing-p2 ]; then
      audit_item='{"id":"audit","allowed_models":[]}'
    fi
    if [ "$CALLER_CASE" = delete-still-listed ] || { [ -f "$CALLER_STATE.throwaway" ] && [ ! -f "$CALLER_STATE.deleted" ]; }; then
      printf '{"items":[{"id":"key'\''1"},%s,{"id":"key2"}]}\n' "$audit_item"
    else
      printf '{"items":[{"id":"key'\''1"},%s]}\n' "$audit_item"
    fi ;;
  'keys rotate')
    if [ "$CALLER_CASE" = no-credential ]; then echo '{"token":"","secret":null}';
    elif [ "$CALLER_CASE" = unchanged-credential ]; then echo '{"token":"fixture-original-credential"}';
    else echo '{"token":"fixture-private-credential"}'; fi ;;
  'keys revoke')
    [ "$CALLER_CASE" = revoke-no-effect ] || touch "$CALLER_STATE.revoked"
    echo 'revoked'; emit_padding ;;
  'keys delete')
    [ "$CALLER_CASE" = delete-still-listed ] || touch "$CALLER_STATE.deleted"
    echo 'tombstone'; emit_padding ;;
  'hooks list'|'plugins list') echo '{}' ;;
  'config version')
    # Distinct durable generation (10 -> 11) vs process-local version (1 -> 2).
    gen=10
    if [ -f "$CALLER_STATE" ] && [ "$CALLER_CASE" != stale-generation ]; then
      gen=11
    fi
    printf '{"config_generation":%s,"config_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}\n' "$gen" ;;
  'config show')
    # Real 1.6.0 EffectiveConfigView: plane-owned models under .planes (no top-level .models).
    version=1; gen=10; extra=''
    if [ -f "$CALLER_STATE" ]; then
      [ "$CALLER_CASE" = stale ] || version=2
      [ "$CALLER_CASE" = stale-generation ] || gen=11
      [ "$CALLER_CASE" = no-effect ] || extra=',"apply-proof":{"provider":"mock"}'
    fi
    printf '{"version":%s,"config_generation":%s,"config_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","auth":{},"planes":{"llm":{"models":{"m":{"provider":"mock"}%s}}},"providers":[],"library":[],"hooks":[],"global_hooks":[]}\n' "$version" "$gen" "$extra" ;;
  'config apply')
    touch "$CALLER_STATE.invoked"
    # Check that the caller passed deploy input, including secret REFERENCES, instead of GET's
    # redacted response. This fake does not accept an invalid request just to make the test green.
    jq -e '
      (.config | has("version") | not) and
      ((.config.auth.signing_key.file | type == "string") and (.config.auth.signing_key.file | length > 0)) and
      (.config["identity-providers"]["admin-tokens"].settings == {sha256: "${BUSBAR_ADMIN_TOKEN_SHA256}"}) and
      (.config.models["apply-proof"] == {provider: "mock"}) and
      (.providers.mock.protocol == "anthropic") and
      (.providers.mock.api_key == {env: "MOCK_KEY"}) and
      (.providers.mock | has("api_key_env") | not)
    ' "$3" >/dev/null
    case "$CALLER_CASE" in
      refuse) echo 'fixture: apply always fails' >&2; exit 27 ;;
      false-ack) touch "$CALLER_STATE"; echo '{"applied":false,"config_version":2}'; exit 0 ;;
      stale) touch "$CALLER_STATE"; echo '{"applied":true,"config_version":1}'; exit 0 ;;
      success|stubborn|no-effect|stale-generation|discover-success) touch "$CALLER_STATE"; echo '{"applied":true,"config_version":2}' ;;
      *) exit 2 ;;
    esac ;;
  *) echo "unexpected admin call: $*" >&2; exit 2 ;;
esac
SH
chmod +x "$WORK/busbar" "$WORK/admin"
mkdir "$WORK/fixture-tmp"
export TMPDIR="$WORK/fixture-tmp"
mkdir "$WORK/bin"
cat > "$WORK/bin/mktemp" <<'SH'
#!/usr/bin/env bash
exec /usr/bin/mktemp -d "$TMPDIR/integration.XXXXXXXX"
SH
# Poison python/python3 and set PYTHONOPTIMIZE=1 to prove integration.sh never depends on Python
# or assert semantics.
for py in python python3; do
  cat > "$WORK/bin/$py" <<'SH'
#!/usr/bin/env bash
echo "integration.sh unexpectedly invoked Python" >&2
exit 99
SH
done
chmod +x "$WORK/bin/"*
export PATH="$WORK/bin:$PATH"
export PYTHONOPTIMIZE=1
export BUSBAR_EXPECTED_GRANT_FIELDS="allowed_models,allowed_tools"

# Only the stubborn-child regression needs a deadline. Ordinary runs have no timer.
run_driver() {
  if [ "$CALLER_CASE" != stubborn ]; then
    bash "$ROOT/scripts/integration.sh" "$WORK/busbar" "$WORK/admin"
    return $?
  fi
  bash "$ROOT/scripts/integration.sh" "$WORK/busbar" "$WORK/admin" &
  local child=$!
  local elapsed=0
  while kill -0 "$child" 2>/dev/null; do
    if [ "$elapsed" -ge 600 ]; then
      kill -KILL "$child" 2>/dev/null || true
      wait "$child" 2>/dev/null || true
      echo 'integration fixture exceeded its deadline' >&2
      return 124
    fi
    sleep 0.1
    elapsed=$((elapsed + 1))
  done
  wait "$child"
}
for scenario in refuse false-ack stale stale-generation no-effect no-credential unchanged-credential revoke-no-effect no-token no-pools-null mint-lost-grants get-lost-grants list-lost-grants delete-still-listed delete-decode-404 exited success stubborn; do
  export CALLER_CASE=$scenario CALLER_STATE="$WORK/$scenario.applied"
  if run_driver >"$WORK/$scenario.log" 2>&1; then
    [[ "$scenario" = success || "$scenario" = stubborn ]] || { cat "$WORK/$scenario.log"; echo "$scenario passed unexpectedly" >&2; exit 1; }
    grep -q 'INTEGRATION OK' "$WORK/$scenario.log"
  else
    result=$?
    [ "$result" -ne 124 ] || { cat "$WORK/$scenario.log"; exit 1; }
    [[ "$scenario" != success && "$scenario" != stubborn ]] || { cat "$WORK/$scenario.log"; exit 1; }
    if grep -q 'INTEGRATION OK' "$WORK/$scenario.log"; then
      echo "$scenario claimed integration success after refusing the apply" >&2; exit 1
    fi
  fi
  case "$scenario" in
    no-credential|unchanged-credential)
      grep -q 'FAIL: keys rotate did not return a fresh credential' "$WORK/$scenario.log"
      [ ! -f "$CALLER_STATE.revoked" ] || { echo 'rotation failure reached revoke' >&2; exit 1; } ;;
    revoke-no-effect)
      grep -q 'FAIL: keys revoke: key is not revoked' "$WORK/$scenario.log" ;;
    no-token)
      grep -q 'keys create returned no signed token' "$WORK/$scenario.log" ;;
    no-pools-null|mint-lost-grants)
      grep -q 'FAIL: keys create --no-pools produced grants=' "$WORK/$scenario.log" ;;
    get-lost-grants)
      grep -q 'FAIL: keys get for --no-pools key lost explicit empty allow-lists' "$WORK/$scenario.log" ;;
    list-lost-grants)
      grep -q 'FAIL: keys list for --no-pools key lost explicit empty allow-lists' "$WORK/$scenario.log" ;;
    delete-still-listed)
      grep -q 'FAIL: deleted key still appears in the list' "$WORK/$scenario.log" ;;
    delete-decode-404)
      grep -q 'FAIL: deleted key readback failed with non-404 error:' "$WORK/$scenario.log" ;;
    false-ack)
      grep -q 'config apply did not acknowledge applied=true' "$WORK/$scenario.log" ;;
  esac
  if [[ "$scenario" != no-credential && "$scenario" != unchanged-credential && "$scenario" != revoke-no-effect && "$scenario" != no-token && "$scenario" != no-pools-null && "$scenario" != mint-lost-grants && "$scenario" != get-lost-grants && "$scenario" != list-lost-grants && "$scenario" != delete-still-listed && "$scenario" != delete-decode-404 && "$scenario" != exited ]]; then
    [ -f "$CALLER_STATE.invoked" ] || { cat "$WORK/$scenario.log"; echo 'apply was never exercised' >&2; exit 1; }
  else
    [ ! -f "$CALLER_STATE.invoked" ] || { echo "$scenario unexpectedly reached apply" >&2; exit 1; }
  fi
  if [ -f "$CALLER_STATE.pid" ]; then
    pid=$(cat "$CALLER_STATE.pid")
    if kill -0 "$pid" 2>/dev/null; then echo "fixture gateway leaked: $pid" >&2; exit 1; fi
    rm "$CALLER_STATE.pid"
  fi
  if grep -Eq 'fixture-(private|original)-credential' "$WORK/$scenario.log"; then
    echo 'integration printed a credential' >&2; exit 1
  fi
done

[ -z "$(ls -A "$TMPDIR")" ] || { echo 'integration leaked temporary credentials' >&2; exit 1; }
# A failure before the daemon starts must also remove the generated signing key.
cat > "$WORK/invalid-busbar" <<'SH'
#!/usr/bin/env bash
case "${1:-}" in
  --version) echo 'busbar 1.6.0' ;;
  --generate-signing-key) echo 'fixture-signing-key' ;;
  --validate) exit 1 ;;
  *) exit 2 ;;
esac
SH
chmod +x "$WORK/invalid-busbar"
if bash "$ROOT/scripts/integration.sh" "$WORK/invalid-busbar" "$WORK/admin" >"$WORK/early-failure.log" 2>&1; then
  echo 'invalid config unexpectedly passed' >&2; exit 1
fi
[ -z "$(ls -A "$TMPDIR")" ] || { echo 'early failure leaked temporary credentials' >&2; exit 1; }

# Live paginated /kinds?category=plane discovery (with BUSBAR_EXPECTED_GRANT_FIELDS unset):
# must pass --max-time, follow next_cursor across pages, fail closed on curl errors or repeated
# cursors, and reject a missing page-2 grant field even when mint/get/list all consistently omit it.
cat > "$WORK/bin/curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
# Drain stdin (--config -) and verify bounded timeouts and --noproxy are set.
cat >/dev/null
has_timeout=0
has_noproxy=0
url=""
for arg in "$@"; do
  [ "$arg" != "--max-time" ] || has_timeout=1
  [ "$arg" != "--noproxy" ] || has_noproxy=1
  url="$arg"
done
[ "$has_timeout" -eq 1 ] || { echo "curl invoked without --max-time" >&2; exit 98; }
[ "$has_noproxy" -eq 1 ] || { echo "curl invoked without --noproxy" >&2; exit 98; }
case "$CALLER_CASE" in
  discover-curl-error)
    exit 22 ;;
  discover-cursor-loop)
    echo '{"items":[{"grant_field":"allowed_models"}],"next_cursor":"stuck"}' ;;
  discover-success|discover-missing-p2)
    case "$url" in
      *"cursor=page2"*)
        echo '{"items":[{"grant_field":"allowed_tools"}],"next_cursor":null}' ;;
      *)
        echo '{"items":[{"grant_field":"allowed_models"}],"next_cursor":"page2"}' ;;
    esac ;;
  *)
    echo "unexpected curl invocation in $CALLER_CASE" >&2; exit 97 ;;
esac
SH
chmod +x "$WORK/bin/curl"

unset BUSBAR_EXPECTED_GRANT_FIELDS
for scenario in discover-success discover-missing-p2 discover-curl-error discover-cursor-loop; do
  export CALLER_CASE=$scenario CALLER_STATE="$WORK/$scenario.applied"
  if bash "$ROOT/scripts/integration.sh" "$WORK/busbar" "$WORK/admin" >"$WORK/$scenario.log" 2>&1; then
    [ "$scenario" = discover-success ] || { cat "$WORK/$scenario.log"; echo "$scenario passed unexpectedly" >&2; exit 1; }
    grep -q 'INTEGRATION OK' "$WORK/$scenario.log"
  else
    [ "$scenario" != discover-success ] || { cat "$WORK/$scenario.log"; exit 1; }
    case "$scenario" in
      discover-missing-p2)
        grep -q 'FAIL: keys create --no-pools produced grants=' "$WORK/$scenario.log" ;;
      discover-curl-error)
        grep -q 'FAIL: failed to discover plane grant fields' "$WORK/$scenario.log" ;;
      discover-cursor-loop)
        grep -q 'FAIL: GET /kinds pagination repeated cursor: stuck' "$WORK/$scenario.log" ;;
    esac
  fi
  if [ -f "$CALLER_STATE.pid" ]; then
    pid=$(cat "$CALLER_STATE.pid")
    if kill -0 "$pid" 2>/dev/null; then echo "fixture gateway leaked: $pid" >&2; exit 1; fi
    rm "$CALLER_STATE.pid"
  fi
done
[ -z "$(ls -A "$TMPDIR")" ] || { echo 'discovery failure leaked temporary credentials' >&2; exit 1; }

# Pre-1.6.0 gateways lack GET /kinds?category=plane and cannot complete keys create; integration.sh
# must reject them immediately before launching a gateway.
cat > "$WORK/legacy-busbar" <<'SH'
#!/usr/bin/env bash
case "${1:-}" in
  --version) echo 'busbar 1.5.5' ;;
  --generate-signing-key) echo 'fixture-signing-key' ;;
  *) echo 'unexpected invocation of legacy busbar' >&2; exit 99 ;;
esac
SH
chmod +x "$WORK/legacy-busbar"
if bash "$ROOT/scripts/integration.sh" "$WORK/legacy-busbar" "$WORK/admin" >"$WORK/legacy.log" 2>&1; then
  echo 'legacy 1.5.5 busbar unexpectedly passed' >&2; exit 1
fi
grep -q 'requires busbar >= 1.6.0' "$WORK/legacy.log" || { cat "$WORK/legacy.log"; exit 1; }
[ -z "$(ls -A "$TMPDIR")" ] || { echo 'legacy failure leaked temporary credentials' >&2; exit 1; }

# A readiness probe that stalls inside `info --json` must be terminated at the readiness deadline
# rather than holding integration.sh past the stated timeout.
cat > "$WORK/stalled-admin" <<'SH'
#!/usr/bin/env bash
exec sleep 30
SH
chmod +x "$WORK/stalled-admin"
export CALLER_CASE=stalled-ready CALLER_STATE="$WORK/stalled-ready.applied"
start_ts=$(date +%s)
if BUSBAR_ITEST_READY_TIMEOUT=2 bash "$ROOT/scripts/integration.sh" "$WORK/busbar" "$WORK/stalled-admin" >"$WORK/stalled-ready.log" 2>&1; then
  echo 'stalled readiness probe unexpectedly passed' >&2; exit 1
fi
elapsed=$(( $(date +%s) - start_ts ))
[ "$elapsed" -le 6 ] || { echo "stalled readiness probe overran 2s deadline (${elapsed}s)" >&2; cat "$WORK/stalled-ready.log"; exit 1; }
grep -q 'exceeded the 2s readiness deadline' "$WORK/stalled-ready.log" || { cat "$WORK/stalled-ready.log"; exit 1; }
if [ -f "$CALLER_STATE.pid" ]; then
  pid=$(cat "$CALLER_STATE.pid")
  if kill -0 "$pid" 2>/dev/null; then echo "stalled readiness leaked gateway: $pid" >&2; exit 1; fi
  rm "$CALLER_STATE.pid"
fi
[ -z "$(ls -A "$TMPDIR")" ] || { echo 'stalled readiness leaked temporary credentials' >&2; exit 1; }

# Leading-zero timeout values (such as 08/09, invalid octal in bash arithmetic) must fail
# immediately at validation before launching busbar.
if BUSBAR_ITEST_READY_TIMEOUT=08 bash "$ROOT/scripts/integration.sh" "$WORK/legacy-busbar" "$WORK/admin" >"$WORK/octal-timeout.log" 2>&1; then
  echo 'leading-zero BUSBAR_ITEST_READY_TIMEOUT unexpectedly passed' >&2; exit 1
fi
grep -q 'without leading zeros' "$WORK/octal-timeout.log" || { cat "$WORK/octal-timeout.log"; exit 1; }
[ -z "$(ls -A "$TMPDIR")" ] || { echo 'octal timeout leaked temporary credentials' >&2; exit 1; }

# A 1.6.0 info response that omits `.readiness` must never be treated as ready.
cat > "$WORK/missing-readiness-admin" <<'SH'
#!/usr/bin/env bash
echo '{"version":"1.6.0"}'
SH
chmod +x "$WORK/missing-readiness-admin"
export CALLER_CASE=missing-readiness CALLER_STATE="$WORK/missing-readiness.applied"
if BUSBAR_ITEST_READY_TIMEOUT=2 bash "$ROOT/scripts/integration.sh" "$WORK/busbar" "$WORK/missing-readiness-admin" >"$WORK/missing-readiness.log" 2>&1; then
  echo 'missing readiness field unexpectedly passed' >&2; exit 1
fi
grep -q 'did not report readiness.ready=true' "$WORK/missing-readiness.log" || { cat "$WORK/missing-readiness.log"; exit 1; }
if [ -f "$CALLER_STATE.pid" ]; then
  pid=$(cat "$CALLER_STATE.pid")
  if kill -0 "$pid" 2>/dev/null; then echo "missing-readiness leaked gateway: $pid" >&2; exit 1; fi
  rm "$CALLER_STATE.pid"
fi
[ -z "$(ls -A "$TMPDIR")" ] || { echo 'missing readiness leaked temporary credentials' >&2; exit 1; }

# A TERM-ignoring probe active when the gateway exits must still be escalated to SIGKILL promptly.
cat > "$WORK/term-stubborn-admin" <<'SH'
#!/usr/bin/env bash
trap '' TERM
: > "$CALLER_STATE.probe_ready"
exec sleep 30
SH
chmod +x "$WORK/term-stubborn-admin"
export CALLER_CASE=term-stubborn CALLER_STATE="$WORK/term-stubborn.applied"
start_ts=$(date +%s)
if BUSBAR_ITEST_READY_TIMEOUT=15 bash "$ROOT/scripts/integration.sh" "$WORK/busbar" "$WORK/term-stubborn-admin" >"$WORK/term-stubborn.log" 2>&1; then
  echo 'exited gateway with TERM-stubborn probe unexpectedly passed' >&2; exit 1
fi
elapsed=$(( $(date +%s) - start_ts ))
[ "$elapsed" -le 5 ] || { echo "TERM-stubborn probe blocked gateway-exit path (${elapsed}s)" >&2; cat "$WORK/term-stubborn.log"; exit 1; }
grep -q 'busbar exited during readiness' "$WORK/term-stubborn.log" || { cat "$WORK/term-stubborn.log"; exit 1; }
rm -f "$CALLER_STATE.pid"
[ -z "$(ls -A "$TMPDIR")" ] || { echo 'TERM-stubborn probe leaked temporary credentials' >&2; exit 1; }

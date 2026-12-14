#!/usr/bin/env bash
# Run the production upstream-release caller with a local download and inert Git. The contract
# command remains REAL: removing a consumed field must be the reason no tag/push is reached.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export REAL_CARGO
REAL_CARGO=$(command -v cargo)
export TEST_CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
export TEST_CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RELEASE_CALLS="$WORK/calls"
export RELEASE_CORE
mkdir -p "$WORK/bin" "$WORK/client/release" "$WORK/core/crates/busbar-core-admin/src/v1/json"
RELEASE_CORE=$(cd "$WORK/core" && pwd -P)
printf 'busbar-release namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockFixtureKeyForPreflightOnly fixture\n' \
  > "$WORK/client/release/allowed_signers"
cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$ROOT/rust-toolchain.toml" \
  "$ROOT/.busbar-core" "$ROOT/openapi.json" "$WORK/client/"
cp -R "$ROOT/src" "$ROOT/scripts" "$WORK/client/"
orig_core_ver=$(tr -d ' \t\r\n' < "$ROOT/.busbar-core")

cat > "$WORK/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output ]; then
    [ ! -e "$2" ] || { echo 'download output already exists' >&2; exit 2; }
    cp "$RELEASE_SPEC" "$2"; exit 0
  fi
  shift
done
exit 2
SH
cat > "$WORK/bin/git" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
repo=""
if [ "${1:-}" = -C ]; then
  repo=$2
  shift 2
fi
while [ "${1:-}" = -c ]; do shift 2; done
printf 'git %s\n' "$*" >> "$RELEASE_CALLS"
if [ "$repo" = "$RELEASE_CORE" ]; then
  case "$1" in
    rev-parse)
      case "${2:-}" in
        --show-toplevel) echo "$RELEASE_CORE" ;;
        -q|refs/tags/v99.0.1^{commit}) echo 9999999999999999999999999999999999999999 ;;
        *) exit 2 ;;
      esac ;;
    cat-file)
      case "${2:-}" in
        -t) echo tag ;;
        tag)
          printf 'object 9999999999999999999999999999999999999999\ntype commit\ntag v99.0.1\ntagger Fixture <fixture@example.invalid> 1700000000 +0000\n\nrelease: v99.0.1\n-----BEGIN SSH SIGNATURE-----\nfixture\n-----END SSH SIGNATURE-----\n' ;;
        *) exit 2 ;;
      esac ;;
    show) cat "$RELEASE_CORE/${2#*:}" ;;
    verify-tag|diff|ls-files) exit 0 ;;
    *) exit 2 ;;
  esac
  exit 0
fi
case "$1" in
  symbolic-ref) echo main ;;
  diff)
    if [ "${2:-}" = --cached ] || [ "$*" = 'diff --quiet' ] || [ "$*" = 'diff --quiet -- . :!openapi.json :!.busbar-core' ]; then
      exit 0
    fi
    exit 1 ;;
  ls-files|reset) exit 0 ;;
  rev-parse)
    case "${2:-}" in
      HEAD) echo 1111111111111111111111111111111111111111 ;;
      *) exit 1 ;;
    esac ;;
  tag) echo v0.2.3 ;;
  ls-remote) exit 0 ;;
  *) exit 2 ;;
esac
SH
cat > "$WORK/bin/cargo" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf 'cargo %s\n' "$*" >> "$RELEASE_CALLS"
case "$*" in
  'update --workspace --offline') exec "$REAL_CARGO" "$@" ;;
  'test --locked spec_contract -- --nocapture') CARGO_HOME="$TEST_CARGO_HOME" CARGO_TARGET_DIR="$TEST_CARGO_TARGET_DIR" exec "$REAL_CARGO" "$@" ;;
  'build --release --locked --bin '* )
    [ "$RELEASE_CASE" = integration-refusal ] || exit 28
    printf '{"reason":"compiler-artifact","fresh":false,"target":{"name":"%s","kind":["bin"]},"executable":"/fixture/%s"}\n' "$5" "$5"
    ;;
  *) [ "$RELEASE_CASE" = integration-refusal ] || exit 28 ;;
esac
SH
chmod +x "$WORK/bin/gh" "$WORK/bin/git" "$WORK/bin/cargo"
export PATH="$WORK/bin:$PATH"
export RELEASE_SPEC="$WORK/download.json"

# Establish the positive control before interpreting any nonzero result as a contract refusal.
(cd "$WORK/client" && CARGO_TARGET_DIR="$TEST_CARGO_TARGET_DIR" BUSBAR_SPEC="$ROOT/openapi.json" "$REAL_CARGO" test --locked spec_contract -- --nocapture)
for scenario in downloaded-field-removed paired-field-removed integration-refusal; do
  export RELEASE_CASE=$scenario
  : > "$RELEASE_CALLS"
  jq '.info.version = "99.0.1"' "$ROOT/openapi.json" > "$WORK/base.json"
  if [ "$scenario" = downloaded-field-removed ]; then
    jq 'del(.components.schemas.ConfigApplyView.properties.applied)' "$WORK/base.json" > "$RELEASE_SPEC"
    cp "$WORK/base.json" "$WORK/core/crates/busbar-core-admin/src/v1/json/openapi.json"
  elif [ "$scenario" = paired-field-removed ]; then
    cp "$WORK/base.json" "$RELEASE_SPEC"
    jq 'del(.components.schemas.ConfigApplyView.properties.applied)' "$WORK/base.json" > "$WORK/core/crates/busbar-core-admin/src/v1/json/openapi.json"
  else
    cp "$WORK/base.json" "$RELEASE_SPEC"
    cp "$WORK/base.json" "$WORK/core/crates/busbar-core-admin/src/v1/json/openapi.json"
  fi
  if [ "$scenario" = integration-refusal ]; then
    cat > "$WORK/client/scripts/integration.sh" <<'SH'
#!/usr/bin/env bash
echo 'integration fixture refused' >> "$RELEASE_CALLS"
exit 29
SH
  fi
  if (cd "$WORK/client" && bash scripts/release-upstream.sh v99.0.1 "$WORK/core") >"$WORK/$scenario.log" 2>&1; then
    cat "$WORK/$scenario.log"; echo "$scenario created a release unexpectedly" >&2; exit 1
  fi
  if [ "$scenario" = integration-refusal ]; then
    grep -q '^integration fixture refused$' "$RELEASE_CALLS"
  else
    grep -q 'ConfigApplyView: this client models.*applied' "$WORK/$scenario.log" || {
      cat "$WORK/$scenario.log"; echo 'failure was not the actual removed-field contract' >&2; exit 1;
    }
  fi
  # Pre-commit refusal rolls back refreshed files to pre-run HEAD so they stay in sync and retryable.
  [ "$(cat "$WORK/client/.busbar-core")" = "$orig_core_ver" ]
  [ "$(jq -er '.info.version' "$WORK/client/openapi.json")" = "$orig_core_ver" ]
  cmp -s "$WORK/client/Cargo.toml" "$ROOT/Cargo.toml"
  cmp -s "$WORK/client/Cargo.lock" "$ROOT/Cargo.lock"
  if grep -Eq '^git (push|commit|add)( |$)' "$RELEASE_CALLS" \
    || grep -E '^git tag( |$)' "$RELEASE_CALLS" | grep -qv '^git tag -l '; then
    cat "$RELEASE_CALLS"; echo 'release mutation reached after qualification refusal' >&2; exit 1
  fi
done

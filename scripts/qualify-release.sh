#!/usr/bin/env bash
# Shared by upstream refresh and tag publication. Every failure must stop the caller before it
# creates a tag or a draft release. Run from the busbar-admin checkout with the exact core sibling.
set -euo pipefail
CORE=${1:?path to the paired busbar checkout}
CORE=$(cd "$CORE" && pwd)
pin=$(tr -d ' \t\r\n' < .busbar-core)
[[ "$pin" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "invalid .busbar-core: $pin" >&2; exit 1; }
[ "$(jq -er .info.version openapi.json)" = "$pin" ] || {
  echo "openapi.json and .busbar-core disagree" >&2; exit 1;
}
paired="$CORE/crates/busbar-core-admin/src/v1/json/openapi.json"
[ -f "$paired" ] || paired="$CORE/crates/busbar/src/admin/v1/json/openapi.json"
[ -f "$paired" ] || { echo "paired core OpenAPI document is absent" >&2; exit 1; }
[ "$(jq -er .info.version "$paired")" = "$pin" ] || {
  echo "paired core spec does not match .busbar-core" >&2; exit 1;
}

# These tests read the refreshed JSON; compiling the hand-written client does not.
BUSBAR_SPEC="$PWD/openapi.json" cargo test --locked spec_contract -- --nocapture
BUSBAR_SPEC="$paired" cargo test --locked spec_contract -- --nocapture
cargo test --locked

build_executable() {
  local directory=$1 binary=$2
  (cd "$directory" && cargo build --release --locked --bin "$binary" --message-format=json) |
    jq -ern --arg binary "$binary" '
      reduce (inputs | select(.reason == "compiler-artifact" and .target.name == $binary)
              | select(.target.kind | index("bin"))
              | .executable | select(type == "string" and length > 0)) as $path
        (null; if . == null then $path else error("multiple executables for " + $binary) end)
      // error("missing executable for " + $binary)'
}

admin=$(build_executable "$PWD" busbar-admin)
if [ -f "$CORE/dist/default/Cargo.toml" ]; then
  engine=$(build_executable "$CORE/dist/default" busbar)
else
  engine=$(build_executable "$CORE" busbar)
fi
bash scripts/integration.sh "$engine" "$admin"

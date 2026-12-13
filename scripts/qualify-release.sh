#!/usr/bin/env bash
# Shared by upstream refresh and tag publication. Every failure must stop the caller before it
# creates a tag or a draft release. Run from the busbar-admin checkout with the exact core sibling.
set -euo pipefail
unset GIT_INDEX_FILE GIT_DIR GIT_WORK_TREE
CORE=${1:?path to the paired busbar checkout}
CORE=$(cd "$CORE" && pwd -P)
pin=$(tr -d ' \t\r\n' < .busbar-core)
[[ "$pin" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "invalid .busbar-core: $pin" >&2; exit 1; }
CORE_TAG=${2:-v$pin}
[ "$CORE_TAG" = "v$pin" ] || {
  echo "requested core tag $CORE_TAG does not match .busbar-core ($pin)" >&2; exit 1;
}
[ "$(jq -er .info.version openapi.json)" = "$pin" ] || {
  echo "openapi.json and .busbar-core disagree" >&2; exit 1;
}

# Verify the paired core checkout is clean and at the exact requested release tag commit before
# qualifying either the spec or the built binary.
core_top=$(git -C "$CORE" rev-parse --show-toplevel 2>/dev/null) || {
  echo "paired core path is not a Git repository: $CORE" >&2; exit 1;
}
[ "$core_top" = "$CORE" ] || {
  echo "paired core path must be the Git repository root (got $CORE, top-level $core_top)" >&2; exit 1;
}
core_tag_commit=$(git -C "$CORE" rev-parse -q --verify "refs/tags/${CORE_TAG}^{commit}" 2>/dev/null) || {
  echo "paired core checkout is missing release tag $CORE_TAG" >&2; exit 1;
}
core_head=$(git -C "$CORE" rev-parse -q --verify HEAD 2>/dev/null) || {
  echo "paired core checkout has no valid HEAD commit" >&2; exit 1;
}
[ "$core_head" = "$core_tag_commit" ] || {
  echo "paired core HEAD ($core_head) does not match $CORE_TAG ($core_tag_commit)" >&2; exit 1;
}
git -C "$CORE" diff --cached --quiet || {
  echo "paired core checkout has staged changes" >&2; exit 1;
}
git -C "$CORE" diff --quiet || {
  echo "paired core checkout has unstaged tracked changes" >&2; exit 1;
}
core_untracked=$(git -C "$CORE" ls-files --others --exclude=/target/ --exclude=/dist/default/target/)
[ -z "$core_untracked" ] || {
  echo "paired core checkout has untracked build inputs outside target/" >&2; exit 1;
}

paired="$CORE/crates/busbar-core-admin/src/v1/json/openapi.json"
[ -f "$paired" ] || paired="$CORE/crates/busbar/src/admin/v1/json/openapi.json"
[ -f "$paired" ] || paired="$CORE/dist/default/openapi.json"
[ -f "$paired" ] || { echo "paired core OpenAPI document is absent" >&2; exit 1; }
[ "$(jq -er .info.version "$paired")" = "$pin" ] || {
  echo "paired core spec does not match .busbar-core" >&2; exit 1;
}

# These tests read the refreshed JSON; compiling the hand-written client does not.
BUSBAR_SPEC="$PWD/openapi.json" cargo test --locked spec_contract -- --nocapture
BUSBAR_SPEC="$paired" cargo test --locked spec_contract -- --nocapture
cargo test --locked
cargo test --locked --no-default-features --features fips tls::tests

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

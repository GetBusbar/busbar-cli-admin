#!/usr/bin/env bash
# Shared by upstream refresh and tag publication. Every failure must stop the caller before it
# creates a tag or a draft release. Run from the busbar-admin checkout with the exact core sibling.
set -euo pipefail
unset GIT_INDEX_FILE GIT_DIR GIT_WORK_TREE
# Never honor local refs/replace/* substitutions when authenticating tags or verifying clean trees.
export GIT_NO_REPLACE_OBJECTS=1
CORE=${1:?path to the paired busbar checkout}
CORE=$(cd "$CORE" && pwd -P)
ROOT=$(pwd -P)
pin=$(tr -d ' \t\r\n' < .busbar-core)
[[ "$pin" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "invalid .busbar-core: $pin" >&2; exit 1; }
CORE_TAG=${2:-v$pin}
[ "$CORE_TAG" = "v$pin" ] || {
  echo "requested core tag $CORE_TAG does not match .busbar-core ($pin)" >&2; exit 1;
}
[ "$(jq -er .info.version openapi.json)" = "$pin" ] || {
  echo "openapi.json and .busbar-core disagree" >&2; exit 1;
}
ALLOWED_SIGNERS="$ROOT/release/allowed_signers"
[ -f "$ALLOWED_SIGNERS" ] && [ -s "$ALLOWED_SIGNERS" ] || {
  echo "authorized signers file is missing or empty: $ALLOWED_SIGNERS" >&2; exit 1;
}
SSH_KEYGEN=$(command -v ssh-keygen || true)
[ -n "$SSH_KEYGEN" ] && [ -x "$SSH_KEYGEN" ] || {
  echo "ssh-keygen is required to verify signed release tags" >&2; exit 1;
}

verify_ssh_signed_tag() {
  local repo=$1 tag=$2 expected_commit=$3 signers=$4
  local tag_type tag_target tag_raw
  tag_type=$(git -C "$repo" cat-file -t "refs/tags/$tag" 2>/dev/null || true)
  [ "$tag_type" = "tag" ] || {
    echo "$tag must be a signed annotated tag object (got: ${tag_type:-missing})" >&2; return 1;
  }
  tag_target=$(git -C "$repo" rev-parse "refs/tags/$tag^{commit}" 2>/dev/null || true)
  [ "$tag_target" = "$expected_commit" ] || {
    echo "$tag does not point to expected commit $expected_commit (got: ${tag_target:-missing})" >&2; return 1;
  }
  tag_raw=$(git -C "$repo" cat-file tag "refs/tags/$tag") || {
    echo "could not read tag object $tag" >&2; return 1;
  }
  printf '%s\n' "$tag_raw" | awk -v obj="$expected_commit" -v tname="$tag" '
    BEGIN { in_hdr = 1; got_obj = 0; got_type = 0; got_tag = 0; got_ssh = 0; bad_sig = 0 }
    in_hdr && $0 == "" { in_hdr = 0; next }
    in_hdr {
      if ($0 == "object " obj) got_obj = 1
      if ($0 == "type commit") got_type = 1
      if ($0 == "tag " tname) got_tag = 1
      next
    }
    /^-----BEGIN SSH SIGNATURE-----$/ { got_ssh = 1 }
    /^-----BEGIN (SIGNED MESSAGE|PGP SIGNATURE|PKCS7)-----$/ { bad_sig = 1 }
    END { exit (got_obj && got_type && got_tag && got_ssh && !bad_sig) ? 0 : 1 }
  ' || {
    echo "$tag failed SSH tag format or header verification (unsigned, non-SSH, or replayed tag)" >&2; return 1;
  }
  local verify_err
  if ! verify_err=$(git -C "$repo" \
    -c gpg.program=false \
    -c gpg.openpgp.program=false \
    -c gpg.x509.program=false \
    -c "gpg.ssh.program=$SSH_KEYGEN" \
    -c "gpg.ssh.allowedSignersFile=$signers" \
    verify-tag "refs/tags/$tag" 2>&1); then
    echo "$tag failed signature verification against authorized signers ($signers): $verify_err" >&2
    return 1
  fi
}

# Verify the paired core checkout is clean, at the exact requested release tag commit, and
# cryptographically authenticated against the independently committed release/allowed_signers
# trust file before qualifying either the spec or the built binary.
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
verify_ssh_signed_tag "$CORE" "$CORE_TAG" "$core_head" "$ALLOWED_SIGNERS" || exit 1
core_hidden_index=$(git -C "$CORE" -c core.fsmonitor=false -c core.ignoreStat=false ls-files -v | grep -v '^H ' || true)
[ -z "$core_hidden_index" ] || {
  echo "paired core checkout has hidden index flags (assume-unchanged or skip-worktree)" >&2; exit 1;
}
git -C "$CORE" -c core.fsmonitor=false -c core.ignoreStat=false diff --ignore-submodules=none --cached --quiet || {
  echo "paired core checkout has staged changes" >&2; exit 1;
}
git -C "$CORE" -c core.fsmonitor=false -c core.ignoreStat=false diff --ignore-submodules=none --quiet || {
  echo "paired core checkout has unstaged tracked changes" >&2; exit 1;
}
core_untracked=$(git -C "$CORE" -c core.fsmonitor=false -c core.untrackedCache=false ls-files --others --exclude=/target/ --exclude=/dist/default/target/)
[ -z "$core_untracked" ] || {
  echo "paired core checkout has untracked build inputs outside target/" >&2; exit 1;
}

paired_rel=""
for candidate in \
  "crates/busbar-core-admin/src/v1/json/openapi.json" \
  "crates/busbar/src/admin/v1/json/openapi.json" \
  "dist/default/openapi.json"; do
  if [ -f "$CORE/$candidate" ]; then
    paired_rel=$candidate
    break
  fi
done
[ -n "$paired_rel" ] || { echo "paired core OpenAPI document is absent" >&2; exit 1; }
paired="$CORE/$paired_rel"
git -C "$CORE" show "$core_head:$paired_rel" | cmp -s - "$paired" || {
  echo "paired core OpenAPI file differs from signed commit $core_head:$paired_rel" >&2; exit 1;
}
[ "$(jq -er .info.version "$paired")" = "$pin" ] || {
  echo "paired core spec does not match .busbar-core" >&2; exit 1;
}

# Isolate Cargo configuration discovery so developer-level `.cargo/config.toml` path/patch/source
# overrides (in $CARGO_HOME, $HOME/.cargo, or any ancestor directory above $ROOT or $CORE) can
# never substitute local dependencies during release qualification.
for tree in "$ROOT" "$CORE"; do
  anc=$(dirname "$(cd "$tree" && pwd -P)")
  while :; do
    for cfg in "$anc/.cargo/config" "$anc/.cargo/config.toml"; do
      if [ -e "$cfg" ]; then
        echo "refusing ancestor Cargo config outside signed checkout: $cfg" >&2
        exit 1
      fi
    done
    parent=$(dirname "$anc")
    [ "$parent" = "$anc" ] && break
    anc=$parent
  done
done
for v in $(env | awk -F= '$1 ~ /^(CARGO|CARGO_.*|RUSTC|RUSTC_.*|RUSTDOC|RUSTDOC_.*|RUSTFLAGS|RUSTDOCFLAGS|RUSTUP_TOOLCHAIN)$/ {print $1}'); do
  [ "$v" = CARGO_HOME ] || unset "$v"
done
read_toolchain_channel() {
  local toml=$1
  awk -F'"' '/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"[^"]+"/ { print $2; exit }' "$toml"
}
[ -f "$ROOT/rust-toolchain.toml" ] || {
  echo "missing pinned rust-toolchain.toml in $ROOT" >&2; exit 1;
}
admin_toolchain=$(read_toolchain_channel "$ROOT/rust-toolchain.toml")
[ -n "$admin_toolchain" ] || {
  echo "cannot parse pinned toolchain channel from $ROOT/rust-toolchain.toml" >&2; exit 1;
}
core_toolchain="$admin_toolchain"
if [ -f "$CORE/rust-toolchain.toml" ]; then
  core_toolchain=$(read_toolchain_channel "$CORE/rust-toolchain.toml")
  [ -n "$core_toolchain" ] || {
    echo "cannot parse pinned toolchain channel from $CORE/rust-toolchain.toml" >&2; exit 1;
  }
fi
# Explicitly export RUSTUP_TOOLCHAIN from the checked-in rust-toolchain.toml so any host-level
# `rustup override` directory binding cannot supersede the pinned compiler channel.
export RUSTUP_TOOLCHAIN="$admin_toolchain"
isolated_work=$(mktemp -d)
trap 'rm -rf "$isolated_work"' EXIT
isolated_cargo_home="$isolated_work/cargo-home"
isolated_admin_target="$isolated_work/target-admin"
isolated_core_target="$isolated_work/target-core"
# Use a completely fresh, unshared CARGO_HOME (no symlinked registry/cache, registry/src, or
# git/db from the invoking user's home) so Cargo fetches and SHA-256 verifies every dependency
# archive directly against Cargo.lock rather than trusting pre-existing cached archives.
mkdir -p "$isolated_cargo_home" "$isolated_admin_target" "$isolated_core_target"
export CARGO_HOME="$isolated_cargo_home"
export CARGO_TARGET_DIR="$isolated_admin_target"

# These tests read the refreshed JSON; compiling the hand-written client does not.
BUSBAR_SPEC="$PWD/openapi.json" cargo test --locked spec_contract -- --nocapture
BUSBAR_SPEC="$paired" cargo test --locked spec_contract -- --nocapture
# Refuse any divergence between the committed/downloaded openapi.json and the cryptographically
# authenticated paired core spec so a tampered or weakened release asset can never be committed.
cmp -s "$ROOT/openapi.json" "$paired" || {
  echo "openapi.json differs from the authenticated paired core OpenAPI document ($paired)" >&2
  exit 1
}
cargo test --locked
cargo clippy --locked --no-default-features --features fips --all-targets -- -D warnings
cargo test --locked --no-default-features --features fips

build_executable() {
  local directory=$1 binary=$2 target_dir=$3 toolchain=$4
  (cd "$directory" && RUSTUP_TOOLCHAIN="$toolchain" CARGO_TARGET_DIR="$target_dir" cargo build --release --locked --bin "$binary" --message-format=json) |
    jq -ern --arg binary "$binary" '
      reduce (inputs | select(.reason == "compiler-artifact" and .fresh == false and .target.name == $binary)
              | select(.target.kind | index("bin"))
              | .executable | select(type == "string" and length > 0)) as $path
        (null; if . == null then $path else error("multiple executables for " + $binary) end)
      // error("missing executable for " + $binary)'
}

admin=$(build_executable "$PWD" busbar-admin "$isolated_admin_target" "$admin_toolchain")
if [ -f "$CORE/dist/default/Cargo.toml" ]; then
  engine=$(build_executable "$CORE/dist/default" busbar "$isolated_core_target" "$core_toolchain")
else
  engine=$(build_executable "$CORE" busbar "$isolated_core_target" "$core_toolchain")
fi
bash scripts/integration.sh "$engine" "$admin"

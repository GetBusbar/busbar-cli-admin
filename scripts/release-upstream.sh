#!/usr/bin/env bash
# Refresh and qualify the exact upstream release before any commit, push or tag.
set -euo pipefail
unset GIT_INDEX_FILE GIT_DIR GIT_WORK_TREE
# Never honor local refs/replace/* substitutions when authenticating tags or verifying clean trees.
export GIT_NO_REPLACE_OBJECTS=1
NEW_RELEASE=0
if [ "${1:-}" = "--new-release" ]; then
  NEW_RELEASE=1
  shift
fi
CORE_TAG=${1:?core release tag}
CORE=${2:?path to the paired core checkout}
[[ "$CORE_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "core release tag must be vX.Y.Z: $CORE_TAG" >&2; exit 1;
}
CORE_VER=${CORE_TAG#v}
CORE=$(cd "$CORE" && pwd -P)
ROOT=$(pwd -P)
# The caller must provide exclusive write access for this entire run, from
# before these checks through completion or failure: release/qualification
# inputs (including paired-core inputs), this index, HEAD/branch and release
# tags, including other worktrees sharing refs. Git hooks must respect this
# precondition too. These checks do not enforce exclusivity or snapshot inputs.
# Refuse to run from a non-main branch so dev never fast-forwards main directly.
current_branch=$(git -C "$ROOT" symbolic-ref --quiet --short HEAD || true)
[ "$current_branch" = "main" ] || {
  echo "release-upstream.sh must run from main (got: ${current_branch:-detached})" >&2; exit 1;
}
# A release commit must never clobber or include pre-existing dirty edits or hidden index flags.
hidden_index=$(git -C "$ROOT" -c core.fsmonitor=false -c core.ignoreStat=false ls-files -v | grep -v '^H ' || true)
[ -z "$hidden_index" ] || {
  echo "hidden index flags (assume-unchanged or skip-worktree) must be cleared before releasing" >&2; exit 1;
}
git -C "$ROOT" -c core.fsmonitor=false -c core.ignoreStat=false diff --cached --quiet || {
  echo "staged changes must be unstaged before releasing" >&2; exit 1;
}
git -C "$ROOT" -c core.fsmonitor=false -c core.ignoreStat=false diff --quiet || {
  echo "tracked changes must be committed or otherwise preserved before releasing" >&2; exit 1;
}
untracked_inputs=$(git -C "$ROOT" -c core.fsmonitor=false -c core.untrackedCache=false ls-files --others --exclude=/target/)
[ -z "$untracked_inputs" ] || {
  echo "untracked inputs outside /target/ must be preserved outside the release checkout before releasing" >&2; exit 1;
}
ALLOWED_SIGNERS="$ROOT/release/allowed_signers"
[ -f "$ALLOWED_SIGNERS" ] && [ -s "$ALLOWED_SIGNERS" ] || {
  echo "authorized signers file is missing or empty: $ALLOWED_SIGNERS" >&2; exit 1;
}
SSH_KEYGEN=$(command -v ssh-keygen || true)
[ -n "$SSH_KEYGEN" ] && [ -x "$SSH_KEYGEN" ] || {
  echo "ssh-keygen is required to sign and verify release tags" >&2; exit 1;
}
candidate_commit=$(git -C "$ROOT" rev-parse HEAD)
fresh_dir=$(mktemp -d)
fresh="$fresh_dir/openapi.json"
orig_dir="$fresh_dir/orig"
mkdir -p "$orig_dir"
mutated=0
committed=0
cleanup() {
  local ec=$?
  trap - EXIT
  if [ "$committed" -eq 0 ] && [ "$mutated" -eq 1 ]; then
    git -C "$ROOT" reset -q HEAD -- openapi.json .busbar-core Cargo.toml Cargo.lock 2>/dev/null || true
    for file in openapi.json .busbar-core Cargo.toml Cargo.lock; do
      if [ -f "$orig_dir/$file" ]; then
        cp "$orig_dir/$file" "$ROOT/$file"
      else
        rm -f "$ROOT/$file"
      fi
    done
  fi
  rm -rf "$fresh_dir"
  exit "$ec"
}
trap cleanup EXIT

bump_manifest_version() {
  local version=$1
  local tmp="$fresh_dir/Cargo.toml.new"
  awk -v ver="$version" '
    BEGIN { in_pkg = 0; replaced = 0 }
    /^\[/ { in_pkg = ($0 == "[package]") }
    in_pkg && !replaced && /^version = "[^"]*"/ {
      print "version = \"" ver "\""
      replaced = 1
      next
    }
    { print }
    END { if (!replaced) exit 1 }
  ' "$ROOT/Cargo.toml" > "$tmp" || {
    echo "failed to update [package].version in Cargo.toml" >&2; return 1;
  }
  mv "$tmp" "$ROOT/Cargo.toml"
}

verify_release_tag() {
  local release=$1
  local release_commit=$2
  local tag_type tag_target tag_raw
  tag_type=$(git -C "$ROOT" cat-file -t "refs/tags/$release" 2>/dev/null || true)
  [ "$tag_type" = "tag" ] || {
    echo "$release must be a signed annotated tag object (got: ${tag_type:-missing})" >&2; return 1;
  }
  tag_target=$(git -C "$ROOT" rev-parse "refs/tags/$release^{commit}" 2>/dev/null || true)
  [ "$tag_target" = "$release_commit" ] || {
    echo "$release already points to a different revision" >&2; return 1;
  }
  tag_raw=$(git -C "$ROOT" cat-file tag "refs/tags/$release") || {
    echo "could not read tag object $release" >&2; return 1;
  }
  # Require exact tag header and an SSH signature block (rejecting unsigned, X.509/CMS, OpenPGP,
  # and renamed/replayed tag objects before invoking verify-tag).
  printf '%s\n' "$tag_raw" | awk -v obj="$release_commit" -v tname="$release" '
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
    echo "$release failed SSH tag format or header verification (unsigned, non-SSH, or replayed tag)" >&2; return 1;
  }
  local verify_err
  if ! verify_err=$(git -C "$ROOT" \
    -c gpg.program=false \
    -c gpg.openpgp.program=false \
    -c gpg.x509.program=false \
    -c "gpg.ssh.program=$SSH_KEYGEN" \
    -c "gpg.ssh.allowedSignersFile=$ALLOWED_SIGNERS" \
    verify-tag "refs/tags/$release" 2>&1); then
    echo "$release failed signature verification against authorized signers ($ALLOWED_SIGNERS): $verify_err" >&2
    return 1
  fi
}

publish_release() {
  local release=$1
  local release_commit=$2
  local release_tag_object
  if git -C "$ROOT" rev-parse -q --verify "refs/tags/$release" >/dev/null; then
    verify_release_tag "$release" "$release_commit" || exit 1
  else
    git -C "$ROOT" -c gpg.format=ssh -c "gpg.ssh.program=$SSH_KEYGEN" tag -s -m "release: $release" "$release" "$release_commit"
    if ! verify_release_tag "$release" "$release_commit"; then
      git -C "$ROOT" tag -d "$release" >/dev/null 2>&1 || true
      exit 1
    fi
  fi
  release_tag_object=$(git -C "$ROOT" rev-parse "refs/tags/$release")
  git -C "$ROOT" -c push.followTags=false push --atomic --no-follow-tags origin \
    "$release_commit:refs/heads/main" \
    "$release_tag_object:refs/tags/$release"
}

gh release download "$CORE_TAG" --repo GetBusbar/busbar \
  --pattern "busbar-openapi-v${CORE_VER}.json" --output "$fresh"
[ "$(jq -er .info.version "$fresh")" = "$CORE_VER" ] || {
  echo "downloaded spec does not match $CORE_TAG" >&2; exit 1;
}
for file in openapi.json .busbar-core Cargo.toml Cargo.lock; do
  [ ! -f "$ROOT/$file" ] || cp "$ROOT/$file" "$orig_dir/$file"
done
mutated=1
mv "$fresh" "$ROOT/openapi.json"
printf '%s\n' "$CORE_VER" > "$ROOT/.busbar-core"

if git -C "$ROOT" diff --quiet HEAD -- openapi.json .busbar-core; then
  current=$(awk '
    BEGIN { in_pkg = 0 }
    /^\[/ { in_pkg = ($0 == "[package]") }
    in_pkg && /^version = "[0-9]+\.[0-9]+\.[0-9]+"/ {
      sub(/^version = "/, ""); sub(/".*$/, ""); print "v" $0; exit
    }
  ' "$ROOT/Cargo.toml")
  [ -n "$current" ] || {
    echo "cannot determine current package version from Cargo.toml" >&2; exit 1;
  }
  # Retry publication of an already-committed release HEAD unless --new-release was requested AND
  # the exact verified local signed tag is already published on origin (in which case fall through
  # to bump and cut the next patch release).
  if [ "$(git -C "$ROOT" log -1 --format=%s)" = "release: $current — refresh openapi.json to busbar $CORE_TAG" ]; then
    already_published=0
    if [ "$NEW_RELEASE" -eq 1 ] \
      && git -C "$ROOT" rev-parse -q --verify "refs/tags/$current" >/dev/null 2>&1 \
      && verify_release_tag "$current" "$candidate_commit" >/dev/null 2>&1; then
      local_tag_obj=$(git -C "$ROOT" rev-parse "refs/tags/$current")
      if ! remote_tag_line=$(git -C "$ROOT" ls-remote --tags origin "refs/tags/$current"); then
        echo "failed to verify whether release tag $current is published on origin" >&2
        exit 1
      fi
      remote_tag_obj=$(printf '%s\n' "$remote_tag_line" | awk -v ref="refs/tags/$current" '$2 == ref { print $1; exit }')
      if [ -n "$remote_tag_obj" ] && [ "$remote_tag_obj" = "$local_tag_obj" ]; then
        already_published=1
      fi
    fi
    if [ "$already_published" -eq 0 ]; then
      bash scripts/qualify-release.sh "$CORE" "$CORE_TAG"
      [ "$(git -C "$ROOT" rev-parse HEAD)" = "$candidate_commit" ] || {
        echo "HEAD moved during release qualification" >&2; exit 1;
      }
      committed=1
      publish_release "$current" "$candidate_commit"
      echo "::notice::ensured publication of $current"
      exit 0
    fi
  fi
  if [ "$NEW_RELEASE" -eq 0 ]; then
    # Spec and core pin match HEAD, but HEAD is not the release commit (for example, a later
    # maintenance commit landed on main). Only treat this as an idempotent no-op when refs/tags/$current
    # exists locally, passes full SSH signature verification against release/allowed_signers, matches
    # the exact tag object ID published on origin, is an ancestor of HEAD, AND carries the exact same
    # openapi.json and .busbar-core as HEAD.
    published_commit=$(git -C "$ROOT" rev-parse -q --verify "refs/tags/$current^{commit}" 2>/dev/null) || {
      echo "spec and .busbar-core match $CORE_TAG, but local release tag $current is missing and HEAD is not the release commit (pass --new-release to cut the next patch version)" >&2
      exit 1
    }
    verify_release_tag "$current" "$published_commit" || exit 1
    local_tag_obj=$(git -C "$ROOT" rev-parse "refs/tags/$current")
    if ! remote_tag_line=$(git -C "$ROOT" ls-remote --tags origin "refs/tags/$current"); then
      echo "failed to verify whether release tag $current is published on origin" >&2
      exit 1
    fi
    remote_tag_obj=$(printf '%s\n' "$remote_tag_line" | awk -v ref="refs/tags/$current" '$2 == ref { print $1; exit }')
    if [ -z "$remote_tag_obj" ] || [ "$remote_tag_obj" != "$local_tag_obj" ]; then
      echo "spec and .busbar-core match $CORE_TAG, but verified release tag $current ($local_tag_obj) is not published on origin (got: ${remote_tag_obj:-missing})" >&2
      exit 1
    fi
    git -C "$ROOT" merge-base --is-ancestor "$published_commit" HEAD || {
      echo "verified release tag $current ($published_commit) is not an ancestor of HEAD" >&2
      exit 1
    }
    git -C "$ROOT" diff --quiet "$published_commit" HEAD -- openapi.json .busbar-core || {
      echo "release tag $current ($published_commit) was cut for a different openapi.json/.busbar-core than HEAD; pass --new-release to bump Cargo.toml and cut a new release" >&2
      exit 1
    }
    echo "::notice::spec, core pin, and verified published tag $current already current -> idempotent no-op"
    exit 0
  fi
fi

latest=$(
  {
    git -C "$ROOT" tag -l 'v*'
    git -C "$ROOT" ls-remote --tags --refs origin 'refs/tags/v*' | awk '{ sub(/^refs\/tags\//, "", $2); print $2 }'
  } | awk -F'[v.]' '/^v[0-9]+\.[0-9]+\.[0-9]+$/ { printf "%09d.%09d.%09d %s\n", $2, $3, $4, $0 }' \
    | LC_ALL=C sort -u | tail -n 1 | awk '{ print $2 }'
)
[[ "$latest" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || {
  echo "cannot derive a patch release from tag $latest" >&2; exit 1;
}
next="v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((10#${BASH_REMATCH[3]} + 1))"
if git -C "$ROOT" rev-parse -q --verify "refs/tags/$next" >/dev/null; then
  echo "derived next release tag $next already exists locally" >&2
  exit 1
fi
remote_next=$(git -C "$ROOT" ls-remote --tags origin "refs/tags/$next") || {
  echo "failed to query origin tags for $next" >&2
  exit 1
}
if printf '%s\n' "$remote_next" | awk -v r="refs/tags/$next" '$2 == r { found = 1 } END { exit !found }'; then
  echo "derived next release tag $next already exists on origin" >&2
  exit 1
fi
nver=${next#v}
bump_manifest_version "$nver"
# Re-sync ONLY the workspace root package version in Cargo.lock offline inside an isolated
# Cargo/Rust environment before qualification so qualify-release.sh builds and tests the exact
# post-bump manifest, lockfile, and binary version (and performs all isolated cargo test/clippy/
# integration checks without running an unisolated second cargo test afterward).
# Refuse ancestor `.cargo/config{,.toml}` files BEFORE running `cargo update --workspace` so an
# inherited registry replacement cannot influence lockfile synchronization or fallback fetches.
anc=$(dirname "$(cd "$ROOT" && pwd -P)")
while :; do
  for cfg in "$anc/.cargo/config" "$anc/.cargo/config.toml"; do
    if [ -e "$cfg" ]; then
      echo "refusing ancestor Cargo config outside release checkout: $cfg" >&2
      exit 1
    fi
  done
  parent=$(dirname "$anc")
  [ "$parent" = "$anc" ] && break
  anc=$parent
done
for v in $(env | awk -F= '$1 ~ /^(CARGO|CARGO_.*|RUSTC|RUSTC_.*|RUSTDOC|RUSTDOC_.*|RUSTFLAGS|RUSTDOCFLAGS|RUSTUP_TOOLCHAIN)$/ {print $1}'); do
  [ "$v" = CARGO_HOME ] || unset "$v"
done
[ -f "$ROOT/rust-toolchain.toml" ] || {
  echo "missing pinned rust-toolchain.toml in $ROOT" >&2; exit 1;
}
pinned_toolchain=$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"[^"]+"/ { print $2; exit }' "$ROOT/rust-toolchain.toml")
[ -n "$pinned_toolchain" ] || {
  echo "cannot parse pinned toolchain channel from $ROOT/rust-toolchain.toml" >&2; exit 1;
}
export RUSTUP_TOOLCHAIN="$pinned_toolchain"
orig_cargo_home="${CARGO_HOME:-$HOME/.cargo}"
isolated_cargo_home="$fresh_dir/cargo-home"
mkdir -p "$isolated_cargo_home/registry" "$isolated_cargo_home/git"
for sub in index cache; do
  [ -d "$orig_cargo_home/registry/$sub" ] && ln -s "$orig_cargo_home/registry/$sub" "$isolated_cargo_home/registry/$sub"
done
[ -d "$orig_cargo_home/git/db" ] && ln -s "$orig_cargo_home/git/db" "$isolated_cargo_home/git/db"
[ -e "$orig_cargo_home/bin" ] && ln -s "$orig_cargo_home/bin" "$isolated_cargo_home/bin"
if ! CARGO_HOME="$isolated_cargo_home" cargo update --workspace --offline; then
  CARGO_HOME="$isolated_cargo_home" cargo update --workspace
fi
bash scripts/qualify-release.sh "$CORE" "$CORE_TAG"
[ "$(git -C "$ROOT" rev-parse HEAD)" = "$candidate_commit" ] || {
  echo "HEAD moved during release qualification" >&2; exit 1;
}
git -C "$ROOT" diff --cached --quiet -- . ':!openapi.json' ':!.busbar-core' || {
  echo "unrelated staged changes must be unstaged before releasing" >&2; exit 1;
}
git -C "$ROOT" add openapi.json .busbar-core Cargo.toml Cargo.lock
git -C "$ROOT" commit -m "release: $next — refresh openapi.json to busbar $CORE_TAG"
committed=1
release_commit=$(git -C "$ROOT" rev-parse HEAD)
publish_release "$next" "$release_commit"
echo "::notice::pushed $next — the internal release pipeline qualifies and builds the binaries"

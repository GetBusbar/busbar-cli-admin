#!/usr/bin/env bash
# Cargo's reported artifacts are authoritative across custom targets and core layouts,
# and qualification must establish the exact cryptographically authenticated paired core
# release tag and clean build inputs first.
set -euo pipefail
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export ARTIFACT_WORK="$WORK"
mkdir -p "$WORK/bin" "$WORK/client/scripts" "$WORK/client/release" "$WORK/core/crates/busbar-core-admin/src/v1/json"
cp "$ROOT/scripts/qualify-release.sh" "$WORK/client/scripts/"
cp "$ROOT/rust-toolchain.toml" "$WORK/client/rust-toolchain.toml"
export EXPECTED_TOOLCHAIN
EXPECTED_TOOLCHAIN=$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"[^"]+"/ { print $2; exit }' "$ROOT/rust-toolchain.toml")
printf '1.6.0\n' > "$WORK/client/.busbar-core"
printf '{"info":{"version":"1.6.0"}}\n' > "$WORK/client/openapi.json"
cp "$WORK/client/openapi.json" "$WORK/core/crates/busbar-core-admin/src/v1/json/openapi.json"

ssh-keygen -q -t ed25519 -N "" -f "$WORK/k1"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/k2"
printf 'busbar-release namespaces="git" %s\n' "$(cat "$WORK/k1.pub")" > "$WORK/client/release/allowed_signers"

git -C "$WORK/core" init -q
git -C "$WORK/core" config core.hooksPath /dev/null
git -C "$WORK/core" config user.email fixture@example.invalid
git -C "$WORK/core" config user.name Fixture
git -C "$WORK/core" config gpg.format ssh
git -C "$WORK/core" config user.signingkey "$WORK/k1"
git -C "$WORK/core" add .
git -C "$WORK/core" commit -qm "core 1.6.0"
git -C "$WORK/core" tag -s -m "release: v1.6.0" v1.6.0

cat > "$WORK/bin/cargo" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s: %s\n' "$PWD" "$*" >> "$ARTIFACT_WORK/calls"
# Inherited compiler/toolchain overrides must be stripped and CARGO_TARGET_DIR isolated outside checkouts.
[ -z "${RUSTC:-}" ] || { echo "inherited RUSTC leaked into cargo: $RUSTC" >&2; exit 9; }
[ "${RUSTUP_TOOLCHAIN:-}" = "$EXPECTED_TOOLCHAIN" ] || { echo "RUSTUP_TOOLCHAIN mismatch: got '${RUSTUP_TOOLCHAIN:-}', want '$EXPECTED_TOOLCHAIN'" >&2; exit 9; }
[ -n "${CARGO_TARGET_DIR:-}" ] || { echo "missing isolated CARGO_TARGET_DIR" >&2; exit 9; }
[ -n "${CARGO_HOME:-}" ] && [ ! -e "$CARGO_HOME/registry/cache" ] && [ ! -e "$CARGO_HOME/git/db" ] \
  || { echo "CARGO_HOME reused unverified host cache: $CARGO_HOME" >&2; exit 9; }
case "$CARGO_TARGET_DIR" in
  "$ARTIFACT_WORK/client"*|"$ARTIFACT_WORK/core"*) echo "unisolated CARGO_TARGET_DIR: $CARGO_TARGET_DIR" >&2; exit 9 ;;
esac
[ "$1" = build ] || exit 0
[ "$*" = "build --release --locked --bin $5 --message-format=json" ] || exit 3
printf '{"reason":"compiler-artifact","fresh":false,"target":{"name":"dependency","kind":["lib"]},"executable":null}\n'
scenario=valid
[ "$5" != "$ARTIFACT_BINARY" ] || scenario=$ARTIFACT_CASE
[ "$scenario" != missing ] || exit 0
fresh=false
[ "$scenario" != stale ] || fresh=true
printf '{"reason":"compiler-artifact","fresh":%s,"target":{"name":"%s","kind":["bin"]},"executable":"%s/custom target/triple/release/%s"}\n' "$fresh" "$5" "$ARTIFACT_WORK" "$5"
if [ "$scenario" = ambiguous ]; then
  printf '{"reason":"compiler-artifact","fresh":false,"target":{"name":"%s","kind":["bin"]},"executable":"/another/%s"}\n' "$5" "$5"
fi
[ "$scenario" != failed ] || exit 41
SH
cat > "$WORK/client/scripts/integration.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[ "$1" = "$ARTIFACT_WORK/custom target/triple/release/busbar" ]
[ "$2" = "$ARTIFACT_WORK/custom target/triple/release/busbar-admin" ]
printf 'integration\n' >> "$ARTIFACT_WORK/calls"
SH
chmod +x "$WORK/bin/cargo"
export PATH="$WORK/bin:$PATH"

# Negative controls: mismatched HEAD, unsigned/forged/replayed core tag, dirty tracked/staged edits,
# untracked build inputs, and missing release tag must all be refused BEFORE any cargo call.
export ARTIFACT_BINARY=busbar-admin ARTIFACT_CASE=valid

# 1. Extra commit past v1.6.0 with the same spec version 1.6.0
printf 'drift\n' > "$WORK/core/drift.txt"
git -C "$WORK/core" add drift.txt
git -C "$WORK/core" commit -qm "untagged drift"
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
  echo "qualify-release accepted core HEAD diverging from v1.6.0" >&2; exit 1
fi
grep -q 'does not match v1.6.0' "$WORK/output"
[ ! -s "$WORK/calls" ]
git -C "$WORK/core" reset -q --hard v1.6.0

# 2. Locally assigned unsigned lightweight v1.6.0 tag at HEAD
git -C "$WORK/core" tag -d v1.6.0 >/dev/null
git -C "$WORK/core" tag v1.6.0 HEAD
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
  echo "qualify-release accepted unsigned lightweight core tag" >&2; exit 1
fi
grep -q 'must be a signed annotated tag object' "$WORK/output"
[ ! -s "$WORK/calls" ]

# 3. Core tag signed by unauthorized key k2 (even with a poisoned repo-local gpg.ssh.program=true
# or an inherited BUSBAR_ALLOWED_SIGNERS env var pointing at a file authorizing k2)
printf 'busbar-release namespaces="git" %s\n' "$(cat "$WORK/k2.pub")" > "$WORK/rogue_signers"
git -C "$WORK/core" tag -d v1.6.0 >/dev/null
git -C "$WORK/core" -c user.signingkey="$WORK/k2" tag -s -m "forged" v1.6.0 HEAD
git -C "$WORK/core" config gpg.ssh.program true
: > "$WORK/calls"
if (cd "$WORK/client" && BUSBAR_ALLOWED_SIGNERS="$WORK/rogue_signers" bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
  echo "qualify-release accepted core tag signed by unauthorized key or honored BUSBAR_ALLOWED_SIGNERS" >&2; exit 1
fi
grep -q 'failed signature verification' "$WORK/output"
[ ! -s "$WORK/calls" ]
git -C "$WORK/core" config --unset gpg.ssh.program

# 4. Replayed tag object: valid k1-signed v1.5.0 tag assigned to refs/tags/v1.6.0
git -C "$WORK/core" tag -d v1.6.0 >/dev/null
git -C "$WORK/core" -c user.signingkey="$WORK/k1" tag -s -m "release: v1.5.0" v1.5.0 HEAD
v150_obj=$(git -C "$WORK/core" rev-parse refs/tags/v1.5.0)
git -C "$WORK/core" update-ref refs/tags/v1.6.0 "$v150_obj"
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
  echo "qualify-release accepted replayed v1.5.0 tag object as v1.6.0" >&2; exit 1
fi
grep -q 'failed SSH tag format or header verification' "$WORK/output"
[ ! -s "$WORK/calls" ]
git -C "$WORK/core" tag -d v1.5.0 v1.6.0 >/dev/null
git -C "$WORK/core" -c user.signingkey="$WORK/k1" tag -s -m "release: v1.6.0" v1.6.0 HEAD

# 5. Unstaged tracked modification in paired core
printf '{"info":{"version":"1.6.0"},"extra":true}\n' > "$WORK/core/crates/busbar-core-admin/src/v1/json/openapi.json"
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
  echo "qualify-release accepted dirty tracked paired core" >&2; exit 1
fi
grep -q 'unstaged tracked changes' "$WORK/output"
[ ! -s "$WORK/calls" ]

# 6. Staged change in paired core
git -C "$WORK/core" add crates/busbar-core-admin/src/v1/json/openapi.json
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
  echo "qualify-release accepted staged change in paired core" >&2; exit 1
fi
grep -q 'staged changes' "$WORK/output"
[ ! -s "$WORK/calls" ]
git -C "$WORK/core" reset -q --hard v1.6.0

# 7. Untracked build input outside target/ in paired core
printf 'sneaky\n' > "$WORK/core/untracked.rs"
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
  echo "qualify-release accepted untracked input in paired core" >&2; exit 1
fi
grep -q 'untracked build inputs' "$WORK/output"
[ ! -s "$WORK/calls" ]
rm -f "$WORK/core/untracked.rs"

# 8. Missing release tag in paired core
git -C "$WORK/core" tag -d v1.6.0 >/dev/null
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
  echo "qualify-release accepted paired core missing v1.6.0 tag" >&2; exit 1
fi
grep -q 'missing release tag v1.6.0' "$WORK/output"
[ ! -s "$WORK/calls" ]
git -C "$WORK/core" -c user.signingkey="$WORK/k1" tag -s -m "release: v1.6.0" v1.6.0 HEAD

# 9. Downloaded/client openapi.json matches .info.version (1.6.0) yet differs in content from the
# SSH-signed paired core OpenAPI document -> must be refused before cargo build or integration.
printf '{"info":{"version":"1.6.0"},"tampered":true}\n' > "$WORK/client/openapi.json"
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
  echo "qualify-release accepted openapi.json diverging from authenticated paired core spec" >&2; exit 1
fi
grep -q 'differs from the authenticated paired core OpenAPI document' "$WORK/output"
if grep -q ': build ' "$WORK/calls" || grep -qx integration "$WORK/calls"; then
  echo "divergent openapi.json reached build or integration" >&2; exit 1
fi
cp "$WORK/core/crates/busbar-core-admin/src/v1/json/openapi.json" "$WORK/client/openapi.json"

# 10. Local Git replacement ref (`refs/replace/*`) substituting the signed tag commit with a
# tampered tree whose worktree matches the replacement must be ignored (GIT_NO_REPLACE_OBJECTS=1)
# and refused as dirty before any cargo call.
real_core_commit=$(git -C "$WORK/core" rev-parse HEAD)
git -C "$WORK/core" checkout -q --detach HEAD
printf 'substituted-backdoor\n' > "$WORK/core/backdoor.txt"
git -C "$WORK/core" add backdoor.txt
git -C "$WORK/core" commit -qm "replacement commit"
fake_core_commit=$(git -C "$WORK/core" rev-parse HEAD)
git -C "$WORK/core" checkout -q "$real_core_commit"
git -C "$WORK/core" replace "$real_core_commit" "$fake_core_commit"
git -C "$WORK/core" checkout -q --force "$real_core_commit"
# Sanity: without GIT_NO_REPLACE_OBJECTS, the worktree looks clean while carrying backdoor.txt.
[ -f "$WORK/core/backdoor.txt" ]
git -C "$WORK/core" diff --quiet
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
  echo "qualify-release validated a git-replace substituted paired core tree" >&2; exit 1
fi
grep -Eq 'staged changes|unstaged tracked changes|untracked build inputs' "$WORK/output"
[ ! -s "$WORK/calls" ]
git -C "$WORK/core" replace -d "$real_core_commit"
rm -f "$WORK/core/backdoor.txt"
git -C "$WORK/core" reset -q --hard "$real_core_commit"

# 11. Tracked modifications hidden behind git assume-unchanged or skip-worktree index flags
# must be detected and refused before any cargo call.
for flag in assume-unchanged skip-worktree; do
  git -C "$WORK/core" update-index "--$flag" crates/busbar-core-admin/src/v1/json/openapi.json
  printf '{"info":{"version":"1.6.0"},"hidden":"%s"}\n' "$flag" \
    > "$WORK/core/crates/busbar-core-admin/src/v1/json/openapi.json"
  # Sanity: plain git diff reports clean despite the modified tracked file.
  git -C "$WORK/core" diff --quiet
  : > "$WORK/calls"
  if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
    echo "qualify-release validated a paired core checkout with $flag modification" >&2; exit 1
  fi
  grep -q 'hidden index flags' "$WORK/output"
  [ ! -s "$WORK/calls" ]
  git -C "$WORK/core" update-index "--no-$flag" crates/busbar-core-admin/src/v1/json/openapi.json
  git -C "$WORK/core" checkout -q -- crates/busbar-core-admin/src/v1/json/openapi.json
done

for layout in root dist; do
  if [ "$layout" = dist ]; then
    mkdir -p "$WORK/core/dist/default"
    touch "$WORK/core/dist/default/Cargo.toml"
    git -C "$WORK/core" add dist/default/Cargo.toml
    git -C "$WORK/core" commit -qm "add dist layout"
    git -C "$WORK/core" tag -d v1.6.0 >/dev/null
    git -C "$WORK/core" -c user.signingkey="$WORK/k1" tag -s -m "release: v1.6.0" v1.6.0 HEAD
  fi
  for binary in busbar-admin busbar; do
  export ARTIFACT_BINARY=$binary
  for scenario in valid missing stale ambiguous failed; do
    export ARTIFACT_CASE=$scenario
    : > "$WORK/calls"
    if (cd "$WORK/client" && RUSTC=/rogue/rustc RUSTUP_TOOLCHAIN=rogue bash scripts/qualify-release.sh "$WORK/core" v1.6.0) > "$WORK/output" 2>&1; then
      [ "$scenario" = valid ] || { echo "$scenario accepted" >&2; exit 1; }
      grep -qx integration "$WORK/calls"
      grep -Fq -- 'clippy --locked --no-default-features --features fips --all-targets -- -D warnings' "$WORK/calls"
      grep -Fq -- 'test --locked --no-default-features --features fips' "$WORK/calls"
      [ "$(grep -c ': build ' "$WORK/calls")" = 2 ]
      if [ "$layout" = dist ]; then core_dir="$(cd "$WORK/core" && pwd -P)/dist/default"; else core_dir="$(cd "$WORK/core" && pwd -P)"; fi
      grep -Fxq "$core_dir: build --release --locked --bin busbar --message-format=json" "$WORK/calls"
    else
      [ "$scenario" != valid ] || { cat "$WORK/output"; exit 1; }
      if grep -qx integration "$WORK/calls"; then echo "$scenario reached integration" >&2; exit 1; fi
      if [ "$binary" = busbar-admin ]; then builds=1; else builds=2; fi
      [ "$(grep -c ': build ' "$WORK/calls")" = "$builds" ]
    fi
  done
  done
done

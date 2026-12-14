#!/usr/bin/env bash
# Exercise the real index and working tree on main: preflight guards refuse dirty/staged/untracked
# states, pre-commit failures roll back to a clean retryable checkout, and a clean main checkout
# performs a portable version bump, signed tag, and atomic push.
set -euo pipefail
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export STAGED_WORK="$WORK" REAL_GIT
REAL_GIT=$(command -v git)
mkdir -p "$WORK/bin" "$WORK/client/scripts" "$WORK/client/release" "$WORK/core"
cp "$ROOT/scripts/release-upstream.sh" "$WORK/client/scripts/"
cp "$ROOT/rust-toolchain.toml" "$WORK/client/rust-toolchain.toml"
export EXPECTED_TOOLCHAIN
EXPECTED_TOOLCHAIN=$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"[^"]+"/ { print $2; exit }' "$ROOT/rust-toolchain.toml")

ssh-keygen -q -t ed25519 -N "" -f "$WORK/k1"
printf 'busbar-release namespaces="git" %s\n' "$(cat "$WORK/k1.pub")" > "$WORK/client/release/allowed_signers"

cat > "$WORK/client/scripts/qualify-release.sh" <<'SH'
#!/usr/bin/env bash
expected_ver=${STAGED_EXPECT_VER:-0.2.4}
grep -qx "version = \"$expected_ver\"" Cargo.toml || {
  echo "qualify-release.sh ran before Cargo.toml was bumped to $expected_ver" >&2
  exit 19
}
printf 'qualified\n' >> "$STAGED_WORK/calls"
if [ "${STAGED_FAIL_QUALIFY:-0}" = 1 ]; then
  echo "simulated qualification failure" >&2
  exit 17
fi
SH
cat > "$WORK/bin/gh" <<'SH'
#!/usr/bin/env bash
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output ]; then cp "$STAGED_WORK/spec.json" "$2"; exit 0; fi
  shift
done
exit 2
SH
cat > "$WORK/bin/cargo" <<'SH'
#!/usr/bin/env bash
[ -z "${RUSTC:-}" ] || { echo "inherited RUSTC leaked into release-upstream cargo: $RUSTC" >&2; exit 19; }
[ "${RUSTUP_TOOLCHAIN:-}" = "$EXPECTED_TOOLCHAIN" ] || { echo "RUSTUP_TOOLCHAIN mismatch in release-upstream cargo: got '${RUSTUP_TOOLCHAIN:-}', want '$EXPECTED_TOOLCHAIN'" >&2; exit 19; }
if [ "${STAGED_FAIL_CARGO:-0}" = 1 ]; then
  echo "simulated cargo failure" >&2
  exit 18
fi
exit 0
SH
cat > "$WORK/bin/git" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
args=("$@")
sub=""
i=0
while [ "$i" -lt "${#args[@]}" ]; do
  a="${args[$i]}"
  case "$a" in
    -C|-c) i=$((i + 2)) ;;
    -*) i=$((i + 1)) ;;
    *) sub="$a"; break ;;
  esac
done
if [ "$sub" = push ]; then printf 'pushed\n' >> "$STAGED_WORK/calls"; exit 0; fi
if [ "$sub" = ls-remote ]; then
  if [ -n "${STAGED_REMOTE_TAG_OID:-}" ]; then
    printf '%s\trefs/tags/%s\n' "$STAGED_REMOTE_TAG_OID" "${STAGED_REMOTE_TAG_NAME:-v0.2.4}"
  fi
  exit 0
fi
exec "$REAL_GIT" "${args[@]}"
SH
chmod +x "$WORK/bin/"*
export PATH="$WORK/bin:$PATH"

git -C "$WORK/client" init -q
git -C "$WORK/client" symbolic-ref HEAD refs/heads/main
git -C "$WORK/client" config core.hooksPath /dev/null
git -C "$WORK/client" config user.email fixture@example.invalid
git -C "$WORK/client" config user.name Fixture
git -C "$WORK/client" config gpg.format ssh
git -C "$WORK/client" config user.signingkey "$WORK/k1"
printf '[package]\nversion = "0.2.3"\n' > "$WORK/client/Cargo.toml"
printf 'lock\n' > "$WORK/client/Cargo.lock"
printf '1.5.0\n' > "$WORK/client/.busbar-core"
printf '{"info":{"version":"1.5.0"}}\n' > "$WORK/client/openapi.json"
git -C "$WORK/client" add .
git -C "$WORK/client" commit -qm initial
git -C "$WORK/client" tag -s -m "release: v0.2.3" v0.2.3
printf '{"info":{"version":"1.6.0"}}\n' > "$WORK/spec.json"

# 1. Staged changes are refused in preflight before qualification.
printf 'private work\n' > "$WORK/client/unrelated"
git -C "$WORK/client" add unrelated
if (cd "$WORK/client" && RUSTC=/rogue/rustc RUSTUP_TOOLCHAIN=rogue bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/refusal.log" 2>&1; then
  echo 'release accepted staged work' >&2; exit 1
fi
grep -q 'staged changes must be unstaged before releasing' "$WORK/refusal.log"
[ ! -e "$WORK/calls" ]

# 2. Untracked inputs outside /target/ are refused in preflight.
git -C "$WORK/client" reset -q -- unrelated
if (cd "$WORK/client" && RUSTC=/rogue/rustc RUSTUP_TOOLCHAIN=rogue bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/untracked.log" 2>&1; then
  echo 'release accepted untracked input' >&2; exit 1
fi
grep -q 'untracked inputs outside /target/' "$WORK/untracked.log"
[ ! -e "$WORK/calls" ]
rm -f "$WORK/client/unrelated"

# 3. Pre-commit failure (during cargo lockfile sync AND during qualification after Cargo.toml/
# openapi.json/.busbar-core changed) rolls back all mutated files cleanly and stays retryable.
if (cd "$WORK/client" && STAGED_FAIL_CARGO=1 bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/rollback.log" 2>&1; then
  echo 'release succeeded despite cargo failure' >&2; exit 1
fi
git -C "$WORK/client" diff --quiet
git -C "$WORK/client" diff --cached --quiet
[ "$(cat "$WORK/client/.busbar-core")" = 1.5.0 ]
grep -qx 'version = "0.2.3"' "$WORK/client/Cargo.toml"

: > "$WORK/calls"
if (cd "$WORK/client" && STAGED_FAIL_QUALIFY=1 bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/rollback-qualify.log" 2>&1; then
  echo 'release succeeded despite qualification failure' >&2; exit 1
fi
grep -qx qualified "$WORK/calls"
git -C "$WORK/client" diff --quiet
git -C "$WORK/client" diff --cached --quiet
[ "$(cat "$WORK/client/.busbar-core")" = 1.5.0 ]
grep -qx 'version = "0.2.3"' "$WORK/client/Cargo.toml"

# 4. Immediate retry on the clean checkout succeeds with portable manifest edit and signed tag.
: > "$WORK/calls"
(cd "$WORK/client" && RUSTC=/rogue/rustc RUSTUP_TOOLCHAIN=rogue bash scripts/release-upstream.sh v1.6.0 "$WORK/core")
grep -qx qualified "$WORK/calls"
grep -qx pushed "$WORK/calls"
[ "$(git -C "$WORK/client" log -1 --format=%s)" = 'release: v0.2.4 — refresh openapi.json to busbar v1.6.0' ]
if git -C "$WORK/client" ls-tree --name-only HEAD | grep -x unrelated >/dev/null; then echo "release committed unrelated work" >&2; exit 1; fi
# The release commit carries the bumped version and every refreshed file, and the signed tag names it.
git -C "$WORK/client" show HEAD:Cargo.toml | grep -x 'version = "0.2.4"' >/dev/null
[ "$(git -C "$WORK/client" show HEAD:.busbar-core)" = 1.6.0 ]
git -C "$WORK/client" show HEAD:openapi.json | grep '"1.6.0"' >/dev/null
[ "$(git -C "$WORK/client" cat-file -t refs/tags/v0.2.4)" = tag ]
[ "$(git -C "$WORK/client" rev-parse 'refs/tags/v0.2.4^{commit}')" = "$(git -C "$WORK/client" rev-parse HEAD)" ]
git -C "$WORK/client" -c gpg.program=false -c gpg.x509.program=false -c "gpg.ssh.allowedSignersFile=$WORK/client/release/allowed_signers" \
  verify-tag refs/tags/v0.2.4 >/dev/null 2>&1

# 5. Pre-refreshed main (openapi.json and .busbar-core already at 1.6.0 while Cargo.toml is still
# 0.2.3 and v0.2.3 is an older lightweight tag on 1.5.0) cuts v0.2.4 cleanly with --new-release.
git -C "$WORK/client" reset -q --hard HEAD~1
git -C "$WORK/client" tag -d v0.2.3 v0.2.4 >/dev/null
git -C "$WORK/client" tag v0.2.3 HEAD
printf '1.6.0\n' > "$WORK/client/.busbar-core"
cp "$WORK/spec.json" "$WORK/client/openapi.json"
git -C "$WORK/client" add .busbar-core openapi.json
git -C "$WORK/client" commit -qm "chore: pre-refresh openapi.json to 1.6.0"
: > "$WORK/calls"
(cd "$WORK/client" && bash scripts/release-upstream.sh --new-release v1.6.0 "$WORK/core")
grep -qx qualified "$WORK/calls"
grep -qx pushed "$WORK/calls"
git -C "$WORK/client" show HEAD:Cargo.toml | grep -x 'version = "0.2.4"' >/dev/null
git -C "$WORK/client" -c gpg.program=false -c gpg.x509.program=false -c "gpg.ssh.allowedSignersFile=$WORK/client/release/allowed_signers" \
  verify-tag refs/tags/v0.2.4 >/dev/null 2>&1

# 6a. Retrying --new-release on an already-committed release HEAD whose tag is NOT yet on origin
# (e.g. after a failed push) republishes v0.2.4 and never skips ahead to v0.2.5.
: > "$WORK/calls"
(cd "$WORK/client" && STAGED_REMOTE_TAG_OID="" bash scripts/release-upstream.sh --new-release v1.6.0 "$WORK/core")
grep -qx qualified "$WORK/calls"
grep -qx pushed "$WORK/calls"
git -C "$WORK/client" show HEAD:Cargo.toml | grep -x 'version = "0.2.4"' >/dev/null
if git -C "$WORK/client" rev-parse -q --verify refs/tags/v0.2.5 >/dev/null; then
  echo 'retrying --new-release skipped ahead to v0.2.5 instead of republishing v0.2.4' >&2; exit 1
fi

# 6b. Running --new-release on a release HEAD whose verified tag IS already published on origin
# cuts the next patch release (v0.2.5) instead of silently exiting without cutting a release.
v024_obj=$(git -C "$WORK/client" rev-parse refs/tags/v0.2.4)
: > "$WORK/calls"
(cd "$WORK/client" && STAGED_EXPECT_VER=0.2.5 STAGED_REMOTE_TAG_OID="$v024_obj" bash scripts/release-upstream.sh --new-release v1.6.0 "$WORK/core")
grep -qx qualified "$WORK/calls"
grep -qx pushed "$WORK/calls"
git -C "$WORK/client" show HEAD:Cargo.toml | grep -x 'version = "0.2.5"' >/dev/null
git -C "$WORK/client" -c gpg.program=false -c gpg.x509.program=false -c "gpg.ssh.allowedSignersFile=$WORK/client/release/allowed_signers" \
  verify-tag refs/tags/v0.2.5 >/dev/null 2>&1

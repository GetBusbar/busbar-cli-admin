#!/usr/bin/env bash
# Retry an interrupted publication without invoking cargo or a remote service, verifying branch
# preflight and cryptographic SSH tag signature + authorized signer enforcement on every path.
set -euo pipefail
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export RETRY_WORK="$WORK" REAL_GIT
REAL_GIT=$(command -v git)
mkdir -p "$WORK/bin" "$WORK/client/scripts" "$WORK/client/release" "$WORK/core"
cp "$ROOT/scripts/release-upstream.sh" "$WORK/client/scripts/"
printf '{"info":{"version":"1.6.0"}}\n' > "$WORK/spec.json"

# Generate authorized (k1) and unauthorized (k2) SSH signing keys.
ssh-keygen -q -t ed25519 -N "" -f "$WORK/k1"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/k2"
printf 'busbar-release namespaces="git" %s\n' "$(cat "$WORK/k1.pub")" > "$WORK/client/release/allowed_signers"

cat > "$WORK/bin/gh" <<'EOF'
#!/usr/bin/env bash
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output ]; then cp "$RETRY_WORK/spec.json" "$2"; exit 0; fi
  shift
done
exit 2
EOF
cat > "$WORK/bin/git" <<'EOF'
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
if [ "$sub" = push ]; then
  printf 'push %s\n' "${args[*]:$((i + 1))}" >> "$RETRY_WORK/calls"
  exit 0
fi
if [ "$sub" = ls-remote ]; then
  printf 'ls-remote %s\n' "${args[*]:$((i + 1))}" >> "$RETRY_WORK/calls"
  if [ -n "${RETRY_REMOTE_TAG_OID:-}" ]; then
    printf '%s\trefs/tags/v0.2.4\n' "$RETRY_REMOTE_TAG_OID"
  fi
  exit 0
fi
exec "$REAL_GIT" "${args[@]}"
EOF
cat > "$WORK/client/scripts/qualify-release.sh" <<'EOF'
#!/usr/bin/env bash
printf 'qualified %s\n' "$*" >> "$RETRY_WORK/calls"
EOF
chmod +x "$WORK/bin/gh" "$WORK/bin/git"
export PATH="$WORK/bin:$PATH"

# Set up a real Git repository on main with a prior commit and an unpushed release commit.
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
git -C "$WORK/client" commit -qm "initial"
prev_commit=$(git -C "$WORK/client" rev-parse HEAD)

printf '[package]\nversion = "0.2.4"\n' > "$WORK/client/Cargo.toml"
printf '1.6.0\n' > "$WORK/client/.busbar-core"
cp "$WORK/spec.json" "$WORK/client/openapi.json"
git -C "$WORK/client" add Cargo.toml .busbar-core openapi.json
git -C "$WORK/client" commit -qm "release: v0.2.4 — refresh openapi.json to busbar v1.6.0"
release_commit=$(git -C "$WORK/client" rev-parse HEAD)

# 1. Non-main branch is refused before qualification.
git -C "$WORK/client" checkout -qb dev
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/branch.log" 2>&1; then
  echo 'release accepted non-main branch' >&2; exit 1
fi
grep -q 'must run from main' "$WORK/branch.log"
[ ! -s "$WORK/calls" ]
git -C "$WORK/client" checkout -q main
git -C "$WORK/client" branch -D dev >/dev/null

# 2. Retry with no existing tag creates a signed annotated tag, verifies it, and pushes atomically.
: > "$WORK/calls"
(cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core")
tag_obj=$(git -C "$WORK/client" rev-parse refs/tags/v0.2.4)
[ "$(git -C "$WORK/client" cat-file -t refs/tags/v0.2.4)" = "tag" ]
[ "$tag_obj" != "$release_commit" ]
grep -q '^qualified ' "$WORK/calls"
grep -qx "push --atomic --no-follow-tags origin ${release_commit}:refs/heads/main ${tag_obj}:refs/tags/v0.2.4" "$WORK/calls"

# 3. Retry with an already-signed authorized tag at release_commit verifies and pushes atomically.
: > "$WORK/calls"
(cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core")
grep -qx "push --atomic --no-follow-tags origin ${release_commit}:refs/heads/main ${tag_obj}:refs/tags/v0.2.4" "$WORK/calls"

# 4. Existing tag pointing to a different revision is refused before push.
git -C "$WORK/client" tag -d v0.2.4 >/dev/null
git -C "$WORK/client" -c gpg.format=ssh -c user.signingkey="$WORK/k1" tag -s -m "wrong" v0.2.4 "$prev_commit"
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/mismatch.log" 2>&1; then
  echo 'retry accepted a tag at a different revision' >&2; exit 1
fi
grep -q 'already points to a different revision' "$WORK/mismatch.log"
if grep -q '^push' "$WORK/calls"; then echo 'mismatched retry pushed' >&2; exit 1; fi

# 5. Existing lightweight (unsigned) tag at release_commit is refused before push.
git -C "$WORK/client" tag -d v0.2.4 >/dev/null
git -C "$WORK/client" tag v0.2.4 "$release_commit"
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/lightweight.log" 2>&1; then
  echo 'retry accepted a lightweight unsigned tag' >&2; exit 1
fi
grep -q 'must be a signed annotated tag object' "$WORK/lightweight.log"
if grep -q '^push' "$WORK/calls"; then echo 'lightweight retry pushed' >&2; exit 1; fi

# 6. Existing unsigned annotated tag at release_commit is refused before push.
git -C "$WORK/client" tag -d v0.2.4 >/dev/null
git -C "$WORK/client" tag -a -m "unsigned" v0.2.4 "$release_commit"
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/unsigned.log" 2>&1; then
  echo 'retry accepted an unsigned annotated tag' >&2; exit 1
fi
grep -q 'failed SSH tag format or header verification' "$WORK/unsigned.log"
if grep -q '^push' "$WORK/calls"; then echo 'unsigned annotated retry pushed' >&2; exit 1; fi

# 7. Existing X.509/CMS-formatted tag at release_commit is refused even if gpg.x509.program would
# otherwise accept it (R2-M3 negative control).
git -C "$WORK/client" tag -d v0.2.4 >/dev/null
x509_obj=$(
  printf 'object %s\ntype commit\ntag v0.2.4\ntagger Fixture <fixture@example.invalid> 1700000000 +0000\n\nrelease: v0.2.4\n-----BEGIN SIGNED MESSAGE-----\nfake-cms\n-----END SIGNED MESSAGE-----\n' "$release_commit" |
    git -C "$WORK/client" hash-object -t tag -w --stdin
)
git -C "$WORK/client" update-ref refs/tags/v0.2.4 "$x509_obj"
git -C "$WORK/client" config gpg.x509.program true
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/x509.log" 2>&1; then
  echo 'retry accepted an X.509-formatted tag outside SSH allowed_signers' >&2; exit 1
fi
grep -q 'failed SSH tag format or header verification' "$WORK/x509.log"
if grep -q '^push' "$WORK/calls"; then echo 'x509 retry pushed' >&2; exit 1; fi
git -C "$WORK/client" config --unset gpg.x509.program

# 8. Replayed tag object: k1-signed v0.2.3 tag pointed to by refs/tags/v0.2.4 is refused.
git -C "$WORK/client" tag -d v0.2.4 >/dev/null
git -C "$WORK/client" -c gpg.format=ssh -c user.signingkey="$WORK/k1" tag -s -m "release: v0.2.3" v0.2.3 "$release_commit"
v023_obj=$(git -C "$WORK/client" rev-parse refs/tags/v0.2.3)
git -C "$WORK/client" update-ref refs/tags/v0.2.4 "$v023_obj"
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/replay.log" 2>&1; then
  echo 'retry accepted a replayed tag object with mismatched tag header' >&2; exit 1
fi
grep -q 'failed SSH tag format or header verification' "$WORK/replay.log"
if grep -q '^push' "$WORK/calls"; then echo 'replayed retry pushed' >&2; exit 1; fi
git -C "$WORK/client" tag -d v0.2.3 >/dev/null

# 9. Existing tag signed by an unauthorized key (k2) is refused before push even when
# repo-local gpg.ssh.program is poisoned to `true` or BUSBAR_ALLOWED_SIGNERS points at k2.
printf 'busbar-release namespaces="git" %s\n' "$(cat "$WORK/k2.pub")" > "$WORK/rogue_signers"
git -C "$WORK/client" tag -d v0.2.4 >/dev/null
git -C "$WORK/client" -c gpg.format=ssh -c user.signingkey="$WORK/k2" tag -s -m "unauthorized" v0.2.4 "$release_commit"
git -C "$WORK/client" config gpg.ssh.program true
: > "$WORK/calls"
if (cd "$WORK/client" && BUSBAR_ALLOWED_SIGNERS="$WORK/rogue_signers" bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/unauth.log" 2>&1; then
  echo 'retry accepted a tag signed by an unauthorized key or honored BUSBAR_ALLOWED_SIGNERS' >&2; exit 1
fi
grep -q 'failed signature verification' "$WORK/unauth.log"
if grep -q '^push' "$WORK/calls"; then echo 'unauthorized retry pushed' >&2; exit 1; fi
git -C "$WORK/client" config --unset gpg.ssh.program

# 10. Creating a new tag with an unauthorized signing key fails verification, cleans up the local
# tag, and never pushes.
git -C "$WORK/client" tag -d v0.2.4 >/dev/null
git -C "$WORK/client" config user.signingkey "$WORK/k2"
: > "$WORK/calls"
if (cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/unauth-create.log" 2>&1; then
  echo 'publisher accepted creating a tag with an unauthorized key' >&2; exit 1
fi
grep -q 'failed signature verification' "$WORK/unauth-create.log"
if git -C "$WORK/client" rev-parse -q --verify refs/tags/v0.2.4 >/dev/null; then
  echo 'failed new tag was not cleaned up' >&2; exit 1
fi
if grep -q '^push' "$WORK/calls"; then echo 'unauthorized new tag pushed' >&2; exit 1; fi

# 11. Maintenance commit landed after an interrupted push (release commit is no longer HEAD):
# must refuse when origin lacks refs/tags/v0.2.4, when origin's tag OID does not match the
# verified signed local tag (e.g. forged/lightweight/stale tag), or when v0.2.4 was cut for a
# different openapi.json/.busbar-core than HEAD; succeed as idempotent no-op ONLY when the
# verified signed tag at release_commit matches origin's exact tag OID and HEAD's spec/pin.
git -C "$WORK/client" config user.signingkey "$WORK/k1"
printf 'maintenance\n' > "$WORK/client/README.md"
git -C "$WORK/client" add README.md
git -C "$WORK/client" commit -qm "docs: maintenance note"

# 11a. Missing local tag -> refused.
: > "$WORK/calls"
if (cd "$WORK/client" && RETRY_REMOTE_TAG_OID="" bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/unpublished-head.log" 2>&1; then
  echo 'release silently returned idempotent no-op while v0.2.4 was missing' >&2; exit 1
fi
grep -q 'local release tag v0.2.4 is missing' "$WORK/unpublished-head.log"
if grep -q '^push' "$WORK/calls"; then echo 'unpublished non-HEAD pushed' >&2; exit 1; fi

# 11b. Local tag signed at prev_commit (different openapi.json/.busbar-core: 1.5.0 vs 1.6.0)
# and matching origin OID -> refused so a newer spec on main is never silently skipped.
git -C "$WORK/client" -c gpg.format=ssh -c user.signingkey="$WORK/k1" tag -s -m "release: v0.2.4" v0.2.4 "$prev_commit"
old_tag_obj=$(git -C "$WORK/client" rev-parse refs/tags/v0.2.4)
: > "$WORK/calls"
if (cd "$WORK/client" && RETRY_REMOTE_TAG_OID="$old_tag_obj" bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/stale-spec-head.log" 2>&1; then
  echo 'release silently skipped a newer spec when v0.2.4 pointed to an older spec commit' >&2; exit 1
fi
grep -q 'cut for a different openapi.json/.busbar-core' "$WORK/stale-spec-head.log"
git -C "$WORK/client" tag -d v0.2.4 >/dev/null

# 11c. Valid signed tag at release_commit, but origin advertises a mismatched (all-zero) OID -> refused.
git -C "$WORK/client" -c gpg.format=ssh -c user.signingkey="$WORK/k1" tag -s -m "release: v0.2.4" v0.2.4 "$release_commit"
valid_tag_obj=$(git -C "$WORK/client" rev-parse refs/tags/v0.2.4)
: > "$WORK/calls"
if (cd "$WORK/client" && RETRY_REMOTE_TAG_OID="0000000000000000000000000000000000000000" bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/mismatched-oid.log" 2>&1; then
  echo 'release accepted an unverified all-zero remote tag OID' >&2; exit 1
fi
grep -q 'not published on origin' "$WORK/mismatched-oid.log"
if grep -q '^push' "$WORK/calls"; then echo 'mismatched remote OID pushed' >&2; exit 1; fi

# 11d. Valid signed tag at release_commit, but origin lacks refs/tags/v0.2.4 -> refused.
: > "$WORK/calls"
if (cd "$WORK/client" && RETRY_REMOTE_TAG_OID="" bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/missing-remote-tag.log" 2>&1; then
  echo 'release accepted a verified local tag when origin lacked refs/tags/v0.2.4' >&2; exit 1
fi
grep -q 'not published on origin (got: missing)' "$WORK/missing-remote-tag.log"
if grep -q '^push' "$WORK/calls"; then echo 'missing remote tag pushed' >&2; exit 1; fi

# 11e. Valid signed tag at release_commit AND origin advertises that exact tag OID -> idempotent no-op.
: > "$WORK/calls"
(cd "$WORK/client" && RETRY_REMOTE_TAG_OID="$valid_tag_obj" bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/published-head.log" 2>&1
grep -q 'idempotent no-op' "$WORK/published-head.log"
if grep -q '^push' "$WORK/calls"; then echo 'already-published no-op pushed' >&2; exit 1; fi

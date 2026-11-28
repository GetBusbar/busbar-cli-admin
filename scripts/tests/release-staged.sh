#!/usr/bin/env bash
# Exercise the real index: a staged refresh releases; unrelated staged work refuses.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export STAGED_WORK="$WORK" REAL_GIT
REAL_GIT=$(command -v git)
mkdir -p "$WORK/bin" "$WORK/client/scripts" "$WORK/core"
cp "$ROOT/scripts/release-upstream.sh" "$WORK/client/scripts/"
cat > "$WORK/client/scripts/qualify-release.sh" <<'SH'
#!/usr/bin/env bash
printf 'qualified\n' >> "$STAGED_WORK/calls"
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
exit 0
SH
cat > "$WORK/bin/git" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
args=("$@")
[ "$1" != -C ] || shift 2
if [ "$1" = push ]; then printf 'pushed\n' >> "$STAGED_WORK/calls"; exit 0; fi
exec "$REAL_GIT" "${args[@]}"
SH
chmod +x "$WORK/bin/"*
export PATH="$WORK/bin:$PATH"
git -C "$WORK/client" init -q
git -C "$WORK/client" config user.email fixture@example.invalid
git -C "$WORK/client" config user.name Fixture
printf '[package]\nversion = "0.2.3"\n' > "$WORK/client/Cargo.toml"
printf 'lock\n' > "$WORK/client/Cargo.lock"
printf '1.5.0\n' > "$WORK/client/.busbar-core"
printf '{"info":{"version":"1.5.0"}}\n' > "$WORK/client/openapi.json"
git -C "$WORK/client" add .
git -C "$WORK/client" commit -qm initial
git -C "$WORK/client" tag v0.2.3
printf '{"info":{"version":"1.6.0"}}\n' > "$WORK/spec.json"
cp "$WORK/spec.json" "$WORK/client/openapi.json"
printf '1.6.0\n' > "$WORK/client/.busbar-core"
git -C "$WORK/client" add openapi.json .busbar-core
printf 'private work\n' > "$WORK/client/unrelated"
git -C "$WORK/client" add unrelated
if (cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core") > "$WORK/refusal.log" 2>&1; then
  echo 'release accepted unrelated staged work' >&2; exit 1
fi
grep -q 'unrelated staged changes' "$WORK/refusal.log"
[ ! -e "$WORK/calls" ]
git -C "$WORK/client" reset -q -- unrelated
mv "$WORK/client/unrelated" "$WORK/unrelated"
(cd "$WORK/client" && bash scripts/release-upstream.sh v1.6.0 "$WORK/core")
grep -qx qualified "$WORK/calls"
grep -qx pushed "$WORK/calls"
[ "$(git -C "$WORK/client" log -1 --format=%s)" = 'release: v0.2.4 — refresh openapi.json to busbar v1.6.0' ]
if git -C "$WORK/client" ls-tree --name-only HEAD | grep -x unrelated >/dev/null; then echo "release committed unrelated work" >&2; exit 1; fi
# The release commit carries the bumped version and every refreshed file, and the tag names it.
git -C "$WORK/client" show HEAD:Cargo.toml | grep -x 'version = "0.2.4"' >/dev/null
[ "$(git -C "$WORK/client" show HEAD:.busbar-core)" = 1.6.0 ]
git -C "$WORK/client" show HEAD:openapi.json | grep '"1.6.0"' >/dev/null
[ "$(git -C "$WORK/client" rev-parse 'refs/tags/v0.2.4^{commit}')" = "$(git -C "$WORK/client" rev-parse HEAD)" ]

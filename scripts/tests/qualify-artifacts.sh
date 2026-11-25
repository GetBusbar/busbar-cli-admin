#!/usr/bin/env bash
# Cargo's reported artifacts are authoritative across custom targets and core layouts.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export ARTIFACT_WORK="$WORK"
mkdir -p "$WORK/bin" "$WORK/client/scripts" "$WORK/core/crates/busbar-core-admin/src/v1/json"
cp "$ROOT/scripts/qualify-release.sh" "$WORK/client/scripts/"
printf '1.6.0\n' > "$WORK/client/.busbar-core"
printf '{"info":{"version":"1.6.0"}}\n' > "$WORK/client/openapi.json"
cp "$WORK/client/openapi.json" "$WORK/core/crates/busbar-core-admin/src/v1/json/openapi.json"
cat > "$WORK/bin/cargo" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s: %s\n' "$PWD" "$*" >> "$ARTIFACT_WORK/calls"
[ "$1" = build ] || exit 0
[ "$*" = "build --release --locked --bin $5 --message-format=json" ] || exit 3
printf '{"reason":"compiler-artifact","target":{"name":"dependency","kind":["lib"]},"executable":null}\n'
scenario=valid
[ "$5" != "$ARTIFACT_BINARY" ] || scenario=$ARTIFACT_CASE
[ "$scenario" != missing ] || exit 0
printf '{"reason":"compiler-artifact","target":{"name":"%s","kind":["bin"]},"executable":"%s/custom target/triple/release/%s"}\n' "$5" "$ARTIFACT_WORK" "$5"
if [ "$scenario" = ambiguous ]; then
  printf '{"reason":"compiler-artifact","target":{"name":"%s","kind":["bin"]},"executable":"/another/%s"}\n' "$5" "$5"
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
for layout in root dist; do
  if [ "$layout" = dist ]; then
    mkdir -p "$WORK/core/dist/default"
    touch "$WORK/core/dist/default/Cargo.toml"
  fi
  for binary in busbar-admin busbar; do
  export ARTIFACT_BINARY=$binary
  for scenario in valid missing ambiguous failed; do
    export ARTIFACT_CASE=$scenario
    : > "$WORK/calls"
    if (cd "$WORK/client" && bash scripts/qualify-release.sh "$WORK/core") > "$WORK/output" 2>&1; then
      [ "$scenario" = valid ] || { echo "$scenario accepted" >&2; exit 1; }
      grep -qx integration "$WORK/calls"
      [ "$(grep -c ': build ' "$WORK/calls")" = 2 ]
      if [ "$layout" = dist ]; then core_dir="$WORK/core/dist/default"; else core_dir="$WORK/core"; fi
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

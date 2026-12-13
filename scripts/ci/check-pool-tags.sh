#!/usr/bin/env bash
# Refuse any literal unprotected class tag (native, nix, linux, x86) in a GitLab CI YAML file,
# covering quoted or unquoted flow lists (`tags: ["linux"]`, `tags: [foo, 'native']`) and
# block-sequence lists (`tags:\n  - "linux"`).
set -euo pipefail
TARGET=${1:-.gitlab-ci.yml}
bad=$(awk '
  function check_tag(raw, line_no, full_line,    t) {
    t = raw
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", t)
    gsub(/^["'\'']|["'\'']$/, "", t)
    if (t ~ /^(native|nix|linux|x86)$/) {
      print FILENAME ":" line_no ": " full_line
    }
  }
  /^[[:space:]]*tags:[[:space:]]*\[/ {
    in_tags = 0
    s = $0
    sub(/^[[:space:]]*tags:[[:space:]]*\[/, "", s)
    sub(/\].*$/, "", s)
    n = split(s, arr, ",")
    for (i = 1; i <= n; i++) check_tag(arr[i], FNR, $0)
    next
  }
  /^[[:space:]]*tags:[[:space:]]*(#.*)?$/ {
    in_tags = 1
    match($0, /^[[:space:]]*/)
    tags_indent = RLENGTH
    next
  }
  in_tags {
    if ($0 ~ /^[[:space:]]*(#.*)?$/) next
    match($0, /^[[:space:]]*/)
    if (RLENGTH <= tags_indent && $0 !~ /^[[:space:]]*-/) {
      in_tags = 0
      next
    }
    if ($0 ~ /^[[:space:]]*-[[:space:]]+/) {
      v = $0
      sub(/^[[:space:]]*-[[:space:]]+/, "", v)
      sub(/[[:space:]]+#.*$/, "", v)
      check_tag(v, FNR, $0)
    }
  }
' "$TARGET")
if [ -n "$bad" ]; then
  echo "FAIL: protected-ref pipelines would run these on an unprotected runner (write the tag with the BUSBAR_POOL_SUFFIX suffix):" >&2
  echo "$bad" >&2
  exit 1
fi

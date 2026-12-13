#!/usr/bin/env bash
# Refuse any literal unprotected class tag (native, nix, linux, x86) in a GitLab CI YAML file,
# covering single-line and multiline flow lists (whether `[` opens on the `tags:` line or on a
# subsequent indented line, with or without YAML anchors) and block-sequence lists.
set -euo pipefail
TARGET=${1:-.gitlab-ci.yml}
bad=$(awk '
  function strip_yaml_comment(s,    i, c, in_s, in_d, out) {
    in_s = 0; in_d = 0; out = ""
    for (i = 1; i <= length(s); i++) {
      c = substr(s, i, 1)
      if (in_s) {
        if (c == "\x27") in_s = 0
        out = out c
      } else if (in_d) {
        if (c == "\\" && i < length(s)) {
          out = out c substr(s, i + 1, 1)
          i++
          continue
        }
        if (c == "\"") in_d = 0
        out = out c
      } else {
        if (c == "\x27") { in_s = 1; out = out c }
        else if (c == "\"") { in_d = 1; out = out c }
        else if (c == "#" && (i == 1 || substr(s, i - 1, 1) ~ /[ \t]/)) { break }
        else { out = out c }
      }
    }
    return out
  }
  function check_tag(raw, line_no, full_line,    t) {
    t = raw
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", t)
    gsub(/^["\x27]|["\x27]$/, "", t)
    if (t ~ /^(native|nix|linux|x86)$/) {
      print FILENAME ":" line_no ": " full_line
    }
  }
  function check_flow_segment(seg, line_no, full_line,    n, i, arr) {
    n = split(seg, arr, ",")
    for (i = 1; i <= n; i++) check_tag(arr[i], line_no, full_line)
  }
  function enter_flow(rest, line_no, full_line,    close_pos) {
    sub(/^[[:space:]]*\[/, "", rest)
    close_pos = index(rest, "]")
    if (close_pos > 0) {
      check_flow_segment(substr(rest, 1, close_pos - 1), line_no, full_line)
      in_flow = 0
    } else {
      check_flow_segment(rest, line_no, full_line)
      in_flow = 1
    }
  }
  in_flow {
    clean = strip_yaml_comment($0)
    close_pos = index(clean, "]")
    if (close_pos > 0) {
      check_flow_segment(substr(clean, 1, close_pos - 1), FNR, $0)
      in_flow = 0
    } else {
      check_flow_segment(clean, FNR, $0)
    }
    next
  }
  /^[[:space:]]*tags:[[:space:]]*/ {
    in_tags = 0
    clean = strip_yaml_comment($0)
    match($0, /^[[:space:]]*/)
    tags_indent = RLENGTH
    rest = clean
    sub(/^[[:space:]]*tags:[[:space:]]*/, "", rest)
    # Strip optional YAML anchor (&name) or tag (!tag) prefix.
    while (rest ~ /^(&[^[:space:]]+|![^[:space:]]+)[[:space:]]*/) {
      sub(/^(&[^[:space:]]+|![^[:space:]]+)[[:space:]]*/, "", rest)
    }
    if (rest ~ /^\[/) {
      enter_flow(rest, FNR, $0)
    } else if (rest == "") {
      in_tags = 1
    } else {
      check_tag(rest, FNR, $0)
    }
    next
  }
  in_tags {
    if ($0 ~ /^[[:space:]]*(#.*)?$/) next
    match($0, /^[[:space:]]*/)
    if (RLENGTH <= tags_indent && $0 !~ /^[[:space:]]*-/) {
      in_tags = 0
      next
    }
    clean = strip_yaml_comment($0)
    sub(/^[[:space:]]+/, "", clean)
    while (clean ~ /^(&[^[:space:]]+|![^[:space:]]+)[[:space:]]*/) {
      sub(/^(&[^[:space:]]+|![^[:space:]]+)[[:space:]]*/, "", clean)
    }
    if (clean ~ /^\[/) {
      in_tags = 0
      enter_flow(clean, FNR, $0)
    } else if (clean ~ /^-[[:space:]]+/) {
      sub(/^-[[:space:]]+/, "", clean)
      if (clean ~ /^\[/) {
        enter_flow(clean, FNR, $0)
      } else {
        check_tag(clean, FNR, $0)
      }
    } else {
      check_tag(clean, FNR, $0)
      in_tags = 0
    }
  }
' "$TARGET")
if [ -n "$bad" ]; then
  echo "FAIL: protected-ref pipelines would run these on an unprotected runner (write the tag with the BUSBAR_POOL_SUFFIX suffix):" >&2
  echo "$bad" >&2
  exit 1
fi

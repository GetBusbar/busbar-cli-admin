#!/usr/bin/env bash
# Shape of release/allowed_signers: one namespace per line, every tag key also signs release files,
# and the header claims a backup key only when a second key is enrolled.
set -euo pipefail
awk '
  /^#/ { if (tolower($0) ~ /backup key/) backup = 1; next }
  NF == 0 { next }
  {
    if (!match($2, /namespaces="[^"]*"/)) { print "FAIL: line " NR " names no namespace"; bad = 1; next }
    ns = substr($2, RSTART + 12, RLENGTH - 13)
    if (ns !~ /^[a-z-]+$/) { print "FAIL: line " NR " must name exactly one namespace: " ns; bad = 1 }
    if (!($4 in keys)) { keys[$4]; count++ }
    signs[ns, $4]
  }
  END {
    for (key in keys) if ((("git", key) in signs) && !(("busbar-release", key) in signs)) { print "FAIL: git key without a busbar-release line: " key; bad = 1 }
    if (!count) { print "FAIL: no key is enrolled"; bad = 1 }
    if (backup && count < 2) { print "FAIL: the header claims a backup key, but only one key is enrolled"; bad = 1 }
    exit bad
  }' "${1:?path to allowed_signers}"

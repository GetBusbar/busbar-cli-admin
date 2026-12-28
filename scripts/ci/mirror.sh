#!/bin/sh
# Scrubbed one-way GitHub mirror via prebuilt busbar-release (pinned SHA256).
set -eu

# Lock PATH to read-only system directories so unprotected jobs on the shared Mac host
# cannot shadow curl, shasum, uname, mktemp, or chmod before verifying busbar-release.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

REV="d92a42c7c2c703f97b7873f5d65bc4d17701a01d"
case "$(uname -sm)" in
  "Darwin arm64")                 target="aarch64-apple-darwin";     sum="a75aa182e69ab3d0cd0f50318c0168e708e93fc9b72578f2759eb9708aa3313b" ;;
  "Darwin x86_64")                target="x86_64-apple-darwin";      sum="2ab0ba05669ebd40533b98d7af026c86167ae681b865d504f8fcaad74be99579" ;;
  "Linux aarch64"|"Linux arm64")  target="aarch64-unknown-linux-gnu"; sum="1529fd338c57e851c84fa25d0d530428c5427ce0f94adfaf9e4bd02bab64758e" ;;
  "Linux x86_64")                 target="x86_64-unknown-linux-gnu"; sum="2731da0f04b79fac5182201df05a11a519cfa02cfc6f280d46fc308fa7dba79b" ;;
  *) echo "mirror: unsupported host $(uname -sm)" >&2; exit 1 ;;
esac

work=
cleanup() { if [ -n "$work" ]; then rm -rf "$work"; fi; }
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
work=$(mktemp -d "${TMPDIR:-/tmp}/busbar-mirror-XXXXXX")
chmod 700 "$work"
hdr="$work/job-token.h"

(umask 077; printf 'JOB-TOKEN: %s\n' "$CI_JOB_TOKEN" > "$hdr")
bin="busbar-release-$target"
url="$CI_API_V4_URL/projects/29/packages/generic/busbar-release-tools/$REV/$bin"

MAX_BYTES=104857600
echo "mirror: fetching $bin @ $REV"
if ! curl --disable -fsS -m 300 --proto =https --max-filesize "$MAX_BYTES" \
  --retry 3 --retry-all-errors --retry-delay 2 --retry-max-time 600 \
  -H @"$hdr" -o "$work/$bin" "$url"; then
  echo "mirror: download failed or exceeded $MAX_BYTES bytes" >&2
  exit 1
fi
if ! bytes=$(wc -c < "$work/$bin") || ! [ "$bytes" -le "$MAX_BYTES" ]; then
  echo "mirror: download failed or exceeded $MAX_BYTES bytes" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  printf '%s  %s\n' "$sum" "$work/$bin" | sha256sum -c -
else
  printf '%s  %s\n' "$sum" "$work/$bin" | shasum -a 256 -c -
fi

chmod 755 "$work/$bin"
rm -f "$hdr"
if [ "${1:-}" = "rebaseline" ]; then
  "$work/$bin" mirror rebaseline --push
else
  "$work/$bin" mirror
fi

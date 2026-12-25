#!/usr/bin/env bash
# Run cargo-deny (advisories, bans, licenses, sources) using a pinned, SHA-256-verified
# cargo-deny 0.20.2 binary. Checks both default (`non-fips`) and `fips` feature graphs.
set -euo pipefail

DENY_VERSION="0.20.2"
case "$(uname -sm)" in
  "Darwin arm64")                target="aarch64-apple-darwin";      sum="fe67d82a10d8597a3549364cb733a3f9cc1bfff9031b7ae46384a9f2a72090c3" ;;
  "Darwin x86_64")               target="x86_64-apple-darwin";       sum="248da7f581724e470071990c088ffc55c811981715f4cbdb258621fb79f8b7a6" ;;
  "Linux aarch64"|"Linux arm64") target="aarch64-unknown-linux-musl"; sum="995c82be0defc7a025cae49a2aa2644ce8245c9a3318fc4103907c6a285e8c7d" ;;
  "Linux x86_64")                target="x86_64-unknown-linux-musl";  sum="9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f" ;;
  *) echo "cargo-deny-check: unsupported host $(uname -sm)" >&2; exit 1 ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/busbar-cargo-deny-XXXXXX")
cleanup() { rm -rf "$work"; }
trap cleanup EXIT INT TERM

url="https://github.com/EmbarkStudios/cargo-deny/releases/download/${DENY_VERSION}/cargo-deny-${DENY_VERSION}-${target}.tar.gz"
archive="$work/cargo-deny.tar.gz"

echo "cargo-deny-check: fetching cargo-deny ${DENY_VERSION} (${target})"
curl --disable -fsSL -m 120 --proto =https --max-filesize 52428800 \
  --retry 3 --retry-all-errors --retry-delay 2 \
  -o "$archive" "$url"

if command -v sha256sum >/dev/null 2>&1; then
  printf '%s  %s\n' "$sum" "$archive" | sha256sum -c -
else
  printf '%s  %s\n' "$sum" "$archive" | shasum -a 256 -c -
fi

tar -xzf "$archive" -C "$work"
bin=$(find "$work" -type f -name cargo-deny | head -n 1)
if [ -z "$bin" ]; then
  echo "cargo-deny-check: cargo-deny binary not found in archive" >&2
  exit 1
fi
chmod 755 "$bin"

"$bin" --manifest-path Cargo.toml --locked --config deny.toml check advisories bans licenses sources
"$bin" --manifest-path Cargo.toml --locked --no-default-features --features fips --config deny.toml check advisories bans licenses sources

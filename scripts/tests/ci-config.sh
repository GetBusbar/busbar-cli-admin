#!/usr/bin/env bash
# Shape of .gitlab-ci.yml: every claim the repository makes about CI is something CI does, the
# toolchain setup lives in scripts/ci, the registry download is cached, nothing is compiled twice,
# a hang is never retried, and promotions to qa/main and tags get the same checks.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CI="$ROOT/.gitlab-ci.yml"
fail=0
refuse() { echo "FAIL: $*"; fail=1; }

# Coverage: a Codecov config or badge promises an upload that some CI job must make.
if [ -e "$ROOT/codecov.yml" ] || grep -q 'codecov.io' "$ROOT/README.md"; then
  grep -q 'codecov' "$CI" || refuse "codecov.yml/README badge claim Codecov coverage, but no GitLab job uploads any (GitHub CI was retired in b560000)"
fi

# Toolchain setup in a script, not inline YAML.
grep -q 'rustup toolchain install' "$CI" && refuse "toolchain setup is inline in .gitlab-ci.yml (belongs in scripts/ci/rust-setup.sh)"
[ -f "$ROOT/scripts/ci/rust-setup.sh" ] || refuse "scripts/ci/rust-setup.sh is missing"

# The registry and git downloads under CARGO_HOME are cached, keyed on Cargo.lock.
grep -q '^  cache:' "$CI" || refuse "rust-check has no cache: every run downloads the whole registry again"
grep -q 'files: \[Cargo.lock\]' "$CI" || refuse "the cargo cache is not keyed on Cargo.lock"

# clippy --all-targets and cargo test already compile every target: a separate build compiles them twice.
grep -q 'cargo build --locked --all-targets' "$CI" && refuse "cargo build --all-targets duplicates the clippy and test compiles"

# A hung test must not be retried: each retry waits out the whole job timeout again.
grep -E '^  retry:' "$CI" | grep -q 'stuck_or_timeout_failure' && refuse "default retry includes stuck_or_timeout_failure"

# Promotions and tags get the same checks as dev.
grep -q '"qa"' "$CI" && grep -q '"main"' "$CI" || refuse "no pipeline for pushes to qa/main"
grep -q 'CI_COMMIT_TAG' "$CI" || refuse "no pipeline for tags"

# Owner directive #50: CI runs only when expected. Never-guards: only v* release tags, and branch pushes only on
# dev, qa, main and the merge train (archive/* tags and feature-branch pushes get no pipeline).
grep -Fq -- "- if: '\$CI_COMMIT_TAG && \$CI_COMMIT_TAG !~ /^v[0-9]/'" "$CI" || refuse "workflow lacks the never-guard for non-release tags"
grep -Fq -- "- if: '\$CI_PIPELINE_SOURCE == \"push\" && \$CI_COMMIT_BRANCH && \$CI_COMMIT_BRANCH !~ /^(dev|qa|main|train\\/.+)\$/'" "$CI" || refuse "workflow lacks the never-guard for pushes to other branches"
grep -Fq -- "- if: '\$CI_COMMIT_BRANCH =~ /^train\\/.+\$/'" "$CI" || refuse "workflow lacks an acceptance rule for train/* merge-train branches"

# FIPS positive gate: CI must compile and test the real FIPS-only feature set.
grep -Fq -- "cargo clippy --locked --no-default-features --features fips --all-targets -- -D warnings" "$CI" || refuse "CI does not run clippy on the FIPS-only feature set"
grep -Fq -- "cargo test --locked --no-default-features --features fips" "$CI" || refuse "CI does not run tests on the FIPS-only feature set"

exit "$fail"

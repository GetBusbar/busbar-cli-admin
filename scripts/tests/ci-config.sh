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
grep -q '"dev"' "$CI" && grep -q '"qa"' "$CI" && grep -q '"main"' "$CI" || refuse "no pipeline for pushes to dev/qa/main"
grep -q 'CI_COMMIT_TAG' "$CI" || refuse "no pipeline for tags"

# Owner directive #50: CI runs only when expected. Verify workflow.rules structurally so condition,
# action (`when: never`), AND GitLab first-match evaluation order are all asserted on parsed YAML.
ruby -rpsych -e '
  check_workflow = lambda do |doc|
    rules = Array(doc.dig("workflow", "rules"))
    tag_never_idx = rules.index do |r|
      r.is_a?(Hash) &&
        r["if"] == "$CI_COMMIT_TAG && $CI_COMMIT_TAG !~ /^v[0-9]/" &&
        r["when"] == "never"
    end
    branch_never_idx = rules.index do |r|
      r.is_a?(Hash) &&
        r["if"] == "$CI_PIPELINE_SOURCE == \"push\" && $CI_COMMIT_BRANCH && $CI_COMMIT_BRANCH !~ /^(dev|qa|main|train\\/.+)$/" &&
        r["when"] == "never"
    end
    protected_branches_accept_idx = rules.index do |r|
      r.is_a?(Hash) &&
        r["if"] == "$CI_COMMIT_BRANCH == \"dev\" || $CI_COMMIT_BRANCH == \"qa\" || $CI_COMMIT_BRANCH == \"main\"" &&
        r["when"] != "never"
    end
    train_accept_idx = rules.index do |r|
      r.is_a?(Hash) &&
        r["if"] == "$CI_COMMIT_BRANCH =~ /^train\\/.+$/" &&
        r["when"] != "never"
    end
    return "workflow.rules lacks never-guard (if + when: never) for non-release tags" unless tag_never_idx
    return "workflow.rules lacks never-guard (if + when: never) for non-protected branch pushes" unless branch_never_idx
    return "workflow.rules lacks explicit acceptance rule for dev/qa/main branches" unless protected_branches_accept_idx
    return "workflow.rules lacks acceptance rule for train/* merge-train branches" unless train_accept_idx
    # Both never-guards must occupy the first two slots (indices 0 and 1) so no rule of any kind
    # (unconditional, CI_PIPELINE_SOURCE, tag, or branch) can take first-match precedence over them.
    unless [tag_never_idx, branch_never_idx].sort == [0, 1]
      return "workflow.rules never-guards must be the first two rules (got tag=#{tag_never_idx}, branch=#{branch_never_idx})"
    end
    nil
  end

  doc = Psych.safe_load(File.read(ARGV[0]))
  if (err = check_workflow.call(doc))
    abort "FAIL: #{err}"
  end

  # Negative controls: moving the unconditional $CI_COMMIT_TAG acceptance rule, inserting an
  # early `when: always` rule, or inserting an early `CI_PIPELINE_SOURCE == "push"` rule before
  # the never-guards must all be rejected.
  reordered = Psych.safe_load(File.read(ARGV[0]))
  rlist = reordered["workflow"]["rules"]
  tag_accept = rlist.delete_at(rlist.index { |r| r["if"] == "$CI_COMMIT_TAG" })
  rlist.unshift(tag_accept)
  abort "FAIL: workflow rule-order guard failed to reject reordered tag acceptance rule" unless check_workflow.call(reordered)

  uncond = Psych.safe_load(File.read(ARGV[0]))
  uncond["workflow"]["rules"].unshift({ "when" => "always" })
  abort "FAIL: workflow rule-order guard failed to reject early unconditional acceptance rule" unless check_workflow.call(uncond)

  early_push = Psych.safe_load(File.read(ARGV[0]))
  early_push["workflow"]["rules"].unshift({ "if" => "$CI_PIPELINE_SOURCE == \"push\"" })
  abort "FAIL: workflow rule-order guard failed to reject early push-source acceptance rule" unless check_workflow.call(early_push)
' "$CI" || fail=1

# FIPS positive gate: CI must compile and test the real FIPS-only feature set.
grep -Fq -- "cargo clippy --locked --no-default-features --features fips --all-targets -- -D warnings" "$CI" || refuse "CI does not run clippy on the FIPS-only feature set"
grep -Fq -- "cargo test --locked --no-default-features --features fips" "$CI" || refuse "CI does not run tests on the FIPS-only feature set"

# Protected runner pool guard: must be invoked in CI and catch quoted, unquoted, multi-tag, and
# block-list literal class tags (R2-M5 negative controls).
grep -Fq -- "bash scripts/ci/check-pool-tags.sh .gitlab-ci.yml" "$CI" || refuse "ci-pool-tags does not run scripts/ci/check-pool-tags.sh"
bash "$ROOT/scripts/ci/check-pool-tags.sh" "$CI" || refuse "check-pool-tags.sh rejected the committed .gitlab-ci.yml"
tmp_ci=$(mktemp -d)
trap 'rm -rf "$tmp_ci"' EXIT
for sample in \
  'job:\n  tags: ["linux"]\n' \
  "job:\n  tags: ['native']\n" \
  'job:\n  tags: [foo, "x86"]\n' \
  'job:\n  tags:\n    - "nix"\n' \
  'job:\n  tags: [linux]\n' \
  'job:\n  tags: [\n    "linux"\n  ]\n' \
  "job:\n  tags: [\n    \"foo\",\n    'native' # inline comment\n  ]\n" \
  'job:\n  tags:\n    ["linux"]\n' \
  'job:\n  tags:\n    [\n      "native"\n    ]\n' \
  'job:\n  tags: &t ["x86"]\n' \
  'job:\n  "tags": ["linux"]\n' \
  "job:\n  'tags': ['native']\n" \
  'job: { "tags": ["x86"] }\n' \
  'job:\n  ? tags\n  : ["nix"]\n' \
  '.base:\n  t: &raw ["linux"]\njob:\n  tags: *raw\n'; do
  printf '%b' "$sample" > "$tmp_ci/bad.yml"
  if bash "$ROOT/scripts/ci/check-pool-tags.sh" "$tmp_ci/bad.yml" >/dev/null 2>&1; then
    refuse "check-pool-tags.sh failed to reject unprotected tag fixture: $sample"
  fi
done
printf 'job:\n  tags: [\n    "linux${BUSBAR_POOL_SUFFIX}", # protected\n    "native-protected"\n  ]\n' > "$tmp_ci/good.yml"
bash "$ROOT/scripts/ci/check-pool-tags.sh" "$tmp_ci/good.yml" || refuse "check-pool-tags.sh rejected valid multiline protected tag fixture"

# Protected-ref include must bind EVERY job whose effective tags interpolate BUSBAR_POOL_SUFFIX
# to a literal *-protected runner tag (no variable interpolation) and must not be shadowed by a
# job-level `tags:` key in .gitlab-ci.yml, so even an empty project/pipeline BUSBAR_POOL_SUFFIX
# override can never route protected jobs onto shared runners.
GUARD="$ROOT/.gitlab/ci/protected-unix-guard.yml"
[ -f "$GUARD" ] || refuse "missing .gitlab/ci/protected-unix-guard.yml"
bash "$ROOT/scripts/ci/check-pool-tags.sh" "$GUARD" || refuse "check-pool-tags.sh rejected .gitlab/ci/protected-unix-guard.yml"
grep -Fq -- 'local: .gitlab/ci/protected-unix-guard.yml' "$CI" || refuse ".gitlab-ci.yml does not include .gitlab/ci/protected-unix-guard.yml"
grep -Fq -- '$CI_COMMIT_REF_PROTECTED == "true" && $CI_PIPELINE_SOURCE != "merge_request_event"' "$CI" || refuse "protected-unix-guard.yml include rule missing protected non-MR condition"
ruby -rpsych -e '
  ci_doc = Psych.safe_load(File.read(ARGV[0]))
  guard_doc = Psych.safe_load(File.read(ARGV[1]))
  reserved = %w[include workflow stages default variables cache services image before_script after_script pages]
  default_tags = Array(ci_doc.dig("default", "tags")).map(&:to_s)
  missing = []
  shadowed = []
  overridden = []
  ci_doc.each do |name, cfg|
    next if reserved.include?(name) || name.start_with?(".") || !cfg.is_a?(Hash)
    ext_tags = []
    if cfg.key?("extends")
      Array(cfg["extends"]).each do |parent|
        p = ci_doc[parent.to_s]
        ext_tags = Array(p["tags"]).map(&:to_s) if p.is_a?(Hash) && p.key?("tags")
      end
    end
    tags = cfg.key?("tags") ? Array(cfg["tags"]).map(&:to_s) : (ext_tags.empty? ? default_tags : ext_tags)
    next unless tags.any? { |t| t.include?("BUSBAR_POOL_SUFFIX") }
    if cfg.key?("tags")
      shadowed << name
    end
    job_vars = cfg["variables"]
    if job_vars.is_a?(Hash) && job_vars.key?("BUSBAR_POOL_SUFFIX") && job_vars["BUSBAR_POOL_SUFFIX"] != "-protected"
      overridden << "#{name}=#{job_vars["BUSBAR_POOL_SUFFIX"].inspect}"
    end
    g_tags = guard_doc.is_a?(Hash) ? Array(guard_doc.dig(name, "tags")).map(&:to_s) : []
    want_tags = tags.map { |t| t.gsub("${BUSBAR_POOL_SUFFIX}", "-protected") }
    val = guard_doc.is_a?(Hash) ? guard_doc.dig(name, "variables", "BUSBAR_POOL_SUFFIX") : nil
    missing << name unless val == "-protected" && g_tags == want_tags && g_tags.all? { |t| t.end_with?("-protected") && !t.include?("$") }
  end
  unless missing.empty? && shadowed.empty? && overridden.empty?
    warn "FAIL: .gitlab/ci/protected-unix-guard.yml missing literal *-protected tags or BUSBAR_POOL_SUFFIX: \"-protected\" for job(s): #{missing.join(", ")}" unless missing.empty?
    warn "FAIL: .gitlab-ci.yml sets direct job-level tags: shadowing protected-unix-guard.yml for job(s): #{shadowed.join(", ")}" unless shadowed.empty?
    warn "FAIL: .gitlab-ci.yml overrides BUSBAR_POOL_SUFFIX at job level (takes precedence over include): #{overridden.join(", ")}" unless overridden.empty?
    exit 1
  end
' "$CI" "$GUARD" || fail=1

exit "$fail"

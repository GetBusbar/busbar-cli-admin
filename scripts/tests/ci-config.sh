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

# clippy --all-targets and cargo test already compile every target: a separate build compiles them twice.
grep -q 'cargo build --locked --all-targets' "$CI" && refuse "cargo build --all-targets duplicates the clippy and test compiles"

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
        r["if"] == "$CI_COMMIT_TAG && $CI_COMMIT_TAG !~ /^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$/" &&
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

  # The public mirror publishes: it must wait for every check job, and none of them may fail softly.
  check_mirror = lambda do |doc|
    mirror = doc["mirror"]
    return "mirror job missing" unless mirror.is_a?(Hash)
    needs = mirror["needs"].is_a?(Array) ? mirror["needs"] : []
    awaited = needs.map { |n| n.is_a?(Hash) ? (n["optional"] ? nil : n["job"]) : n }
    %w[rust-check rust-fips-check ci-pool-tags].each do |job|
      return "mirror does not wait for #{job} (needs: #{mirror["needs"].inspect})" unless awaited.include?(job)
      return "#{job} job missing" unless doc[job].is_a?(Hash)
      return "#{job} sets allow_failure, so mirror would run after it fails" if doc[job]["allow_failure"]
    end
    nil
  end

  expected_cache_paths = [
    ".cargo-home/registry/index/",
    ".cargo-home/registry/cache/",
    ".cargo-home/git/db/"
  ]
  check_cache = lambda do |doc|
    %w[rust-check rust-fips-check].each do |job_name|
      job = doc[job_name]
      return "#{job_name} job missing" unless job.is_a?(Hash)
      cache = job["cache"]
      return "#{job_name} has no cache: every run downloads the whole registry again" unless cache.is_a?(Hash)
      files = cache.dig("key", "files")
      return "#{job_name} cache is not keyed on Cargo.lock (got #{files.inspect})" unless files == ["Cargo.lock"]
      paths = cache["paths"]
      return "#{job_name} cache paths mismatch: #{paths.inspect}" unless paths == expected_cache_paths
    end
    nil
  end

  check_retry = lambda do |doc|
    non_jobs = %w[workflow stages variables include image services before_script after_script cache]
    doc.each do |name, val|
      next if non_jobs.include?(name)
      next unless val.is_a?(Hash) && val.key?("retry")

      r = val["retry"]
      unless r.is_a?(Hash)
        return "#{name}.retry must be a mapping with explicit `when` (bare integer/scalar #{r.inspect} defaults to `when: always`)"
      end

      when_val = r["when"]
      if when_val.nil?
        return "#{name}.retry is missing `when` (GitLab defaults to `when: always`, which retries timeouts)"
      end

      when_list = when_val.is_a?(Array) ? when_val : [when_val]
      return "#{name}.retry.when must be a nonempty list" if when_list.empty?

      when_list.each do |reason|
        unless %w[runner_system_failure scheduler_failure].include?(reason)
          return "#{name}.retry.when includes disallowed reason #{reason.inspect} (only infrastructure failures are retried, never hangs)"
        end
      end
    end
    nil
  end

  doc = Psych.safe_load(File.read(ARGV[0]))
  if (err = check_workflow.call(doc))
    abort "FAIL: #{err}"
  end
  if (err = check_cache.call(doc))
    abort "FAIL: #{err}"
  end
  if (err = check_retry.call(doc))
    abort "FAIL: #{err}"
  end

  if (err = check_mirror.call(doc))
    abort "FAIL: #{err}"
  end

  # Negative controls: mirror with no needs, with one check job missing or optional, or behind a
  # check job that may fail must be rejected.
  no_needs = Psych.safe_load(File.read(ARGV[0]))
  no_needs["mirror"]["needs"] = []
  abort "FAIL: mirror guard failed to reject empty needs" unless check_mirror.call(no_needs)

  %w[rust-check rust-fips-check ci-pool-tags].each do |job|
    missing_need = Psych.safe_load(File.read(ARGV[0]))
    missing_need["mirror"]["needs"].delete(job)
    abort "FAIL: mirror guard failed to reject needs without #{job}" unless check_mirror.call(missing_need)

    optional_need = Psych.safe_load(File.read(ARGV[0]))
    optional_need["mirror"]["needs"].map! { |n| n == job ? { "job" => job, "optional" => true } : n }
    abort "FAIL: mirror guard failed to reject optional #{job}" unless check_mirror.call(optional_need)
  end

  soft_check = Psych.safe_load(File.read(ARGV[0]))
  soft_check["rust-check"]["allow_failure"] = true
  abort "FAIL: mirror guard failed to reject allow_failure on rust-check" unless check_mirror.call(soft_check)

  # Negative controls: deleting rust-check cache or altering rust-fips-check cache key/paths must fail.
  no_rust_cache = Psych.safe_load(File.read(ARGV[0]))
  no_rust_cache["rust-check"].delete("cache")
  abort "FAIL: cache guard failed to reject deleted rust-check cache" unless check_cache.call(no_rust_cache)

  bad_fips_key = Psych.safe_load(File.read(ARGV[0]))
  bad_fips_key["rust-fips-check"]["cache"]["key"]["files"] = ["Cargo.toml"]
  abort "FAIL: cache guard failed to reject wrong cache key files" unless check_cache.call(bad_fips_key)

  bad_fips_paths = Psych.safe_load(File.read(ARGV[0]))
  bad_fips_paths["rust-fips-check"]["cache"]["paths"] = [".cargo-home/registry/index/"]
  abort "FAIL: cache guard failed to reject incomplete cache paths" unless check_cache.call(bad_fips_paths)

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

  # Negative controls: retry must reject bare integers, missing `when`, `when: always`, and
  # block-style `stuck_or_timeout_failure` on both `default` and individual jobs.
  bare_retry = Psych.safe_load(File.read(ARGV[0]))
  bare_retry["default"]["retry"] = 2
  abort "FAIL: retry guard failed to reject bare integer retry" unless check_retry.call(bare_retry)

  missing_when = Psych.safe_load(File.read(ARGV[0]))
  missing_when["default"]["retry"] = { "max" => 2 }
  abort "FAIL: retry guard failed to reject retry missing `when`" unless check_retry.call(missing_when)

  always_retry = Psych.safe_load(File.read(ARGV[0]))
  always_retry["rust-check"]["retry"] = { "max" => 1, "when" => "always" }
  abort "FAIL: retry guard failed to reject `when: always`" unless check_retry.call(always_retry)

  block_timeout_retry = Psych.safe_load("---\ndefault:\n  retry:\n    max: 2\n    when:\n      - runner_system_failure\n      - stuck_or_timeout_failure\n")
  abort "FAIL: retry guard failed to reject block-style stuck_or_timeout_failure" unless check_retry.call(block_timeout_retry)

  {
    "default" => ["job_execution_timeout"],
    "rust-check" => "job_execution_timeout",
    "rust-fips-check" => ["runner_system_failure", "job_execution_timeout"],
    "ci-pool-tags" => ["script_failure"]
  }.each do |name, reasons|
    disallowed_retry = Psych.safe_load(File.read(ARGV[0]))
    disallowed_retry[name]["retry"] = { "max" => 2, "when" => reasons }
    abort "FAIL: retry guard failed to reject #{name} retry on #{reasons.inspect}" unless check_retry.call(disallowed_retry)
  end
' "$CI" || fail=1

# The committed release trust list says only what it enrolls.
bash "$ROOT/scripts/tests/allowed-signers.sh" "$ROOT/release/allowed_signers" || refuse "release/allowed_signers is inconsistent"

# FIPS positive gate: CI must compile and test the real FIPS-only feature set.
grep -Fq -- "cargo clippy --locked --no-default-features --features fips --all-targets -- -D warnings" "$CI" || refuse "CI does not run clippy on the FIPS-only feature set"
grep -Fq -- "cargo test --locked --no-default-features --features fips" "$CI" || refuse "CI does not run tests on the FIPS-only feature set"

# Runner pool tag guard: must be invoked in CI and catch quoted, unquoted, multi-tag, and
# block-list retired -protected tags and BUSBAR_POOL_SUFFIX interpolations.
grep -Fq -- "bash scripts/ci/check-pool-tags.sh .gitlab-ci.yml" "$CI" || refuse "ci-pool-tags does not run scripts/ci/check-pool-tags.sh"
bash "$ROOT/scripts/ci/check-pool-tags.sh" "$CI" || refuse "check-pool-tags.sh rejected the committed .gitlab-ci.yml"
tmp_ci=$(mktemp -d)
trap 'rm -rf "$tmp_ci"' EXIT
for sample in \
  'job:\n  tags: ["linux-protected"]\n' \
  "job:\n  tags: ['native-protected']\n" \
  'job:\n  tags: [foo, "x86-protected"]\n' \
  'job:\n  tags:\n    - "nix-protected"\n' \
  'job:\n  tags: [linux-protected]\n' \
  'job:\n  tags: [\n    "linux-protected"\n  ]\n' \
  "job:\n  tags: [\n    \"foo\",\n    'native-protected' # inline comment\n  ]\n" \
  'job:\n  tags:\n    ["linux${BUSBAR_POOL_SUFFIX}"]\n' \
  'job:\n  tags:\n    [\n      "native-protected"\n    ]\n' \
  'job:\n  tags: &t ["x86-protected"]\n' \
  'job:\n  "tags": ["linux-protected"]\n' \
  "job:\n  'tags': ['native-protected']\n" \
  'job: { "tags": ["x86-protected"] }\n' \
  'job:\n  ? tags\n  : ["nix-protected"]\n' \
  '.base:\n  t: &raw ["linux-protected"]\njob:\n  tags: *raw\n'; do
  printf '%b' "$sample" > "$tmp_ci/bad.yml"
  if bash "$ROOT/scripts/ci/check-pool-tags.sh" "$tmp_ci/bad.yml" >/dev/null 2>&1; then
    refuse "check-pool-tags.sh failed to reject retired tag fixture: $sample"
  fi
done
printf 'job:\n  tags: [\n    "linux", # base tag\n    "native"\n  ]\n' > "$tmp_ci/good.yml"
bash "$ROOT/scripts/ci/check-pool-tags.sh" "$tmp_ci/good.yml" || refuse "check-pool-tags.sh rejected valid multiline base tag fixture"

# Retired protected-pool files and variables must stay absent.
[ ! -e "$ROOT/.gitlab/ci/protected-unix-guard.yml" ] || refuse ".gitlab/ci/protected-unix-guard.yml must be removed"
! grep -qE '(-protected|BUSBAR_POOL_SUFFIX)' "$CI" || refuse ".gitlab-ci.yml must not reference -protected runner tags or BUSBAR_POOL_SUFFIX"

exit "$fail"

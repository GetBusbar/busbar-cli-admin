# Sourced (". scripts/ci/rust-setup.sh") by the rust-check and rust-fips-check before_script, so CARGO_HOME reaches the job script.
#
# The native Mac host's rustup installs the toolchain rust-toolchain.toml pins (rustup checks every component
# against the pinned channel manifest's sha256). CARGO_HOME stays in the build dir, which the runner removes
# after the job; its registry index/cache and git db are the job's GitLab cache (keyed on Cargo.lock), so a
# run only downloads crates when Cargo.lock changes.
export CARGO_HOME="$CI_PROJECT_DIR/.cargo-home"
rustup toolchain install --profile minimal --component clippy --component rustfmt || exit 1

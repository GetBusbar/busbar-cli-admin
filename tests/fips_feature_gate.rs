// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

//! NC-4a negative control: proves that enabling both `fips` and `non-fips` features fails at
//! compile time with the mutual-exclusion `compile_error!`, and that enabling neither also fails.
//!
//! Runs completely offline in `CARGO_TARGET_TMPDIR` against `src/tls.rs`'s real feature gate
//! (included verbatim into a minimal scratch crate) so it never compiles `aws-lc-fips-sys` or
//! touches the network, while also asserting the real `Cargo.toml` feature table wires `default`,
//! `non-fips`, and `fips` cleanly without unconditional `rustls/aws_lc_rs`.

use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
fn nc4a_fips_and_non_fips_are_mutually_exclusive_at_compile_time() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");

    // Verify Cargo.toml does not unconditionally enable `aws_lc_rs` on `rustls` (must be gated
    // behind the explicit `non-fips` or `fips` feature selection).
    let rustls_line = cargo_toml
        .lines()
        .find(|l| l.trim_start().starts_with("rustls ="))
        .expect("rustls dependency in Cargo.toml");
    assert!(
        !rustls_line.contains("aws_lc_rs"),
        "rustls must not unconditionally enable aws_lc_rs outside feature flags: {rustls_line}"
    );
    assert!(
        cargo_toml.contains("default = [\"non-fips\"]"),
        "Cargo.toml must default to `non-fips`"
    );
    assert!(
        cargo_toml.contains("non-fips = [\"rustls/aws_lc_rs\", \"aws-lc-rs/aws-lc-sys\"]"),
        "Cargo.toml must gate aws_lc_rs/aws-lc-sys behind `non-fips`"
    );
    assert!(
        cargo_toml.contains("fips = [\"rustls/fips\", \"aws-lc-rs/fips\"]"),
        "Cargo.toml must define `fips` cleanly"
    );

    // Extract the exact compile_error! feature-gate prefix from src/tls.rs and compile it via
    // rustc under all four feature combinations to prove fail-closed behavior offline.
    let tls_src = fs::read_to_string(manifest_dir.join("src/tls.rs")).expect("read src/tls.rs");
    let guard_end = tls_src
        .find("use rustls::crypto")
        .expect("tls.rs imports after feature guards");
    let guard_prefix = &tls_src[..guard_end];
    assert!(
        guard_prefix.contains("compile_error!"),
        "src/tls.rs must guard fips/non-fips with compile_error!"
    );

    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR")).join("nc4a-fips-gate");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let probe = tmp.join("gate.rs");
    fs::write(&probe, format!("{guard_prefix}\npub fn ok() {{}}\n")).unwrap();

    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let run_rustc = |cfgs: &[&str]| {
        let mut cmd = Command::new(&rustc);
        cmd.args([
            "--crate-type=lib",
            "--edition=2021",
            "--emit=metadata",
            "-o",
        ])
        .arg(tmp.join("libgate.rmeta"))
        .arg(&probe);
        for c in cfgs {
            cmd.args(["--cfg", c]);
        }
        cmd.output().expect("invoke rustc")
    };

    // Positive controls: `non-fips` alone and `fips` alone both pass the feature gate.
    for valid in [&["feature=\"non-fips\""][..], &["feature=\"fips\""][..]] {
        let out = run_rustc(valid);
        assert!(
            out.status.success(),
            "valid feature set {valid:?} must compile:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Negative control NC-4a: both `fips` and `non-fips` MUST fail with `mutually exclusive`.
    let both = run_rustc(&["feature=\"fips\"", "feature=\"non-fips\""]);
    let both_err = String::from_utf8_lossy(&both.stderr);
    assert!(
        !both.status.success(),
        "enabling both `fips` and `non-fips` must fail to compile"
    );
    assert!(
        both_err.contains("mutually exclusive"),
        "expected `mutually exclusive` compile_error!, got:\n{both_err}"
    );

    // Negative control: neither `fips` nor `non-fips` MUST also fail at compile time.
    let neither = run_rustc(&[]);
    let neither_err = String::from_utf8_lossy(&neither.stderr);
    assert!(
        !neither.status.success(),
        "enabling neither `fips` nor `non-fips` must fail to compile"
    );
    assert!(
        neither_err.contains("enable exactly one TLS crypto backend feature"),
        "expected backend-selection compile_error!, got:\n{neither_err}"
    );

    // Also prove build.rs itself fails closed when both CARGO_FEATURE_FIPS and
    // CARGO_FEATURE_NON_FIPS are set.
    let build_bin = tmp.join("build_probe");
    let compile_build = Command::new(&rustc)
        .args(["--edition=2021", "-o"])
        .arg(&build_bin)
        .arg(manifest_dir.join("build.rs"))
        .output()
        .expect("compile build.rs");
    assert!(
        compile_build.status.success(),
        "build.rs must compile cleanly:\n{}",
        String::from_utf8_lossy(&compile_build.stderr)
    );
    let build_both = Command::new(&build_bin)
        .env("CARGO_MANIFEST_DIR", manifest_dir)
        .env("CARGO_FEATURE_FIPS", "1")
        .env("CARGO_FEATURE_NON_FIPS", "1")
        .output()
        .expect("run build.rs probe");
    let build_err = String::from_utf8_lossy(&build_both.stderr);
    assert!(
        !build_both.status.success(),
        "build.rs must fail when both fips and non-fips are set"
    );
    assert!(
        build_err.contains("mutually exclusive"),
        "expected build.rs mutual-exclusion panic, got:\n{build_err}"
    );

    // Positive controls for build.rs on the real manifest under each single feature.
    for feature_env in ["CARGO_FEATURE_NON_FIPS", "CARGO_FEATURE_FIPS"] {
        let ok = Command::new(&build_bin)
            .env("CARGO_MANIFEST_DIR", manifest_dir)
            .env_remove("CARGO_FEATURE_FIPS")
            .env_remove("CARGO_FEATURE_NON_FIPS")
            .env(feature_env, "1")
            .output()
            .expect("run build.rs positive probe");
        assert!(
            ok.status.success(),
            "build.rs must accept clean Cargo.toml under {feature_env}:\n{}",
            String::from_utf8_lossy(&ok.stderr)
        );
    }

    // M2 negative controls: renamed dependencies and per-dependency tables (normal, target, build)
    // must all be caught by package identity rather than manifest spelling.
    let cases = [
        (
            "renamed-inline",
            false,
            "[dependencies]\nmy_crypto = { package = \"ring\", version = \"0.17\" }\n",
            "ring",
        ),
        (
            "per-dep-table",
            false,
            "[dependencies.ring]\nversion = \"0.17\"\n",
            "ring",
        ),
        (
            "target-per-dep-renamed",
            false,
            "[target.'cfg(unix)'.dependencies.tls_alias]\npackage = \"openssl\"\nversion = \"0.10\"\n",
            "openssl",
        ),
        (
            "build-dep-per-table-renamed",
            false,
            "[build-dependencies.hash_alias]\npackage = \"sha2\"\nversion = \"0.10\"\n",
            "sha2",
        ),
        (
            "fips-renamed-aws-lc-sys",
            true,
            "[dependencies.sys_alias]\npackage = \"aws-lc-sys\"\nversion = \"0.28\"\n",
            "aws-lc-sys",
        ),
    ];

    for (name, fips, deps_toml, expected_crate) in cases {
        let case_dir = tmp.join(name);
        fs::create_dir_all(case_dir.join("src")).unwrap();
        fs::write(case_dir.join("src/lib.rs"), "").unwrap();
        fs::write(
            case_dir.join("Cargo.toml"),
            format!("[package]\nname = \"probe-{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n{deps_toml}"),
        )
        .unwrap();
        let mut cmd = Command::new(&build_bin);
        cmd.env("CARGO_MANIFEST_DIR", &case_dir)
            .env_remove("CARGO_FEATURE_FIPS")
            .env_remove("CARGO_FEATURE_NON_FIPS");
        if fips {
            cmd.env("CARGO_FEATURE_FIPS", "1");
        } else {
            cmd.env("CARGO_FEATURE_NON_FIPS", "1");
        }
        let out = cmd.output().expect("run build.rs shadow-crypto probe");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "build.rs must reject {name} ({expected_crate}), stdout:\n{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            stderr.contains(expected_crate),
            "expected `{expected_crate}` in build.rs failure for {name}, got:\n{stderr}"
        );
    }
}

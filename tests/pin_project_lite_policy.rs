//! Dependency policy (Aikido 66266449): no lockfile of this repository may resolve
//! `pin-project-lite` below 0.2.19.

fn parse(version: &str) -> (u64, u64, u64, bool) {
    let without_build = version.split('+').next().unwrap_or("");
    let (core, is_release) = match without_build.split_once('-') {
        Some((c, _pre)) => (c, false),
        None => (without_build, true),
    };
    let mut it = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        is_release,
    )
}

fn is_allowed_release(version: &str) -> bool {
    let (major, minor, patch, is_release) = parse(version);
    is_release && (major, minor, patch) >= (0, 2, 19)
}

#[test]
fn lockfiles_resolve_pin_project_lite_at_0_2_19_or_newer() {
    assert!(!is_allowed_release("0.2.19-rc.1"));
    assert!(!is_allowed_release("0.2.20-rc.1"));
    assert!(!is_allowed_release("0.2.18"));
    assert!(is_allowed_release("0.2.19"));
    assert!(is_allowed_release("0.2.20"));
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock");
    let text = std::fs::read_to_string(path).expect("Cargo.lock must exist");
    let mut checked = 0;
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.trim() != "name = \"pin-project-lite\"" {
            continue;
        }
        let version = lines
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches("version = ")
            .trim_matches('"');
        assert!(
            is_allowed_release(version),
            "Cargo.lock resolves pin-project-lite {version}; 0.2.19 or newer (non-prerelease) is required"
        );
        checked += 1;
    }
    assert!(
        checked > 0,
        "no pin-project-lite entry found in any lockfile"
    );
}

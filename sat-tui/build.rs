// The version a build reports. `node`, `sat-cli` and `sat-tui` carry this
// same build script (a container build's dependency stage rebuilds a crate's
// `build.rs` but no other file, so it is not shared by `include!`); a test
// in `node` keeps the three copies identical.
//
// A release version (`0.8.0`) is reported as it is. A development version
// (one with `-pre`, `0.8.0-pre`) gets the commit it was built from,
// abbreviated to 7 hex digits (`0.8.0-pre-abcd123`), so two development
// builds can be told apart. The commit comes from `SATD_BUILD_COMMIT` when
// set (a build with no git checkout, such as a container build that leaves
// `.git` out), otherwise from `git rev-parse HEAD`; with neither, the
// version is reported without one.
//
// The result is `SATD_VERSION` in the crate's environment at compile time.

fn main() {
    emit_satd_version();
}

fn emit_satd_version() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SATD_BUILD_COMMIT");
    let base = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    let version = if base.contains("-pre") {
        match build_commit() {
            Some(commit) => format!("{base}-{commit}"),
            None => base,
        }
    } else {
        base
    };
    println!("cargo:rustc-env=SATD_VERSION={version}");
}

/// The commit, 7 lowercase hex digits, or `None` when there is none to
/// tell.
fn build_commit() -> Option<String> {
    // Empty is unset: the Dockerfile passes an empty build argument by
    // default.
    if let Ok(commit) = std::env::var("SATD_BUILD_COMMIT")
        && !commit.trim().is_empty()
    {
        match short_commit(&commit) {
            Some(short) => return Some(short),
            None => println!(
                "cargo:warning=SATD_BUILD_COMMIT is not a commit (7 or more hex digits); asking git"
            ),
        }
    }
    let dir = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    let git = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&dir)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    // Rebuild when the commit checked out changes. `HEAD` moves on a
    // checkout and the branch it names on a commit; `logs/HEAD` (the
    // reflog) is appended to on both, and catches a commit to a branch
    // whose loose ref did not exist yet (`git gc` packs refs into
    // `packed-refs` and deletes the loose files). Only files that exist are
    // named: cargo reruns a script on every build while a named file is
    // missing.
    let mut watch = vec![
        "HEAD".to_string(),
        "logs/HEAD".to_string(),
        "packed-refs".to_string(),
    ];
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) {
        watch.push(branch);
    }
    for name in watch {
        // `--git-path` answers relative to the directory it runs in.
        if let Some(path) = git(&["rev-parse", "--git-path", &name]) {
            let path = std::path::Path::new(&dir).join(path);
            if path.exists() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
    short_commit(&git(&["rev-parse", "HEAD"])?)
}

fn short_commit(commit: &str) -> Option<String> {
    let commit = commit.trim().to_ascii_lowercase();
    (commit.len() >= 7 && commit.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| commit[..7].to_string())
}

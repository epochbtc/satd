//! `-addrindexmaxfullrecompute`, the subscription count up to which every
//! connected block recomputes every subscribed scripthash, and
//! `-addrindexfullrecomputebudget`, the time that takes at most.

use super::*;

fn args(dir: &std::path::Path, body: &str, extra: &[&str]) -> Vec<String> {
    let conf = dir.join("bitcoin.conf");
    std::fs::write(&conf, body).unwrap();
    let mut args = vec![
        "satd",
        "--regtest",
        "--datadir",
        dir.to_str().unwrap(),
        "--conf",
        conf.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    normalize_args(args.into_iter().map(String::from).collect())
}

fn config(body: &str, extra: &[&str]) -> Config {
    let dir = tempfile::TempDir::new().unwrap();
    let cli = parse_cli(args(dir.path(), body, extra)).unwrap();
    Config::from_cli(cli).unwrap()
}

fn load(body: &str, extra: &[&str]) -> usize {
    config(body, extra).addrindexmaxfullrecompute
}

fn budget(body: &str, extra: &[&str]) -> u64 {
    config(body, extra).addrindexfullrecomputebudget
}

/// The defaults the user documentation states.
#[test]
fn the_defaults() {
    assert_eq!(load("", &[]), 1_000);
    assert_eq!(budget("", &[]), 2_000);
}

#[test]
fn budget_command_line_and_config_file() {
    assert_eq!(budget("addrindexfullrecomputebudget=7\n", &[]), 7);
    assert_eq!(budget("", &["--addrindexfullrecomputebudget=8"]), 8);
    assert_eq!(budget("", &["-addrindexfullrecomputebudget=9"]), 9);
    assert_eq!(
        budget(
            "addrindexfullrecomputebudget=7\n",
            &["--addrindexfullrecomputebudget=8"]
        ),
        8,
        "the command line wins over the config file"
    );
    assert_eq!(budget("addrindexfullrecomputebudget=0\n", &[]), 0);
    assert_eq!(budget("", &["--addrindexfullrecomputebudget=0"]), 0);
}

#[test]
fn default_command_line_and_config_file() {
    let default = node_index::config::DEFAULT_MAX_FULL_RECOMPUTE;
    assert_eq!(load("", &[]), default);
    assert_eq!(load("addrindexmaxfullrecompute=7\n", &[]), 7);
    assert_eq!(load("", &["--addrindexmaxfullrecompute=8"]), 8);
    assert_eq!(load("", &["-addrindexmaxfullrecompute=9"]), 9);
    assert_eq!(
        load(
            "addrindexmaxfullrecompute=7\n",
            &["--addrindexmaxfullrecompute=8"]
        ),
        8,
        "the command line wins over the config file"
    );
    assert_eq!(load("addrindexmaxfullrecompute=0\n", &[]), 0);
    assert_eq!(load("", &["--addrindexmaxfullrecompute=0"]), 0);
}

/// The help text spells the defaults out.
#[test]
fn the_help_names_the_defaults() {
    use node_index::config::{DEFAULT_FULL_RECOMPUTE_BUDGET_MS, DEFAULT_MAX_FULL_RECOMPUTE};
    for (key, default) in [
        (
            "addrindexmaxfullrecompute",
            DEFAULT_MAX_FULL_RECOMPUTE as u64,
        ),
        (
            "addrindexfullrecomputebudget",
            DEFAULT_FULL_RECOMPUTE_BUDGET_MS,
        ),
    ] {
        let spec = ADDRINDEX_ARG_SPECS.iter().find(|s| s.0 == key).unwrap();
        let want = format!("(default: {default})");
        assert!(spec.3.contains(&want), "{}", spec.3);
    }
}

/// As for the neighbouring limits: a bad value is refused on the command
/// line and falls back to the default in the config file.
#[test]
fn bad_values() {
    for key in ["addrindexmaxfullrecompute", "addrindexfullrecomputebudget"] {
        for bad in ["-1", "abc", "1.5", "", "99999999999999999999999"] {
            let dir = tempfile::TempDir::new().unwrap();
            let flag = format!("--{key}={bad}");
            assert!(
                parse_cli(args(dir.path(), "", &[&flag])).is_err(),
                "{key}={bad:?} is refused on the command line"
            );
            let c = config(&format!("{key}={bad}\n"), &[]);
            assert_eq!(
                (c.addrindexmaxfullrecompute, c.addrindexfullrecomputebudget),
                (1_000, 2_000),
                "{key}={bad:?} in the config file"
            );
        }
    }
}

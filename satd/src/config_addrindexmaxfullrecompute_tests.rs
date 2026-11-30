//! `-addrindexmaxfullrecompute`, the subscription count up to which every
//! connected block recomputes every subscribed scripthash.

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

fn load(body: &str, extra: &[&str]) -> usize {
    let dir = tempfile::TempDir::new().unwrap();
    let cli = parse_cli(args(dir.path(), body, extra)).unwrap();
    Config::from_cli(cli).unwrap().addrindexmaxfullrecompute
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

/// The help text spells the default out.
#[test]
fn the_help_names_the_default() {
    let spec = ADDRINDEX_ARG_SPECS
        .iter()
        .find(|s| s.0 == "addrindexmaxfullrecompute")
        .unwrap();
    let want = format!(
        "(default: {})",
        node_index::config::DEFAULT_MAX_FULL_RECOMPUTE
    );
    assert!(spec.3.contains(&want), "{}", spec.3);
}

/// As for the neighbouring limits: a bad value is refused on the command
/// line and falls back to the default in the config file.
#[test]
fn bad_values() {
    for bad in ["-1", "abc", "1.5", "", "99999999999999999999999"] {
        let dir = tempfile::TempDir::new().unwrap();
        let flag = format!("--addrindexmaxfullrecompute={bad}");
        assert!(
            parse_cli(args(dir.path(), "", &[&flag])).is_err(),
            "{bad:?} is refused on the command line"
        );
        assert_eq!(
            load(&format!("addrindexmaxfullrecompute={bad}\n"), &[]),
            node_index::config::DEFAULT_MAX_FULL_RECOMPUTE,
            "{bad:?} in the config file"
        );
    }
}

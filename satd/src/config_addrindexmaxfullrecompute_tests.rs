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

const KEYS: [&str; 2] = ["addrindexmaxfullrecompute", "addrindexfullrecomputebudget"];
/// Not a number, negative, trailing garbage, out of range, empty.
const BAD: [&str; 8] = [
    "abc",
    "-1",
    "1.5",
    "5x",
    "1 000",
    "18446744073709551616",
    "99999999999999999999999",
    "",
];

fn refusal(body: &str, extra: &[&str]) -> Option<String> {
    let dir = tempfile::TempDir::new().unwrap();
    let cli = parse_cli(args(dir.path(), body, extra)).unwrap();
    Config::from_cli(cli).err()
}

fn both(c: &Config) -> (usize, u64) {
    (c.addrindexmaxfullrecompute, c.addrindexfullrecomputebudget)
}

/// A bad value in the config file refuses to start, in the global part and
/// in the network's section, and the error names the key and the value.
#[test]
fn a_bad_file_value_is_refused() {
    for key in KEYS {
        for bad in BAD {
            let want = format!("invalid {key} {bad:?}: expected a non-negative integer");
            for body in [
                format!("{key}={bad}\n"),
                format!("[regtest]\n{key}={bad}\n"),
            ] {
                assert_eq!(refusal(&body, &[]), Some(want.clone()), "{body:?}");
            }
        }
    }
}

/// `key=` is refused: it is neither unset nor 0.
#[test]
fn an_empty_file_value_is_refused() {
    for key in KEYS {
        for body in [format!("{key}=\n"), format!("{key}=  # unset\n")] {
            let err = refusal(&body, &[]).expect("refused");
            assert!(err.contains(key), "{err}");
        }
        // Commented out is the way to unset it.
        assert_eq!(both(&config(&format!("#{key}=\n"), &[])), (1_000, 2_000));
    }
}

/// The section's value is the one used, so it is the one checked; another
/// network's section is not read.
#[test]
fn only_the_value_in_use_is_checked() {
    for key in KEYS {
        for ok in [
            format!("{key}=abc\n[regtest]\n{key}=7\n"),
            format!("{key}=7\n[signet]\n{key}=abc\n"),
            format!("[regtest]\n{key}=7\n[main]\n{key}=\n"),
        ] {
            let (limit, budget) = both(&config(&ok, &[]));
            assert!([limit as u64, budget].contains(&7), "{ok:?}");
        }
        assert!(refusal(&format!("{key}=7\n[regtest]\n{key}=abc\n"), &[]).is_some());
        // The command line decides, as for the other settings.
        let flag = format!("--{key}=9");
        let (limit, budget) = both(&config(&format!("{key}=abc\n"), &[&flag]));
        assert!([limit as u64, budget].contains(&9));
    }
}

/// Spellings that are no setting of satd's do not become one, 0 least of all.
#[test]
fn a_prefixed_or_negated_key_is_refused() {
    for key in KEYS {
        // `regtest.<key>=` is Core's network-qualified form (#1465): it
        // sets the key on regtest, so it is not one of these.
        let (limit, budget) = both(&config(&format!("regtest.{key}=5\n"), &[]));
        assert!([limit as u64, budget].contains(&5), "regtest.{key}=5");
        for body in [format!("no{key}=1\n"), format!("no{key}\n")] {
            let err = refusal(&body, &[]).expect("refused");
            // A bare `no<key>` line gets Core's line-without-`=` text (#1466).
            assert!(
                err.contains("unrecognized key") || err.contains("negated option"),
                "{body:?}: {err}"
            );
        }
        let dir = tempfile::TempDir::new().unwrap();
        let flag = format!("-no{key}");
        assert!(parse_cli(args(dir.path(), "", &[&flag])).is_err());
    }
}

#[test]
fn a_bad_command_line_value_is_refused() {
    for key in KEYS {
        for bad in BAD {
            let dir = tempfile::TempDir::new().unwrap();
            let flag = format!("--{key}={bad}");
            assert!(parse_cli(args(dir.path(), "", &[&flag])).is_err(), "{flag}");
        }
    }
}

/// Surrounding blanks and the largest value are fine.
#[test]
fn good_file_values_at_the_edges() {
    let c = config(
        "addrindexmaxfullrecompute =  12 \naddrindexfullrecomputebudget=18446744073709551615\n",
        &[],
    );
    assert_eq!(both(&c), (12, u64::MAX));
}

/// The neighbouring limits refuse a bad value as well.
#[test]
fn the_neighbouring_limits_are_refused_too() {
    // Since #1464 every typed setting refuses a value that does not parse,
    // so the two older address-index limits refuse as these do.
    for body in ["addrindexsubscriptions=abc\n", "addrindexmaxhistory=\n"] {
        let err = refusal(body, &[]).expect("refused");
        assert!(err.contains("invalid value"), "{body:?}: {err}");
    }
}

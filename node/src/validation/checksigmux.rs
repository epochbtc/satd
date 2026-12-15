//! The CHECKSIGMUX prototype's switch (`prototype/checksigmux` branch).
//!
//! P2MR (BIP 360, draft v0.13.0) and CHECKSIGMUX leaves (leaf version
//! `0xc2`, pqc-workgroup draft v0.0.1) are enforced only on regtest, and
//! only when the node is started with `-test=checksigmux`. There is no
//! deployment: the rules hold from genesis. The config layer refuses the
//! switch off regtest and under any engine but `-consensus=rust`, because
//! libbitcoinkernel does not know the prototype's flags (see
//! `PROTOTYPE_CHECKSIGMUX.md` at the repository root).

use crate::chain::Chain;

static REGTEST_CHECKSIGMUX: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Enforce the prototype's rules on regtest, satd's `-test=checksigmux`.
/// Called once at daemon startup, before any validation runs, and only when
/// the chain is regtest, as [`crate::validation::pow::set_regtest_bip54`].
/// Returns `Err` if it was already set.
pub fn set_regtest_checksigmux() -> Result<(), &'static str> {
    REGTEST_CHECKSIGMUX
        .set(())
        .map_err(|_| "regtest CHECKSIGMUX already set")
}

/// Whether `chain` enforces the prototype's rules: regtest under
/// `-test=checksigmux`, nothing else.
pub fn enforces_checksigmux(chain: Chain) -> bool {
    match chain {
        Chain::Regtest => REGTEST_CHECKSIGMUX.get().is_some(),
        Chain::Main | Chain::Testnet3 | Chain::Testnet4 | Chain::Testnet5 | Chain::Signet => false,
    }
}

/// The prototype's script flags on `chain`: [`consensus::PROTOTYPE_FLAGS`]
/// where [`enforces_checksigmux`] holds, else none. Block, mempool and
/// policy flags all carry them, from genesis.
pub fn script_flags(chain: Chain) -> u32 {
    if enforces_checksigmux(chain) {
        consensus::flags::PROTOTYPE_FLAGS
    } else {
        0
    }
}

/// The prototype's script flags for a caller that has no chain at hand
/// (the policy check): the switch is only ever set on regtest, so a set
/// switch means the node runs regtest.
pub fn script_flags_any_chain() -> u32 {
    script_flags(Chain::Regtest)
}

/// The prototype's policy flags: [`script_flags_any_chain`] and, under the
/// switch, [`consensus::flags::VERIFY_CHECKSIGMUX_RELAY`], so a check under
/// a scheme outside the relay set ([`set_relay`]) is not relayed or mined.
/// Blocks never carry the relay flag.
pub fn policy_flags_any_chain() -> u32 {
    match script_flags_any_chain() {
        0 => 0,
        f => f | consensus::flags::VERIFY_CHECKSIGMUX_RELAY,
    }
}

/// Parse `-checksigmuxrelay` values: scheme names as the scheme table has
/// them (`bip340`, `bk383`, `bk511`, `finney512`, `p521`, `shrincs`), each
/// value one name or a comma-separated list, or the single value `none`.
pub fn parse_relay(values: &[String]) -> Result<Vec<u8>, String> {
    let names: Vec<&str> = values
        .iter()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect();
    if names == ["none"] {
        return Ok(Vec::new());
    }
    names
        .into_iter()
        .map(|n| {
            consensus::mux::scheme_by_name(n)
                .map(|s| s.flag)
                .ok_or_else(|| {
                    let known: Vec<&str> = consensus::mux::SCHEMES.iter().map(|s| s.name).collect();
                    format!(
                        "-checksigmuxrelay: unknown scheme {n:?}; the schemes are {} (or none)",
                        known.join(", ")
                    )
                })
        })
        .collect()
}

/// Relay and mine only the schemes `flags` names (pin P10), set once at
/// start-up. Without a call every defined scheme is relayed.
pub fn set_relay(flags: &[u8]) -> Result<(), String> {
    consensus::mux::set_relayed(flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No chain but regtest can ever enforce the prototype, set or not.
    /// The switch itself is process-wide and left alone here.
    #[test]
    fn only_regtest_can_enforce_the_prototype() {
        for chain in [
            Chain::Main,
            Chain::Testnet3,
            Chain::Testnet4,
            Chain::Testnet5,
            Chain::Signet,
        ] {
            assert!(!enforces_checksigmux(chain));
            assert_eq!(script_flags(chain), 0);
        }
    }
}

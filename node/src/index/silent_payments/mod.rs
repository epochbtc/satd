//! BIP 352 silent-payment tweak index — runtime implementation.
//!
//! The BIP 352 kernel, row/key codec, backfill cursor, read trait, and
//! config live in the sibling `node-sp-index` crate so protocol-side
//! consumers can depend on those without pulling in `Store` /
//! `ChainState`. This module owns the emit helper (`build_sp_row`,
//! called from `connect_block` / `disconnect_block`). The backfill
//! runner and the `RocksSpIndex` read impl arrive in later PRs.
//!
//! Unlike the filter index, the SP index is **always compiled** and
//! gated purely at runtime (`silentpaymentindex=1`), following the
//! address-index model — the only new dependency surface is
//! `bitcoin::secp256k1`, already in the tree (design decision D5).

pub mod backfill;
pub mod emit;
pub mod runner;
pub mod stats;

/// Lowest height that can carry a BIP 352 tweak row: taproot activation,
/// but never below 1 (genesis is never connected via `connect_block`, so
/// the live path emits no row there).
///
/// This is the floor of the backfill's walk *and* the origin its progress
/// is measured from. On mainnet it is 709_632, so a walk to the tip covers
/// roughly a quarter of the chain; treating 0 as the origin overstates
/// progress from the first stamped block onward. Testnet3 is offset too
/// (834_624). Signet, testnet4, testnet5 and regtest have taproot from genesis, so
/// the offset is 1 there and the distinction is invisible — which is why
/// it went unnoticed, every test having used a genesis-activation shape.
pub fn walk_start(chain: crate::chain::Chain) -> u32 {
    crate::validation::script::activation_heights(chain)
        .taproot
        .max(1)
}

pub use backfill::{
    BackfillError, BackfillHandle, PREFLIGHT_REQUIRED_FREE_BYTES, StatusReport, render_status,
};
pub use emit::{EmitError, build_sp_row};
pub use runner::{BackfillCommand, BackfillRunner, preflight_disk};

pub use node_sp_index::cursor::{self, BackfillCursor, BackfillState};
pub use node_sp_index::{
    CF_SP_TWEAKS, SP_TWEAKS_VERSION, SpBlockRow, SpIndex, SpIndexConfig, SpIndexError, TweakEntry,
    compute_tweak, eligible_inputs, scan_outputs,
};

#[cfg(test)]
mod walk_start_tests {
    use crate::chain::Chain;

    /// Pin the walk origin per network against Core's taproot activation
    /// heights. Every other test in this module passes `walk_start` in as an
    /// explicit literal, so without this the whole table — including the
    /// load-bearing `.max(1)` — could be changed with the suite still green.
    #[test]
    fn walk_start_matches_taproot_activation() {
        assert_eq!(super::walk_start(Chain::Main), 709_632);
        assert_eq!(super::walk_start(Chain::Testnet3), 834_624);
        // Taproot is active from genesis here, but genesis itself never
        // carries a row: `ChainState::new` connects it, and both the emit
        // gate and the backfill floor start at 1. Deleting the `.max(1)`
        // must fail this.
        for net in [
            Chain::Signet,
            Chain::Testnet4,
            Chain::Testnet5,
            Chain::Regtest,
        ] {
            assert_eq!(super::walk_start(net), 1, "{net:?}");
        }
    }
}

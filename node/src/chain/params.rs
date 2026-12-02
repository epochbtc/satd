//! [`Chain`]: the chain a node follows, as satd names it.
//!
//! rust-bitcoin's [`bitcoin::Network`] names the networks rust-bitcoin knows
//! and decides how addresses and keys are encoded. satd follows chains that
//! encode alike but differ in consensus and network rules, and rust-bitcoin
//! may not yet know a chain satd follows. So satd names its chain with its
//! own type, and code that decides a consensus, policy or network rule
//! matches on [`Chain`] exhaustively, with no catch-all arm: adding a chain
//! then makes the compiler list every place that has to decide what the new
//! chain does. Code that only encodes addresses or scripts uses
//! [`Chain::network`].

use bitcoin::p2p::Magic;
use bitcoin::{Block, BlockHash, Network};

/// A chain satd can follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Chain {
    /// Bitcoin mainnet.
    Main,
    /// Testnet3 (Core's `test`).
    Testnet3,
    /// Testnet4 (BIP 94).
    Testnet4,
    /// Signet: the default signet, or a custom one under `-signetchallenge`.
    Signet,
    /// Regtest.
    Regtest,
}

impl Chain {
    /// Every chain, in the order satd lists them.
    pub const ALL: [Chain; 5] = [
        Chain::Main,
        Chain::Testnet3,
        Chain::Testnet4,
        Chain::Signet,
        Chain::Regtest,
    ];

    /// The rust-bitcoin network whose address, key and script encodings this
    /// chain uses. For encoding only: a rule decision matches on the chain.
    pub const fn network(self) -> Network {
        match self {
            Chain::Main => Network::Bitcoin,
            Chain::Testnet3 => Network::Testnet,
            Chain::Testnet4 => Network::Testnet4,
            Chain::Signet => Network::Signet,
            Chain::Regtest => Network::Regtest,
        }
    }

    /// The P2P message start (Core's `pchMessageStart`), which also prefixes
    /// each block record in the `blk*.dat` files. A custom signet derives its
    /// own from the challenge; this is the default signet's.
    pub const fn magic_bytes(self) -> [u8; 4] {
        match self {
            Chain::Main => [0xf9, 0xbe, 0xb4, 0xd9],
            Chain::Testnet3 => [0x0b, 0x11, 0x09, 0x07],
            Chain::Testnet4 => [0x1c, 0x16, 0x3f, 0x28],
            Chain::Signet => [0x0a, 0x03, 0xcf, 0x40],
            Chain::Regtest => [0xfa, 0xbf, 0xb5, 0xda],
        }
    }

    /// [`Self::magic_bytes`] as rust-bitcoin's P2P type.
    pub fn magic(self) -> Magic {
        Magic::from_bytes(self.magic_bytes())
    }

    /// The chain's genesis block. A custom signet shares the default
    /// signet's.
    pub fn genesis_block(self) -> Block {
        let network = match self {
            Chain::Main => Network::Bitcoin,
            Chain::Testnet3 => Network::Testnet,
            Chain::Testnet4 => Network::Testnet4,
            Chain::Signet => Network::Signet,
            Chain::Regtest => Network::Regtest,
        };
        bitcoin::constants::genesis_block(network)
    }

    /// The hash of [`Self::genesis_block`].
    pub fn genesis_hash(self) -> BlockHash {
        self.genesis_block().block_hash()
    }

    /// The name Core gives the chain: `getblockchaininfo`'s and
    /// `getmininginfo`'s `chain`, and `-chain=`'s canonical value.
    pub const fn chain_name(self) -> &'static str {
        match self {
            Chain::Main => "main",
            Chain::Testnet3 => "test",
            Chain::Testnet4 => "testnet4",
            Chain::Signet => "signet",
            Chain::Regtest => "regtest",
        }
    }

    /// The subdirectory of the data and blocks roots the chain uses, as
    /// Core names it: `None` for mainnet, which uses the roots themselves.
    /// A custom signet's directory depends on its challenge; this is the
    /// default signet's.
    pub const fn datadir_name(self) -> Option<&'static str> {
        match self {
            Chain::Main => None,
            Chain::Testnet3 => Some("testnet3"),
            Chain::Testnet4 => Some("testnet4"),
            Chain::Signet => Some("signet"),
            Chain::Regtest => Some("regtest"),
        }
    }

    /// The default P2P port (Core's `nDefaultPort`).
    pub const fn default_p2p_port(self) -> u16 {
        match self {
            Chain::Main => 8333,
            Chain::Testnet3 => 18333,
            Chain::Testnet4 => 48333,
            Chain::Signet => 38333,
            Chain::Regtest => 18444,
        }
    }

    /// The default JSON-RPC port (Core's `BaseParams().RPCPort()`).
    pub const fn default_rpc_port(self) -> u16 {
        match self {
            Chain::Main => 8332,
            Chain::Testnet3 => 18332,
            Chain::Testnet4 => 48332,
            Chain::Signet => 38332,
            Chain::Regtest => 18443,
        }
    }

    /// The proof-of-work limit as compact bits (Core's `consensus.powLimit`).
    pub fn pow_limit_bits(self) -> u32 {
        crate::validation::pow::pow_limit_bits(self)
    }

    /// Core's `fPowAllowMinDifficultyBlocks`: a block may fall back to the
    /// minimum difficulty.
    pub fn allows_min_difficulty(self) -> bool {
        crate::validation::pow::allows_min_difficulty_blocks(self)
    }

    /// Whether the chain enforces BIP 94's timewarp guard and retarget seed.
    pub fn enforces_bip94(self) -> bool {
        crate::validation::pow::enforces_bip94(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_and_constants_match_rust_bitcoin() {
        for chain in Chain::ALL {
            let network = chain.network();
            assert_eq!(chain.magic(), Magic::from(network), "{chain:?}");
            assert_eq!(
                chain.genesis_hash(),
                bitcoin::constants::genesis_block(network).block_hash(),
                "{chain:?}"
            );
        }
    }
}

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
    /// Testnet5 (BIP 95): no minimum-difficulty exception, a raised pow
    /// limit, and BIP 54 from block 1. rust-bitcoin 0.32 does not know it;
    /// it encodes addresses as testnet4 does.
    Testnet5,
    /// Signet: the default signet, or a custom one under `-signetchallenge`.
    Signet,
    /// Regtest.
    Regtest,
}

impl Chain {
    /// Every chain, in the order satd lists them.
    pub const ALL: [Chain; 6] = [
        Chain::Main,
        Chain::Testnet3,
        Chain::Testnet4,
        Chain::Testnet5,
        Chain::Signet,
        Chain::Regtest,
    ];

    /// The rust-bitcoin network whose address, key and script encodings this
    /// chain uses. For encoding only: a rule decision matches on the chain.
    /// Testnet5 maps to [`Network::Testnet4`]: rust-bitcoin 0.32 has no
    /// testnet5, and the two encode alike (`tb`, base58 111/196).
    pub const fn network(self) -> Network {
        match self {
            Chain::Main => Network::Bitcoin,
            Chain::Testnet3 => Network::Testnet,
            Chain::Testnet4 | Chain::Testnet5 => Network::Testnet4,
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
            // BIP 95: `FIVE`.
            Chain::Testnet5 => [0x46, 0x49, 0x56, 0x45],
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
            Chain::Testnet5 => return testnet5_genesis_block(),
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
            Chain::Testnet5 => "testnet5",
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
            Chain::Testnet5 => Some("testnet5"),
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
            Chain::Testnet5 => 18353,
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
            Chain::Testnet5 => 18352,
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

    /// Whether the chain enforces BIP 54, the consensus cleanup: testnet5,
    /// and regtest under `-test=bip54`.
    pub fn enforces_bip54(self) -> bool {
        crate::validation::pow::enforces_bip54(self)
    }
}

/// BIP 95's genesis block, built from its fields as Core #35861's
/// `CreateGenesisBlock` builds it: the mainnet genesis's coinbase shape, with
/// the anti-premine message and an `OP_RETURN` output carrying 50 BTC.
fn testnet5_genesis_block() -> Block {
    use bitcoin::block::{Header, Version as BlockVersion};
    use bitcoin::hashes::Hash;
    use bitcoin::opcodes::all::OP_RETURN;
    use bitcoin::script::Builder;
    use bitcoin::transaction::Version;
    use bitcoin::{
        Amount, CompactTarget, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness, absolute,
    };

    let script_sig = Builder::new()
        .push_int(486_604_799)
        .push_slice([4u8])
        .push_slice(
            <&bitcoin::script::PushBytes>::try_from(
                b"2026-11-14 975744 0000000000000000000123e2681e2f82acdcb9430a15eec24cc85b400691d479"
                    .as_slice(),
            )
            .expect("82 bytes fit a push"),
        )
        .into_script();
    let script_pubkey = Builder::new()
        .push_opcode(OP_RETURN)
        .push_slice([0x95, 0xeb, 0xf7, 0x6a, 0x02, 0x00, 0x00, 0x00])
        .into_script();
    let coinbase = Transaction {
        version: Version::ONE,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig,
            sequence: Sequence::MAX,
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50 * 100_000_000),
            script_pubkey,
        }],
    };
    let merkle_root =
        bitcoin::TxMerkleNode::from_byte_array(coinbase.compute_txid().to_byte_array());
    Block {
        header: Header {
            version: BlockVersion::from_consensus(0x2230_c000),
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root,
            time: 1_794_632_593,
            bits: CompactTarget::from_consensus(0x1a0f_ffff),
            nonce: 0x653d_9131,
        },
        txdata: vec![coinbase],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_and_constants_match_rust_bitcoin() {
        // rust-bitcoin 0.32 has no testnet5; its constants are BIP 95's,
        // checked below.
        for chain in Chain::ALL.into_iter().filter(|c| *c != Chain::Testnet5) {
            let network = chain.network();
            assert_eq!(chain.magic(), Magic::from(network), "{chain:?}");
            assert_eq!(
                chain.genesis_hash(),
                bitcoin::constants::genesis_block(network).block_hash(),
                "{chain:?}"
            );
        }
    }

    /// BIP 95's genesis block: its hash, its merkle root (Core #35861
    /// asserts both) and its serialization, byte for byte.
    #[test]
    fn testnet5_genesis_is_bip95s() {
        let genesis = Chain::Testnet5.genesis_block();
        assert_eq!(
            Chain::Testnet5.genesis_hash().to_string(),
            "00000000000008c1637e7d3252dc1c333d4546fd6fff6a474b200d674a91d497"
        );
        assert_eq!(
            genesis.header.merkle_root.to_string(),
            "8c5899b65c5b0834adb17af314e22a9bf067e7ed8144c37967b5ec56b5a6e28d"
        );
        assert!(genesis.check_merkle_root());
        assert_eq!(
            hex::encode(bitcoin::consensus::serialize(&genesis)),
            "00c0302200000000000000000000000000000000000000000000000000000000000000008de2a6b556ecb56779c34481ede767f09b2ae214f37ab1ad34085b5cb699588c91ebf76affff0f1a31913d650101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff5b04ffff001d01044c52323032362d31312d3134203937353734342030303030303030303030303030303030303030313233653236383165326638326163646362393433306131356565633234636338356234303036393164343739ffffffff0100f2052a010000000a6a0895ebf76a0200000000000000"
        );
        // The genesis meets its own pow limit.
        assert_eq!(genesis.header.bits.to_consensus(), 0x1a0f_ffff);
        assert!(genesis.header.validate_pow(genesis.header.target()).is_ok());
    }

    /// BIP 95's message start spells `FIVE`; its ports and names are Core
    /// #35861's; it encodes addresses as testnet4 does.
    #[test]
    fn testnet5_constants() {
        let chain = Chain::Testnet5;
        assert_eq!(&chain.magic_bytes(), b"FIVE");
        assert_eq!(chain.magic().to_string(), "46495645");
        assert_eq!(chain.default_p2p_port(), 18353);
        assert_eq!(chain.default_rpc_port(), 18352);
        assert_eq!(chain.chain_name(), "testnet5");
        assert_eq!(chain.datadir_name(), Some("testnet5"));
        assert_eq!(chain.network(), Network::Testnet4);
        assert_eq!(chain.pow_limit_bits(), 0x1a0f_ffff);
        assert!(!chain.allows_min_difficulty());
        assert!(!chain.enforces_bip94());
        assert!(chain.enforces_bip54());
        // No other chain shares its magic, name or ports.
        for other in Chain::ALL.into_iter().filter(|c| *c != chain) {
            // BIP 54 is testnet5's alone (regtest has it only under
            // `-test=bip54`, which no unit test installs).
            assert!(!other.enforces_bip54(), "{other:?}");
            assert_ne!(other.magic_bytes(), chain.magic_bytes(), "{other:?}");
            assert_ne!(other.chain_name(), chain.chain_name(), "{other:?}");
            assert_ne!(
                other.default_p2p_port(),
                chain.default_p2p_port(),
                "{other:?}"
            );
            assert_ne!(
                other.default_rpc_port(),
                chain.default_rpc_port(),
                "{other:?}"
            );
        }
    }
}

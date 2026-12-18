//! The capability vocabulary and the compact set type tokens carry.
//!
//! Coarse to start, designed to extend (SATD_AUTH_PLAN.md §6). A bearer token
//! carries a [`CapabilitySet`]; the operator principal (cookie/userpass/rpcauth)
//! carries [`CapabilitySet::ALL`]. The string forms are the stable wire/file
//! vocabulary — an attenuable token format (biscuit/macaroon) could reuse them
//! verbatim later.

use std::fmt;

/// A single capability. The `str` forms are what appear in `auth.toml`
/// `capabilities = [...]`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Capability {
    /// Read-only JSON-RPC methods.
    RpcRead,
    /// Mutating JSON-RPC (node/index control, mining, and everything
    /// [`Capability::RpcSubmit`] grants).
    ///
    /// Implies [`Capability::RpcSubmit`]: a set holding `rpc:write` satisfies
    /// a check for `rpc:submit`, so a token minted before the submit
    /// capability existed keeps broadcasting. The converse does not hold.
    RpcWrite,
    /// Mempool submission only: `sendrawtransaction`, `submitpackage`, and
    /// the other methods the read-only listener classes as mempool-submit.
    ///
    /// The read-only listener already tells "hand a transaction to the
    /// mempool" apart from "control the node"; this carries that distinction
    /// into bearer tokens, so a broadcaster (a payment processor, a wallet
    /// backend) can hold `rpc:read` + `rpc:submit` and never `stop`,
    /// `addnode`, or `invalidateblock`. Implied by [`Capability::RpcWrite`].
    RpcSubmit,
    /// Esplora REST / SSE.
    EsploraRead,
    /// Open a streaming subscription (gRPC events).
    StreamSubscribe,
    /// Register outpoint/script/descriptor watches (gated by `watch_quota`).
    StreamWatch,
    /// MCP tool access, every tool (serialized as the wildcard `mcp:*`).
    ///
    /// Implies [`Capability::McpRead`].
    McpAll,
    /// MCP tool access limited to the read-only profile (`mcp:read`): the
    /// tools that answer questions about the chain, mempool and fees, and
    /// none that sign, broadcast, mine, manage peers or reveal peer
    /// addresses, file paths, host resources or configuration. The list
    /// lives with the tools (`satd_mcp::profile`). Meant for a token handed
    /// to the public. Implied by [`Capability::McpAll`].
    McpRead,
    /// Move the node clock via `setmocktime` (regtest only).
    ///
    /// Deliberately *not* implied by [`Capability::RpcWrite`]: shifting the
    /// clock reaches the future-block check, mempool expiry and block-template
    /// timestamps, so a token handed out for ordinary writes should not carry
    /// it. Must be granted explicitly in `auth.toml`.
    TestClock,
    /// Open an outbound connection of a chosen type via `addconnection`
    /// (regtest only).
    ///
    /// Like [`Capability::TestClock`], deliberately *not* implied by
    /// [`Capability::RpcWrite`]: `addconnection` dials an address of the
    /// caller's choosing and picks the connection's type, which decides
    /// whether that peer is asked for transactions and whether it takes part
    /// in address relay. A token handed out for ordinary writes should not be
    /// able to reshape the node's peer set. Must be granted explicitly in
    /// `auth.toml`.
    TestNet,
    /// `checkcrawlnode` only: a live dial of one address under the crawl's
    /// rules, and the crawl book's record of it only when it is the
    /// requester's own address.
    ///
    /// Meant for a site's gateway that answers "is my node counted?": it
    /// can hold `crawl:check` (with `rpc:read`, or alone) and never node
    /// control. Implied by [`Capability::RpcWrite`]. A read-only token
    /// never reaches it.
    CrawlCheck,
    /// `dumpcrawlsnapshot` in its keyed form only: the crawl's reachable set
    /// with each clearnet node as an ID under the export key. `raw=true`,
    /// which lists addresses, still needs [`Capability::RpcWrite`].
    ///
    /// Meant for a site's gateway that publishes the crawl: it can hold
    /// `crawl:export` and never node control. The first keyed export creates
    /// the key file at the path the operator configured, as it does for the
    /// operator. Implied by [`Capability::RpcWrite`]. A read-only token never
    /// reaches it.
    CrawlExport,
    /// `submitnapattestation` only: hand the node one signed NAP
    /// attestation to verify, store and relay.
    ///
    /// Meant for a site's gateway that submits its visitors' attestations:
    /// it can hold `nap:submit` (with `rpc:read`, or alone) and never node
    /// control. `removenapattestation`, `exportnapsnapshot` and
    /// `replaynapsnapshot` still need [`Capability::RpcWrite`]. Implied by
    /// [`Capability::RpcWrite`]. A read-only token never reaches it.
    NapSubmit,
}

/// Every capability, in bit order. The single source of truth used to derive
/// [`CapabilitySet::ALL`] and to render a set for logging.
pub(crate) const ALL_CAPS: [Capability; 13] = [
    Capability::RpcRead,
    Capability::RpcWrite,
    Capability::RpcSubmit,
    Capability::EsploraRead,
    Capability::StreamSubscribe,
    Capability::StreamWatch,
    Capability::McpAll,
    Capability::TestClock,
    Capability::TestNet,
    Capability::McpRead,
    Capability::CrawlCheck,
    Capability::CrawlExport,
    Capability::NapSubmit,
];

impl Capability {
    /// The stable string form used in `auth.toml`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Capability::RpcRead => "rpc:read",
            Capability::RpcWrite => "rpc:write",
            Capability::RpcSubmit => "rpc:submit",
            Capability::EsploraRead => "esplora:read",
            Capability::StreamSubscribe => "stream:subscribe",
            Capability::StreamWatch => "stream:watch",
            Capability::McpAll => "mcp:*",
            Capability::McpRead => "mcp:read",
            Capability::TestClock => "test:clock",
            Capability::TestNet => "test:net",
            Capability::CrawlCheck => "crawl:check",
            Capability::CrawlExport => "crawl:export",
            Capability::NapSubmit => "nap:submit",
        }
    }

    /// Parse a capability string. Total over the vocabulary; returns `None` for
    /// anything unknown so the store loader can recognize-reject (mirroring
    /// `bitcoin.conf`'s hard-error on unknown keys).
    pub fn parse(s: &str) -> Option<Capability> {
        ALL_CAPS.into_iter().find(|c| c.as_str() == s)
    }

    /// The bit this capability occupies in a [`CapabilitySet`].
    const fn bit(self) -> u16 {
        1u16 << (self as u16)
    }
}

// `CapabilitySet` is a `u16`, so the vocabulary must stay ≤ 16 entries — a 17th
// would make `1u16 << 16` over-shift (debug panic / release wrap → two
// capabilities aliasing one bit → silent privilege grant). This fails the build
// the moment that ceiling is crossed; widen `CapabilitySet` to `u32` then.
const _: () = assert!(
    ALL_CAPS.len() <= 16,
    "CapabilitySet is u16: widen it before adding a 17th capability"
);

/// A compact, `Copy`, cheap-to-clone set of capabilities (bitflags over the
/// fixed vocabulary). The operator principal is [`Self::ALL`].
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilitySet(u16);

impl CapabilitySet {
    /// The empty set (a token with no capabilities can authenticate but is
    /// denied every operation).
    pub const EMPTY: CapabilitySet = CapabilitySet(0);

    /// Every capability — the operator/loopback principal.
    pub const ALL: CapabilitySet = {
        // const fold of all bits; kept in lockstep with ALL_CAPS by the
        // `all_set_covers_every_capability` test.
        CapabilitySet(
            Capability::RpcRead.bit()
                | Capability::RpcWrite.bit()
                | Capability::RpcSubmit.bit()
                | Capability::EsploraRead.bit()
                | Capability::StreamSubscribe.bit()
                | Capability::StreamWatch.bit()
                | Capability::McpAll.bit()
                | Capability::TestClock.bit()
                | Capability::TestNet.bit()
                | Capability::McpRead.bit()
                | Capability::CrawlCheck.bit()
                | Capability::CrawlExport.bit()
                | Capability::NapSubmit.bit(),
        )
    };

    /// Insert a capability, returning the new set (builder form).
    pub const fn with(self, c: Capability) -> Self {
        CapabilitySet(self.0 | c.bit())
    }

    /// Insert a capability in place.
    pub fn insert(&mut self, c: Capability) {
        self.0 |= c.bit();
    }

    /// Does the set grant `c`?
    ///
    /// This is the single check every surface reaches through
    /// `Principal::has`, so the implications in the vocabulary live here:
    /// [`Capability::RpcWrite`] grants [`Capability::RpcSubmit`],
    /// [`Capability::CrawlCheck`], [`Capability::CrawlExport`] and
    /// [`Capability::NapSubmit`], and [`Capability::McpAll`] grants
    /// [`Capability::McpRead`]. None holds the other way: a set with only
    /// `rpc:submit`, `crawl:check`, `crawl:export` or `nap:submit` does
    /// **not** satisfy `rpc:write`, and
    /// one with only `mcp:read` does not satisfy `mcp:*`.
    pub const fn contains(self, c: Capability) -> bool {
        if self.0 & c.bit() != 0 {
            return true;
        }
        match c {
            Capability::RpcSubmit
            | Capability::CrawlCheck
            | Capability::CrawlExport
            | Capability::NapSubmit => self.0 & Capability::RpcWrite.bit() != 0,
            Capability::McpRead => self.0 & Capability::McpAll.bit() != 0,
            _ => false,
        }
    }

    /// Is the set empty?
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Build a set from capability strings, rejecting any unknown string
    /// (recognize-reject). Returns the offending string on failure.
    pub fn from_strs<'a, I>(it: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut set = CapabilitySet::EMPTY;
        for s in it {
            let c = Capability::parse(s).ok_or_else(|| s.to_string())?;
            set.insert(c);
        }
        Ok(set)
    }
}

impl fmt::Debug for CapabilitySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        // Render the bits actually granted, not the implied view
        // (`contains`), so a log line shows what the file said.
        for c in ALL_CAPS {
            if self.0 & c.bit() != 0 {
                list.entry(&c.as_str());
            }
        }
        list.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_strings() {
        for c in ALL_CAPS {
            assert_eq!(Capability::parse(c.as_str()), Some(c));
        }
        assert_eq!(Capability::parse("rpc:admin"), None);
        assert_eq!(Capability::parse(""), None);
        assert_eq!(Capability::parse("mcp"), None); // must be the wildcard form
    }

    #[test]
    fn all_set_covers_every_capability() {
        // Test the bits, not `contains`: the write⇒submit implication would
        // make `ALL.contains(RpcSubmit)` true even with the submit bit
        // missing from `ALL`, and `Debug` renders the bits.
        for c in ALL_CAPS {
            assert!(
                CapabilitySet::ALL.0 & c.bit() != 0,
                "{} missing from ALL",
                c.as_str()
            );
        }
        let folded = ALL_CAPS
            .into_iter()
            .fold(CapabilitySet::EMPTY, |s, c| s.with(c));
        assert_eq!(folded.0, CapabilitySet::ALL.0, "ALL and ALL_CAPS disagree");
        assert!(CapabilitySet::EMPTY.is_empty());
        assert!(!CapabilitySet::ALL.is_empty());
    }

    #[test]
    fn submit_roundtrips_and_parses() {
        assert_eq!(Capability::parse("rpc:submit"), Some(Capability::RpcSubmit));
        assert_eq!(Capability::RpcSubmit.as_str(), "rpc:submit");
        let set = CapabilitySet::from_strs(["rpc:submit"]).unwrap();
        assert!(set.contains(Capability::RpcSubmit));
    }

    #[test]
    fn write_implies_submit_but_not_the_converse() {
        // A pre-existing write token keeps its broadcast ability.
        let write_only = CapabilitySet::from_strs(["rpc:write"]).unwrap();
        assert!(write_only.contains(Capability::RpcWrite));
        assert!(write_only.contains(Capability::RpcSubmit));
        assert!(!write_only.contains(Capability::RpcRead));

        // A submit token cannot control the node.
        let submit_only = CapabilitySet::from_strs(["rpc:submit"]).unwrap();
        assert!(submit_only.contains(Capability::RpcSubmit));
        assert!(!submit_only.contains(Capability::RpcWrite));
        assert!(!submit_only.contains(Capability::RpcRead));

        // The implication is a view over the bits, not a stored bit: the
        // set's emptiness and rendering report only what was granted.
        assert!(!write_only.is_empty());
        assert_eq!(format!("{write_only:?}"), r#"["rpc:write"]"#);
        assert_eq!(format!("{submit_only:?}"), r#"["rpc:submit"]"#);
        assert!(CapabilitySet::EMPTY.is_empty());
        assert!(!CapabilitySet::EMPTY.contains(Capability::RpcSubmit));
    }

    #[test]
    fn crawl_check_roundtrips_and_parses() {
        assert_eq!(
            Capability::parse("crawl:check"),
            Some(Capability::CrawlCheck)
        );
        assert_eq!(Capability::CrawlCheck.as_str(), "crawl:check");
        let set = CapabilitySet::from_strs(["crawl:check"]).unwrap();
        assert!(set.contains(Capability::CrawlCheck));
        assert_eq!(format!("{set:?}"), r#"["crawl:check"]"#);
    }

    #[test]
    fn write_implies_crawl_check_but_not_the_converse() {
        let write_only = CapabilitySet::from_strs(["rpc:write"]).unwrap();
        assert!(write_only.contains(Capability::CrawlCheck));
        assert_eq!(format!("{write_only:?}"), r#"["rpc:write"]"#);
        // A check token reads nothing and controls nothing.
        let check_only = CapabilitySet::from_strs(["crawl:check"]).unwrap();
        for c in [
            Capability::RpcRead,
            Capability::RpcWrite,
            Capability::RpcSubmit,
            Capability::McpRead,
        ] {
            assert!(!check_only.contains(c), "{}", c.as_str());
        }
        // Nor does reading, submitting or MCP grant a check.
        for s in ["rpc:read", "rpc:submit", "mcp:*", "esplora:read"] {
            let set = CapabilitySet::from_strs([s]).unwrap();
            assert!(!set.contains(Capability::CrawlCheck), "{s}");
        }
    }

    #[test]
    fn write_implies_crawl_export_but_not_the_converse() {
        assert_eq!(
            Capability::parse("crawl:export"),
            Some(Capability::CrawlExport)
        );
        assert_eq!(Capability::CrawlExport.as_str(), "crawl:export");
        let write_only = CapabilitySet::from_strs(["rpc:write"]).unwrap();
        assert!(write_only.contains(Capability::CrawlExport));
        // An export token reads nothing, controls nothing, checks nothing.
        let export_only = CapabilitySet::from_strs(["crawl:export"]).unwrap();
        assert_eq!(format!("{export_only:?}"), r#"["crawl:export"]"#);
        for c in [
            Capability::RpcRead,
            Capability::RpcWrite,
            Capability::RpcSubmit,
            Capability::McpRead,
            Capability::CrawlCheck,
        ] {
            assert!(!export_only.contains(c), "{}", c.as_str());
        }
        // Nor does reading, submitting, checking or MCP grant an export.
        for s in [
            "rpc:read",
            "rpc:submit",
            "mcp:*",
            "esplora:read",
            "crawl:check",
        ] {
            let set = CapabilitySet::from_strs([s]).unwrap();
            assert!(!set.contains(Capability::CrawlExport), "{s}");
        }
    }

    #[test]
    fn write_implies_nap_submit_but_not_the_converse() {
        assert_eq!(Capability::parse("nap:submit"), Some(Capability::NapSubmit));
        assert_eq!(Capability::NapSubmit.as_str(), "nap:submit");
        let write_only = CapabilitySet::from_strs(["rpc:write"]).unwrap();
        assert!(write_only.contains(Capability::NapSubmit));
        assert_eq!(format!("{write_only:?}"), r#"["rpc:write"]"#);
        // A NAP submit token reads nothing, controls nothing, and reaches
        // neither crawl method.
        let nap_only = CapabilitySet::from_strs(["nap:submit"]).unwrap();
        assert!(nap_only.contains(Capability::NapSubmit));
        assert_eq!(format!("{nap_only:?}"), r#"["nap:submit"]"#);
        for c in [
            Capability::RpcRead,
            Capability::RpcWrite,
            Capability::RpcSubmit,
            Capability::McpRead,
            Capability::CrawlCheck,
            Capability::CrawlExport,
        ] {
            assert!(!nap_only.contains(c), "{}", c.as_str());
        }
        // Nor does reading, submitting transactions, the crawl or MCP grant
        // a NAP submit.
        for s in [
            "rpc:read",
            "rpc:submit",
            "mcp:*",
            "esplora:read",
            "crawl:check",
            "crawl:export",
        ] {
            let set = CapabilitySet::from_strs([s]).unwrap();
            assert!(!set.contains(Capability::NapSubmit), "{s}");
        }
    }

    #[test]
    fn mcp_all_implies_mcp_read_but_not_the_converse() {
        assert_eq!(Capability::parse("mcp:read"), Some(Capability::McpRead));
        // A token minted with the wildcard keeps every tool, the read-only
        // ones included.
        let all = CapabilitySet::from_strs(["mcp:*"]).unwrap();
        assert!(all.contains(Capability::McpAll));
        assert!(all.contains(Capability::McpRead));
        // A read-only token is not the wildcard.
        let read = CapabilitySet::from_strs(["mcp:read"]).unwrap();
        assert!(read.contains(Capability::McpRead));
        assert!(!read.contains(Capability::McpAll));
        // Neither grants anything outside MCP.
        for c in [
            Capability::RpcRead,
            Capability::RpcWrite,
            Capability::RpcSubmit,
        ] {
            assert!(!all.contains(c) && !read.contains(c), "{}", c.as_str());
        }
        assert_eq!(format!("{read:?}"), r#"["mcp:read"]"#);
    }

    #[test]
    fn distinct_bits() {
        // No two capabilities collide on a bit (would silently grant extra access).
        for (i, a) in ALL_CAPS.iter().enumerate() {
            for b in &ALL_CAPS[i + 1..] {
                assert_ne!(
                    a.bit(),
                    b.bit(),
                    "{} and {} share a bit",
                    a.as_str(),
                    b.as_str()
                );
            }
        }
    }

    #[test]
    fn from_strs_recognize_reject() {
        let set = CapabilitySet::from_strs(["rpc:read", "stream:subscribe"]).unwrap();
        assert!(set.contains(Capability::RpcRead));
        assert!(set.contains(Capability::StreamSubscribe));
        assert!(!set.contains(Capability::RpcWrite));

        let err = CapabilitySet::from_strs(["rpc:read", "bogus:cap"]).unwrap_err();
        assert_eq!(err, "bogus:cap");
    }
}

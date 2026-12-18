//! JSON-RPC method read/write classification.
//!
//! This is the single source of truth for which methods the **opt-in
//! read-only RPC listener** (served on the bounded API runtime) is allowed
//! to dispatch. The default full read/write listener on the consensus
//! (core) runtime serves everything and does not consult this table.
//!
//! ## Why the read-only listener exists
//!
//! The read-only listener runs on the same separate, bounded tokio runtime
//! as the high-volume read surfaces (Esplora/Electrum/gRPC) so a flood of
//! consumer RPC traffic can never starve block connection or mempool
//! acceptance. But that isolation comes with a hard correctness constraint
//! discovered while moving surfaces off the core runtime:
//!
//! > A surface that **connects blocks** must not run on the API runtime.
//! > `connect_block` writes the address index inline and *then* broadcasts
//! > `ChainEvent::BlockConnected`; the address-index status notifier is an
//! > independent core-runtime consumer of that broadcast. When the
//! > broadcast originates from the API runtime, the cross-runtime wakeup
//! > can reorder the notifier ahead of the inline index write becoming
//! > visible, delivering a stale all-zeros status to SSE/Electrum
//! > subscribers.
//!
//! Mempool *submission* is exempt: the mempool notifier bundles its index
//! write and notify into one task, so `sendrawtransaction` is safe to
//! originate from the API runtime. Block connection is the only path with
//! the unbundled ordering dependency.
//!
//! ## The boundary
//!
//! The read-only listener admits [`RpcAccess::Read`] and
//! [`RpcAccess::MempoolSubmit`]. It rejects [`RpcAccess::Control`] (node /
//! peer / index management and resource-intensive operator diagnostics) and
//! [`RpcAccess::BlockConnecting`] (the correctness-critical set above). The
//! filter is **fail-closed**: a method that is not classified here (e.g. a
//! newly added RPC a developer forgot to classify) returns `None` and is
//! therefore *rejected* on the read-only listener — never silently allowed
//! onto the API runtime. A debug-build startup audit
//! (`debug_assert` in `rpc::server::start`) flags any unclassified
//! registered method so the gap is caught in tests rather than shipped.

/// Read/write classification of a JSON-RPC method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcAccess {
    /// Pure read — informational queries plus stateless transaction tooling
    /// (decode/create/PSBT/sign-with-key), fee estimation, long-poll waits,
    /// and mempool subscriptions. No node, chain, index, or peer state is
    /// mutated. Safe on the read-only API-runtime listener.
    Read,
    /// Submits a transaction to the mempool. Safe to originate from the API
    /// runtime because the mempool notifier bundles index-write + notify in
    /// one task (unlike block connection). Allowed on the read-only listener
    /// so it can serve the broadcast path consumers actually need.
    MempoolSubmit,
    /// Node / peer / index management or a resource-intensive operator
    /// diagnostic (stop, ban control, log level, savemempool, index
    /// backfill control, full-UTXO dump, chain re-verification, mining
    /// template assembly, …). Not a consumer read; stays on the consensus
    /// listener. Rejected on the read-only listener.
    Control,
    /// Connects blocks, activates a different chain tip, or swaps the active
    /// chainstate. This is the correctness-critical set that MUST NOT
    /// originate from the API runtime (see module docs). Rejected on the
    /// read-only listener.
    BlockConnecting,
}

/// Classify a JSON-RPC method by read/write access.
///
/// Returns `None` for any method not explicitly listed. Callers gating the
/// read-only listener MUST treat `None` as "reject" (fail-closed) — see
/// [`readonly_listener_allows`].
///
/// Every method registered in [`crate::rpc::server::start`] must appear
/// here; the startup audit asserts this in debug builds.
pub fn classify(method: &str) -> Option<RpcAccess> {
    use RpcAccess::*;
    let class = match method {
        // --- Reads: informational queries ---
        "getbestblockhash"
        | "getblock"
        | "getblockchaininfo"
        | "getopreturnpruneinfo"
        | "getdeploymentinfo"
        | "getblockcount"
        | "getblockfilter"
        | "getblockhash"
        | "getblockheader"
        | "getblockstats"
        | "getchainstates"
        | "getchaintips"
        | "getchaintxstats"
        | "getconfig"
        | "getconnectioncount"
        // address-book reads (Core's rpc/net.cpp)
        | "getnodeaddresses"
        | "getaddrmaninfo"
        | "getrawaddrman"
        | "getdifficulty"
        | "getibdprogress"
        | "getindexinfo"
        | "getsatdindexinfo"
        | "getmemoryinfo"
        | "getmempoolancestors"
        | "getmempoolcluster"
        | "getmempooldescendants"
        | "getmempoolfeeratediagram"
        | "getmempoolentry"
        | "getmempoolhistory"
        | "getmempoolinfo"
        | "getmempoolsummary"
        | "getmininginfo"
        | "getnettotals"
        | "getnetworkhashps"
        | "getnetworkinfo"
        | "getorphaninfo"
        | "getorphantxs"
        | "getpeerinfo"
        // Counters and judgements by peer id; no address.
        | "getpeerbehavior"
        // The crawl's state and aggregate: counts only, never an address
        // (`getcrawlnodes` has those).
        | "getcrawlinfo"
        | "getpolicyinfo"
        | "getquarantineentry"
        | "getquarantineinfo"
        | "listquarantine"
        | "policytest"
        | "getrawmempool"
        | "getrawtransaction"
        | "getreorghistory"
        | "getrpcinfo"
        | "getserverstatus"
        | "getsilentpaymentblockdata"
        // RocksDB property reads only; no scans, cheap enough for a
        // consumer listener under IBD
        | "getstoragefootprint"
        | "getstratuminfo"
        | "getsysteminfo"
        | "gettxout"
        // Mempool and spend-index point reads.
        | "gettxspendingprevout"
        // Merkle-proof build/verify over stored blocks; neither mutates state.
        | "gettxoutproof"
        | "verifytxoutproof"
        | "gettxoutsetinfo"
        | "getwarnings"
        | "getzmqnotifications"
        | "getaddednodeinfo"
        | "getaddressbalance"
        | "getaddresshistory"
        | "getaddressutxos"
        | "listbanned"
        | "echo"
        | "echoipc"
        | "echojson"
        | "help"
        | "uptime"
        | "validateaddress"
        | "deriveaddresses"
        | "getdescriptorinfo"
        | "verifymessage"
        | "verifybip322"
        // NAP: building a message to sign and listing what is published
        // read the chain and the publisher's store, and change neither.
        | "createnapattestation"
        | "listnapattestations"
        // The aggregator's set, which collection alone changes. The report
        // on it is computed once per tip and set, however often it is asked.
        | "listnapaggregate"
        | "getnapreport"
        | "ping" => Read,

        // --- Reads: stateless transaction / PSBT tooling (pure compute) ---
        "analyzepsbt"
        | "combinepsbt"
        | "combinerawtransaction"
        | "converttopsbt"
        | "createpsbt"
        | "createrawtransaction"
        | "decodepsbt"
        | "decoderawtransaction"
        | "decodescript"
        | "finalizepsbt"
        | "joinpsbts"
        | "signmessagewithprivkey"
        | "signrawtransactionwithkey"
        | "utxoupdatepsbt"
        // Dry-run mempool acceptance check: validates against current state
        // without inserting, so it is a read.
        | "testmempoolaccept" => Read,

        // --- Reads: fee estimation ---
        "estimatefees" | "estimaterawfee" | "estimatesmartfee" => Read,

        // --- Reads: long-poll waits + mempool subscription stream ---
        "waitforblock" | "waitforblockheight" | "waitfornewblock" => Read,
        "subscribemempool" | "unsubscribemempool" => Read,

        // --- Mempool submission (broadcast) ---
        "sendrawtransaction" | "submitpackage" => MempoolSubmit,

        // --- Control: node / peer management ---
        "stop"
        | "addnode"
        // Core's hidden test RPC: makes the node dial out. Regtest-gated in
        // the handler, and Control here so it is off the read-only listener.
        | "addconnection"
        // Core's hidden test RPC: pushes an arbitrary message to a peer.
        | "sendmsgtopeer"
        // Core's hidden test RPC: writes an address into the address book.
        | "addpeeraddress"
        | "disconnectnode"
        | "setban"
        | "clearbanned"
        | "setnetworkactive"
        | "logging"
        // directs a named peer to send us a block, and rewrites that
        // block's stored data — operator peer management, not a read
        | "getblockfrompeer"
        // mempool *policy* mutation (mining priority), not a submit
        | "prioritisetransaction"
        // read-only priority delta inspection
        | "getprioritisedtransactions"
        // operational flush of the mempool to disk
        | "savemempool"
        | "pruneblockchain"
        // moves the node clock on a mockable chain (regtest); additionally
        // gated on the `test:clock` capability, which `rpc:write` does not imply
        | "setmocktime"
        // blocks until the event bridges catch up; a settle barrier for
        // test harnesses, not a consumer read
        | "syncwithvalidationinterfacequeue"
        // NAP: what this node publishes to its peers is the operator's call.
        // Off the read-only listener; a bearer token submits with
        // `nap:submit` (which `rpc:write` implies) and removes with
        // `rpc:write`.
        | "submitnapattestation"
        | "removenapattestation"
        // Private broadcast: the queue holds the node's own transactions and
        // the addresses each went to, which is what the option hides; and
        // an abort undoes an operator's submission. Off the read-only
        // listener (which takes submissions) and away from read-only
        // tokens.
        | "getprivatebroadcastinfo"
        | "abortprivatebroadcast"
        // The network survey's records: with `verbose`, the address of every
        // peer the survey reached. An operator's diagnostic, kept off the
        // read-only listener and away from read-only tokens.
        | "getpeersurvey"
        // The user agents of the survey's unknown records: peer text, kept
        // where the survey's rows are.
        | "getpeersurveyuseragents"
        // The crawl's book: the raw address of every node it learned or
        // reached. Kept off the read-only listener and away from read-only
        // tokens, as the survey's rows are.
        | "getcrawlnodes"
        // The user agents of the crawl's unknown addresses: peer text, kept
        // where `getcrawlnodes` is.
        | "getcrawluseragents"
        // A live dial of an address the caller names, and for the
        // requester's own address the crawl book's record: it opens
        // connections, and its node ID is only as safe as the export key.
        // Off the read-only listener; `crawl:check` for a bearer token.
        | "checkcrawlnode"
        // One crawl session to an address the caller chooses: the
        // operator's, as `addnode` is.
        | "fingerprintnode"
        // The crawl's export, keyed or raw. Raw, it is every reachable
        // node's address. Keyed, it is the deliberate act of publishing the
        // crawl, it creates the export key on first use, and every ID it
        // gives out is only as safe as that key: so it is the operator's
        // too, never a read-only token's.
        | "dumpcrawlsnapshot" => Control,

        // --- Control: index management ---
        "backfillindex" | "pauseindex" | "resumeindex" | "cancelindex" => Control,

        // --- Control: resource-intensive operator diagnostics / mining
        // control-plane. Not consumer reads; kept on the consensus listener.
        // `getblocktemplate` also has a proposal mode that validates blocks;
        // `dumptxoutset` and `getblockfileaudit` are minute-scale on
        // mainnet; `verifychain` re-verifies the chain. ---
        // Core registers `generate` as a hidden *mining* command
        // (`src/rpc/mining.cpp`), beside generatetoaddress/generateblock.
        // satd only answers -32601, but the classification has to describe
        // what the method is, not what today's stub happens to do.
        "generate"
        | "getblocktemplate" | "dumptxoutset" | "getblockfileaudit" | "verifychain"
        // walks the whole UTXO set; minute-scale on mainnet
        | "scantxoutset"
        // NAP: a replay reads a file and verifies every signature in it; an
        // export writes a file.
        | "replaynapsnapshot" | "exportnapsnapshot"
        // satd's test-only strip tool (regtest, `-allowteststrip`): rewrites
        // block files in place.
        | "stripopreturns" => Control,

        // --- Block-connecting / chainstate-activating (correctness-critical) ---
        "generateblock"
        | "generatetoaddress"
        | "generatetodescriptor"
        | "submitblock"
        | "submitheader"
        | "preciousblock"
        | "invalidateblock"
        | "reconsiderblock"
        | "loadtxoutset" => BlockConnecting,

        _ => return None,
    };
    Some(class)
}

/// Whether the opt-in read-only RPC listener may dispatch `method`.
///
/// Fail-closed: unclassified methods (`classify` returns `None`) are
/// rejected.
pub fn readonly_listener_allows(method: &str) -> bool {
    matches!(
        classify(method),
        Some(RpcAccess::Read | RpcAccess::MempoolSubmit)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_connecting_methods_are_rejected_on_readonly() {
        // The correctness-critical set: these MUST never be dispatchable on
        // the API-runtime read-only listener, or block connection could
        // originate there and corrupt the address-index status notifier.
        for m in [
            "generateblock",
            "generatetoaddress",
            "generatetodescriptor",
            "submitblock",
            "submitheader",
            "preciousblock",
            "invalidateblock",
            "reconsiderblock",
            "loadtxoutset",
        ] {
            assert_eq!(classify(m), Some(RpcAccess::BlockConnecting), "{m}");
            assert!(!readonly_listener_allows(m), "{m} must be rejected");
        }
    }

    #[test]
    fn control_methods_are_rejected_on_readonly() {
        for m in [
            "stop",
            "addnode",
            "addconnection",
            "addpeeraddress",
            "disconnectnode",
            "setban",
            "clearbanned",
            "setnetworkactive",
            "logging",
            "getblockfrompeer",
            "getpeersurvey",
            "getpeersurveyuseragents",
            "getprivatebroadcastinfo",
            "abortprivatebroadcast",
            "getcrawlnodes",
            "getcrawluseragents",
            "checkcrawlnode",
            "fingerprintnode",
            "dumpcrawlsnapshot",
            "prioritisetransaction",
            "getprioritisedtransactions",
            "savemempool",
            "setmocktime",
            "syncwithvalidationinterfacequeue",
            "backfillindex",
            "pauseindex",
            "resumeindex",
            "cancelindex",
            "getblocktemplate",
            "dumptxoutset",
            "scantxoutset",
            "getblockfileaudit",
            "verifychain",
            "replaynapsnapshot",
            "exportnapsnapshot",
        ] {
            assert_eq!(classify(m), Some(RpcAccess::Control), "{m}");
            assert!(!readonly_listener_allows(m), "{m} must be rejected");
        }
    }

    #[test]
    fn mempool_submit_is_allowed_on_readonly() {
        assert_eq!(
            classify("sendrawtransaction"),
            Some(RpcAccess::MempoolSubmit)
        );
        assert!(readonly_listener_allows("sendrawtransaction"));
        assert_eq!(classify("submitpackage"), Some(RpcAccess::MempoolSubmit));
        assert!(readonly_listener_allows("submitpackage"));
    }

    #[test]
    fn representative_reads_are_allowed_on_readonly() {
        for m in [
            "getblock",
            "getblockcount",
            "getrawtransaction",
            "gettxout",
            "gettxspendingprevout",
            "getaddresshistory",
            "getrawmempool",
            "estimatesmartfee",
            "decoderawtransaction",
            "testmempoolaccept",
            "waitfornewblock",
            "subscribemempool",
            "getsilentpaymentblockdata",
            "getnodeaddresses",
            "getaddrmaninfo",
            "getrawaddrman",
            "getnapreport",
            "getcrawlinfo",
        ] {
            assert_eq!(classify(m), Some(RpcAccess::Read), "{m}");
            assert!(readonly_listener_allows(m), "{m} must be allowed");
        }
    }

    #[test]
    fn unclassified_method_is_fail_closed() {
        assert_eq!(classify("totallynewrpc"), None);
        assert!(!readonly_listener_allows("totallynewrpc"));
    }

    /// Structural tripwire: any method whose name matches a chain-mutating
    /// shape MUST be rejected on the read-only listener. This catches the
    /// realistic human error — adding e.g. `generateblock2` / `submitblockx`
    /// and classifying it `Read` — at CI time, in every build profile (the
    /// runtime `debug_assert` in `emit_chain_event` is the complementary
    /// backstop on exercised paths). Keep these prefixes in sync with the
    /// block-connecting / mining-control surface.
    #[test]
    fn chain_mutating_shaped_methods_are_never_readonly_allowed() {
        const DANGEROUS_PREFIXES: &[&str] = &[
            "generate",
            "submitblock",
            "submitheader",
            "invalidate",
            "reconsider",
            "preciousblock",
            "loadtxoutset",
        ];
        // Every classified method that matches a chain-mutating prefix must
        // NOT be readonly-allowed (must be Control or BlockConnecting).
        let dangerous = |m: &str| DANGEROUS_PREFIXES.iter().any(|p| m.starts_with(p));
        // Walk every method the node actually registers, not a hand-kept
        // list. The old form iterated eight literals, so `generate` — which
        // is in DANGEROUS_PREFIXES right above — was classified `Read` and
        // readonly-allowed at the same time, and this test stayed green. A
        // guard that only checks the cases someone remembered is not a guard.
        let mut offenders: Vec<&str> = crate::rpc::named_params::ALL_METHODS
            .iter()
            .copied()
            .filter(|m| dangerous(m) && readonly_listener_allows(m))
            .collect();
        offenders.sort_unstable();
        assert!(
            offenders.is_empty(),
            "these match a chain-mutating shape but are readonly-allowed — \
             each must be classified Control or BlockConnecting: {offenders:?}"
        );
        // The prefix list must still describe something real.
        assert!(
            crate::rpc::named_params::ALL_METHODS
                .iter()
                .any(|m| dangerous(m)),
            "no registered method matches any DANGEROUS_PREFIX — the list has rotted"
        );
    }
}

# satd vs. Bitcoin Core — Intentional Differences

satd is a **fully compatible, independent implementation of the Bitcoin
protocol** in Rust. Consensus rules, P2P wire format, JSON-RPC method
shapes, CLI flags, and `bitcoin.conf` syntax are kept compatible with
Bitcoin Core so that existing operators, integrators, and downstream
infrastructure (BTCPayServer, NBXplorer, Sparrow, Umbrel, Start9,
mempool.space SDK, BDK) work without code changes.

**Compatibility target: Bitcoin Core v30 — drop in your `bitcoin.conf`.**
The aim is that an existing Core `bitcoin.conf` starts satd unedited.
Commonly-used options are honored (names/semantics pinned to v30);
recognized-but-unsupported v30 options are **skipped with a startup warning**
rather than aborting, so the long tail doesn't block a drop-in; only a small
set whose silent omission would mislead about security/exposure/privacy stays
fatal; and unknown keys are rejected as typos. Nothing a config asks for is
ever *silently* ignored. satd makes no compatibility commitment for options
introduced in later Core releases (e.g. the v31 cluster-mempool knobs).

Within that compatibility envelope, satd intentionally goes further on
**features, ergonomics, and operator flexibility**. This document
catalogs those deviations: what we ship that Core doesn't, what we
intentionally don't ship, and where our default behavior differs.

The compatibility contract itself — what is Tier 1 / Tier 2 / Tier 3,
how deprecations are staged, what migration invariants apply — lives
in `STABILITY_POLICY.md`.

Last updated: 2026-08-09.

---

## Compatibility envelope

These surfaces match Bitcoin Core. We treat any user-visible deviation
as a bug unless explicitly enumerated below.

- **Consensus rules** — full P0 parity; script evaluation is mainnet
  shadow-validated against Bitcoin Core's C++ interpreter from genesis through
  ~945k blocks (zero divergence). The block-acceptance pipeline around
  scripts is held to Core by a differential test battery: static fixtures
  ported from Core's own block-acceptance tests, plus a generative fuzzer
  that dual-submits adversarial blocks to `satd` and a live `bitcoind` and
  asserts identical accept/reject. Soft-forks through Taproot (BIPs 141,
  143, 152, 155, 158, 340, 341, 342, 345) are active. Locktime, BIP 68
  sequence locks, BIP 34 coinbase height enforcement, witness commitment
  validation, and median-time-past semantics all match.
- **P2P wire** — standard `NetworkMessage` types via the `bitcoin`
  crate; BIP 152 compact blocks, BIP 155 addrv2, BIP 157/158 compact
  filters, BIP 339 wtxid relay, BIP 324 v2 encrypted transport
  (`-v2transport`, on by default).
- **JSON-RPC method shapes** — 80 Core-named methods, response field
  names + types preserved by default. RPC extensions are **opt-in per
  request** (the `amounts=sats` and structured-error patterns below)
  rather than unconditional schema additions. Like Core, the server
  accepts JSON-RPC **1.0 / 1.1 / 2.0** request envelopes (and a missing
  `jsonrpc` member), since the canonical Core client libraries —
  NBitcoin/NBXplorer/BTCPayServer, `python-bitcoinrpc` — send the 1.0
  form; responses use the JSON-RPC 2.0 shape.
- **CLI flag names + defaults** — `-regtest`, `-datadir`, `-rpcport`,
  `-rpcuser`, `-rpcpassword`, `-prune`, `-txindex`, `-reindex`,
  `-reindex-chainstate`, `-assumevalid`, `-mempoolfullrbf`, `-maxmempool`,
  `-minrelaytxfee`, `-dustrelayfee`, `-datacarrier`, `-datacarriersize`,
  `-limitancestorcount`, `-limitdescendantcount`, `-mempoolexpiry`,
  `-permitbaremultisig`, etc.
- **`bitcoin.conf` / `satd.conf`** — accepted in either filename;
  Core's section + key syntax preserved.
- **Cookie auth** — `~/.bitcoin/.cookie` (or `$datadir/.cookie`) with
  the same `__cookie__:<token>` Basic Auth contract Core-compatible
  tooling generates.

---

## Architectural differences

These are implementation choices below the wire-compatible surface.
They have operator-visible second-order effects (storage layout, build
artifacts, signing stack) but no protocol consequences.

| Surface | Bitcoin Core | satd |
|---|---|---|
| **Implementation language** | C++ | Rust (edition 2024) |
| **Script verification** | `CheckInputScripts` (C++), one `PrecomputedTransactionData` per transaction | Native Rust verifier primary + Core's interpreter through `libbitcoinkernel` (same per-transaction precomputed data) as shadow, by default; `-consensus=rust-shadow` swaps them |
| **Storage backend** | LevelDB (chainstate, indices) + flat block files | RocksDB (chainstate + all indices, single instance, zstd + lz4) + flat block files; jemalloc allocator |
| **Async runtime** | `boost::asio` + `std::thread` mix | `tokio` for all I/O |
| **JSON-RPC server** | bespoke HTTP / SSL stack | `jsonrpsee` over `tower` middleware (with native TLS support) |
| **Reproducible builds** | Guix | Nix flake (Guix may follow if a downstream packager needs it) |
| **Release signing** | GPG (PGP) | minisign (artifacts) + cosign keyless (containers) + SSH sigs (git tags). No GPG. |
| **Peer address store** | `peers.dat` (Core bucketed addrman serialization) | `peers.dat` with a satd-native versioned format (magic `SADR`) — **not** byte-compatible with Core's file. `anchors.dat` (the block-relay-only peers kept across a restart) **is** Core's format, and the two read each other's. |
| **Log destination** | `debug.log` file in the datadir (plus optional console); internal rotation; `SIGHUP` reopens the file | **stdout only**; no `debug.log`. Rotation/retention is delegated to systemd-journald or the container runtime. `SIGHUP` is therefore free for config reload (see Operator-facing additions). |

**On `peers.dat` compatibility.** satd persists its address manager to
`peers.dat` (same filename), but the on-disk format is satd-native and
not interchangeable with Core's. The two daemons will not read each
other's `peers.dat`; satd silently discards an unrecognized file and
rebuilds its address set from DNS seeds / `-seednode`. Operators
migrating a datadir should let satd regenerate `peers.dat` rather than
expect Core's peer set to carry over.

**On `getrawaddrman` slots.** Core's address manager stores each entry in
a fixed `bucket/position` slot of its new or tried table, and
`getrawaddrman` reports those slots. satd's tried table is Core's: each
tried entry is stored at the slot Core's formulas give it (`GetTriedBucket`,
`GetBucketPosition`), with Core's collision handling and test-before-evict
(the incumbent tested by a feeler, as in Core),
under a random key kept in `peers.dat`. Its new table is a flat map with a
per-group cap, so a new entry's slot is *derived* from `GetNewBucket` and
`GetBucketPosition`, and a collision there moves to the next free slot
rather than evicting an entry. The slots are hashed with SipHash rather than
Core's `HashWriter`, so no slot matches Core's for the same address, even
under `-test=addrman`, which fixes the key in both.
The book holds IPv4, IPv6 and Tor v3 onion addresses, grouped as Core
groups them (an onion by the first four bits of its key). On top of the
per-group cap, one source's network group holds at most 64 onion entries in
the new table: onions are free to make in every group, and the flat new
table has no source-group buckets to bound them as Core's does.

**On private addresses in the address book.** Core's address manager takes
publicly routable addresses only (`AddrManImpl::AddSingle`), on every chain,
and satd applies the same rule on mainnet, the test networks and signet. On
regtest satd also takes valid private, loopback and link-local addresses,
from gossip, `addpeeraddress` and `peers.dat`, so that lab networks (Warnet,
docker compose, a test harness on 127.0.0.1) find each other through gossip;
Core needs a patched build for that, and refuses `addpeeraddress 127.0.0.1`
with `failed-adding-to-new` where satd on regtest accepts it. An address
Core's `IsValid` refuses (`0.0.0.0`, `255.255.255.255`, `::`) is refused on
every chain and never dialled, as in Core.

**On `-seednode`.** Core opens a `-seednode` peer as a short-lived
`addr-fetch` connection, drops it once it has answered `getaddr`, and uses
none under `-connect`. satd dials it as a `manual` connection and keeps it,
under `-connect` too. The exception is a host name under `-proxy`: satd
then opens it as Core does, an `addr-fetch` connection by name that the
proxy resolves, and none under `-connect`.

**Why one RocksDB instance.** Core uses LevelDB and bundles indices
(`-txindex`, `-blockfilterindex`, `-coinstatsindex`) as separate
LevelDB databases. satd uses one RocksDB with multiple column families
(`block_index`, `coins`, `tx_loc`, `txseq_txid`, `txseq_block`,
`addr_funding_v3`, `addr_spending_v3`, `block_filters`,
`block_filter_headers`, `cf_meta`, `spent`, `undo`, `tip`,
`height_hash`). Index updates ride the same
`WriteBatch` as the connect-block / disconnect-block path, so
protocol handlers cannot observe an index out of sync with the tip.
This is the architectural foundation for native Esplora and Electrum
without the second-copy, parallel-rescan, reorg-race costs of the
`bitcoind + electrs` two-process world. A fully-indexed satd
(`-txindex -addressindex -blockfilterindex`) uses more disk in aggregate
than `bitcoind + electrs + esplora` summed, because one store serves all
those surfaces and materializes the spend graph in both directions; the
trade is disk for tip-consistent, single-process operation. The byte-level
accounting and the trade-offs are documented in the Operator Manual's
[Disk Footprint & Indices](https://epochbtc.github.io/satd/disk-footprint.html)
chapter.

---

## Native protocol surfaces (Core requires bundled side-cars)

The biggest set of intentional differences. Bitcoin Core operators
typically run a stack: `bitcoind + electrs/Fulcrum + esplora +
prometheus-exporter + custom-zmq-consumer + nginx` (for TLS). satd ships those
surfaces in-tree, sharing chainstate, with **native TLS support** for Electrum, Esplora, and JSON-RPC.

### Esplora REST server (`esplora-handlers`)

Native handlers for the Esplora wire format consumed by BDK, Mutiny,
mempool.space SDK, and the blockstream.info / mempool.space public
APIs. On by default on `127.0.0.1:3000`. Optional TLS via `--esploratlsbind`.

- Wire-shape parity with `blockstream.info` / `mempool.space` for the
  implemented endpoint set: chain, block, tx, address/scripthash,
  outspends, merkle proofs, mempool + fee, root.
- Server-Sent Events live updates (`/blocks/sse`, `/address/:addr/sse`,
  `/scripthash/:hash/sse`).
- Cookie + userpass auth modes (default unauthenticated on loopback;
  non-loopback exposure must explicitly set auth).
- CORS, request-timeout, concurrency caps, hard-wired 1 MiB body cap on
  `POST /tx`.
- See `docs/manual/src/esplora.md` for the endpoint reference.

### Electrum protocol server (`electrum-proto`)

Native v1.4.5 protocol server vendored from `romanz/electrs` (MIT
attribution preserved in `electrum-proto/vendor/electrs.MIT`) adapted
to call our `AddressIndex` trait against the shared RocksDB. Plain
TCP loopback default; optional TLS via `--electrumtlsbind`.

- `server.{version, banner, ping, donation_address, features, peers.subscribe}`.
- `blockchain.headers.{subscribe, get}`, `blockchain.block.{header, headers}`.
- `blockchain.scripthash.{get_history, get_balance, listunspent,
  get_mempool, get_first_use, subscribe, unsubscribe}`.
- `blockchain.transaction.{get, get_merkle, broadcast,
  broadcast_package, id_from_pos}`.
- `blockchain.estimatefee`, `blockchain.relayfee`,
  `mempool.get_fee_histogram`.
- JSON-RPC batch requests up to `--electrummaxbatchrequests`.
- Server-pushed notifications on the same TCP connection (no separate
  notification socket).

Unlocks BlueWallet, Sparrow, Nunchuk, Electrum desktop, hardware-wallet
coordinators in one move. Bitcoin Core operators typically deploy
`electrs` or `Fulcrum` as a separate process that re-indexes the chain;
satd makes that a runtime flag.

### Stratum solo-mining server (`node::stratum`)

A Stratum V1 and V2 server inside the node (`--stratum=1`, plus
`--stratumv2bind` for V2), so a miner connects to satd directly instead of to `getblocktemplate` through pool software such as
ckpool. Solo only: the `mining.authorize` username is the payout address.
Plaintext listener on loopback by default, with an optional TLS/mTLS listener;
a non-loopback plaintext V1 bind without TLS is refused unless explicitly
allowed. The V2 listener is Noise-encrypted with a persisted authority key. No work is issued during initial block download (regtest exempt), and
the server is refused on signet. See `docs/manual/src/stratum.md`.

Bitcoin Core has no Stratum server; operators run a pool daemon beside it.

### Address-history index (`node-index`)

Per-scripthash funding + spending history over the shared RocksDB.
Atomic with `connect_block` / `disconnect_block`. Default-on
(`--addressindex=1`); auto-required by Esplora and Electrum. Mempool
variant in-memory; subscription registry per-scripthash; deferred
AssumeUTXO backfill via `backfillindex address`. Two RocksDB column
families, `addr_funding_v3` and `addr_spending_v3`, keyed by
`(scripthash_prefix[16], txseq[5], vout/vin[3])`. `txseq` is a dense
chain-order transaction ordinal; the store resolves it back to the
height and txid before a row leaves it, so the documented iteration
order and every consumer above are unchanged.
Source lives in `node-index/` and `node/src/index/address/`.

Bitcoin Core deliberately stays out of address-indexing for scaling
reasons. satd accepts the disk cost (~120-180 GB compressed at mainnet
tip) as a documented trade and lets operators opt out
(`--addressindex=0`) on storage-constrained boxes.

### BIP 157/158 compact block filters (`node-filter-index`)

Index + P2P service. Builds the BIP 158 SCRIPT_FILTER (filter type
`0x00`) atomically inside the same write batch as the chainstate, and
answers BIP 157 P2P queries when `--peerblockfilters=1`. Advertises
`NODE_COMPACT_FILTERS` (bit 6) at the version handshake. Deferred
backfill via `backfillindex blockfilter` for datadirs synced before the
index landed.

Bitcoin Core implements BIP 157/158 indexing but the P2P serving arm is
limited; satd's is the modern light-client path for Zeus-embedded,
Blixt, and Mutiny.

Serving is bounded over all peers as well as per peer. Core answers a
`getcfilters` on its message thread and queues the whole reply (up to 1000
filters) at once, bounded only by each peer's send buffer pausing further
processing. satd reads replies off the P2P loop, at most four reads at
once, `getcfilters` at most 256 KiB at a time, and holds BIP 157 replies
read or queued and not yet sent to 32 MiB over all peers: once that is
spent, further requests wait until peers drain their replies or
disconnect. Each peer's requests are still answered in order and whole.

### BIP 352 silent-payment tweak index (`node-sp-index`)

Index (`--silentpaymentindex=1`, default off, always compiled) that
computes one public tweak per eligible transaction (`T = input_hash · A`)
and stores it, with the transaction's largest taproot output value, in a
per-block row committed atomically with the chainstate. Each row embeds
the hash of the block it describes, so a served row is self-authenticating.
Deferred backfill via `backfillindex silentpayment` for datadirs synced
before the index landed.

Two consumption modes on the streaming API (see the wire spec in
`docs/api/streaming.md`): a **client-side scan** firehose (`tweaks`
category, bit 8 — explicit-request only, never in the `categories = 0`
default) that streams each block's tweak data for local one-ECDH-per-tx
scanning (the scan key never leaves the device), and a JSON-RPC fallback
`getsilentpaymentblockdata "blockhash" ( verbosity dust_limit )` serving
the same bytes for scripts and integrators. Tweaks-only replay cold-syncs
from taproot activation in one subscription (exempt from the replay clamp
because rows are self-authenticating and the exemption is gated on index
completeness).

Bitcoin Core has no silent-payment index; wallets must scan blocks
themselves. satd moves the tweak computation server-side while keeping
scanning (and thus the scan key) on the client.

### Mempool subscription stream

`subscribemempool` JSON-RPC WS subscription emitting structured events:

- `enter` — new tx admitted.
- `leave_confirmed` — tx confirmed in a block.
- `leave_evicted` — `reason: full_pool | expiry`.
- `leave_replaced` — with `replacing_txid`.

Bulk `getmempoolentry` (array → map of verbose entries), ring-buffered
`getmempoolhistory [since_secs]` with feerate histogram snapshots.

`getmempoolsummary [top_n]` returns the aggregate a dashboard actually
renders — a vsize histogram over the whole mempool, plus the `top_n`
transactions by ancestor feerate — in a reply bounded by `top_n` rather
than by mempool size. Building the same view from `getrawmempool verbose`
costs a reply of tens of MiB and seconds of CPU at a mainnet-sized
mempool, nearly all of it discarded by such a caller. Bucket edges travel
with the counts, so a client never hardcodes them.

Bitcoin Core requires polling `getrawmempool` or rebuilding state from
ZMQ per-tx events. satd's stream has explicit eviction reasons and RBF
replacement linkage.

### Transaction-filtering / quarantine policy (`satd-policy`)

An optional, total, statically-cost-bounded policy language
(`policyfile=<path>`) that *quarantines* transaction shapes — withholding
them from relay and/or block templates — without ever changing what the node
accepts as valid; consensus is untouched by construction. Live `SIGHUP`
reload (last-good-wins, lossless re-placement). A strict-by-default
Lightning-enforcement danger gate refuses a rule that would withhold relay
for L2 enforcement traffic (BOLT-3 commitment/justice/HTLC, taproot spends);
opt out with
`allowdangerousfilters=1`. Offline `sat-cli policylint` catches a dangerous
rule before it is ever loaded (exit 3). Observability is additive and
disjoint from the standard surfaces: `getpolicyinfo`, `getquarantineinfo`,
`listquarantine`, `getquarantineentry`, `policytest`, matching MCP tools, and
`satd_policy_*` Prometheus metrics — every standard mempool surface
(`getrawmempool`, Electrum, Esplora, the standard MCP mempool tools) stays
acting-class-only and byte-identical whether or not anything is quarantined.

Bitcoin Core's relay policy is a fixed C++ decision tree
(`-minrelaytxfee`/`-datacarriersize`/etc.) with no way for an operator to
express an arbitrary shape-based withholding rule without a source patch.
No Bitcoin Core equivalent.

### Persistent reorg log + webhook

JSONL append-only log at `$datadir/reorg.log` with an in-memory
256-record ring. `getreorghistory [since_secs]` RPC. Optional
`--reorg-webhook=<url>` HTTP POST with `--reorg-webhook-secret=<secret>`
HMAC-SHA256 `X-Satd-Signature: sha256=...` for integrity.

Bitcoin Core's `getchaintips` reflects current known tips only;
yesterday's reorgs are gone. Exchanges and custodians log reorgs
externally. satd does it natively.

### Operator HTTP endpoints (`/metrics`, `/healthz`, `/readyz`)

Single `--metricsbind=<addr:port>` enables a Prometheus text-format
metrics endpoint plus liveness and readiness probes. Stable metric
schema documented in `node/src/metrics.rs`. Unauthenticated by design
(loopback or behind a reverse proxy).

Bitcoin Core requires third-party exporters
(`jvstein/bitcoin-prometheus-exporter`, `0xB10C/bitcoind-observer`);
each has different metric names and coverage gaps.

### Events bus (`satd-events`)

gRPC server + ZMQ publisher sinks for chain + mempool envelopes. Edge
identity (node ID + region) and heartbeat included in every envelope.

Bitcoin Core ships `-zmqpub*` raw-topic publication (one ZMQ topic per
event type, raw bytes, no provenance or replay). satd's recommended
integration surface is the structured event envelope, designed for
consumers that need cursors, replay, explicit removal reasons and reorg
markers. Core's `-zmqpub*` topics are provided as well, for compatibility
with software written against Core; see the next section.

### Bitcoin Core ZMQ (`-zmqpub*`)

satd publishes Core's `hashblock`, `hashtx`, `rawblock`, `rawtx` and
`sequence` topics, configured with Core's options, so LND's `bitcoind`
backend, Umbrel's Bitcoin apps and other ZMQ consumers work unchanged. The
messages are Core's byte for byte (topic, body, per-notifier sequence
number), each event produces Core's messages in Core's order, the options
and addresses behave as Core's (multi-valued, `unix:`, shared sockets, a
non-fatal bind failure), and `getzmqnotifications` answers in Core's shape.
New integrations should use the streaming API. Where satd differs:

1. **Ordering between block and mempool messages.** Core puts every
   notification in one total order. satd publishes block-derived messages
   (hashblock, rawblock, a block's transactions on hashtx/rawtx, sequence
   C/D) in chain order and mempool-derived ones (mempool transactions on
   hashtx/rawtx, sequence A/R) in the mempool's order, but promises no order
   between the two groups. Consumers that use one socket per topic, as
   Umbrel's apps and LND do, cannot observe the difference: two sockets have
   no mutual order on Core either. A consumer that rebuilds a mempool from
   `sequence` alone, without checking a `getrawmempool` snapshot, should use
   the streaming API. Core's `interface_zmq.py` asserts the interleaving and
   is skipped in the functional-test harness for that reason.
2. **Within the mempool group,** adjacent events may swap under concurrent
   mutation. When a package's child replaces mempool transactions, satd
   admits an ephemeral-dust parent before removing them, so the parent's `A`
   precedes their `R`; Core removes them first. Every `A`/`R` still carries
   the exact sequence number its change took.
3. **Loss before the publisher.** The event bus drops events under an
   extreme burst rather than slow the node; those leave no sequence gap. A
   lag at the publisher's own receiver does: every notifier skips a sequence
   number. Core never drops before publishing. If the lost events include
   the marker that opens a reorg, the publisher cannot tell the reorg's
   blocks from new ones and announces each of them on `hashblock` and
   `rawblock`.
4. **Mempool sequence gaps.** The mempool sequence number counts every
   change, including those to quarantined transactions (with a `policyfile`
   loaded) and to a package parent (ephemeral dust, or below the fee floors)
   unwound from a failed package, which publish nothing. `getrawmempool(false, true)` does not list those
   transactions either, so a snapshot and the stream still agree.
5. **No messages for blocks connected during initial block download or
   `-reindex`.** Core publishes each such block's transactions and
   `sequence C` (and, like satd, no `hashblock`/`rawblock`). satd publishes
   from the moment blocks connect at the tip; a consumer that needs the
   transactions of blocks from the initial sync reads them from the chain
   (RPC, Esplora, or the streaming API's cursor replay).
6. **A per-subscriber byte cap** of 256 MiB of unsent messages applies on
   top of the high-water mark, since a thousand queued blocks would be
   gigabytes.
7. **A block that cannot be read** (pruned away, or unreadable) loses its
   hashtx/rawtx/rawblock messages, which are counted; its `sequence` and
   `hashblock` messages are still sent. Core instead stops that notifier for
   good.
8. **Addresses.** `ipc://<path>` is accepted as well as Core's `unix:<path>`.
   An existing socket file at the path is replaced, but any other file there
   fails the bind instead of being deleted, and satd removes its socket file
   on shutdown (libzmq unlinks whatever is at the path at bind and leaves a
   named socket file behind). `tcp://<interface name>:<port>`, `ipc://*` and
   abstract-namespace addresses are not supported and fail the bind.
9. **`-eventszmqbind` is unchanged and separate.** Its `hashtx` and
   `hashblock` topics share Core's wire format but not Core's per-event
   content; use `-zmqpub*` for Core semantics. A bind failure there is fatal,
   where a `-zmqpub*` bind failure, as in Core, only turns ZMQ off.

### MCP server (`satd-mcp`)

Model Context Protocol tools over the ops-surface RPCs, served over a
streamable-HTTP(S) transport (`--mcpport`, with native TLS/mTLS via
`--mcpcert`/`--mcpkey`/`--mcpmtls`). Lets agentic / LLM consumers call
`get_health`, `get_reorg_history`, `subscribe_mempool_snapshot`, etc.
without re-implementing JSON-RPC auth.

No Bitcoin Core equivalent.

### Ratatui TUI (`sat-tui`)

Live ops TUI: IBD bitmap with per-block progress, per-peer stats,
in-flight / pending counts, service-status row, RPC explorer.
`getibdprogress` RPC is the underlying data source — richer than Core's
scalar `verificationprogress`.

No Bitcoin Core equivalent.

---

## Operator-facing additions (within Core compatibility)

These ride on top of Core-shape behavior. The Core-shape default is
preserved; the satd extension is opt-in per request or per flag.

- **Testnet5 (BIP 95) and BIP 54, ahead of a Core release** — `-testnet5`
  follows Core #35861 and enforces BIP 54 (the consensus cleanup) as Core
  #35793 does: its rules, reject reasons, templates, the `consensuscleanup`
  `getblocktemplate` rule and `getdeploymentinfo` row. Neither PR is in a
  Core release. satd's scope is narrower than #35793's: BIP 54 applies on
  testnet5 and, on regtest, only under `-test=bip54` (#35793 makes it always
  active on regtest). On other networks the mempool keeps Core v31's
  policy: the legacy sigop limit refuses as `bad-txns-nonstandard-inputs`
  (#35793: `bad-txns-legacy-sigops` everywhere), and a 64-byte transaction
  is refused as Core v31's policy `tx-size-small` (#35793: `txn-size-64`
  everywhere). Revisited when Core releases BIP 54.

- **`-v2only`** — refuse peers that do not speak the BIP 324 v2 encrypted
  transport. Core's `-v2transport` (offer/accept v2, fall back to v1) is
  supported and on by default; `-v2only` is a satd-specific privacy lever
  that drops inbound v1 peers at detection and never downgrades outbound
  connections to v1. Off by default: as of 2026 most surveillance and
  DoS nodes do not speak v2, so `-v2only` sheds essentially all of that
  traffic without banlists — at the cost of also dropping honest peers
  that have not yet upgraded, so it stays opt-in until v2 adoption is
  high. `getpeerinfo.transport_protocol_type` reports `v1`/`v2` per peer.

- **`getblockfrompeer`** — same method name, positional arguments and
  empty-object result as Core, with three behavioral differences. (a)
  `peer_id` is optional; when omitted satd picks a connected
  `NODE_NETWORK` + `NODE_WITNESS` peer (a *malformed* peer id is still an
  error). (b) "Block already downloaded" is decided by whether the
  block's bytes can actually be *read back*, not by the index status
  flag — Core's flag test refuses precisely the case the RPC is most
  useful for, an entry that claims to hold data whose flat-file record
  was lost. (c) **More restrictive than Core:** pruned blocks are
  refused, because satd's repair path will not repopulate data the prune
  accounting no longer tracks. Error strings are close to Core's but not
  identical, and named arguments are unsupported (satd-wide). The reply
  is authenticated against the header already in our index and repairs
  the stored copy in place. See
  [Repairing lost block data](https://epochbtc.github.io/satd/disk-footprint.html#repairing-lost-block-data).

- **`--profile=<preset>`** — bundled config presets (`archival`,
  `pruned-home`, `mining`, `regtest-dev`, `signet-watchtower`). CLI
  flags override profile values. `getconfig` RPC + `sat-cli node config`
  show the effective post-merge configuration with secrets redacted.

- **Structured CLI subcommands** (`sat-cli`) — `chain info`,
  `chain tips`, `mempool top`, `peer list`, `peer ban`, `fee estimate`,
  `tx decode`, `psbt analyze`, `node status`, `node logs`, `node reorgs`,
  etc. Pretty-printed by default, `-o json|yaml|raw` as escape hatch.
  Legacy raw-method form (`sat-cli getblockchaininfo`) still works via
  clap's `external_subcommand`.

- **Satoshis-as-integers** — per-request `amounts=sats|btc`. Default
  wire format remains BTC-as-doubles for Core compat; callers opt into
  `"amounts": "sats"` per request and verify via the `"units": "sats"`
  field in the response. Closes Core's
  [#3249](https://github.com/bitcoin/bitcoin/issues/3249) (open since
  2013).

- **Structured RPC errors** — opt-in `category` / `suggestion` /
  `debug` fields on JSON-RPC error payloads (`node/src/rpc/error.rs`).
  Default error shape stays Core-compat. Category schema is
  `STABILITY_POLICY.md` Tier 2.

- **`estimatefees` multi-target fees** — alongside the Core-shape
  `estimatesmartfee`, the `estimatefees` RPC answers several targets at once
  from the default estimate (`blend`), or in `mempool` mode simulates next-N
  block templates from the current mempool with CPFP-aware sorting, and
  never errors — always returns a `confidence: low|medium|high` field. Closes Core's
  [#11500](https://github.com/bitcoin/bitcoin/issues/11500).

- **`estimatesmartfee` in Core 32.1's shape, with five departures.** The
  arguments, the `options` type checks (`fee_rate_estimator` a string,
  `verbosity` a number), `blocks` (target 1 answered for 2, `mempool_policy`
  always 2), the floors and the no-data `errors` answer follow Core 32.1.
  Four things do not, and `auto` (below) is the fifth:
  - An unknown `fee_rate_estimator` value, `none` and the empty string
    included, means `auto`. Core refuses it with `-8 Invalid
    fee_rate_estimator parameter`. A client written against another
    vocabulary gets the default answer rather than no answer.
  - An unknown key in `options` is ignored, and the keys beside it still
    apply. Core refuses it with `-3 Unexpected key`. The reason is the same
    as for unknown values.
  - `estimator` accompanies every `feerate`, not only under `auto`, and can
    be `floor`: the estimate was below the floor (the rolling mempool
    minimum or `-minrelaytxfee`, whichever is higher, as in Core), so the
    floor set the number. Core names only `block_policy` or
    `mempool_policy`.
  - `verbosity` 2 adds `mempool_health` (`healthy`, `insufficient_data` or
    `low_coverage`) beside Core's `mempool_health_statistics`: the verdict
    Core takes over those rows but does not report.

  `block_policy` is satd's history estimator, not Core's. `mempool_policy`
  is Core 32's: refused until the startup mempool load is over and while
  fewer than 75% of the last six blocks' weight was in the mempool (with
  Core's exemption for a window lighter than one block), and otherwise the
  feerate at 50% (`conservative`) or 75% (`economical`) of a block's weight
  in the next block template, floored. satd builds that template with its
  own packer, and keeps the health window in `fees/mempool_health.dat`, its
  own format rather than Core's `fees/mempool_policy_estimator.dat`. As in
  Core, the window is cleared when no mempool comes back at startup
  (`-persistmempool=0`, or no `mempool.dat`).
  `auto` combines the two differently from Core. Core answers the lower of
  the two at every target, so its mempool side can only lower an estimate.
  satd answers `mempool_policy` for 1 and 2 blocks while the health gate
  passes, also when it is above `block_policy`, and `block_policy` for every
  other target (held at or below the 2-block answer) and while the gate
  fails; `conservative` never goes below `block_policy` at the same target.
  A deeper target with no history yet answers the floor while the mempool
  side answers, where Core answers its block policy error.
  satd's own `estimate_mode` values `historical`, `mempool` and `blend` are
  still accepted, and select the source under `auto` (`blend` is the
  default above).

- **Structured-JSON logs** — `--log-format=json|text`. Default text for
  humans, json for production. Stable field schema, trace IDs on the
  block-validation pipeline.

- **Node-health alerts, and `-alertnotify` that actually fires.** Bitcoin Core
  ships `-alertnotify` but raises almost nothing through it in practice, so
  most operators have never seen it run. satd detects six conditions about
  itself — stalled tip, low disk, congested mempool, peer starvation, IBD
  completion, deep reorg — and reports each simultaneously as a `status`
  event on the [Streaming Consumption API](docs/api/streaming.md), an entry in
  `getwarnings` (which drives `-alertnotify`), and a `satd_alert_active{kind}`
  gauge. Thresholds are the `alert*` config keys, all hot-reloadable; `0`
  disables a detector. Core has no equivalent for the first and third
  surfaces.

- **Outbound alert webhooks (`alertfile=`).** A satd extension with no Core
  counterpart: a TOML file describing any number of signed HTTP hooks, each
  filtered by category, kind, and severity. Bodies are identical to the
  streaming API's JSON for the same event; delivery is serial per hook and
  retried with backoff, but it is best-effort: a hook that falls behind has
  events dropped, counted in `satd_alertwebhook_dropped_total` and logged, with
  no in-band notice to the receiver. Per-address, per-outpoint, and per-scan-key
  matching is the streaming API's `Watch` stream, not this surface.
  The wire contract is specified in [`docs/api/webhooks.md`](docs/api/webhooks.md).
  The older `reorgwebhook=` keys remain, with their original payload, served by
  the same dispatcher.

- **`SIGHUP` reloads config (does not reopen a log file).** Bitcoin Core
  treats `SIGHUP` as "reopen `debug.log`" for logrotate. satd has no
  `debug.log` (it logs to stdout — see the **Log destination** row in
  Architectural differences), so `SIGHUP` is repurposed for **live config
  reload**: edit `bitcoin.conf` and `kill -HUP <pid>` (or
  `systemctl reload satd`) to re-read the file and apply the hot-reloadable
  subset of settings without a restart. CLI flags stay authoritative across
  reloads (only the file is re-read). Hot-reloadable settings include log
  verbosity (`-debug`/`-debugexclude`), connection knobs
  (`-timeout`/`-blocksonly`/`-maxuploadtarget`/`-v2transport`/`-v2only`/`-externalip`/`-whitelist`),
  the RPC-behavior switches (`-rpcextendederrors`/`-rpcdefaultunits`), mempool
  and relay policy (`-minrelaytxfee`/`-maxmempool`/`-dustrelayfee`/`-datacarrier(size)`/`-mempoolfullrbf`/`-limit{ancestor,descendant}count`/`-mempoolexpiry`/`-permitbaremultisig`),
  and the peer-limit knobs (`-maxconnections`/`-maxinboundperip`/`-bantime`).
  Settings wired into long-lived state at startup (network, datadir, ports,
  binds, `-dbcache`, indices, TLS, seeds, Tor) are reported in the log as
  "restart required" and never silently ignored. A reload that fails to parse
  (e.g. a typo, which is rejected at load) is logged and the running config is
  kept — the daemon never crashes on a bad reload. The
  authoritative per-key list is in the operator manual (`docs/manual/src/configuration.md`).

- **`SIGUSR1` reloads TLS certificates in place.** Bitcoin Core has no
  `SIGUSR1` handler and no native TLS (its JSON-RPC is HTTP-only, fronted by a
  TLS-terminating sidecar). satd terminates TLS natively on the RPC, Esplora,
  and Electrum surfaces, so `kill -USR1 <pid>` re-reads each surface's leaf
  cert/key from its **already-configured** path and swaps it into the live
  listener — new handshakes use the new cert, in-flight connections keep
  theirs, and the socket never rebinds. Built for short-TTL auto-rotated certs
  (cert-manager / ACME / Vault). The cert/key **paths** and the mTLS **CA**
  remain restart-only. A failed reload keeps the previous, still-valid cert.
  Kept separate from `SIGHUP` so frequent automated cert rotation doesn't
  re-read `bitcoin.conf` or run the config diff/apply machinery. See the
  operator manual (`docs/manual/src/configuration.md`).

- **`getibdprogress`** — IBD bitmap + per-peer tracking; richer than
  Core's `verificationprogress` scalar.

- **`getpeerbehavior [peer_id]`** — per peer, by id: the implementation
  family its handshake matches (from measured captures), behaviour flags
  (crawler, spy, fingerprint mismatch, addr abuse, height lie, notfound
  pattern, stalling) with their evidence, and the raw counters. Core has no
  equivalent; `getpeerinfo` is unchanged. Flags only report.

- **`getpeersurvey [verbose]` and `-peersurvey`** — an opt-in network
  survey: one short `survey` connection at a time, outside every connection
  budget and left out of `getpeerinfo`, to an address drawn uniformly from
  the address book, recording the implementation family it runs in
  `peersurvey.dat`. With `-peersurveyprobes` (on with the survey) it sends a
  few probes Core neither punishes nor disconnects for.
  `getpeersurveyuseragents [count]` lists the unknown records' most common
  user agents. Core has no survey.

- **`-crawl`** — an opt-in network crawl: short sessions as a declared
  crawler (`/satd:<version>(crawler)/`, services 0, relay off), BIP 324
  first and v1 after, one `getaddr` a day per address, kept in
  `crawlbook.dat`, outside every connection budget and never written to the
  address book. Supersedes `-peersurvey` while on. `getcrawlinfo` reports
  its state and counts (no address); `getcrawlnodes [verbose]` its book,
  raw addresses included; `getcrawluseragents [count]` the most common
  user agents of the unknown nodes; `checkcrawlnode "address" ( "requester" )`
  a live dial of one address, with its keyed ID only for the requester's
  own address (`crawl:check`); `fingerprintnode "address"` one session
  to a named node, returned as a fixture-format capture with the verdict;
  `dumpcrawlsnapshot [raw]` a Bitnodes-shaped
  snapshot, keyed node IDs unless `raw` (keyed: `crawl:export`). Hourly snapshots go to `crawl/`.
  Core has no crawler.

- **`-maxoutboundfullrelay` and alt-slots (`-altslots`, `-altprefer`)** —
  the full-relay outbound count, fixed at 8 in Core, is configurable (above
  16 only with `-enable-dangerously-large-outbound-peer-limit`, never above
  64), and an opt-in number of those slots can be filled by peers whose
  handshake fingerprint, user agent or services match the operator's rules.
  With the defaults outbound selection is Core's. Core has neither.

- **Native Tor v3** — `ADD_ONION` / `DEL_ONION` via control port, with
  `PROTOCOLINFO`-negotiated auth (SAFECOOKIE by default, password, or null) and
  hardcoded `.onion` seeds. No external torification daemon.

- **Parallel IBD with prefetch + speculative verification** —
  cross-block pipeline. Core parallelizes within a block via
  `CCheckQueue` but not across blocks.

- **PSBT version 2 (BIP 370) and the BIP 375 silent payment fields** —
  every PSBT method accepts a version 2 PSBT and answers with one, as
  Core does since v32 (up to v31 Core rejected any PSBT whose
  `PSBT_GLOBAL_VERSION` was above zero). Adding version 2 left the
  version 0 path as it was, error text included; a snapshot test guards
  it. `createpsbt` and `converttopsbt` default to version 0
  where Core v32 defaults to 2 (see `converttopsbt psbt_version` below).
  The BIP 375 silent payment fields are satd's own. Four notes for anyone
  comparing against Core.

  - `decodepsbt` on a version 2 PSBT returns a different shape, with
    `psbt_version`, `tx_version`, `fallback_locktime`, per-input
    `previous_txid` / `previous_vout` / `sequence`, per-output `amount`
    and `script`, and a `silent_payments` object. Every field Core
    v32.1 writes is there, in Core's shape (for both versions; `unknown`
    is Core's, BIP 375's pairs among it). Beyond Core's, satd always
    writes `inputs_modifiable`, `outputs_modifiable`,
    `has_sighash_single` and `fallback_locktime` (`null` when unset),
    and adds `locktime`, `unique_id`, `required_time_locktime` /
    `required_height_locktime` where Core writes `time_locktime` /
    `height_locktime`, and the silent payment fields. In both versions
    `tx_hex` and each input's `has_utxo` and `is_final` are satd's own.
    In version 2, `tx` (which Core does not write) and `tx_hex` appear
    only once every output has a script: a silent payment output whose script has not been computed
    yet describes no transaction, and emitting an empty script instead
    would read as an output paying nobody.
  - `combinepsbt` **refuses** two PSBTs that give different values for
    the same key, naming the field. Core keeps whichever it saw first.
    For a signature that hardly matters; for a BIP 375 ECDH share it
    decides where the money goes, and picking one arbitrarily is the
    wrong default for a field like that.
  - `joinpsbts` refuses a silent payment PSBT whose output scripts are
    already computed, whose global ECDH share is set, or which does not
    allow inputs and outputs to be added. Joining changes the input set,
    and every silent payment script derives from it.
  - `analyzepsbt` reports a `silent_payments` object on any PSBT with
    silent payment outputs: which inputs contribute, where each previous
    output came from, and a per-output status — `ready`,
    `missing_shares`, `invalid_proof`, `invalid_script`,
    `invalid_inputs`, `invalid_prevout` or `unverifiable` — with the
    script satd derived. Core has no equivalent because Core has no
    version 2. `verified: false` with a reason means satd could not run
    the checks; it never means they passed.
  - `finalizepsbt` is BIP 375's Transaction Extractor: it refuses unless
    every silent payment output verifies **and** carries the script satd
    independently derives. No override flag, and `extract=false` is
    gated too — a finalised PSBT is one `sendrawtransaction` from the
    chain, and a silent payment paid to the wrong script cannot be
    recovered.

  Two places where satd is stricter than BIP 375's own reference
  validator, both deliberate and both with a named test.

  - **The input public key is bound to the previous output.** The
    reference takes the first `PSBT_IN_BIP32_DERIVATION` key and never
    checks it against the script being spent, so a PSBT can name any
    key, prove an ECDH share against it, derive an output from it, and
    pass every check — while the transaction spends a different key and
    the recipient's money lands on a script nobody holds. satd keeps
    only a key whose `hash160` matches. 46 of the 49 non-taproot inputs
    in the BIP's own vectors do not bind, so those vectors are refereed
    against the reference's rule explicitly and the strict rule has its
    own tests.
  - **Each previous output is cross-checked against the UTXO set.** A
    `witness_utxo` is whatever the PSBT's author wrote. This is the one
    check a node can do that a hardware wallet cannot.

  And one place where satd is deliberately more permissive. Within a
  scan key, BIP 352 states no ordering for the `k` counter — only that
  every value from zero is used — and the two specifications' vectors
  disagree: BIP 375's valid vector 9 assigns `k` by output index, BIP
  352's labelled-address sending vector by spend-key order. Both pay the
  recipient identically, since a receiver scans `k = 0, 1, 2, …`. satd
  accepts either and reports which it used; an assignment that is
  neither is refused.

  `createpsbt` takes a trailing satd-only `psbt_version` (0 default, 2),
  which is what accepts an `sp1…` output key. It sits after Core's own
  `replaceable` and `version` arguments, so a positional call written
  against Core is unaffected, and a silent payment recipient without it
  is refused by name rather than dropped. A repeated `sp1…` key is
  allowed — two payments to one recipient get `k = 0` and `k = 1` —
  unlike a repeated ordinary address, which stays Core's "duplicated
  address". `createrawtransaction` refuses an `sp1…` key and says why.

  Verification work is capped. `analyzepsbt` is a read-capability
  method, and proof checks are (eligible inputs) × (scan keys with a
  per-input share), so a PSBT inside the 20 MiB request limit could
  otherwise ask for tens of seconds of curve arithmetic. satd counts the
  work before doing any and refuses above 10,000 operations — far more
  than any relayable transaction needs.

  BIP 375 is still a draft. The field set has not moved since 0.1.0 and
  satd is refereed against the BIP's published vectors, but a draft can
  change.

- **`verifybip322 "address" "signature" "message"`** verifies a BIP 322
  generic signed message: Core has no BIP 322 support (its PR #24058 was
  closed). It takes the `smp` (simple) and `ful` (full) encodings and, as
  the BIP allows for signatures made before it was finalized, an unprefixed
  string: legacy for a P2PKH address, simple otherwise. It answers
  `valid`, `inconclusive` or `invalid`, and for a valid proof `to_sign`'s
  version, locktime and sequence ("valid at time T and age S"). Proof of
  funds (`pof`) is refused with -8. Verification runs satd's own script
  interpreter, under the BIP's required rules and then its upgradeable
  ones. Core's interpreter applies MINIMALIF to witness v0 only; the BIP
  requires it for every script, so a satd-only interpreter flag
  (`VERIFY_MINIMALIF_BASE`), refused by every block and mempool entry
  point, extends it to base scripts for this RPC alone. Core's own
  `verifymessage` is unchanged and stays P2PKH-only, as in Core.

- **`createnapattestation`, `submitnapattestation`, `listnapattestations`,
  `removenapattestation`** publish Node Attestation Protocol attestations,
  holders' signed statements weighted by their coins, with `-nap=1` (off by
  default), and **`listnapaggregate`** lists those an aggregator collected,
  with `-napaggregator=1`. **`getnapreport`** reports on the collected set
  and **`exportnapsnapshot`** exports it; **`replaynapsnapshot`** reports
  on an exported snapshot and needs no flag. Core has no equivalent. Without the flag they
  answer -1. An aggregator's pulls from publishers it is not connected to
  run over connections `getpeerinfo` lists as `connection_type`
  `nap-pull`, a type Core does not have. See the manual's
  [Node Attestation](https://epochbtc.github.io/satd/nap.html) chapter.

- **`-pruneopreturn`, `-pruneopreturnsize`, `-pruneopreturnpeers`** — strip
  the payloads of large OP_RETURN outputs (at least `-pruneopreturnsize`
  bytes, default 4096) from stored blocks more than N blocks deep (at least
  288), punching the bytes out of the block files. Off by default. Blocks are
  fully validated either way. A node that strips, or still holds stripped
  blocks, drops `NODE_NETWORK` and serves as a pruned Core node does
  (`limited`), or serves its intact blocks at any depth and answers
  `notfound` for stripped ones (`intact`, which also advertises the
  experimental `NODE_INTACT_BLOCKS`, bit 28). `getblockchaininfo.pruned`
  keeps Core's meaning (`-prune` only); a new `opreturn_prune` object and
  `getopreturnpruneinfo` describe the stripping. One-way: 0.6.x and earlier
  refuse a datadir that has stripped a block. See the manual's
  [OP_RETURN data pruning](https://epochbtc.github.io/satd/disk-footprint.html#opreturn-data-pruning).

---

## Intentional exclusions

These surfaces will not ship. Each is a deliberate scope decision.

- **Legacy (BDB) wallet, WIF-keyed wallet RPCs, descriptor-wallet GUI.**
  Out of scope by project charter — satd assumes external wallets
  (Sparrow, Nunchuk, hardware wallets) and exposes PSBT construction,
  decoding, analysis, combining, finalizing, joining, `utxoupdatepsbt`,
  and `signrawtransactionwithkey`. PSBT *signing* is offered too, but
  deliberately **client-side** via `sat-cli signpsbtwithkey`: the key is
  read from stdin and signed locally so it never traverses RPC or lands
  in the keyless daemon. That command is also satd's BIP 375 Signer —
  computing a silent payment's ECDH shares needs an input's private key,
  so it can only happen in the client. Core's v30 removal of
  `addmultisigaddress`, `dumpprivkey`, `dumpwallet`, the `import*`
  family, `sethdseed`, `upgradewallet`, etc. is a surface satd never
  exposed.

- **BIP 37 bloom filters** (`FilterLoad` / `FilterAdd` / `FilterClear`
  / `MerkleBlock`). Deprecated and off-by-default in Core since v0.19
  (2019). Known privacy leak and DoS vector. No modern wallet uses
  them. BIP 157/158 compact filters are the modern replacement and
  ship natively.

- **`MemPool` P2P message.** Rarely used; mostly by bloom filter
  clients.

- **GPG release signing.** See `STABILITY_POLICY.md` — minisign +
  cosign keyless + SSH sigs, no GPG even as fallback.

---

## Partial surfaces

Core methods satd implements over a narrower input domain than Core does.
Each rejects what it does not cover with an error naming the gap, rather than
silently returning an empty or wrong answer.

- **OP_RETURN-stripped transactions** (`-pruneopreturn` only) — their raw
  bytes are gone, so every surface that serves raw bytes refuses them:
  `getblock` verbosity 0 with Core's `-1 Block not available (pruned data)`,
  `getrawtransaction` hex and `gettxspendingprevout`'s `spendingtx` with `-1
  Transaction data not available (OP_RETURN data stripped)`, Esplora's
  `/block/:hash/raw`, `/tx/:txid/hex` and `/tx/:txid/raw` with 404, Electrum's
  non-verbose `blockchain.transaction.get` with an error, and streaming
  `raw_tx` with `raw_tx_stripped`. Their JSON views keep the real txid, sizes
  and values, add `opreturn_stripped: true`, and show each stripped output as
  a bare `OP_RETURN` with `stripped_size` (Esplora:
  `scriptpubkey_stripped_size`). `getblock` 1+ adds an `opreturn_stripped`
  summary on a stripped block. A reorg or `invalidateblock` across a stripped
  block fails naming it, as Core does across pruned data.

- **Output descriptors** — satd implements the key-free forms, `raw(<hex
  script>)` and `addr(<address>)`, with BIP 380 checksums (optional on input,
  verified when present, always emitted). Key expressions — `pk()`, `pkh()`,
  `wpkh()`, `sh()`, `wsh()`, `tr()`, `rawtr()`, `combo()`, `multi()` and the
  sorted/`_a` variants — and xpub derivation with ranges are not implemented.
  This is the input domain of `scantxoutset`; anything outside it returns
  `-5` naming the unsupported function.

  Descriptor *inference*, which fills `scantxoutset`'s `desc` field, is
  complete for standard scripts and matches Core: `pk()` and `multi()` for
  key-carrying scripts, `rawtr()` for a taproot output whose key is on the
  curve, `addr()` for anything with an address, `raw()` otherwise.

- **`dumptxoutset`** — satd writes a snapshot of the current UTXO set only.
  Core's `"rollback"` type, which temporarily rewinds the node to a historical
  block, is not implemented and is refused by name rather than answered with
  the tip under a name that promises a historical snapshot. Two smaller
  divergences: satd defaults an omitted `type` to `"latest"` where Core v31
  rejects it (so callers predating the argument keep working; every
  Core-shaped call is still accepted, and a *wrong* type is still Core's
  error), and `txoutset_hash` is satd's own UTXO-set digest, not Core's
  `hash_serialized_3` — do not compare the two across implementations.

- **Optional RPC arguments satd does not yet act on** — accepted as arguments
  (a Core-shaped call is not a parse error) but refused by name when a value
  is supplied, rather than accepted and ignored:

  | Method | Argument | Why it is refused |
  |---|---|---|
  | `utxoupdatepsbt` | `descriptors` | satd fills in UTXOs only; an empty list is a faithful no-op and is accepted |
  | `converttopsbt` | `iswitness` | satd's decoder auto-detects, which is Core's behaviour when the argument is omitted |
  | `gettxoutsetinfo` | `hash_or_height` | satd keeps no per-height UTXO stats; the tip, by height or hash, is answered, and any other block gets Core's "Querying specific block heights requires coinstatsindex" |
  | `gettxoutsetinfo` | `hash_type` | satd computes no UTXO-set hash, so `muhash` and `hash_serialized_3` are refused; an omitted `hash_type` (Core's default is `hash_serialized_3`) and `"none"` are answered, with `hash_serialized_3` left empty |

  Silently accepting an argument that is never acted on is the failure mode
  worth avoiding: the caller would get an answer to another question and no
  warning. (`submitpackage` applies its `maxfeerate` and `maxburnamount`, as
  `sendrawtransaction` does.)

- **`estimaterawfee`** — Core's fee estimator keeps three horizons of decaying
  bucket statistics; satd's keeps a rolling sample of recent block feerates.
  The `feerate` field and the per-horizon gate are faithful: a horizon that
  does not track the requested `conf_target` is omitted (short tracks 12
  blocks, medium 48, long 1008), and a node with too few samples answers
  Core's `errors: ["Insufficient data or no feerate found which meets
  threshold"]`. The fields that describe Core's buckets — `decay`, `scale`,
  `pass`, `fail` — have no satd counterpart and are **omitted** rather than
  reported as zeros. Because satd has one estimator rather than three, the
  horizons that do answer a given `conf_target` all report the same feerate.
  `threshold` is range-checked as Core does but does not select a confidence
  level, there being no bucket distribution to select from.

- **`converttopsbt psbt_version`** — Core v32 converts to a version 2 PSBT
  by default and takes `psbt_version` to choose. satd converts to version 0
  only: it accepts `psbt_version=0`, refuses any other value with `-8`, and
  defaults to 0. `createpsbt psbt_version=2` builds a version 2 PSBT.

- **`getmemoryinfo`** — Core's `locked` object describes the secure-allocator
  arena (`LockedPoolManager`), the mlock'd pool the wallet keeps private keys
  in. satd has no secure allocator and no wallet, so the pool is empty and
  every field is `0`. The object is emitted in Core's shape rather than
  omitted, since clients index into it unconditionally. `mode="mallocinfo"` is
  refused with Core's message, as Core itself does off glibc.

- **RBF feerate diagrams for complex topologies** — Core compares feerate
  diagrams for every replacement (`ImprovesFeerateDiagram`), computing them
  from its cluster linearization. satd builds the diagrams the way Core did
  before the cluster mempool: exact for a conflict with at most one in-mempool
  parent *or* one child (that parent having no other child, that child no
  other parent), which is Core's own `CheckConflictTopology` precondition. A
  replacement's own surviving in-mempool ancestors — each standing alone on
  this path — form a star with it: one chunk with those it pulls up, the rest
  on their own; the pre-cluster Core put the replacement in on its own.
  An ancestor of the replacement unrelated to the conflicts stands on both
  sides of the comparison when it has no in-mempool relatives of its own. For
  anything larger — a conflict inside a longer chain, a parent with several
  children, an ancestor with relatives — satd compares diagrams over every
  cluster the replacement touches, as v31 does, but linearizes each cluster
  by ancestor-set feerate where Core searches for the optimal linearization.
  The side after the replacement merges that order with the old one carrying
  the replacement in place (Core v29's `MergeLinearizations`), so a
  replacement that does better in place never chunks worse than the
  original.
  The two agree on the small clusters a replacement usually touches; on a
  larger, tangled one satd's chunks can be slightly worse than Core's, and a
  replacement at the margin can then be judged differently. A cluster past
  64 transactions, which only a reorg leaves in satd, falls back to the older
  per-conflict feerate rule.

- **Package acceptance (`submitpackage`)** — satd judges a child-with-parents
  package as Core's `AcceptPackage` does: members on their own first, then
  those refused only for their feerate or for missing package inputs
  together, by their combined feerate, and one trim at the end. TRUC
  (BIP 431) applies to packages as in Core, and so does package RBF: a
  parent and child that replace mempool transactions are judged together
  by Core's `PackageRBFChecks`, scripts included, before anything is
  evicted. A multi-transaction `testmempoolaccept` evaluates its
  transactions together, as Core's does. Core's opportunistic
  1-parent-1-child relay pairs a parent refused on its fee alone with a
  child of it in the orphanage that the same peer sent or announced, as in
  Core.

  Eviction ranks by descendant score, which is how Core trimmed before the
  cluster mempool; v31 trims by chunk feerate.

- **Transaction download** — satd schedules transaction requests as Core's
  `TxRequestTracker` does (one request per transaction at a time, Core's
  delays, expiry and per-peer limits). Two of the checks around it differ:
  - satd keeps no filter of recently confirmed transactions, so one
    announced after it confirmed is fetched and validated again.
  - Under `-blocksonly`, no transaction is fetched, also from a peer with
    the `relay` permission, which Core still fetches from.

- **Orphanage** — satd's orphanage has Core v30's limits and records
  every peer that sent or announced an orphan, as Core's does. satd also
  reconsiders an orphan when a block confirms one of its parents; Core
  reconsiders orphans only when a parent enters the mempool.

- **Order of a block's checks** — Core's `CheckBlock` (`src/validation.cpp`)
  runs `CheckTransaction` on every transaction straight after the coinbase
  checks and before the legacy sigop count; `ContextualCheckBlock` then
  checks the finality of every transaction, the BIP 34 coinbase height, the
  witness commitment and the weight, in that order. satd runs the merkle,
  size, coinbase, sigop, witness and weight checks first, then goes through
  the transactions one at a time: `CheckTransaction`, finality, and for the
  coinbase the BIP 34 height. Every block gets Core's verdict, but a block
  with two faults can be refused for a different one: a block over the
  sigop limit that also holds a transaction with no inputs is
  `bad-txns-vin-empty` in Core and `bad-blk-sigops` in satd, and a coinbase
  with the wrong height followed by such a transaction is
  `bad-txns-vin-empty` in Core and `bad-cb-height` in satd. Only a caller
  that reads the reason sees it: `submitblock`, a `getblocktemplate`
  proposal, the log.

- **`getblockchaininfo.size_on_disk`** — Core's figure is `blk*.dat` plus
  `rev*.dat`. satd keeps undo data in RocksDB rather than in `rev*` files, so
  its number is the block files alone and is smaller than Core's for the same
  chain by roughly the undo volume.

- **`getpeerinfo.inflight`** — Core fills this from `mapBlocksInFlight`, which
  covers every outstanding block request. satd's is the IBD scheduler's
  assignment set: real and useful during the sync, when the field answers
  "which peer is stalling the download", but empty in steady state, where satd
  does not track per-peer block requests made off an `inv`.

- **`getrpcinfo.logpath`** — empty. satd has no `debug.log`: it logs to stdout
  and delegates rotation to journald or the container runtime, which is why
  `-debuglogfile`, `-shrinkdebugfile` and `-printtoconsole` are recognised and
  refused with that explanation. Naming a file that does not exist would be
  worse than the empty string.

- **`analyzepsbt.estimated_vsize` / `.estimated_feerate`** — Core measures a
  *dummy-signed* transaction: `AnalyzePSBT` (`src/node/psbt.cpp`) signs every
  input with `DUMMY_SIGNING_PROVIDER`, takes `GetVirtualTransactionSize` of the
  result, and computes `CFeeRate(fee, size)` from it — omitting both fields
  when the dummy signing fails for any input.

  satd has no dummy signing provider. `estimated_vsize` is therefore the
  *unsigned* size, which understates a signed transaction by the whole witness
  (a 1-in/2-out P2WPKH spend is 114 bytes unsigned against ~141 vB signed).
  `estimated_feerate` is `null` rather than that fee divided by that size:
  the quotient overstates the real rate by ~24% on that example and by more as
  inputs are added, and a wrong number on the one field a signer checks before
  committing funds is worse than an absent one.

- **`savemempool`** — Core refuses with `-1 The mempool was not loaded yet`
  when `CTxMemPool::GetLoadTried()` is false. satd keeps that flag and
  reports it as `getmempoolinfo.loaded`, but `savemempool` does not consult
  it, so a call made while the startup load is still running proceeds. The
  failure message is Core's verbatim; the OS error goes to the log rather
  than into the RPC reply.

- **Mempool size and descendant limits** — Core measures `-maxmempool`
  against the pool's memory use (`DynamicMemoryUsage`); satd measures it
  against the serialized size of the transactions it holds. At the same
  setting satd keeps more transactions than Core, uses more memory than the
  figure, and starts evicting (and raising `mempoolminfee`) later.
  `getmempoolinfo.usage` is satd's estimate of the memory its entries occupy,
  added up from what each entry holds rather than measured from the
  allocator, so it is a lower bound. Core v31's `getmempoolinfo.optimal`
  (whether every cluster's linearization is known to be optimal) is not
  reported: satd does not track that. After a reorg both trim a cluster
  that its returned transactions grow past `-limitclustercount` or
  `-limitclustersize`, the same way. Core ranks what it keeps by the
  linearizations its clusters already had; satd linearizes each cluster
  afresh, so on a tangled cluster the two can keep different transactions.

- **`getrawmempool` order** — both list in mining order: chunks by
  feerate, each cluster's transactions in its linearization. satd
  linearizes each cluster afresh by ancestor-set feerate, where Core keeps
  and improves an optimal linearization, so on a tangled cluster the two
  can list differently. On chains and other simple clusters they agree. The
  verbose object's keys are sorted by txid; Core's follow the same mining
  order.

- **`chunkweight` and `fees.chunk`** (`getmempoolentry` and the verbose
  mempool views) — the chunk of that same fresh linearization, so they
  agree with Core where the order does. The fees are signed, as Core's
  are. Admission, replacement and the `getrawmempool` order clamp a
  modified fee a negative `prioritisetransaction` delta takes below zero
  at zero; these two fields do not, so for such a transaction the chunk
  they report can be larger than the one the order lists.

- **`getmempoolcluster` and `getmempoolfeeratediagram`** — from that
  same fresh linearization, with signed fees as the chunk fields have, so
  a chunk a negative `prioritisetransaction` delta takes below zero is
  reported negative, as Core reports it, and the diagram's cumulative fee
  can fall. On a tangled cluster the chunks, and so the diagram's points,
  can differ from Core's; on chains and other simple clusters they agree.

- **`bip125-replaceable`** (`getmempoolentry`, `getrawmempool true`,
  `getmempoolancestors` / `getmempooldescendants` verbose) — always present.
  Core v32.1 writes it only under `-deprecatedrpc=bip125`
  (`src/rpc/mempool.cpp`, `entryToJSON`), since full RBF makes every
  transaction replaceable. satd keeps it so clients that read it don't break;
  it reports BIP 125 signalling (the transaction or an unconfirmed ancestor)
  as before.

- **`getindexinfo` / `getsatdindexinfo`: `txindex.synced`** — reports whether
  `-txindex` is on, not whether the index covers the whole chain. satd writes
  txindex entries inline during `connect_block`, so with the flag set the index
  is current for every block the node connects; what it cannot tell you is
  whether history predating the flag was ever indexed. Core answers that with a
  background index builder, which satd does not have — `backfillindex` covers
  the address, silent-payment and filter indexes only. Against the strict
  predicate, `synced` would stay false forever on a datadir first synced
  without `-txindex`, and Core's documented "poll `synced`, then query" pattern
  would hang instead of failing. A txindex backfill is what would let this
  become a completeness marker.

- **`logging`** — lists the twenty `-debug` categories satd can act on, not
  Core's full set. satd maps Core's category names onto six tracing subsystems
  (`net`, `mempool`, `rpc`, `validation`, `storage`, `tor`), so several of
  Core's names are aliases for one target and the rest — `qt`, `libevent`,
  `lock`, `rand`, `selectcoins`, `walletdb` — name subsystems satd does not
  have. Listing those would advertise a category the RPC could neither enable
  nor report on. Because the names are aliases, enabling `net` also reports
  `addrman`, `cmpctblock`, `proxy` and `txreconciliation` as enabled: they are
  the same subsystem. Values are read from the live filter, and `include` /
  `exclude` change it. Core's wildcard set is honoured exactly as
  `GetLogCategory` defines it — `""`, `"1"` and `"all"` all mean everything —
  and `none` / `0` are rejected as unknown categories, as Core rejects them:
  they are `-debug` config spellings, absent from Core's category table. satd
  is more lenient than Core in two directions here, both accept-only: a
  category name is matched case-insensitively and after trimming surrounding
  whitespace, where Core compares it exactly.

- **`getpeerinfo.permissions`** — reports Core's `ToStrings` of the flags
  actually granted, in Core's order. `bloomfilter` never appears: satd accepts
  the name in a `-whitelist` entry (as Core's parser does) but has no flag for
  it, so reporting it would claim a grant that was never recorded. The one
  consequence is that `-whitelist=all@<subnet>` lists six names where Core
  lists seven.

- **The default Tor hidden-service listener** — satd binds
  `127.0.0.1:<port+1>` for the hidden service whenever `-listenonion` is on and
  no `-bind=…=onion` entry names one. Bitcoin Core adds that listener only when
  there is no `-bind` at all (`src/init.cpp`): with an explicit `-bind`, Core
  points Tor at the first `-bind` and opens no extra socket.

  satd diverges deliberately. Tor forwards a hidden-service connection to
  whatever socket it is pointed at, so a service targeting the clearnet
  listener delivers every inbound onion peer indistinguishable from a genuine
  local one — inheriting any `-whitelist=127.0.0.1` the operator wrote for a
  local integration. A dedicated listener is what lets the accept path know
  which peers came in over Tor and withhold whitelist matching from them.

  The cost is one socket Core would not have opened, so a bind failure on that
  address is a warning rather than a fatal error: the operator did not name it,
  and the degraded outcome is safe (Tor forwards to a socket nothing serves,
  and the connections are refused). Name one explicitly with
  `-bind=<addr>:<port>=onion` to choose the port.

- **`-onlynet` networks and Tor bootstrap** — satd has IPv4, IPv6 and onion
  transports only. `-onlynet=i2p` is refused at startup as Core refuses it
  without `-i2psam`, and a CJDNS network is never dialled automatically.
  Core's Tor controller takes Tor's SOCKS port from the control connection,
  so Core accepts `-onlynet=onion` with `-listenonion` and no `-proxy`; satd's
  does not, and refuses that combination instead of starting with no
  outbound transport. With `-proxy` set, satd reaches its DNS seeds by name
  through the proxy, as `addr-fetch` connections, as Core does; it also
  adds its built-in `.onion` seeds, which Core has no list of.
- **Address relay of I2P and CJDNS addresses** — satd relays a fresh,
  unsolicited address on to one or two peers as Core's `RelayAddress` does,
  but only an IPv4, IPv6 or Tor v3 address: it does not speak I2P or CJDNS,
  and does not pass on addresses on those networks, which Core relays even
  when it cannot reach them.
- **Private broadcast (`-privatebroadcast`)** — Core's design (PR #29415):
  a local transaction is checked, kept out of the mempool and sent only over
  short-lived connections through Tor until it comes back from the network.
  satd follows it as Core v32.1 has it: a transaction that comes back is
  resolved (no longer listed or retried) while its three initial sends,
  those already under way included, still complete; the first retry comes
  five minutes after it was added, later ones a minute after its last
  confirmation, on a 2 to 3 minute timer; it gets at most 1,000 send
  attempts, after which it stays listed with `attempts_remaining` 0 until
  submitted again, which starts it over; `getprivatebroadcastinfo` has
  `time_added` and `attempts_remaining`; the queue holds at most 10,000
  transactions, refusing more with `-37` "Private broadcast queue is full";
  and both RPCs answer `-32601` with the option off. Where satd differs:

  - **Every local single-transaction path uses it**, not only
    `sendrawtransaction`: Esplora `POST /tx`, Electrum
    `blockchain.transaction.broadcast` and MCP `send_transaction` too. Core
    has no Esplora or Electrum server; leaving them out would let them
    announce a transaction the option promised to keep private.
  - **Packages are refused** while it is on (`submitpackage` with `-1`,
    Electrum `broadcast_package` with an error), naming the option. Core
    announces a package to every peer even then.
  - **Tor only.** satd has no I2P. Core also accepts `-listenonion` alone,
    since its Tor controller can supply the proxy later; satd's cannot, so
    it refuses to start unless `-proxy` or `-onion` reaches onion.
  - **Stream isolation is forced**: every private broadcast connection gets
    SOCKS credentials of its own whatever `-proxyrandomize` says, so satd
    gives no warning where Core warns about `-proxyrandomize=0`.
  - **A `getdata` with the witness flag** (`MSG_WITNESS_TX`) for the
    announced txid is answered. Core answers only `MSG_TX` and drops a peer
    that asks the other way, though it sends the witness form either way.
  - **Connections are counted per transaction**: the connections to open
    are each transaction's planned sends not yet made, less the dials and
    connections not yet handed one. An aborted transaction takes exactly
    its own pending connections with it. Core v32.1 still keeps one shared
    counter, raised by each add, retry and failed handshake and lowered by
    an abort, which its comments say can overshoot. What a peer sees is the
    same.
  - **The v2 fallback**: after a failed BIP 324 handshake satd dials the same
    peer once more over v1, on a fresh circuit. Core reconnects later
    through its reconnection list.
  - **The target draw** weighs each address-book entry by Core's
    `GetChance` (recent tries and failures count against it), over the
    whole book on the chosen network, not through `addrman.Select`'s
    buckets.
  - **The retry timer's first pass** waits one interval; Core's runs at
    startup, when the queue (memory only in both) is always empty.
  - **Counts**: a private broadcast connection is listed in `getpeerinfo`
    (`private-broadcast`) and counted by `getconnectioncount` and
    `getnetworkinfo`'s `connections` and `connections_out`, as Core counts
    it, but never joins the node's connected peers, so the status page and
    the health check's outbound count leave it out.
  - **Access**: `getprivatebroadcastinfo` and `abortprivatebroadcast` are
    kept off the read-only listener and need `rpc:write`: the queue names
    the node's own transactions and the peers they went to.
  - **Policy quarantine holds**: a transaction drawing a relay-scope
    quarantine verdict, or already pooled under one, is refused with the
    rule named and never broadcast; `allowquarantined` does not apply, as
    nothing is pooled to hold. Core has no quarantine.
  - **The method-not-found text** with the option off names satd
    ("Ensure you're running satd with -privatebroadcast=1.") where Core's
    names Bitcoin Core.
  - **Errors**: when no private network is reachable at the moment of a
    submission, `sendrawtransaction` and MCP fail with Core's `-1` and its
    text; Esplora answers 400 and Electrum an error, each `mempool reject:`
    and the same text. Nothing falls back to clearnet.
- **RPC help text** — satd has no equivalent of Core's `RPCHelpMan`, so
  `help <command>` returns the command's name rather than a signature and
  argument descriptions. Two things follow from that, both deliberate:

  - A call that passes **more arguments than the method declares** is refused
    with Core's code (`-1`) but not Core's message. Core throws the method's
    whole help text; satd says what the bound is —
    `getblockcount takes no arguments (3 given)`. The method name leads the
    message either way, which is the part Core-derived tests assert.
  - `help <command>` answers for every *registered* method, listed or not, as
    Core does for its `hidden` category. The listing names every method satd
    registers, satd's own included, each under the category of its closest
    Core analogue.

---

## Behavioral defaults that intentionally differ

Both behaviors sit inside the Core compatibility envelope, but the satd
default differs from the Core default. Operators who need Core's
default behavior set the corresponding flag.

| Default | Bitcoin Core | satd | Reasoning |
|---|---|---|---|
| Esplora REST listener | not present | on (loopback, unauth) | satd ships native Esplora; loopback default keeps the auth-defaults choice safe. Disable with `--esplora=0`. |
| Address index | not present | on (`--addressindex=1`) | Required by Esplora and Electrum. Opt out with `--addressindex=0` on storage-constrained nodes. |
| `/metrics` HTTP server | not present | off | Off by default; enable with `--metricsbind=<addr:port>`. |
| Electrum server | not present | off | Off by default; enable with `--electrum=1`. |
| Stratum server | not present | off | Off by default; enable with `--stratum=1`. |
| Block-filter index | off | off | Matches Core; enable with `--blockfilterindex=basic`. |
| `--peerblockfilters` | off | off | Default matches Core; opt in to advertise `NODE_COMPACT_FILTERS`. Turning it on also turns on the block-filter index (next row). |
| `--peerblockfilters` without `--blockfilterindex` | refuses to start: `Cannot set -peerblockfilters without -blockfilterindex.` | turns the index on (`blockfilterindex=basic`) and logs `peerblockfilters is enabled; auto-enabling --blockfilterindex=basic`; refuses to start only when the index is explicitly off (`blockfilterindex=0`) | Serving filters needs the index, and an operator who asked for one has asked for the other. A Core `bitcoin.conf` that sets both starts unchanged. |
| `getblockfilter` for a block reorged out while the filter index was off (or before 0.8.0, which first kept filters by block hash) | `-32603 Filter not found. This error is unexpected and indicates index corruption.`: the block is still `BLOCK_VALID_SCRIPTS`, and its hash row is missing | `-5 Filter not found. Block was not connected to active chain.` | The index is not corrupt; it never held that block's filter. A block on the active chain with no filter still gets `-32603`. |
| `--mempoolfullrbf` | on (Core v28+) | on | Matches Core post-v28. |
| Outbound full-relay target during initial block download | 8, whatever the sync state (`MAX_OUTBOUND_FULL_RELAY_CONNECTIONS`) | 64 while the tip is more than 24 blocks behind the best header (or no header is known yet, on a node still at genesis), 8 otherwise | More peers to download blocks from in parallel. Once the node leaves IBD it disconnects the surplus one peer per 10-second reconnect pass, in the order of Core's `EvictExtraOutboundPeers` (least recent block announcement first; manual, block-relay-only and chain-sync-protected peers and the only peer on a network are kept). Automatic outbound peers keep Core's one-per-network-group rule throughout; on regtest, addresses that are not publicly routable, which Core's address book never holds, are outside that rule. While the target is 64 the node opens no extra peer to reach a network it has none on, which Core does every 5 minutes on average at its target of 8, nor its 2 block-relay-only peers, which Core opens once its 8 full-relay peers are up. |
| Block checkpoints (`-checkpoints`) | removed in v30, which keeps the option only to warn that it has no effect; headers presync guards against low-work header floods instead | on: mainnet and the default signet carry built-in checkpoints, a block at a checkpoint height must match it, and a new header forking below the highest checkpoint in the block index is refused as `bad-fork-prior-to-checkpoint` and its sender discouraged, as in Core up to v29. `-checkpoints=0` turns both off | satd keeps Core v29's rule alongside headers presync, which it now runs as Core does (#1132). |
| Clock more than two hours behind the block a headers presync would start from | logs `Failure when attempting to initiate headers sync: System clock is more than 120 minutes behind chain start MTP` and aborts the process (`TryLowWorkHeadersSync`) | logs the same error and shuts down cleanly | The node stops either way until its clock is fixed; a clean shutdown flushes the datadir first. |
| Invalid header in a `cmpctblock` | penalised for most classes of header invalidity (`MaybePunishNodeForBlock` with `via_compact_block`) | ignored, never penalised | A compact block is pushed, not requested, and a header that fails validation leaves no state behind; the block is simply not reconstructed. A `headers` message is still penalised as in Core. |
| `cmpctblock` prefill (`-cmpctblockprefill`) | not available (proposed in #35558) | off; opt in | An extension Core does not ship yet. With it on, a block is announced with the transactions this node lacked when it arrived prefilled, up to `-cmpctblockprefillbytes` (default 8192); receivers need nothing new, since BIP 152 already requires accepting any well-formed prefill. Off, satd prefills the coinbase only, as Core does. |
| `sendheaders` to an outbound peer | once the peer has shown a block past the minimum chain work (`MaybeSendSendHeaders`) | in the handshake | satd answers a block `inv` with a `getdata` for the block before it has the header, where Core sends `getheaders`, so a peer that mines while satd syncs from it would hand it blocks out of order until header announcements start. Inbound peers are sent it on Core's condition, and every peer at most once. |
| A block whose parent is unknown | refused as `prev-blk-not-found`, nothing kept, and the sender discouraged (`MaybePunishNodeForBlock`) | kept until its parent connects if this node asked for it, otherwise dropped; the sender is asked for headers and not penalised | Because a block `inv` is answered with a `getdata` (row above), a block the node asked for can arrive before the parent it is still learning about, and keeping it saves fetching it again. A kept block must carry valid proof of work within the network's limit and be at most 4,000,000 bytes; at most 4 are kept per peer and 64 (32 MB) in all, the oldest going first, each for at most 5 minutes. |
| Compact block reconstructions per block | at most three, unless we requested the block from the sender | at most three, always | satd's tip-following fetch asks every peer for a missing block, so Core's "requested from this peer" exemption would cover nearly every peer. The full block that request asked for still arrives; a sender we asked for a `cmpctblock` is asked for the full block instead. |
| Refused relayed transactions kept for compact-block reconstruction (`-blockreconstructionextratxn`) | every first-time refusal under 100 kB except a witness-stripped one (`TxDownloadManagerImpl::MempoolRejectedTx`) | the same, except a transaction that fails the consensus script flags or spends more than its inputs is not kept | Such a transaction can only fill a slot in a block that is itself invalid, so keeping it buys nothing and lets invalid relay push useful entries out of the 100-slot pool. It changes which entries the pool holds, never which blocks are accepted. |
| WebSocket upgrade by an `-rpcwhitelist`-restricted user | not applicable (Core serves no WebSocket) | refused with HTTP 403 | satd's JSON-RPC listeners accept WebSocket, and calls over an open WebSocket do not pass the layer that checks a user's method list, so a restricted user may not open one. Unrestricted users, and bearer tokens (scoped by their capabilities, not by `-rpcwhitelist`), are unaffected. `-rpcdisableauth` cannot be combined with an allowlist: that surface authenticates no user to restrict. |
| `-txospenderindex` | a background index of its own | the address index's spend rows; needs `--addressindex` (on by default) | No second index to build or store. Those rows follow the active chain as blocks connect and disconnect, so after `invalidateblock` `gettxspendingprevout` stops naming a spender in the disconnected block at once; Core's index still names it until the next block connects and the index rewinds. |
| A `bitcoin.conf` value that does not parse as the option's type (`maxmempool=300MB`, `rpcthreads=four`) | read leniently: `GetIntArg` takes the leading integer (`300`) and a non-number as `0` | refused at startup, naming the key and the value | A typo in a limit or a port should not start the node on a setting nobody asked for. Command-line values are refused too, as before. |
| A `bitcoin.conf` key qualified with a prefix that names no network (`regetst.rpcport=`) | split off as a section of that name, never read, with the warning `Section [regetst] is not recognized` | refused as an unknown key | A typo'd network would otherwise leave the setting silently unread. A line without `=` is refused as in Core; satd's hint for a `no…` line is `use <key>=0`, since the file takes no `no` negation. |
| `--listenonion` | on (no-op without Tor) | off (on if `-torcontrol` set) | Core defaults it on, but it's a silent no-op unless a Tor control port is reachable; satd defaults it off to avoid dialing the control port on every boot. When on, satd creates a v3 hidden service via `-torcontrol` (default `127.0.0.1:9051`). An explicit `-torcontrol` implies `-listenonion=1`; `-listenonion=0` forces it off. |
| Whom our onion is announced to | a peer on any network: `GetReachabilityFrom` ranks an onion local address `REACH_DEFAULT` for an IPv4 or IPv6 peer, so a node with no routable clearnet address of its own hands its onion to clearnet peers | only a peer whose link keeps our IP from it: in on the onion listener, or out through the proxy (to an onion, or to a routable address under `-proxy`) | A clearnet peer would receive the onion over a connection from our own IP, which ties the hidden service to that IP. For the same reason a `getaddr` reply never carries one of our own addresses (the advertised onion, or an `-externalip` IP), which Core does not filter. Nothing to set: the onion still spreads, through the onion peers that also answer clearnet `getaddr`s. |
| `-discover` (announcing the address a peer sees us at) | on, unless `-externalip`, `-proxy` or `-listen=0` turns it off (`InitParameterInteraction`); also adds routable `-bind` and interface addresses; picks the peer's report over a known address one time in two (or eight) | off; opt in. Only the peer-reported address (`GetLocalAddrForPeer`), only to outbound clearnet peers, only when no `-externalip` covers the peer's IP family, never on a link through the proxy; no interface or `-bind` discovery | Announcing the clearnet IP publishes it to every crawler that asks, so it is the operator's choice, not a default. A proxied peer sees the proxy's exit, not us. An announced address joins our own, so `getaddr` never hands it out. |

---

## Migration for Core operators

A Core datadir is **not** byte-compatible with satd (different storage
backend), but your `bitcoin.conf` and CLI flags drop in: satd reads Core's
config surface, honors the commonly-used options, and **skips any option it
doesn't implement with a startup warning** rather than refusing to start (a
few security/exposure/privacy-sensitive keys are the exception and fail with
guidance — see the [Configuration Flag Reference](docs/manual/src/config-reference.md)).
So the same `bitcoin.conf` starts satd; review the skip warnings on first boot
to see which lines had no effect. The intended migration is:

1. Stop `bitcoind`. Keep the flat-file `blocks/` directory if you want
   to skip re-downloading the chain (satd reuses the same flat-file
   layout, including the XOR obfuscation Core v28.0+ applies by default:
   the key in `blocks/xor.dat` is read automatically, no config needed).
   Core's `rev*.dat` undo files and `blocks/index` are ignored — satd
   keeps undo data and the block index in RocksDB.
2. Move the Core `chainstate/`, `indexes/`, and `wallets/` directories
   aside (satd doesn't read them).
3. Start satd with the same `bitcoin.conf`. `-reindex-chainstate`
   replays the flat files into the RocksDB chainstate.
4. Optional: `backfillindex address` and `backfillindex blockfilter` to
   populate the satd-specific indices from disk.

One deliberate divergence: Core initializes a *new* blocks dir with a
random obfuscation key (its `-blocksxor` defaults to on since v28.0);
satd leaves a freshly created blocks dir plaintext unless you set
`blocksxor=1`. Either way the key lives in `blocks/xor.dat`, so a
directory written by one implementation is readable by the other
(a plaintext dir by any Core version, an obfuscated one by v28+).

Backfills run concurrently with live block validation, so the node
serves correctly with partial history while they progress. End-to-end
migration timings on representative hardware are not yet benchmarked;
this section will be updated when measurements are available.

`-reindex-chainstate` is also satd's own upgrade path across chainstate
schema versions. The chainstate is versioned; a newer satd that cannot
read an older layout refuses to open the datadir and names the flag in
the refusal rather than reading rows it would misinterpret. The block
files are never touched by that rebuild — only the RocksDB chainstate is
discarded and replayed — so the chain does not have to be downloaded
again. A pruned datadir is the exception: the replay needs every block,
and a pruned node has to resync.

---

## References

- `STABILITY_POLICY.md` — Tier 1 / 2 / 3 stability contract.
- Operator manual (`docs/manual/`) — operator flag matrix, tuning, the native
  protocol-surface architecture, and packaging.
- `ROADMAP.md` — unshipped operator features and the ecosystem / mobile strategy.
- `docs/manual/src/esplora.md` — Esplora REST endpoint reference.

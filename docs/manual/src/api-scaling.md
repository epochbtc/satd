# API Scaling & Runtimes

satd is a single process: one RocksDB instance, one chainstate, and every API
surface (JSON-RPC, Esplora, Electrum, the streaming APIs, MCP, metrics) in the
same process as consensus. This chapter explains how that process is split into
two runtimes so that API load cannot endanger consensus. It also covers the
options that tune each runtime, and how to scale out when one node is not
enough.

The design goal is to bound the remotely-consumed API surfaces so they can
never starve or stall the consensus core. Default behavior is unchanged and
Bitcoin Core-compatible; everything in this chapter is opt-in or a bounded
default.

## The two runtimes

satd runs two separate tokio runtimes. The split is structural, not a priority
hint.

### Core (consensus) runtime

This runtime carries everything that must never be starved: P2P, block
connection, and mempool acceptance. It also carries:

- The main JSON-RPC listener (`-rpcport`, read and write). It serves the
  block-connecting control methods (`generate*`, `submitblock`,
  `submitheader`, `preciousblock`, `loadtxoutset`), which must originate on
  the core runtime to preserve address-index and SSE event ordering. Keeping
  JSON-RPC here also means public API load cannot starve the admin interface.
- The MCP server. It exposes block-connecting tools (`generate_blocks`) and
  broadcast, so it stays on the core runtime for the same reason.

### Isolated API runtime (`--api-threads`)

A separate, bounded runtime carries the read and streaming surfaces, so a flood
on any of them cannot contend with the threads that connect blocks:

- Esplora REST and SSE
- the Electrum protocol server
- the events gRPC and ZMQ sinks (satd's `-eventszmqbind` and Bitcoin Core's
  `-zmqpub*`), and the streaming WS/SSE (`streamws`)
- the Prometheus `/metrics`, `/healthz`, and `/readyz` endpoints
- the opt-in read-only JSON-RPC listener (`-rpcreadonlybind`)

Use `--api-threads` to size this pool. The default is `max(2, cores/4)` worker
threads, clamped to 1024. Because the isolation is structural, a flood on a
consumption surface cannot starve block connection or mempool acceptance.
`SIGHUP` and `SIGUSR1` reload reach the relocated surfaces unchanged.

## Admission control and tuning options

Every remotely-consumed surface bounds its concurrency and backlog, and sheds
work that is over budget. Nothing queues without bound; an unbounded queue
would let a consumer backpressure the node. Shedding runs ahead of
authentication and request-body buffering, so a flood is bounded before it does
work, authenticated or not. Every connection and socket cap is clamped to
100,000, so a mistyped value cannot panic satd at boot.

| Surface | Options | Default | Over-budget response |
|---|---|---|---|
| Isolated API runtime size | `--api-threads` | `max(2, cores/4)` | none (sizing only) |
| JSON-RPC (main) | `-rpcthreads` (in-flight), `-rpcworkqueue` (backlog) | 16 / 64 | HTTP 429 + `Retry-After` |
| Read-only JSON-RPC | `-rpcreadonlythreads`, `-rpcreadonlyworkqueue` | inherit main | HTTP 429 + `Retry-After` |
| events gRPC | `-eventsgrpcmaxconns`, `-eventsgrpcmaxsubscriptions` | 64 / 256 | gRPC `RESOURCE_EXHAUSTED` |
| streaming WS/SSE | `-streamwsmaxconns`, `-streamwsmaxsubscriptions`, `-streamwsmaxmessagebytes` | 256 / 256 / 262144 | connection refused / 429 |
| streaming WS/SSE sockets | `--streamws-max-sockets` | 1024 | connection closed at accept |
| Esplora | `-esploramaxconns`, `-esplorasseconns` | 256 / = maxconns | HTTP 429 |
| Esplora sockets (plain + TLS) | `-esploramaxsockets` | 1024 | connection closed at accept |
| Electrum | `-electrummaxconns`, `-electrummaxsubsperconn` | 64 / 10000 | connection refused |
| JSON-RPC sockets (each listener: main, read-only, and their TLS binds) | none (fixed) | 100 per listener | connection closed at accept |

A socket cap counts every open connection on a listener, idle keep-alive
connections and open WebSockets included, and is taken at accept, before
authentication; the
per-request caps above bound work in flight and never see a socket that
sends nothing. Esplora and streamws close a keep-alive connection that idles
for longer than `-esplorarequesttimeout` (30 s by default) and 30 s
respectively, so an idle client cannot hold a slot; an open SSE or
WebSocket stream is not idle in that sense. These listeners, like the
JSON-RPC ones, serve HTTP/1.1 only, and the idle budget runs from a
connection's first byte, so a client cannot dodge it by sending a partial
request head or by starting HTTP/2. For JSON-RPC the same role is
played by `-rpcservertimeout` (default 30 s), which closes a connection that
sits idle between requests and returns its slot; with `-rpcservertimeout=0`
an idle connection holds its slot until the client closes it, so 100 idle
connections from any client that can reach the listener lock out every other
client, `sat-cli` on loopback included. Keep the listener private
(`-rpcbind` on loopback, or `-rpcallowip`) and leave the timeout on.

A client that stops reading does not keep its slot either. A write that makes
no progress for `-rpcservertimeout` closes a JSON-RPC connection, as
libevent's write timeout does in Core, and 60 s does on Esplora and streamws
and on JSON-RPC with `-rpcservertimeout=0`. The clock runs only while a write
is stuck, so a large response to a slow reader, or an SSE stream or
WebSocket waiting for its next event, is not cut off. On Esplora and streamws
a reader must also take at least 1 KiB a second of that time: one that reads
a byte at a time finishes a write with each read, and would otherwise keep
its slot for good. Timeouts above a year are treated as a year.

An Esplora request body (`POST /tx`) is read before the request takes an
`-esploramaxconns` slot, and must arrive within `-esplorarequesttimeout`,
else `408` and the connection is closed; bodies being read are capped at the
same count as `-esploramaxconns`. An Electrum connection that sends no
complete request for `-electrumidletimeout` (600 s) is closed. One IPv4 address or IPv6 /64 may hold at most `-electrummaxconnsperip` (12) Electrum
connections; loopback is exempt, unless `-electrumproxyprotocol=1`, which
counts the client a PROXY header names. Behind an onion service or reverse
proxy, `-electrumproxyprotocol` and `-esploraproxyprotocol` also turn on
per-client request rates, subscription, in-flight and SSE caps, and
`-broadcastratelimit` bounds broadcasts per client and in total (see the
Electrum and Esplora chapters).

At shutdown the listeners stop accepting and close their connections: idle
ones at once, a request in flight once it is answered, an SSE stream with
the end of its response, and a streamws WebSocket with a `1001 Going Away`
close frame. A peer
outside the listener's allowlist (`-rpcallowip`, or `-rpcreadonlyallowip`
on the read-only listeners) never takes a slot: the allowlist is checked at
accept, before the cap. On a plain-HTTP listener the peer is answered `403`
and the connection closed within a few seconds, from a separate pool of 16
refusals in flight, past which it is dropped at accept; on a TLS listener it
is dropped at accept, before the handshake. The two listeners read an
*empty* allowlist differently, though — a plain bind falls back to
loopback-only, while a TLS bind stays reachable from wherever it is bound,
gated by TLS/mTLS and RPC auth rather than by source address. Set the
allowlist to gate a public TLS bind too. A listener that is
shedding logs the first few refusals in each minute and then a count, so a
flood cannot fill the log with the report of itself.

`-rpcthreads` and `-rpcworkqueue` are recognized from Bitcoin Core, so a
Core-shaped config that carries them loads. In-flight calls are capped at
`-rpcthreads`, and the waiting backlog at `-rpcthreads + -rpcworkqueue`.
Per-token rate limits and watch quotas layer on top of these per-surface caps;
see [Authentication & Authorization](authentication.md).

## Scaling read RPC on one node: the read-only listener

`-rpcreadonlybind` adds a second JSON-RPC listener on the isolated API runtime.
It dispatches only read methods and mempool submission (`sendrawtransaction`),
and rejects block-connecting and node-control methods with JSON-RPC error
`-32001`. The method filter fails closed: an unclassified method is rejected,
never served. A release-safe invariant guard asserts that block connection
never originates on the API runtime.

The read-only listener has its own bind address, source-IP allowlist
(`-rpcreadonlyallowip`), admission budget (`-rpcreadonlythreads` /
`-rpcreadonlyworkqueue`), and TLS/mTLS options (`-rpcreadonlytlsbind` /
`…tlscert` / `…tlskey` / `…mtls` / `…mtlsclientca` / `…mtlsclientallow`). It
reuses the main listener's authentication.

To scale read traffic, put this listener behind a load balancer and keep the
core-runtime listener private. The write and admin methods never leave the
private listener.

## Scaling beyond one node

The vertical levers above (`--api-threads`, the per-surface admission caps,
the read-only listener behind a load balancer) scale the API surfaces up to
the capacity of a single node. satd is one process over one chainstate, so
there is no in-process read-replica mode. You cannot add API capacity beyond
what one node's API runtime can serve.

When you need more than that, run multiple independent satd nodes behind a
load balancer. Each node is a full node with its own chainstate and mempool.
Together they serve more aggregate read and stream traffic than any single
node can.

### Clients must tolerate transient divergence between nodes

Independent nodes are eventually consistent with each other. At any instant,
two nodes can differ, and a load balancer can route consecutive requests to
different backends. Design clients to expect:

- **Tip skew.** One node may be a block (briefly more) ahead of another.
  `getblockcount` and the chain-tip height can go backwards across two
  requests routed to different nodes.
- **Mempool divergence.** A newly broadcast transaction may be visible on the
  node that received it but not yet on others. Fee estimates and mempool
  contents differ between nodes.
- **Reorg timing skew.** Nodes can adopt a reorg at slightly different
  moments, so a transaction's confirmed status and its `confirmations` count
  can differ transiently.
- **Per-node streaming cursors.** A streaming cursor (`seq`, `instance_id`)
  is only meaningful against the node that issued it. Do not resume a cursor
  against a different backend.

Practical guidance:

- Do not assume monotonic or read-your-writes consistency across requests that
  may hit different backends. Where read-your-writes matters, pin a client or
  session to one backend with sticky sessions: for example, submit a
  transaction and poll for it on the same node.
- Choose where to broadcast. Send a transaction to one chosen node, or fan it
  out to all, then rely on P2P propagation. Do not assume every node already
  has a transaction another node accepted a moment ago.
- Use confirmation thresholds rather than single-node point reads for
  irreversibility decisions. Confirm across nodes if you need cross-node
  agreement.
- Health-gate the pool. Route only to nodes that pass `/readyz` and are near
  the network tip. Drop a node that has fallen behind so it does not serve
  stale reads.

This is the same operational model as running multiple Bitcoin Core nodes
behind a balancer. The difference is that a single satd node already isolates
its API surfaces from consensus, so multiple nodes are for horizontal
throughput, not for protecting a node from its own API load.

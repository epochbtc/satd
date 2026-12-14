# Electrum Protocol Server

satd ships a native **Electrum protocol** server (the `electrum-proto`
crate), serving the JSON-RPC-over-TCP protocol that BlueWallet, Sparrow,
Nunchuk, Electrum, and most hardware-wallet coordinators speak. It is a
query layer over satd's own chainstate and address-history index, not a
separate `electrs` or Fulcrum process with its own copy of the data. satd's
combined index is larger on disk than a standalone electrs/Fulcrum index:
the trade is disk for consistency and single-process operation. See
[Disk Footprint & Indices](disk-footprint.md) for the rationale behind the
native, shared-chainstate design.

The server is off by default. Enable it with `--electrum=1`. It needs
the address index for scripthash history (on by default) and
`--txindex=1` for the confirmed-transaction and merkle-proof methods
(off by default). Startup fails if either index is disabled.

- Protocol versions: `1.4` (`protocol_min`) to `1.6` (`protocol_max`),
  negotiated per connection; see [Protocol version](#protocol-version).
- Transport: line-delimited JSON-RPC over plain TCP (default
  `127.0.0.1:50001`) and/or TLS (default port 50002). Expose the server
  over Tor / `.onion` rather than directly on the LAN.

> **Note.** Electrum is loopback by default. It supports native TLS and
> mutual TLS (`--electrumtlsbind` + `--electrummtls…`). The unified
> bearer-token layer does not gate Electrum; client-certificate principals
> are planned but not yet implemented. See
> [Authentication & Authorization](authentication.md).

## Protocol version

Each connection negotiates its protocol version with `server.version`, by
the rule in the Electrum protocol spec (spesmilo/electrum-protocol,
`docs/protocol-methods.rst`, `server.version`): the version is the lower of
the client's maximum and satd's (`protocol_max`), and there is none in
common when that is below the higher of the two minimums. A single string
`v` is the range `[v, v]`. satd speaks `1.4` to `1.6`, so a client offering
`["1.4", "1.6"]` (Electrum 4.7 and later, BDK's `electrum-client`) gets
`1.6`, Sparrow's `["1.3", "1.4.2"]` gets `1.4.2`, and Electrum 4.6 and
earlier, which ask for `"1.4"`, get `1.4`. `1.5` is a version number the
protocol skipped; a client that negotiates it is served as at `1.4`.

- **No version in common:** `server.version` answers an error (code 1,
  `unsupported protocol version; server speaks 1.4 to 1.6`) and satd closes the
  connection, as the spec requires and ElectrumX does.
- **Only the first `server.version` is accepted.** A second one on the same
  connection answers the error `server.version already sent` (code 1); the
  connection stays open at the version first agreed.
- **Arguments after the protocol version are ignored**, as the spec requires
  since 1.6.
- **`server.version` need not come first.** Since 1.6 the spec asks clients
  to send it as the first message, and ElectrumX disconnects one that does
  not. satd does not require it: a connection that never sends it is served
  at `1.4`, so a script that skips the handshake keeps working.
- rbitcoin's dialect `1.4.2-asof` is a 1.4.2 session; see
  [Chain-tip stamps](#chain-tip-stamps).

Every method is served at the versions the spec gives it; a method outside
the connection's version answers "method not found" (`-32601`). What 1.6
changes:

| | Below 1.6 | 1.6 |
|---|---|---|
| `blockchain.block.headers` | headers as one concatenated `hex` string | headers as a list, `headers: ["<hex>", ...]` |
| `blockchain.relayfee` | served | removed: `mempool.get_info`'s `minrelaytxfee` replaces it |
| `mempool.get_info` | not served | `mempoolminfee`, `minrelaytxfee`, `incrementalrelayfee` in BTC/kvB, as `getmempoolinfo` reports them |

`blockchain.estimatefee`'s `mode` and `broadcast_package`'s `submitpackage`
semantics (below) apply at every version. The canonical mempool order the
1.6 spec mandates for the status hash and `get_mempool`, `(-height,
tx_hash)`, is the order satd has always used.

satd's own
extensions (`blockchain.headers.get`, `blockchain.scripthash.get_first_use`,
`blockchain.tweaks.subscribe`, and `blockchain.transaction.broadcast_package`
below 1.6) and `blockchain.scripthash.unsubscribe` are served at every
version.

## Configuration

| Flag | Default | Notes |
|---|---|---|
| `--electrum=<0\|1>` | `0` | Enable the Electrum server. Requires `--addressindex=1` and `--txindex=1`. |
| `--electrumbind=<addr:port>` | `127.0.0.1:50001`, or none with `--electrumproxybind` | Plain-TCP listener bind. When `--electrumproxybind` is given and this is not, no plain listener opens. |
| `--electrumtlsbind=<addr:port>` | none | TLS listener bind (standard port 50002). Requires cert + key. |
| `--electrumtlscert=<path>` | none | PEM TLS certificate. |
| `--electrumtlskey=<path>` | none | PEM TLS private key. |
| `--electrummtls=<0\|1>` | `0` | Require mutual TLS on the TLS listener. |
| `--electrummtlsclientca=<path>` | none | PEM CA bundle to verify client certs when `--electrummtls=1`. |
| `--electrummtlsclientallow=<subj>` | any CA-signed | Allowlist of accepted client-cert CN / DNS-SAN values. |
| `--electrummaxconns=<n>` | `64` | Hard cap on simultaneously-open connections. |
| `--electrummaxsubsperconn=<n>` | `10000` | Per-connection scripthash subscription cap. See [Subscription limits](#subscription-limits) for how it relates to the server-wide `--addrindexsubscriptions`. |
| `--electrumrequesttimeout=<secs>` | `30` | Per-request handler timeout. A request still running after this long is answered with a `request timed out` error under its own `id` (in a batch, one per request under each `id`) and its connection is closed; a request whose handler fails is answered with an `internal error` the same way. The handler's work cannot be interrupted, so the connection keeps its `--electrummaxconns` slot until that work ends. |
| `--electrummaxconnsperip=<n>` | `12` | Most connections per IPv4 address or IPv6 /64 at once, over the plain and TLS listeners together; Fulcrum's `max_clients_per_ip` default. IPv6 is counted per /64 because a host usually holds a whole /64 and could otherwise rotate addresses for more slots; ElectrumX likewise groups sessions by subnet (`SESSION_GROUP_BY_SUBNET_IPV6`), though for cost throttling rather than a hard cap. IPv4 stays per address so users behind a shared NAT are not locked out together. A connection past it is closed at accept and takes no `--electrummaxconns` slot, so one address cannot fill the server. An IPv4-mapped IPv6 address counts as its IPv4 address. Loopback (`127.0.0.0/8`, `::1`) is exempt, as Fulcrum exempts localhost: behind a Tor onion service every client arrives from the local Tor daemon. With `--electrumproxyprotocol=1` it counts the client the PROXY header names instead, nothing is exempt, and a connection past it is answered with code `1`, `excessive resource usage: this client holds N connections already`, before it is closed. Raise it if many users share one NAT address. `0` disables. |
| `--electrumproxyprotocol=<0\|1>` | `0` | Read a PROXY protocol header (v1 or v2) at the start of every connection, on the plain and TLS listeners (before TLS), and apply the per-client limits to the client it names. Only a loopback peer may connect; a connection with no valid header within 5 seconds is closed. For an onion service or reverse proxy in front of Electrum: see [Behind an onion service or a reverse proxy](#behind-an-onion-service-or-a-reverse-proxy). |
| `--electrumproxybind=<addr:port>` | none | An extra plain-TCP listener that requires a PROXY protocol header on every connection, as `--electrumproxyprotocol=1` does for the others: loopback peers only, the header within 5 seconds, the per-client limits keyed on the client it names. Must be a loopback address. Repeat for several. The other listeners are unchanged. See [A PROXY listener beside the others](#a-proxy-listener-beside-the-others). |
| `--electrumratelimit=<n>` | `100` with `--electrumproxyprotocol=1` or on a `--electrumproxybind` listener, else `0` | Requests a second one client may send, each request in a batch counted, with 20 seconds' worth (2,000 at the default) at once. A request past it is answered with code `1`, `excessive resource usage: request rate limit; retry in Ns`, and not run; the rest of its batch still is. Loopback clients are exempt unless they come through a PROXY listener. `0` disables. |
| `--electrummaxsubsperclient=<n>` | `10000` with `--electrumproxyprotocol=1` or on a `--electrumproxybind` listener, else `0` | Scripthash subscriptions one client may hold across all its connections. Past it a subscribe is answered with code `3`, `subscription cap reached (N for this client)`. Loopback clients are exempt unless they come through a PROXY listener. `0` disables. See [Subscription limits](#subscription-limits). |
| `--broadcastratelimit=<n>` | `30` | Transactions a minute one client may broadcast through `blockchain.transaction.broadcast`, `broadcast_package` (each transaction counted) and Esplora's `POST /tx` together, with a minute's worth at once. Every attempt counts, including one the mempool refuses or that does not decode. A broadcast past it is answered with code `1`, `excessive resource usage: broadcast limit; retry in Ns`. Loopback clients are exempt unless they come through a PROXY listener, so the node's own wallet and tools are not limited. `0` disables. |
| `--broadcastratelimittotal=<n>` | `300` | Transactions a minute all those clients together may broadcast through Electrum and Esplora. `0` disables. |
| `--electrumidletimeout=<secs>` | `600` | Close a connection that completes no request for this long, as ElectrumX's `SESSION_TIMEOUT` (whose default this is). A subscription notification sent to the client does not count, nor does part of a request line, so neither a silent client nor one that trickles bytes keeps its `--electrummaxconns` slot. A wallet that only listens for notifications must send a request (`server.ping`) within the window, as it must for ElectrumX. `0` keeps idle connections open. |
| `--electrummaxbatchrequests=<n>` | `345` | Max requests per JSON-RPC batch line. A batch over the cap is refused whole. Sparrow sends up to 250 `blockchain.transaction.get_merkle` calls in one batch when it verifies a wallet's transactions, so a cap below 250 fails verification for a wallet with more than that many. 345 is Fulcrum's default. |
| `--electrummaxreplybytes=<n>` | `16777216` | Max bytes in one JSON-RPC batch reply. Once a batch's answers pass it, the rest of the batch is not run and the batch is answered with one `response too large` error (code -32600), as ElectrumX does past its `MAX_SEND`. A single request is not held to it. The default (16 MiB) clears Sparrow's page of 250 `get_merkle` answers (about 250 KB), a page of 100 transactions of an ordinary wallet, and a batch carrying the largest possible transaction in hex (8 MB). |
| `--electrummaxbroadcastpackagetxs=<n>` | `25` | Max txs per `blockchain.transaction.broadcast_package`. |
| `--electrumfeehistogramttl=<secs>` | `10` | TTL for the `mempool.get_fee_histogram` cache. |
| `--electrumbanner=<text>` | `powered by satd <version>` | Override for `server.banner`. |
| `--electrumservername=<text>` | `satd-electrs-electrumx-compatible/<version>` | Name reported by `server.version` / `server.features.server_version`. Does not affect the P2P user agent. See [The server name](#the-server-name-and-why-it-says-electrs-and-electrumx). |

The server runs on satd's [isolated API runtime](api-scaling.md)
(`--api-threads`), so Electrum load cannot starve block connection. Each
request's handler runs on that runtime's blocking pool rather than on one of
its workers: a request that reads a long history does not hold up other
connections, Esplora, events gRPC or `/metrics`, and the request timeout
answers on time.

### History cap

A scripthash whose history holds more than 200,000 transactions is refused
rather than served. `blockchain.scripthash.get_history`, `get_balance`,
`listunspent` and `subscribe` answer with code `2`, `history too large (cap =
200000 entries)`, as ElectrumX ("history too large") and Fulcrum ("exceeds
max history") refuse the same methods above their `max_history`. For
`get_history` and `subscribe` the cap counts confirmed plus mempool
transactions. The refusal counts the history and stops at the first
transaction past the cap, so it costs a bounded read however long the
history is; a refused `subscribe` is not kept. A subscribed scripthash whose
history grows past the cap gets no further status notifications.
`get_first_use` and `get_mempool` are not capped: they read only the first
block and the mempool. `-addrindexmaxhistory=<n>` sets the cap, for Electrum
and Esplora together; `0` removes it, and a request for a busy scripthash
then reads its whole history again.

## Behind an onion service or a reverse proxy

A Tor onion service, HAProxy or nginx in front of the Electrum server
forwards every client from loopback. Without more, the server sees one
client: `--electrummaxconnsperip` exempts loopback, so one onion visitor can
take all `--electrummaxconns` connections, and the per-client limits have
nothing to tell clients apart by. With `--electrumproxyprotocol=1` the proxy
sends a [PROXY protocol](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt)
header (version 1 or 2) at the start of each connection naming the client,
and every per-client limit counts that client:

- `--electrummaxconnsperip` (12) connections, with nothing exempt;
- `--electrumratelimit` (100 a second) requests;
- `--electrummaxsubsperclient` (10,000) scripthash subscriptions;
- `--broadcastratelimit` (30 a minute) broadcasts, shared with Esplora.

The defaults in brackets are the ones `--electrumproxyprotocol=1` turns on;
each flag set explicitly wins. The server-wide caps stay the ceiling over all
clients together: `--electrummaxconns`, `--addrindexsubscriptions` and
`--broadcastratelimittotal`.

With the option on, the header is read only from a loopback peer: a
connection from any other address is closed at accept, since anyone who can
reach the listener directly could name any client they liked. A connection
that sends no valid header within 5 seconds is closed. The option applies to
both listeners, so a wallet on the same host must also connect through the
proxy (or the onion address); bind the listeners to loopback. Without the
option nothing changes: no header is read and loopback stays exempt.

For a Tor onion service, `HiddenServiceExportCircuitID haproxy` sends a
version 1 header whose source address is `fc00:dead:beef:4dad::/64` with the
circuit's id in the low 32 bits, so each Tor circuit is a client. Each
address in that range is counted on its own; other IPv6 addresses are
counted per /64, as without a proxy. In `torrc`:

```text
HiddenServiceDir ~/.tor/satd-electrum
HiddenServicePort 50001 127.0.0.1:50001
HiddenServiceExportCircuitID haproxy
```

and in `bitcoin.conf`:

```ini
electrum=1
electrumbind=127.0.0.1:50001
electrumproxyprotocol=1
```

`HiddenServiceExportCircuitID` applies to every port of the onion service,
so an onion service that also forwards to Esplora needs
`esploraproxyprotocol=1` too, or one onion service for each. A Tor client
can open new circuits, so the per-client limits hold back one well-behaved
wallet and slow a hostile client down; the server-wide caps, and Tor's own
`HiddenServiceMaxStreams` and proof-of-work defense
(`HiddenServicePoWDefensesEnabled`), bound the rest.

HAProxy sends the header with `send-proxy` (version 1) or `send-proxy-v2` on
the `server` line; nginx's `stream` module with `proxy_protocol on;`. A
version 2 `LOCAL` header (a health check) and a version 1 `UNKNOWN` header
are accepted and counted as the proxy's own address.

### A PROXY listener beside the others

`--electrumproxyprotocol=1` covers every listener of the server, so local
applications already using the existing listener would have to go through
the proxy too. `--electrumproxybind=<addr:port>` instead opens an extra
listener for the proxy alone, and leaves the others exactly as they were:
no header read there, loopback still exempt.

A `--electrumproxybind` listener follows the same rules as
`--electrumproxyprotocol=1`: only a loopback peer may connect, a connection
without a valid header within 5 seconds is closed, and
`--electrummaxconnsperip` counts the header's client with nothing exempt.
Its per-client limits take the defaults `--electrumproxyprotocol=1` turns
on (`--electrumratelimit` 100, `--electrummaxsubsperclient` 10,000) unless
set explicitly, while the other listeners keep theirs (off, unless set).
`--broadcastratelimit` applies to its clients as to any client that is not
local. The server-wide caps (`--electrummaxconns`,
`--addrindexsubscriptions`, `--broadcastratelimittotal`) count all
listeners together. The listener is plain TCP: a Tor onion service already
encrypts the connection. Its address must be a loopback address and must
differ from the other listeners'; satd refuses to start otherwise.

When `--electrumproxybind` is given and `--electrumbind` is not, no plain
listener opens: the server is reachable only through its PROXY listeners
(and the TLS listener, if `--electrumtlsbind` is set). This is how to run
Electrum for an onion service alone, with no Electrum port open to local or
remote clients. Give `--electrumbind` as well to keep a plain listener.

An onion service for Electrum alone, with no other Electrum port, in
`torrc`:

```text
HiddenServiceDir ~/.tor/satd-electrum
HiddenServicePort 50001 127.0.0.1:50011
HiddenServiceExportCircuitID haproxy
```

and in `bitcoin.conf`:

```ini
electrum=1
electrumproxybind=127.0.0.1:50011
```

To keep a plain listener for local wallets as well, add
`electrumbind=127.0.0.1:50001`. The Electrum server has no credentials of
its own, so there is no auth setting for the PROXY listener; see
[A PROXY listener beside the others](esplora.md#a-proxy-listener-beside-the-others)
in the Esplora chapter for that server's.

## Supported methods

A scripthash is the SHA-256 of an output `scriptPubKey`, reversed (hex),
exactly as in the Electrum protocol.

### Server / session

| Method | Description |
|---|---|
| `server.version` | Negotiate client/server software + protocol version. Also accepts rbitcoin's `1.4.2-asof`; see [Chain-tip stamps](#chain-tip-stamps). |
| `server.ping` | Keepalive; returns null. |
| `server.banner` | Server banner text (configurable via `--electrumbanner`). |
| `server.donation_address` | Configured donation address (empty if unset). |
| `server.features` | Feature/identity dict: genesis hash, `protocol_min`/`protocol_max` ([Protocol version](#protocol-version)), hosts, `tweaks` (whether `blockchain.tweaks.subscribe` can be served), `chain_tip` (`true`: answers name the tip they were read at), `asof` / `asof_protocol` ([As of a block](#as-of-a-block)), etc. |
| `server.peers.subscribe` | Peer-server discovery list (satd returns an empty set; no peer gossip). |

### Headers & blocks

| Method | Description |
|---|---|
| `blockchain.headers.subscribe` | Subscribe to new-tip notifications; returns the current tip header and pushes on each new block. |
| `blockchain.headers.get` | Fetch a header by height. |
| `blockchain.block.header` | A block header. A nonzero `cp_height` (checkpoint proof) is refused. |
| `blockchain.block.headers` | A contiguous range of headers: one `hex` string below 1.6, a `headers` list from 1.6. A nonzero `cp_height` (checkpoint proof) is refused at every version. |

### Scripthash (address) queries

| Method | Description |
|---|---|
| `blockchain.scripthash.get_history` | Confirmed + mempool history for a scripthash. |
| `blockchain.scripthash.get_balance` | Confirmed + unconfirmed balance. |
| `blockchain.scripthash.listunspent` | Unspent outputs for a scripthash. |
| `blockchain.scripthash.get_mempool` | Mempool-only history for a scripthash. |
| `blockchain.scripthash.get_first_use` | First block/tx that paid the scripthash (electrs-style extension). |
| `blockchain.scripthash.subscribe` | Subscribe to a scripthash; pushes a new status hash whenever its history changes. |
| `blockchain.scripthash.unsubscribe` | Cancel a scripthash subscription. |

### Transactions

| Method | Description |
|---|---|
| `blockchain.transaction.get` | Raw transaction by txid (verbose decode optional). Needs `--txindex`. |
| `blockchain.transaction.get_merkle` | Merkle inclusion proof for a confirmed tx. Needs `--txindex`. |
| `blockchain.transaction.id_from_pos` | Txid at a `(height, position)`, optionally with a merkle proof. Needs `--txindex`. |
| `blockchain.transaction.broadcast` | Submit a raw transaction to the network, with `sendrawtransaction`'s default limits: a fee above 0.10 BTC/kvB or any value sent to an unspendable output is refused as `mempool reject: <reason>`. |
| `blockchain.transaction.broadcast_package` | Submit a package, as `submitpackage` does: one child and its direct parents, sorted, the child last, accepted together so the child can pay for a parent below the minimum feerate. Answers `{"success": bool}` plus `errors: [{"txid", "error"}]` for refused members; with `verbose=true`, `submitpackage`'s own answer. A package of another shape, or with a member sending value to an unspendable output (`submitpackage`'s default `maxburnamount`), is a JSON-RPC error; `submitpackage`'s default `maxfeerate` applies. At most 25 transactions, and at most `--electrummaxbroadcastpackagetxs`. Served at every version. |

### Fees

| Method | Description |
|---|---|
| `blockchain.estimatefee` | Estimated fee rate (BTC/kB) for a confirmation target. The optional `mode` is Core's `ECONOMICAL` (the default) or `CONSERVATIVE`, in any case, as `estimatesmartfee` takes it; any other mode is refused with `unknown estimatefee mode: <MODE>`. |
| `blockchain.relayfee` | The node's minimum relay fee rate. Below 1.6 only. |
| `mempool.get_info` | `mempoolminfee`, `minrelaytxfee` and `incrementalrelayfee` in BTC/kvB. From 1.6. |
| `mempool.get_fee_histogram` | Mempool fee-rate histogram (cached; TTL `--electrumfeehistogramttl`). |

### Silent payments

| Method | Description |
|---|---|
| `blockchain.tweaks.subscribe` | BIP 352 tweak stream for client-side scanning. Requires `-silentpaymentindex=1`; see below. |

## Chain-tip stamps

The methods that read the chain at one block answer for the tip the
request started at, and name it beside `result`:

```json
{"jsonrpc": "2.0", "id": 7, "result": {"confirmed": 5000, "unconfirmed": 0},
 "chain_tip": "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
 "chain_tip_height": 3}
```

They are `blockchain.scripthash.get_history`, `get_balance` and
`listunspent`, and `blockchain.transaction.get`, `get_merkle` and
`id_from_pos`. The members and methods are rbitcoin's (satd adds
`id_from_pos`), and as on rbitcoin every connection gets them. A wallet
that syncs with several requests compares `chain_tip` across them: if it
changed, a block connected or a reorg happened in between, and the answers
do not describe one chain.

- Nothing above the pinned tip counts as confirmed. A transaction that
  confirms while the request runs is listed as the unconfirmed transaction
  it was: `get_history` and `listunspent` give it height `0` (`-1` when it
  spends another transaction that was unconfirmed then) and `get_history`
  its fee when its inputs can be read; `get_balance` counts it in
  `unconfirmed`; `transaction.get` gives it no block, and `get_merkle`
  and `id_from_pos` no proof or position.
- A mempool transaction whose parent confirmed above the pinned tip spent
  an unconfirmed parent as of it, and has height `-1` too.
- `transaction.get`'s `confirmations` counts to the pinned tip.
- A disconnect while a request runs (a reorg, or `invalidateblock`) runs it
  again at the new tip. One that a disconnect interrupts eight times in a
  row is answered with the error `chain view moved`.
- A reorg is not over until its disconnected transactions have been offered
  back to the mempool, which would otherwise show a coin they spend as
  unspent. A request arriving before then waits up to half a second for it,
  and otherwise is answered with the error `chain view moved`.
- The mempool part of an answer is read as it is when the request reads it.
- Errors, and every other method, carry no stamp.

`server.version` also accepts rbitcoin's protocol string `1.4.2-asof`, alone
or at either end of a `[min, max]` range, and answers with it, so a client
written for rbitcoin negotiates as it does there. The connection is a 1.4.2
session, and the stamps do not depend on it.

### As of a block

The same six methods take one more argument, after their own (optional
ones included): `asof:<blockhash>`, rbitcoin's. The answer is then as of
that block, which must be on the best chain, and leaves out the mempool:

```json
{"id": 1, "method": "blockchain.scripthash.listunspent",
 "params": ["<scripthash>", "asof:<blockhash>"]}
{"id": 2, "method": "blockchain.transaction.get",
 "params": ["<txid>", true, "asof:<blockhash>"]}
```

- Blocks above the asof block do not count: a transaction confirmed later
  is left out of `get_history`, an output spent later is still in
  `listunspent` and `get_balance`, and `transaction.get`, `get_merkle` and
  `id_from_pos` find nothing confirmed later.
- `chain_tip` / `chain_tip_height` name the asof block.
- A hash that is not a block on the best chain is the error
  `asof not on chain`, and so is one that leaves the best chain while the
  request runs. The answer never comes from another block at that height.
- A malformed hash, or `asof:` on any other method, is an error, never
  ignored.
- `listunspent` and `get_balance` as of a block are worked out from the
  scripthash's history, under the same [history cap](#history-cap).

rbitcoin takes `asof:` only after `server.version` negotiated `1.4.2-asof`;
satd takes it on any connection, so sending it is the opt-in.
`server.features` reports `asof: true` and `asof_protocol: "1.4.2-asof"`.

**Check `server.features` before sending `asof:`.** A server without the
feature does not always refuse it: `transaction.get`, `get_merkle` and
`id_from_pos` already take an optional last argument, and an older satd (or
another server) reads `asof:…` there as `verbose = false` or
`merkle = false`, or ignores it, and answers live, with no error. Check the
answer too: its `chain_tip` names the asof block only when the asof was
applied.

## Subscriptions

Two long-lived push subscriptions are supported. Only
`blockchain.scripthash.subscribe` is counted against
`--electrummaxsubsperconn`; `blockchain.headers.subscribe` is one per
connection whatever the cap:

- `blockchain.headers.subscribe`: a `blockchain.headers.subscribe`
  notification on every new tip.
- `blockchain.scripthash.subscribe`: a `blockchain.scripthash.subscribe`
  notification carrying the new status hash whenever a watched scripthash's
  history changes, in the mempool or confirmed. The index is updated inside
  the same `connect_block` / `disconnect_block` batch as the chainstate, so
  a subscriber can never observe a status out of sync with the tip.
  The status is the protocol's sha256 over `tx_hash:height:` for each
  history row, in the order `blockchain.scripthash.get_history` returns
  them: confirmed transactions by height and position in the block, then
  mempool transactions, height `0` (all inputs confirmed) before `-1`
  (spends an unconfirmed parent), then by txid as displayed. A client can
  therefore check an announced status by hashing the `get_history` answer
  as received.

Status notifications are computed by reading each history from the index.
After a connected block, every subscribed scripthash is recomputed while at
most `--addrindexmaxfullrecompute` distinct ones are subscribed, which also
corrects a status that went stale. Those the block touched go first and
always complete; the others then get `--addrindexfullrecomputebudget`
milliseconds, in turn, and the next block carries on where the time ran out.
Blocks that share a pass share its budget. Above that count, only the ones the
block touched are: the scripts its outputs pay, the scripts its inputs spend,
and those of mempool transactions spending its outputs. A disconnected block,
a reorg, missed chain events, or a block whose data cannot be read recomputes
every subscribed scripthash at any count, with no budget. A mempool change
recomputes the ones it touches. That work runs on the blocking pool, never on
a runtime worker, and block events that arrive while one pass is running share
the next pass.

### Subscription limits

Three caps apply to `blockchain.scripthash.subscribe`:

- `--electrummaxsubsperconn` (default `10000`) bounds one connection. A
  desktop wallet subscribes every address it has used plus its gap-limit
  windows, for every wallet it has open, on one connection; 10,000 covers a
  large one.
- `--addrindexsubscriptions` (default `50000`) bounds the distinct
  scripthashes subscribed across the whole server. Esplora's
  `/address/:addr/sse` and `/scripthash/:hash/sse` streams count against it
  too. Once it is full, every further subscribe of a new scripthash is
  refused with `subscribe: subscription cap reached (N scripthashes)`,
  whichever connection asks.
- `--electrummaxsubsperclient` (default `10000` with
  `--electrumproxyprotocol=1`, else off) bounds one client across all its
  connections, so a client that opens more connections gets no more of the
  registry. Loopback clients are exempt unless they come through a PROXY
  listener.

With the defaults, five connections at their own cap fill the server-wide
registry while 59 of the 64 connection slots are still free, and satd logs
how many connections fill it at startup. For the per-connection cap to bind
first, set `--addrindexsubscriptions` to at least
`--electrummaxconns` × `--electrummaxsubsperconn` (640,000 with the
defaults), plus room for the Esplora SSE streams you serve. Each subscribed
scripthash costs about 4.6 KB of memory (about 230 MB for a full default
registry) and, up to `--addrindexmaxfullrecompute`, a history read after every
block (tens of microseconds for a short history on a warm index, more for a
long one), so size it to the wallets you serve. `--addrindexsubscriptions` can be
changed with `SIGHUP`; lowering it does not drop existing subscriptions.

`--addrindexmaxfullrecompute` (default `1000`, changeable with `SIGHUP`) is
not a cap on subscriptions: reaching it refuses and drops nothing. It is the
most distinct scripthashes, server-wide, for which every block recomputes all
of them. Above it a block recomputes only the ones it touched; `0` always
does. It counts scripthashes, not their transactions. satd logs when a pass
finds the count on the other side of it.

`--addrindexfullrecomputebudget` (milliseconds, default `2000`, changeable
with `SIGHUP`) bounds that pass for the scripthashes the block did not touch;
`0` is no limit. It is checked between scripthashes, never inside one history
read, so one busy history can overrun it, and every pass recomputes at least
one untouched scripthash. The scripthashes a block did touch are outside it.

For both, a value that is no whole number refuses to start, on the command
line and in `bitcoin.conf`, where an empty value (`key=`) counts as one: to
unset a setting, remove or comment out its line.

`blockchain.tweaks.subscribe` also pushes notifications, but it is a bounded
chunk rather than a standing subscription — it ends itself with
`{"message":"done"}` — so it does not count against the per-connection cap.

A chunk serves at most **1000 heights**, whatever `count` asks for; both known
clients request the entire remaining chain in one call and resubscribe when the
chunk ends, and the de-facto reference server clamps the same way. The cap is
what makes the end marker unambiguous: clients disagree about what `done` means
— Cake reads it as "this chunk ended, ask again from the last height key",
kiss-bdk as "the range I requested was served in full" — and those readings only
agree if the server finishes every range it accepts. satd therefore bounds the
range up front rather than truncating an accepted one. If a chunk does stop
early anyway (a height it cannot read, or the 60-second budget), it ends with
`{"message":"incomplete: …; resume from height <h>"}` instead of `done`, so a
client that reads the sentinel as completion is not told that unserved heights
were scanned and empty.
Only one runs per connection at a time: a second subscribe while one is still
producing is refused rather than replacing it, because notifications the
superseded stream had already queued cannot be recalled and would arrive after
the new stream's first height.

## Serving silent-payment tweaks

`blockchain.tweaks.subscribe` serves the BIP 352 per-transaction tweaks a wallet
needs to scan for silent payments **on the device** — the node never sees a scan
key. It requires the tweak index (`-silentpaymentindex=1`), and refuses in-band
without it, or while the index is still backfilling: a partial index would answer
the heights it has not reached with silence, and a scanning client cannot tell
that from "no payments here". `server.features.tweaks` reports whether this node
can serve it **right now** — index present *and* complete, the same test the
subscribe itself makes — so a client can check before starting a scan rather
than discovering hours of backfill the hard way.

**It is a stream, not a call.** The JSON-RPC `result` carries the **first**
height only; every further height arrives as an unsolicited
`blockchain.tweaks.subscribe` notification, and `{"message":"done"}` ends the
chunk. A client that treats it as an ordinary request/response reads one block
and believes it finished a scan. Params are
`[start_height, count, historical_mode]`, and one height looks like:

```json
{"850000": {"<txid>": {"tweak": "<33-byte hex>",
                       "output_pubkeys": {"<vout>": ["<x-only hex>", 100000]}}}}
```

Carrying each transaction's taproot outputs alongside the tweak is what lets a
client confirm a match without fetching the block — the difference between a
scan that is CPU-bound and one that waits on network round-trips.

`historical_mode` is the same trade the streaming API's `tweak_unspent_only`
makes, in reverse polarity: `false` (what Cake Wallet sends) **cuts through**
coins that are already spent, `true` keeps them. A balance scan wants `false`; a
wallet reconstructing transaction history must pass `true`, because a payment
received and later spent is omitted entirely under cut-through. See
[Silent Payments](silent-payments.md) for the full contract.

Heights below taproot activation are streamed as one notification carrying up to
1024 empty height keys, so a wallet restoring from an old height still sees its
progress marker advance without the server writing ~700k lines. A chunk ends
after 60 seconds of wall clock at a height boundary; clients resubscribe from the
next unscanned height, which is what `done` is for.

### The server name, and why it says `electrs` and `electrumx`

satd reports `satd-electrs-electrumx-compatible/<version>` from
`server.version` and `server.features.server_version`. Before 0.7.1 the
default was `satd-electrs-compatible/<version>`.

Cake Wallet feature-detects by matching on that string rather than on
`server.features`, and will not probe
`blockchain.tweaks.subscribe` at all unless it contains the substring `electrs`
— note `electrs`, not `electrum`; the two read the same to a person and only one
matches. Carrying the token is what makes silent-payment support work out of the
box for those clients.

Sparrow decides from the same string whether to batch its requests: it
batches, and calls `blockchain.scripthash.unsubscribe` and `server.features`,
only when the name contains `electrumx` (or names one of a few other servers).
Without the token Sparrow sends one request per script hash, and wallet scans
and refreshes are much slower. satd serves batches and both calls. Sparrow
sends up to 250 `get_merkle` calls in one batch, which is why
`--electrummaxbatchrequests` defaults to 345.

The name leads with satd's own identity and states a claim about the *protocol*,
in the same way every browser still sends `Mozilla` at the front of its
user-agent long after that stopped saying anything about who wrote the browser.
It is scoped to this surface: peers on the P2P network see satd's own user agent
(`/satd:<version>/`, reported by `getnetworkinfo` as `subversion`), which this
setting cannot change.

Override it if you would rather not advertise the tokens, or need a different
one for another client:

```ini
electrumservername=satd/0.6.0
```

Keep an override from *beginning* with `electrs`. Several clients test that
prefix rather than searching the whole string: BlueWallet uses it to decide a
server needs request batching disabled, and a name starting with `electrs`
would leave batching off permanently. Leading with `satd-` — identity first,
compatibility token second — is what keeps the default matching Cake's
substring test while matching nobody's prefix test. An empty value
(`electrumservername=`) is ignored with a warning rather than advertising a
nameless server.

Other tweak clients (for example
[kiss-bdk](https://github.com/kkdao/kiss-bdk)) do not need the substring — they
identify the chain from `server.features.genesis_hash`. Nothing else about the
server depends on the name.

Sparrow's silent-payment path is a *different* method
(`blockchain.silentpayments.subscribe`), which uploads a scan key to the server.
satd does not implement it. Sparrow still uses satd as an ordinary Electrum
backend.

## Notes & differences

- `--txindex` is required for `blockchain.transaction.get`, `get_merkle`,
  and `id_from_pos`. `--addressindex` (on by default) backs every
  `scripthash.*` method.
- **History order is unchanged by the ordinal-keyed chainstate.** The
  address index stores rows keyed on a dense transaction ordinal rather
  than a height and txid (see [Disk Footprint](disk-footprint.md)), but
  the store resolves and orders them before they leave it, so
  `get_history`, `listunspent` and `get_balance` return exactly the rows,
  in exactly the order, that they did before. Nothing on the Electrum
  wire carries an ordinal.
- **Histories over the cap are refused**, not truncated: see
  [History cap](#history-cap).
- satd does not require `server.version` to be the first message, as
  ElectrumX does; see [Protocol version](#protocol-version).
- `server.peers.subscribe` returns an empty list: satd does not participate
  in Electrum peer gossip.
- **OP_RETURN-pruned blocks** (`pruneopreturn`, see
  [OP_RETURN data pruning](disk-footprint.md#opreturn-data-pruning)):
  `blockchain.transaction.get` without `verbose` refuses a stripped
  transaction with `transaction data not available (OP_RETURN data
  stripped)`. With `verbose` it reads as satd's `getrawtransaction` does: no
  `hex`, `"opreturn_stripped": true`, and each stripped output's
  `scriptPubKey` reduced to the bare `OP_RETURN` plus `stripped_size`.
  `get_merkle`, `id_from_pos` and `blockchain.tweaks.subscribe` are unchanged.
- The protocol layer is vendored from `romanz/electrs` (MIT; attribution in
  `electrum-proto/vendor/electrs.MIT`) and adapted to satd's `AddressIndex`
  trait over the shared RocksDB.

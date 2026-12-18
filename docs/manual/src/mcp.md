# MCP Server

satd ships a native **Model Context Protocol** server (the `mcp` crate, built on
`rmcp`). It exposes the node's query, ops, and transaction-construction
surfaces as MCP **tools** for AI agents and other MCP clients. An LLM-driven
client can inspect chain, mempool, and peer state, estimate fees, decode and
build transactions, and run operator actions through a typed tool interface
rather than raw JSON-RPC.

The server is off by default. Enable it with `--mcp` plus `--mcpport`.

## Transport

MCP is served over a single Streamable HTTP listener, which also serves legacy
SSE clients. The MCP server is part of the running satd process, so clients
attach to a running node over the network.

| Option | Default | Notes |
|---|---|---|
| `--mcpport` | *(off)* | Port to serve MCP on; enables the listener. |
| `--mcpbind` | `127.0.0.1` | Bind address. A non-loopback bind requires auth and TLS. |
| `--mcpcert` / `--mcpkey` | *(none)* | PEM certificate and key; enables HTTPS. Required for any non-loopback bind. |
| `--mcpmtls` | `false` | Require client certificates (mTLS). Needs `--mcpcert`/`--mcpkey` and `--mcpmtlsclientca`. |
| `--mcpmtlsclientca` | *(none)* | PEM CA bundle that client certificates must chain to. |
| `--mcpmtlsclientallow` | *(any)* | Optional allowlist of client-certificate CN / DNS-SAN values. |

The listener runs on satd's core (consensus) tokio runtime, not the isolated
API runtime, because MCP exposes block-connecting and broadcast tools. See
[Posture](#posture-mcp-is-not-read-only).

## Transport security (TLS)

The MCP listener serves plaintext HTTP only when bound to loopback. Setting
`--mcpcert` and `--mcpkey` switches the listener to HTTPS. TLS is mandatory for
any non-loopback bind, so a bearer token is never sent in cleartext over the
network. satd refuses to start a routable MCP listener without TLS.

TLS uses the same `tls_config` layer as the RPC, Esplora, and Electrum
surfaces, and reloads on `SIGUSR1`.

For mutual TLS, add `--mcpmtls --mcpmtlsclientca <ca.pem>`. Clients without a
certificate that chains to the CA are rejected at the handshake. To narrow
further, use `--mcpmtlsclientallow <CN>` (repeatable or comma-separated). mTLS
is additive: the `--mcpauth` bearer layer still runs on top.

## Authentication

MCP uses the [unified auth system](authentication.md):

- **Loopback default.** With `--mcpauth` off, the server performs no
  per-request auth check. This mode is valid only for a loopback bind.
- **Bearer.** `--mcpauth` (which requires `--authfile`) demands
  `Authorization: Bearer <token>` resolving to a principal that holds
  `mcp:*` or `mcp:read`. Otherwise the server returns `401` with
  `WWW-Authenticate: Bearer`. The token's rate limit applies; a throttled
  request gets `429` with `Retry-After`.
- **Remote exposure is gated.** A non-loopback `--mcpbind` requires
  `--mcpallowremote` (which in turn requires `--mcpauth` and `--authfile`) and
  TLS (`--mcpcert`/`--mcpkey`). satd refuses to start a routable MCP listener
  that lacks either auth or TLS.
- **The `Host` header is validated.** The transport accepts only the names in
  its allowlist, which is loopback (`localhost`, `127.0.0.1`, `::1`) plus
  whatever `--mcpallowedhost` adds; anything else gets `403` before auth runs.
  This is a DNS-rebinding defence, and TLS does not substitute for it: a
  browser induced to resolve an attacker's name to this address completes a
  perfectly valid handshake, and `Host` is what still names that domain.
  **A listener reached by hostname needs `--mcpallowedhost` or every request
  is refused.** The option is additive — loopback stays allowed, and no value
  empties the list.

Two capabilities gate MCP:

- **`mcp:*`** grants every tool.
- **`mcp:read`** grants the read-only profile: the tools that answer
  questions about the chain, the mempool, fees, node attestations and the
  network's makeup. It is meant for a token
  you hand to someone else, up to the public. It leaves out every tool that
  acts (`sign_transaction`, `send_transaction`, `generate_blocks`,
  `manage_peer`), that shows other people's addresses (`get_peer_info`,
  `get_ban_list`), or that shows your machine or setup (`get_peer_behavior`,
  a row per connected peer, `get_config`,
  `get_policy_info`, which names the ruleset's file, `get_system_info` and
  `get_metrics_snapshot`), or that costs the node far more than the request
  costs the caller (`get_utxo_set_stats`, which flushes the coin cache to
  disk on every call, and `get_block_template`). `psbt_workflow` and
  `create_transaction` stay in: satd holds no keys, so neither signs
  anything.

A tool an `mcp:read` token may not use is invisible to it: `tools/list`
leaves it out, and calling it gets the same `tool not found` error as a name
no tool has. `mcp:*` implies `mcp:read`. Without `--mcpauth` the loopback
client gets every tool.

Give a token you hand to the public a `rate_limit` (see
[the authfile](authentication.md#the-authfile)). A token without one is
unlimited, and the read-only tools still include ones that walk the whole
mempool or return a full block.

## Posture: `mcp:*` is not read-only

MCP exposes state-changing tools: `send_transaction` broadcasts to the
network, `generate_blocks` mines and connects blocks on regtest, and
`manage_peer` disconnects, bans, unbans, or adds peers. The transaction
construction and signing tools also mutate what the client can do with funds.

Treat an `mcp:*` token as a privileged credential. Keep the listener
loopback-bound unless both auth and TLS are in front of it, and give anyone
who only needs to ask questions an `mcp:read` token instead.

## Connecting a client

Enable the listener on the node, then point the client at the URL.

### Enable the listener

In `bitcoin.conf`:

```ini
mcp=1
mcpport=18888
# mcpbind=127.0.0.1   # default: loopback only
```

or on the command line:

```sh
satd --datadir=/path/to/node --mcp --mcpport=18888
```

The server is then reachable at `http://127.0.0.1:18888/`.

For remote use, add TLS and auth, and issue a token that holds `mcp:read`
(or `mcp:*` for a client you trust with every tool):

```sh
satd --datadir=/path/to/node --mcp --mcpport=18888 \
  --mcpbind=0.0.0.0 --mcpallowremote \
  --mcpauth --authfile=/etc/satd/auth.toml \
  --mcpcert=/etc/satd/mcp.crt --mcpkey=/etc/satd/mcp.key \
  --mcpallowedhost=NODE_HOST
```

The server is then reachable at `https://NODE_HOST:18888/`. Clients
authenticate with an `Authorization: Bearer <token>` header.

`--mcpallowedhost` must name every hostname clients put in the URL — the name
in the certificate is not consulted, and neither is the machine's own
hostname. Repeat the option, or give it a comma-separated list, for more than
one. An entry may be a bare host (any port) or a `host:port` authority (that
port only). Without it, every request to `https://NODE_HOST:18888/` is
answered `403 Forbidden`. See
[Authentication](#authentication) and [Transport security](#transport-security-tls).

### Claude Code

```sh
# Loopback node, no auth:
claude mcp add --transport http satd http://127.0.0.1:18888/

# Authenticated TLS node: pass the bearer token as a header.
claude mcp add --transport http satd https://NODE_HOST:18888/ \
  --header "Authorization: Bearer YOUR_TOKEN"
```

Append `--scope project` to write a shared, committable `.mcp.json` instead of
your personal config. Inspect with `claude mcp list` and the in-session `/mcp`.
The equivalent `.mcp.json` entry:

```json
{
  "mcpServers": {
    "satd": {
      "type": "http",
      "url": "https://NODE_HOST:18888/",
      "headers": { "Authorization": "Bearer YOUR_TOKEN" }
    }
  }
}
```

### Codex CLI

Add to `~/.codex/config.toml` (or `.codex/config.toml` in a trusted project):

```toml
[mcp_servers.satd]
url = "https://NODE_HOST:18888/"
# Authenticated node: supply the bearer token.
http_headers = { Authorization = "Bearer YOUR_TOKEN" }
```

> **Note.** If you terminate TLS with a self-signed certificate, configure the
> client to trust it, or front satd with a reverse proxy holding a CA-issued
> certificate. mTLS clients additionally present their own certificate and key
> per their MCP-client documentation.

## Tools

The server registers the following tools. Each returns a text result.

### Node status / ops
- `get_node_status`: chain height, sync progress, mempool summary, peers, difficulty, uptime.
- `get_system_info`: process RSS, UTXO-cache stats, DB info.
- `get_opreturn_prune_info`: OP_RETURN pruning status (`getopreturnpruneinfo`).
- `get_config`: effective post-merge config (secrets redacted).
- `get_metrics_snapshot`: current Prometheus metrics as text.
- `get_health` / `get_readiness`: liveness and readiness (mirror `/healthz` and `/readyz`).
- `get_reorg_history`: persisted reorg events. Param: `since_secs` (default 86400).

### Blockchain / block
- `get_block`: block by hash or height. Params: `identifier`, `verbosity` (`summary`/`full`/`raw`).
- `get_block_header`: header by hash or height. Params: `identifier`, `raw`.
- `get_block_stats`: fees, sizes, tx counts, UTXO/SegWit stats. Param: `identifier`.
- `get_chain_info`: tips, tx rate over a window, difficulty. Param: `window` (default 30).
- `search_block_range`: headers for a range (max 100). Params: `start_height`, `end_height`.

### Transaction (query / decode)
- `get_transaction`: lookup by `txid` (chain and mempool); optional `blockhash` hint.
- `decode_raw_transaction`: decode a hex tx to JSON. Param: `hex_tx`.
- `decode_script`: decode a hex script (opcodes, type, addresses). Param: `hex_script`.

### Mempool
- `get_mempool_overview`: size, byte usage, fee histogram, policy.
- `list_mempool_transactions`: list with `sort_by` (`fee_rate`/`time`/`size`), `limit` (up to 100), `min_fee_rate`.
- `get_mempool_entry`: one tx; optional `include_relatives` (ancestors and descendants).
- `get_mempool_entries_bulk`: detail for many `txids` (missing entries return null).
- `get_mempool_history`: windowed snapshots. Param: `since_secs` (default 3600).
- `subscribe_mempool_snapshot`: most recent mempool events. Param: `limit` (up to 50).

### Fees
- `estimate_fee`: rates for multiple `targets` (default `[1,3,6,12,25]`), in BTC/kvB and sat/vB.

### Network / peers
- `get_peer_info`: connected peers. Param: `summary` (default true).
- `manage_peer`: mutating; `add` / `disconnect` / `ban` / `unban`. Params: `action`, `address`.
- `get_ban_list`: banned peers with timestamps and reasons.
- `get_peer_behavior`: each connected peer's behaviour record, fingerprint and flags (`getpeerbehavior`); no addresses. Param: `peer_id` for one peer. Not in `mcp:read`.
- `get_crawl_info`: the network crawl's state and its counts of reachable nodes by family, network, v2, AS and country (`getcrawlinfo`). Counts only. See [Network crawl](crawl.md).
- `get_peer_survey`: the passive survey's aggregate (`getpeersurvey` without `verbose`). The per-address rows are not offered over MCP. See [Peer behaviour](peer-behavior.md).

### Transaction construction (mutating)
- `create_transaction`: build an unsigned raw tx. Params: `inputs`, `outputs`, `locktime`.
- `sign_transaction`: sign with WIF keys client-side. Params: `hex_tx`, `private_keys`, `prevtxs`, `sighash`.
- `send_transaction`: broadcast a signed raw tx. Param: `hex_tx`.
- `psbt_workflow`: PSBT `create`/`decode`/`analyze`/`combine`/`finalize`/`update`/`convert`/`join`.
  Accepts PSBT version 0 and version 2 (BIP 370), the BIP 375 silent payment
  fields included. A version 2 PSBT in is a version 2 PSBT out, and `decode`
  returns the version 2 shape described under
  [PSBT version 2](json-rpc-extensions.md#psbt-version-2-bip-370-and-bip-375).

### Mining
- `get_mining_info`: difficulty, network hashrate, height.
- `generate_blocks`: mine blocks (regtest only). Params: `count`, `address`.
- `get_block_template`: mining template.

### UTXO / address
- `get_utxo`: single UTXO by `txid`/`vout` (null if spent).
- `get_utxo_set_stats`: total UTXOs, total value, best block.
- `validate_address`: parse and classify an address (P2PKH/P2SH/P2WPKH/P2WSH/P2TR); returns script hex and witness info.

### Node attestations (NAP)
Both need the aggregator (`-napaggregator=1`) and answer an error without
it. See [Node attestations](nap.md#aggregating).
- `get_nap_report`: `getnapreport`: for each key, every value attested, the coin weight behind it, its share of the attesting weight and of the supply, its concentration and the coins' age, at the tip. Computed once per tip and set.
- `list_nap_aggregate`: the attestations that count, in `listnapaggregate`'s order and shape, a page at a time. Params: `limit` (default 100, max 1000), and `after_outpoint` with `after_key` from the previous page's `next` (null on the last page). Unlike `listnapaggregate`, a row has no `source`: that is the address of the peer it was collected from (`local` for the node's own publisher).

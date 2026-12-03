<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo/satd-lockup-on-dark.svg" />
  <img src="docs/assets/logo/satd-lockup.svg" alt="satd" width="320" />
</picture>

<p><strong>A Bitcoin Core-compatible full node in Rust.</strong></p>

<p><em>Modern Bitcoin node implementation for the sovereign operator.</em></p>

<p>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg" /></a>
  <a href="https://github.com/epochbtc/satd/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/epochbtc/satd?sort=semver&color=brightgreen" /></a>
  <a href="https://github.com/epochbtc/satd/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/epochbtc/satd/actions/workflows/ci.yml/badge.svg?branch=master" /></a>
  <a href="https://www.rust-lang.org"><img alt="Rust edition 2024" src="https://img.shields.io/badge/rust-edition%202024-orange?logo=rust&logoColor=white" /></a>
  <a href="https://epochbtc.github.io/satd/"><img alt="Operator Manual" src="https://img.shields.io/badge/docs-Operator%20Manual-8A2BE2" /></a>
</p>

<p>
  <a href="https://epochbtc.github.io/satd/"><b>Operator Manual</b></a> &nbsp;·&nbsp;
  <a href="https://epochbtc.github.io/satd/tour.html">Code Tour</a> &nbsp;·&nbsp;
  <a href="MANIFESTO.md">Manifesto</a> &nbsp;·&nbsp;
  <a href="CORE_DIFFERENCES.md">Core Differences</a> &nbsp;·&nbsp;
  <a href="ROADMAP.md">Roadmap</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a> &nbsp;·&nbsp;
  <a href="#getting-started">Getting Started</a>
</p>

</div>

<p align="center">
<code>satd</code> provides the core node, plus the wallet-server protocols operators usually wire up alongside it (Esplora REST, Electrum, BIP&nbsp;157/158) and a Stratum V1/V2 solo-mining server.
</p>

---

## Why satd?

satd is built with these priorities in mind: 

- **Bitcoin Core compatibility and stability** first. An unstable node that doesn't work, or splits the chain, isn't useful. Engineering is conservative by default.
- **Operator sovereignty**. Give operators control over their node's behavior. Don't hardcode policy where we can make it configurable within consensus rules.
- **Modern integration surfaces**. Polling JSON-RPC or dealing with ZMQ isn't ideal if you're trying to build anything sophisticated on top of Bitcoin. satd ships real, production-grade SDKs for Rust and Go containing useful primitives like watchsets, resilient clients, and more with modern transports like gRPC.
- **All-in-one architecture**. Ship the API surfaces node operators care about like Electrum and Esplora with native, in-process indices.
- **Modern operations**. Native, built-in Prometheus `/metrics` endpoint. Native TLS on every API surface including legacy JSON-RPC. Structured logs and a working `/healthz` healthcheck endpoint. Independently-scalable read API runtime vs mutating API runtime.
- **TUI**. A beautiful, interactive terminal user interface for monitoring your node, viewing fee estimates, chain stats and more.
- **MCP built-in**. Connect your AI tooling to the native, built-in MCP server and agentically query node state and blockchain data.
- **Modern authn/z**. Native support for legacy cookie and user/pass authentication, or a new fine-grained bearer-token authentication system with native TLS/mTLS on every listener.

## Features

### Consensus & Network
*   **Dual Consensus Engine:** A complete, independently written Rust consensus engine that passes the full Bitcoin Core test suite, and Bitcoin Core's own C++ script interpreter (through `libbitcoinkernel`), with runtime script-level shadow validation between the two. The Rust engine decides by default and the C++ engine checks it; `-consensus=rust-shadow` puts Core's interpreter first. Shadow verification has zero wall clock cost in most cases because it's performed async and non-blocking on the critical path. Validated from genesis to tip on mainnet, signet and testnet4 to date.
*   **Differential Block-Acceptance Testing:** Beyond script verification, the full block-acceptance pipeline (PoW, merkle/witness commitments, sigops, BIP 34, value conservation, maturity, timestamps, locktime/BIP 68) is checked against Core by static fixtures ported from Core's own tests and a generative fuzzer that dual-submits adversarial blocks to `satd` and a live `bitcoind`.
*   **Swarm-Style IBD:** BitTorrent-like parallel block downloading and speculative verification pipeline for heavily optimized Initial Block Download.
*   **Full P2P:** BIP 152 compact blocks, ban scoring, addrv2, BIP 324 v2 encrypted transport (`-v2transport`, on by default; opt-in `-v2only` anti-surveillance mode), Tor v3 (hardcoded `.onion` seeds), SOCKS5 `-proxy`.
*   **Policy Sovereignty (Mempool):** Strict, first-class control over what your node relays. Easily filter spam, block `OP_RETURN` data, or adjust limits via exposed flags (`-datacarrier`, `-datacarriersize`, `-dustrelayfee`, `-limitancestorcount`, `-permitbaremultisig`) without needing a patched fork.
*   **Modern Mempool:** Full RBF / opt-in BIP 125 and CPFP ancestor tracking.

### Native Integrations (No side-cars required)
*   **Native TLS Support:** Direct TLS support for JSON-RPC, Electrum, and Esplora servers, eliminating the need for Nginx/reverse-proxy sidecars.
*   **Electrum Protocol:** Native TCP server (protocol 1.4) for wallets like BlueWallet, Sparrow, and Nunchuk.
*   **Esplora REST:** Wire-shape parity with blockstream.info / mempool.space for the implemented endpoint set.
*   **Verified Compatibility:** API surfaces rigorously tested with real client canaries in CI to ensure compatibility.
*   **Streaming Consumption API:** A novel [`streaming consumption API`](docs/api/streaming.md) for real-time access to chain and mempool events, with privacy-preserving options.
*   **AI-Native MCP Server:** An optional Model Context Protocol (`mcp`) listener that exposes node data and operational surfaces directly to AI agents.
*   **Compact Block Filters:** Native BIP 157/158 index and P2P service for embedded-Neutrino mobile wallets (Zeus, Blixt, Mutiny).
*   **Shared Indexing:** Address-history index atomic with `connect_block`. One database powers everything.

### Operator Ergonomics

<details>
<summary><b>View the satd Terminal UI</b></summary>

![satd Terminal UI showing IBD progress](docs/assets/tui-hero.png)
*The `sat-tui` interface provides real-time observability, including an IBD bitmap, peer stats, and a JSON-RPC explorer.*
</details>

*   **Native TUI (`sat-tui`):** A beautiful Ratatui-based terminal interface for real-time IBD bitmap visualization, peer stats, and node observability.
*   **Metrics & Observability:** Native Prometheus `/metrics`, `/healthz`, and JSON-structured logs.
*   **Core-Compatible:** Accepts standard `bitcoin.conf` and CLI flags (`-prune`, `-txindex`, `-assumevalid`). Supports standard `.cookie` auth. AssumeUTXO fast-sync is supported via the `loadtxoutset` RPC (Core's snapshot files load directly). *Note: While AssumeUTXO support is fully implemented and compatible with existing commonly-distributed snapshots, we do not create or distribute these snapshots ourselves; users must find their own source for trusted snapshots.*
*   **Mempool Stream:** `subscribemempool` JSON-RPC WS subscription with explicit eviction/replacement reasons.
*   **Events Bus:** gRPC + ZMQ publishers for chain and mempool events (`satd-events`).
*   **Bitcoin Core ZMQ:** Core's `-zmqpub*` topics (`hashblock`, `hashtx`, `rawblock`, `rawtx`, `sequence`) byte for byte, so LND's `bitcoind` backend and other ZMQ consumers work unchanged.
*   **Reorg Logging:** Persistent reorg log with an optional webhook.

*(See [`CORE_DIFFERENCES.md`](CORE_DIFFERENCES.md) for a full catalog of intentional deviations and features explicitly out of scope, such as the legacy wallet).*

---

## Getting Started

### Installing

| On | Install | |
|---|---|---|
| **Umbrel** | add the community app store `https://github.com/epochbtc/umbrel-apps` under **App Store → ⋯ → Community App Stores**, then install **satd** | [steps](https://epochbtc.github.io/satd/installing.html#umbrel) |
| **StartOS** | build and sideload [`epochbtc/satd-startos`](https://github.com/epochbtc/satd-startos); submitted to Start9's community registry | [steps](https://epochbtc.github.io/satd/installing.html#startos) |
| **A VM, mini-PC or spare SSD** | boot the signed appliance image from a [release](https://github.com/epochbtc/satd/releases) (from 0.6.0): satd plus wallets and Lightning, on signet out of the box | [steps](https://epochbtc.github.io/satd/installing.html#appliance-image) |
| **Docker** | `ghcr.io/epochbtc/satd`, multi-arch, cosign-signed | [steps](https://epochbtc.github.io/satd/installing.html#container) |
| **Linux or macOS** | a minisign-signed tarball from the [releases page](https://github.com/epochbtc/satd/releases) | [steps](https://epochbtc.github.io/satd/installing.html#release-tarball) |

To try it first, run a signet node in Docker and watch
it sync:

```sh
docker run --rm -it -v satd-signet:/var/lib/satd \
  ghcr.io/epochbtc/satd:latest --signet --datadir=/var/lib/satd
```

Query it from another terminal (signet RPC is on `38332`, cookie auth):

```sh
docker exec <container> sat-cli \
  --rpcport=38332 --rpccookiefile=/var/lib/satd/signet/.cookie \
  chain info
```

Stop with `Ctrl-C`. The `--rm` flag discards the container on exit; drop it (and
keep the named volume) to resume the sync later.

### Building

Requires Rust (stable, edition 2024), a C/C++ compiler, clang/LLVM libraries (for `rocksdb-sys` bindgen), cmake, and the Boost headers 1.74 or later (for `libbitcoinkernel-sys`, which builds Bitcoin Core's kernel: `apt install libboost-dev`, `brew install boost`).

```sh
./configure          # detect dependencies, generate .cargo/config.toml
cargo build
```

**Reproducible build via Nix** (deterministic across hosts; toolchain pinned in `rust-toolchain.toml`):
```sh
nix build .#satd     # produces ./result/bin/{satd, sat-cli}
```
*See the [Operator Manual → Packaging](https://epochbtc.github.io/satd/packaging.html#reproducible-build-via-nix) for the full story.*

### Running

```sh
# Regtest — quick local node
cargo run --bin satd -- --regtest

# Mainnet — Esplora and address index on by default
cargo run --bin satd -- --datadir=/path/to/datadir

# Add the Electrum server (loopback; expose via Tor)
cargo run --bin satd -- --electrum=1

# Add BIP 157/158 P2P service for embedded-Neutrino wallets
cargo run --bin satd -- --blockfilterindex=basic --peerblockfilters=1
```

### Querying & Stopping
```sh
cargo run --bin sat-cli -- --regtest getblockchaininfo
cargo run --bin sat-cli -- --regtest getsatdindexinfo
cargo run --bin sat-cli -- --regtest getserverstatus
cargo run --bin sat-cli -- --regtest stop
```

## Configuration

**Drop in your existing Bitcoin Core `bitcoin.conf`.** satd reads Core's config surface directly (`-regtest`, `-datadir`, `-rpcport`, `-prune`, `-txindex`, `-assumevalid`, `-includeconf`, …); names and semantics are pinned to **Core v30**. Commonly-used options are honored; a recognized v30 option satd doesn't implement is **skipped with a startup warning** (the node still starts) rather than aborting; a small set whose silent omission would mislead about security/exposure/privacy stays fatal with guidance; and unknown keys are rejected as typos. Nothing a config asks for is *silently* ignored. See the [Configuration Flag Reference](https://epochbtc.github.io/satd/config-reference.html) for the per-key disposition.

Bundled `--profile=<preset>` selects from `archival`, `pruned-home`, `mining`, `regtest-dev`, and `signet-watchtower`. CLI flags override profile values; `getconfig` / `sat-cli node config` shows the effective post-merge configuration.

By default, authentication uses a cookie file (default) or `--rpcuser` / `--rpcpassword`. See also the [Authentication](https://epochbtc.github.io/satd/authentication.html) page for more details. The Esplora listener defaults to **unauthenticated loopback**; for non-loopback exposure, set `--esploraauth=cookie` or `--esploraauth=userpass`.

*See the [Operator Manual](https://epochbtc.github.io/satd/) for the full flag matrix and tuning notes — in particular the [Configuration Flag Reference](https://epochbtc.github.io/satd/config-reference.html).*

---

## Repository Layout

```text
satd/                         Daemon binary — config, lifecycle, wiring
sat-cli/                      CLI client — Bitcoin-Core-compatible RPC client
sat-tui/                      Ratatui-based ops TUI
node/                         Core library (chain, storage, mempool, P2P, RPC, validation)
node-index/                   Address-history index over the shared RocksDB
node-filter-index/            BIP 158 compact-block-filter index
esplora-handlers/             Native Esplora-compatible REST
electrum-proto/               Native Electrum protocol server (vendored from electrs)
events/                       Event-bus sinks (gRPC + ZMQ)
mcp/                          MCP tools over the ops-surface RPCs
consensus/                    Rust script verifier (the default primary engine)
block-analyzer/               Standalone tool for offline block analysis
docs/                         API + integration docs
```

## Documentation

| Resource | Purpose |
|---|---|
| [**Operator Manual**](https://epochbtc.github.io/satd/) | mdbook reference for operators, integrators, and packagers: observability, configuration & live reload, the full config-flag reference, integrator APIs, the `sat-tui`, the Esplora REST and streaming APIs, the native protocol-surface architecture, and packaging. Source under [`docs/manual/`](docs/manual/). |
| [`MANIFESTO.md`](MANIFESTO.md) | Node Sovereignty, the monoculture risk, and the conservative BIP policy. |
| [`CORE_DIFFERENCES.md`](CORE_DIFFERENCES.md) | Catalog of intentional deviations from Bitcoin Core: native surfaces, exclusions, and behavioral defaults. |
| [`STABILITY_POLICY.md`](STABILITY_POLICY.md) | Tiered stability contract; deprecation policy; canary CI. |
| [`ROADMAP.md`](ROADMAP.md) | Upcoming operator features and the ecosystem / mobile-integration strategy (unshipped, tagged by likelihood). |
| [`docs/api/streaming.md`](docs/api/streaming.md) | Streaming Consumption API — authoritative wire-level protocol spec. |
| [`docs/E2E_TESTING.md`](docs/E2E_TESTING.md) | End-to-end suite: how to run, timeout knobs, flake-gate workflow. |
| [`SECURITY.md`](SECURITY.md) | Supported versions and how to report a vulnerability. |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Branch/PR workflow, CI gates, and review expectations. |

## License

MIT — see [`LICENSE`](LICENSE) for the full text.

*Vendored code from `romanz/electrs` (MIT) is attributed in `electrum-proto/vendor/electrs.MIT` with original LICENSE text preserved.*

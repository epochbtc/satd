# Configuration, Tuning & Reload

`satd` reads Bitcoin Core's `bitcoin.conf` syntax and CLI flag names directly,
so an existing Core config drops in and starts the node. Commonly used options
are honored, with semantics pinned to Core v30. A recognized option that satd
does not implement is skipped with a startup warning rather than aborting. See
the [Configuration Flag
Reference](config-reference.md#how-satd-reads-configuration) for the exact
disposition of every key.

On top of that compatibility, satd adds hardware-profile presets, a set of
mempool policy options under direct operator control, and live reload of both
configuration (`SIGHUP`) and TLS certificates (`SIGUSR1`).

**Repeated options** follow Core's rule, which differs by source: an option
given twice on the **command line** takes the **last** value, while the same key
repeated in **`bitcoin.conf`** takes the **first**. Core's own comment calls
this asymmetry a backwards-compatibility quirk, but tooling depends on it — the
command-line rule is what lets a wrapper append an override onto a base command
line. Options that are genuinely repeatable (`bind`, `connect`, `addnode`,
`whitebind`, `rpcallowip`, …) accumulate instead of overriding, across both
sources: the command line's values first, then the config file's, as Core's
`GetSettingsList` merges them. A negation (`-noconnect`, `-norpcauth`) drops
the values before it, and when it is the last value on the command line it
drops the config file's values too; a value given after it brings the config
file's back, a quirk Core keeps for compatibility. satd's own list options
(the `*mtlsclientallow` lists, `esploracors`, `mcpallowedhost`,
`statusadvertise`, `rpcreadonlybind` and `rpcreadonlyallowip`) are the
exception: a command-line list replaces the config file's.

Related chapters: [Observability & Metrics](observability.md) for the TUI,
Prometheus, and structured logs; [JSON-RPC
Extensions](json-rpc-extensions.md) for the satd-specific developer APIs;
[API Scaling & Runtimes](api-scaling.md) for the two-runtime model and the
`--api-threads` and admission-control options. The [Configuration Flag
Reference](config-reference.md) indexes every flag with its default, its reload
disposition, and whether it is Core-compatible or a satd extension.

## Configuration & Tuning

### `--profile` Presets

The `--profile=<preset>` flag replaces manual tuning of `-dbcache`,
`-maxmempool`, and connection limits with a single choice of hardware profile:

*   `archival`: maximizes indexing and P2P serving. Disables pruning.
*   `pruned-home`: fits Raspberry Pi and home servers. Enables pruning and
    bounds memory.
*   `mining`: optimizes block template generation latency.
*   `regtest-dev`: fast, isolated environment for local development.

### Indexing & Protocol Flags

| Flag | Default | Notes |
|---|---|---|
| `--addressindex=<0\|1>` | `1` | Builds the scripthash history index over RocksDB. Required for Esplora/Electrum. |
| `--esplora=<0\|1>` | `1` | Enables the native Esplora REST API (loopback unauthenticated by default). |
| `--electrum=<0\|1>` | `0` | Enables the native Electrum protocol server. |
| `--blockfilterindex=<0\|1\|basic>` | `0` | Builds the BIP 158 compact block filter index. |
| `--peerblockfilters=<0\|1>` | `0` | Advertises `NODE_COMPACT_FILTERS` (bit 6) and serves BIP 157 P2P queries. |
| `--rpctlsbind=<addr:port>` | None | Enables native TLS for JSON-RPC; no TLS-terminating sidecar is needed. Requires `--rpctlscert` and `--rpctlskey`. A non-empty `--rpcallowip` gates this listener too. |
| `--electrumtlsbind=<addr:port>`| None | Enables native TLS for the Electrum server. Requires `--electrumtlscert` and `--electrumtlskey`. |
| `--esploratlsbind=<addr:port>` | None | Enables native TLS for the Esplora REST API. Requires `--esploratlscert` and `--esploratlskey`. |
| `--v2transport=<0\|1>` | `1` | Enables BIP 324 v2 encrypted P2P transport. Offers and accepts the ElligatorSwift + ChaCha20-Poly1305 v2 handshake, and falls back to v1. |
| `--v2only=<0\|1>` | `0` | satd-specific privacy flag. If `1`, refuses or immediately disconnects any peer not using the v2 encrypted P2P transport. |
| `--dbcache=auto` | None | Spawns the adaptive dbcache resizing task, which scales the RocksDB block cache and the CoinCache clean-LRU in response to memory pressure. The starting cap is half of total memory, between 450 and 8192 MB; the controller then sizes from available memory. On Linux both figures are the host's `/proc/meminfo` clamped to the memory cgroup the node runs in (systemd `MemoryMax=`/`MemoryHigh=`, Docker `--memory`, an app-store container limit): the tightest `memory.max` or `memory.high` on the cgroup path, cgroup v2 or v1, and that limit less usage plus reclaimable page cache. Where no cgroup files can be read, the host figures apply. |

### Mempool Policy Sovereignty

The operator decides what the node's hardware validates and relays. satd
exposes these policies as ordinary options, where filtering spam or unwanted
data with Bitcoin Core requires a patched fork such as Bitcoin Knots:

| Flag | Default | Notes |
|---|---|---|
| `--datacarrier=<0\|1>` | `1` | If set to `0`, rejects all transactions containing `OP_RETURN` outputs from entering the mempool or being relayed. |
| `--datacarriersize=<bytes>` | `100000` | The maximum total size of a transaction's `OP_RETURN` output scripts. A transaction may carry several `OP_RETURN` outputs; their scripts count together against this one budget, as in Core v30. A transaction over it is non-standard (`datacarrier`). |
| `--dustrelayfee=<sat/kvB>` | `3000` | The threshold used to calculate dust. Raising it forces transactions that create tiny, unspendable UTXOs to pay higher fees. |
| `--permitbaremultisig=<0\|1>` | `1` | If `0`, rejects non-standard bare multisig setups, a construction often used for data storage. |
| `--limitclustercount=<N>` | `64` | Do not accept a transaction whose cluster (the unconfirmed transactions connected to it through spends, itself included) would hold more than `N`; it is rejected as `too-large-cluster`. This is the limit that gates admission; `64` is also the maximum, so the option can only lower it. |
| `--limitclustersize=<N>` | `101` | Do not accept a transaction whose cluster would come to more than `N` kvB of sigop-adjusted virtual size; it is rejected as `too-large-cluster`. `--maxmempool` must leave room for 40 such clusters. |
| `--limitancestorcount=<N>` | `25` | Maximum unconfirmed ancestor count. Deprecated in Bitcoin Core v31 and superseded by `--limitclustercount`; accepted for config compatibility but no longer gates admission. |
| `--limitdescendantcount=<N>` | `25` | Maximum unconfirmed descendant count. Deprecated alongside `--limitancestorcount`, and likewise no longer gates admission. |

### How `sat-cli` finds the node

`sat-cli` reads the node's `bitcoin.conf` the way `bitcoin-cli` does, so a
node configured entirely in its config file needs no connection flags:

```sh
sat-cli -datadir=/path/to/datadir getblockcount
```

- **Which file.** `-conf=<file>` (relative paths are under the data
  directory), else `<datadir>/bitcoin.conf`; the data directory is
  `-datadir` or `~/.bitcoin`. A missing default file is fine; a missing
  `-conf` file is an error.
- **Which chain.** `-chain=<name>`, `-regtest`, `-testnet`, `-testnet4`,
  `-testnet5` or `-signet` on the command line, else the file's top-level
  `chain=` or `regtest=1` / `testnet=1` / `testnet4=1` / `testnet5=1` /
  `signet=1`, else mainnet. More
  than one selector is an error.
- **Which settings.** `rpcconnect`, `rpcport`, `rpcuser`, `rpcpassword` and
  `rpccookiefile` come from the command line first, then the active chain's
  section (`[main]`, `[test]`, `[testnet4]`, `[testnet5]`, `[signet]`,
  `[regtest]`), then
  the top level of the file; the first value in a scope wins. A top-level
  `rpcport` applies on every chain, as it does for satd itself. The file is
  read with satd's rules: `#` starts a comment anywhere on a line, an
  `rpcpassword` line holding a `#` is an error, a line without `=` is an
  error, and `regtest.rpcport=` at the top level counts as `rpcport=` under
  `[regtest]`.
- **Which credentials.** A non-empty `rpcpassword` from either source means
  user/password authentication, with `rpcuser` looked up the same way;
  otherwise the cookie file, whose relative path is under the chain's data
  directory. A custom signet's data directory is `signet_<message start>`, so
  `sat-cli` takes `-signetchallenge` (command line, else the `[signet]`
  section or the top level of the file) to find it, as `bitcoin-cli` does. satd writes no cookie when `rpcuser` and `rpcpassword` are both
  set, so this is how `sat-cli` reaches such a node. With `-rpcwait`, a
  cookie that does not exist yet is read again until the node writes it, and
  a node that cannot be reached or is still warming up (error -28) is retried
  every second, as `bitcoin-cli` does; `-rpcwaittimeout=<n>` gives up after
  n seconds (default 0, never). `-rpcclienttimeout=<n>` bounds each request
  (default 900 seconds, 0 for none).
  `-stdinrpcpass` reads the password from the first line of standard input
  instead, ahead of any `-stdin` arguments, and overrides `rpcpassword`.
- **`-generate`** is refused: it mines to a wallet address in `bitcoin-cli`,
  and satd has no wallet. Use `generatetoaddress` or `generatetodescriptor`.

### `sat-cli` against an endpoint URL or with a bearer token

Two options, off by default, let `sat-cli` reach a JSON-RPC endpoint that
is not a node's own listener, such as a gateway's `POST /rpc` behind HTTPS
that takes a bearer token. Unused, they change nothing.

```sh
sat-cli -rpcurl=https://node.example/rpc -rpcbearerfile=$HOME/.satd-token getblockcount
```

- **`-rpcurl=<url>`** is the whole endpoint: `http://` or `https://`, the
  host, an optional port (default 80 or 443) and the path the request is
  posted to. It replaces `-rpcconnect`, `-rpcport` and `-rpctls`, so giving
  any of them with it is an error; `rpcconnect` and `rpcport` in the config
  file are ignored. An `https://` URL takes `-rpccacert` and
  `-rpcclientcert` / `-rpcclientkey` as `-rpctls` does; with an `http://`
  URL they are refused. A URL with a user name or password in it, or a
  `#fragment`, is refused. `-rpcurl` is read from the command line only.
- **`-rpcbearerfile=<file>`** sends `Authorization: Bearer <token>`, for a
  node with `-rpcauthbearer` (see [Authentication &
  Authorization](authentication.md)) or a gateway that speaks it, instead
  of the cookie or user/password; no cookie or password is needed. The file
  holds the token alone, and a trailing line ending is ignored; an empty
  file, or one with spaces or more than one line, is refused. Giving
  `-rpcuser`, `-rpcpassword`, `-rpccookiefile` or `-stdinrpcpass` with it is
  an error. Keep the file readable by its owner only (`chmod 600`).
- **`SATD_RPCBEARER`.** Without `-rpcbearerfile`, a non-empty
  `SATD_RPCBEARER` environment variable is used as the token, unless the
  command line names `-rpcuser`, `-rpcpassword`, `-rpccookiefile` or
  `-stdinrpcpass`, which win over the variable. There is no option that
  takes the token itself: a command line is visible to every user through
  `ps`, a process's environment only to its owner. `sat-cli` does not pass
  the variable on to an external signer (`signpsbtwithsigner`).

The bearer token is sent wherever the request goes, the plain `http://`
included, so use `https://` for anything that is not on the same machine. A
refused token is reported as `Authorization failed (bearer token refused)`,
and an HTTP error whose body is not JSON-RPC (a wrong path, a rate limit) as
`server returned HTTP error <code>`.

### How `sat-cli` reads RPC arguments

A raw call (`sat-cli <method> [args...]`) converts its arguments the way
`bitcoin-cli` does. An argument is parsed as JSON only when Bitcoin Core's
conversion table (`vRPCConvertParams`, carried from Core v32.1) lists it for
that method, and every other argument is sent as the string typed:
`sat-cli signmessagewithprivkey <key> 123` signs the text `123`, and
`sat-cli decodescript 5151` sends the hex as a string. A listed argument that
is not valid JSON is refused with `error: Error parsing JSON: <arg>`. Quote
JSON for the shell: `sat-cli logging '["net"]' '[]'`.

satd's own RPCs have rows of their own for their numeric, boolean, array and
object arguments (`getreorghistory 3600`, `listquarantine <rule> 10 0`,
`estimatefees '[1,6]'`). A method `sat-cli` does not know at all, such as one
added to a newer node, falls back to the guess earlier versions made for
every method: each argument is parsed as JSON if it can be, else sent as a
string.

With `-named`, `name=value` arguments are converted by the same table, by
name, and arguments without `=` go, in order, into the `args` array. As in
`bitcoin-cli`, a `name=value` whose name the method does not declare is taken
whole as the next positional argument when that slot takes a string, so in
`sat-cli -named verifybip322 <address> <base64-signature> message=hi` a
signature ending in `=` stays the signature. `-stdin`
appends each line of standard input as one more argument, empty lines
included.

## Live Config Reload (`SIGHUP`)

Edit `bitcoin.conf`, then send `SIGHUP` with `kill -HUP <pid>` or `systemctl
reload satd`. satd re-reads the file and applies the hot-reloadable options
without restarting. The P2P swarm and chainstate are untouched.

CLI flags remain authoritative across reloads. Only the config file is re-read,
so a flag passed on the command line always wins over the same key in the file.

> **Difference from Bitcoin Core.** Core uses `SIGHUP` to reopen `debug.log`
> for logrotate. satd has no `debug.log`: it logs to stdout and leaves rotation
> and retention to systemd-journald or the container runtime, so `SIGHUP` is
> repurposed for config reload. See
> [`CORE_DIFFERENCES.md`](https://github.com/epochbtc/satd/blob/master/CORE_DIFFERENCES.md).

A reload sent while satd is still starting is held and applied as soon as
startup finishes.

A reload that fails to parse, such as a typo or an invalid value, is logged and
the running config is kept; satd never exits on a bad reload. A
recognized-but-unsupported Core option is skipped with a warning, not an error.
Every change is either applied live or logged as `restart required`; nothing is
silently ignored. Secret-bearing keys (`rpcuser`, `rpcpassword`, `rpcauth`,
`torpassword`, `esplorauserpass`, `reorgwebhooksecret`) report only that they
changed. Their values are redacted in the log, never printed.

### Hot-reloadable keys (applied live)

| Key(s) | Effect on reload |
|---|---|
| `debug`, `debugexclude` | Log verbosity and categories change immediately; the env-filter is swapped live. |
| `timeout` | New peer-handshake timeout for subsequent connections. |
| `blocksonly` | Turns transaction-relay suppression on or off. |
| `maxuploadtarget` | New rolling 24h upload cap. |
| `v2transport`, `v2only` | Adjusts BIP 324 v2 transport and v2-only peering for new connections. |
| `externalip`, `whitelist` | Replaces advertised external addresses and the `-whitelist` permission set. |
| `discover` | Turns announcing the peer-reported address on or off for new outbound connections. |
| `rpcextendederrors`, `rpcdefaultunits` | Switches the RPC error-payload shape and the default amount unit. |
| `maxconnections`, `maxinboundperip`, `inboundrelaypercent` | New limits govern subsequent connections. Existing peers above a lowered cap are not dropped; a lowered `inboundrelaypercent` evicts one transaction-relaying inbound peer each time a new one connects past it. |
| `maxoutboundfullrelay`, `enable-dangerously-large-outbound-peer-limit`, `altslots`, `altprefer`, `altuatrust`, `altfillwait`, `altrotate` | The full-relay outbound count and the alt-slots. A value past its limits refuses the whole reload. Lowering either disconnects nobody at once: surplus full-relay peers go one at a time, and peers past a lowered `altslots` become ordinary outbounds. See [Alt-slots](peer-behavior.md#reload). |
| `bantime` | New ban duration applies to bans created after the change. |
| `minrelaytxfee`, `maxmempool`, `dustrelayfee`, `datacarrier`, `datacarriersize`, `mempoolfullrbf`, `limitclustercount`, `limitclustersize`, `limitancestorcount`, `limitdescendantcount`, `mempoolexpiry`, `permitbaremultisig` | Mempool and relay policy is swapped atomically and governs subsequent transaction admissions. Already-admitted entries are not re-evaluated, except that a lower `maxmempool` evicts the lowest-ranked entries (by descendant score, as Core) at once, down to the new size. |
| `connect`, `addnode`, `seednode` | Newly added peers are registered as at startup and dialed immediately; existing connections are untouched. A new `addnode` entry is an added node, listed by `getaddednodeinfo` and removable with `addnode remove`, and a new `addnode` or `connect` host name that does not resolve yet is kept and looked up again on every reconnect tick. Removing an entry does not disconnect that peer (use `disconnectnode`) or remove the added node (use `addnode remove`), matching Core's `-addnode`. The exclusivity of `-connect` (connect only to these peers, with automatic outbound and DNS seeding suppressed) is a startup-time decision and is not re-evaluated on reload. Adding `-connect` live dials the new peer but does not put a running node into connect-only mode; restart for that. |
| `peerblockfilters` | Turns `NODE_COMPACT_FILTERS` advertisement on or off for new handshakes, still gated on a complete `blockfilterindex`. |
| `addrindexsubscriptions` | New address-index subscription cap, applied to subsequent subscriptions. Lowering it does not evict existing subscribers. |
| `addrindexmaxfullrecompute`, `addrindexfullrecomputebudget` | New full-recompute limit and time budget, used from the next connected block. No subscription is affected. A value that is no whole number, an empty one included, refuses the whole reload (and refuses to start). |
| `reorgwebhook`, `reorgwebhooksecret` | Adds, changes, or removes the reorg webhook URL and signing secret. The next reorg uses the new target. |
| `persistmempool`, `maxshutdownsecs` | No restart needed. The value is read from the reloaded config at shutdown time and governs the next shutdown, not an in-flight one. |
| `rpcuser`, `rpcpassword`, `rpcauth` | RPC credentials rotate live on every listener surface; subsequent requests are checked against the new set. The auto-generated cookie is preserved. Values are redacted in the reload log. |

> **Note.** `logformat` (json vs text) is not hot-reloadable; only verbosity
> is. Changing the format requires a restart.

> **Warning.** Removing `rpcuser`/`rpcpassword` from a node started with a
> static user/pass (that is, without a cookie) leaves no credentials at all.
> The RPC interface then rejects everything until you restore a credential or
> restart; a restart regenerates the cookie. satd logs a warning when a reload
> lands in this state. The cookie file (`rpccookiefile`/`rpccookieperms`) and
> the `rpcdisableauth` mTLS option remain restart-only.

### Restart required (reported, not applied)

The following are wired into long-lived state at startup, such as a bound
socket, an opened database, or the chain identity. They cannot be swapped
without restarting the relevant socket, engine, or process:

*   network selection
*   `datadir` and `blocksdir`
*   all RPC, P2P, Esplora, and Electrum ports and binds
*   the RPC cookie file (`rpccookiefile`/`rpccookieperms`) and `rpcdisableauth`
*   TLS/mTLS paths and the mTLS CA (the cert and key contents reload via
    `SIGUSR1`; see below)
*   `dbcache`, `prune`, `storageprofile`, and reindex
*   `pruneopreturn`, `pruneopreturnsize` and `pruneopreturnpeers`, OP_RETURN
    data pruning, and `restoreopreturns`, which undoes it
*   index enable/disable (`txindex`/`addressindex`/`blockfilterindex`)
*   DNS-seed bootstrap (`dns`/`dnsseed`/`forcednsseed`/`fixedseeds`/`asmap`)
*   Tor (`proxy`/`onion`/`torcontrol`/`listenonion`)
*   `consensus`
*   `assumevalid` and `stopatheight`
*   `nap`, `napstorerecover` and `napmaxattestations`, the attestation publisher,
    and `napaggregator`, the aggregator
*   `peersurvey`, `peersurveyinterval` and `peersurveyprobes`, the network
    survey
*   `crawl` and every `crawl*` option, the network crawl
*   `uacomment` — the user agent is sent once per connection, in the version
    message, so a change reaches a peer only on a new connection

## Live TLS Certificate Reload (`SIGUSR1`)

Send `SIGUSR1` with `kill -USR1 <pid>` to reload the TLS server certificates
from their already-configured paths (`rpctlscert`/`rpctlskey`,
`esploratlscert`/`esploratlskey`, `electrumtlscert`/`electrumtlskey`) without
restarting. Every TLS surface re-reads its leaf cert and key from disk and
swaps them in atomically.

This exists for infrastructure that auto-rotates certificates on short TTLs:
cert-manager, Vault, ACME sidecars. Point a renewal hook, or a systemd `path`
unit watching the cert file, at `kill -USR1`.

- New handshakes use the new cert. In-flight connections keep theirs, so no
  connections drop and no socket rebinds.
- Only the leaf cert and key reload. Changing the cert or key paths, or
  rotating the mTLS client CA (`rpcmtlsclientca` and friends), still requires a
  restart. CAs are long-lived and do not rotate on the short TTLs this signal
  targets.
- A reload that fails, whether unreadable, malformed, or a cert/key pair that
  does not match, is logged per surface and the previous, still-valid
  certificate is kept. The listener is never left without a usable cert. Each
  surface reloads independently; one failure does not affect the others.
- Cert rotation is frequent and automation-driven, so it gets a dedicated
  signal distinct from `SIGHUP`. `SIGUSR1` does not re-read `bitcoin.conf` and
  does not run the config diff/apply machinery.

> **Difference from Bitcoin Core.** Core has no `SIGUSR1` handler and no
> native TLS; its RPC is HTTP-only behind a sidecar. satd's native TLS makes
> in-place cert reload meaningful. See
> [`CORE_DIFFERENCES.md`](https://github.com/epochbtc/satd/blob/master/CORE_DIFFERENCES.md).

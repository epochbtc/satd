# Configuration Flag Reference

This chapter is the complete reference for every config key satd recognizes:
what it does, its default, whether it reloads live on `SIGHUP`, and whether it
is Bitcoin Core-compatible or a satd extension.

For how configuration is sourced and how live reload works, see
[Configuration, Tuning & Reload](configuration.md). This chapter is the flat
per-key index. The auth keys (`authfile`, `*authbearer`/`*auth`,
`*allowremote`, cookie/`rpcuser`/`rpcauth`) are explained in context in
[Authentication & Authorization](authentication.md). The sync, consensus, and
storage-tuning keys (`assumevalid`, `consensus`, `shadow*`, `dbcache`,
`prefetchworkers`, `maxahead`, `storageprofile`, the `rocksdb*` / `compaction*`
family, reindex) are covered in [Initial Block Download & Fast Sync](ibd.md).

## How satd reads configuration

The goal is that an existing Bitcoin Core `bitcoin.conf` drops in and works.
satd reads Core's configuration surface directly: the same
`bitcoin.conf` / `satd.conf` `key=value` and `[network]` section syntax, and
the same flag names (`-datadir`, `-rpcport`, …). Supported names and semantics
track Bitcoin Core v30.

- **Resolution order.** `-conf=<path>` if given, else `<datadir>/bitcoin.conf`,
  else `<datadir>/satd.conf`. Flags override file values.
- **Comments.** As in Core, `#` starts a comment anywhere on a line:
  `txindex=1  # keep it` sets `txindex` to `1`. What is left of the line is
  trimmed of spaces, tabs and line endings. An `rpcpassword` line that
  contains a `#` is refused at load (`using # in rpcpassword can be ambiguous
  and should be avoided`), as Core refuses it.
- **Lines.** Every line is `key=value`. A line without `=` is refused at load
  (`parse error on line N: listen`), as Core refuses it; write `listen=1`, or
  `listen=0` to turn it off.
- **Network-qualified keys.** As in Core, `regtest.rpcport=18443` at the top
  of the file means `rpcport=18443` under `[regtest]`: it applies on that
  network only, and the key checks below apply to `rpcport`. The prefix must
  be a network's section name; inside a section, or with any other prefix
  (`regetst.rpcport`), the key is unknown and refused, where Core would only
  warn that the section is not recognized.
- **Typed values.** A value that does not parse as its option's type refuses
  startup with an error naming the key and the value (`maxmempool=300MB`).
  Core reads the leading integer instead.
- **Booleans.** A boolean key in the file reads as Core's `InterpretBool`
  does: an empty value is true (`regtest=` selects regtest, `txindex=` turns
  the index on), and otherwise the leading integer decides (`listen=2` is on,
  `listen=0` and `listen=abc` are off). satd also reads `true` and `yes` as
  on, as its command line does; Core reads them as off. `restoreopreturns`
  and `rpcwhitelistdefault` refuse a value that is no boolean at all (`on`).
- **Key disposition.** Each config-file key gets one of four treatments:
  1. **Honored.** satd implements it. This is the common case.
  2. **Skipped with a warning.** A recognized Core v30 option satd does not
     implement but that is safe to skip. The node still starts, and a `WARN`
     line names the ignored key and the satd equivalent, if any. This is what
     lets a real `bitcoin.conf` boot unedited.
  3. **Rejected at load.** A small set where skipping would mislead you about
     the node's security, exposure, or privacy posture (see
     [Unsupported Core keys](#unsupported-core-keys-skipped-vs-rejected)).
     satd fails closed with guidance.
  4. **Rejected as a typo.** A key that is neither a satd option nor a known
     Core v30 option. Rejection stops a mistyped security option such as
     `rpcusser=` from silently disabling auth.
- No key is silently ignored. Skipped keys always warn; nothing a config asks
  for is dropped without a log line.
- `-profile=<preset>` seeds a hardware/role profile (`archival`,
  `pruned-home`, `mining`, `regtest-dev`, `signet-watchtower`). Explicit flags
  override the profile's values.

> **Note.** Compatibility is pinned to Bitcoin Core v30, a frozen and
> verifiable surface. Keys Core adds in v31 or later are not recognized,
> and are rejected as typos, unless satd implements them (`limitclustercount`,
> `limitclustersize`, `txospenderindex` and `privatebroadcast` are). Keys Core removed at or before v30 (for example `upnp`,
> `maxorphantx`) are likewise not honored. A `bitcoin.conf` migrated from a
> newer Core that contains a v31+ key stops satd at startup with an "unknown
> key" error. This is intentional.

> **Note.** This reference is for operating the node. To write software that
> consumes node state (blocks, mempool, address activity, reorgs), use the
> [Streaming Consumption API](streaming.md) (gRPC, WebSocket, or ZMQ). It is
> reorg-safe, supports durable cursor replay, and is decoupled from consensus.
> The Core `*notify` shell hooks and RPC polling exist for compatibility and
> quick scripts only. They have no delivery guarantee, no replay, and no reorg
> awareness.

## Legend

- **Reload.** `hot`: applied live on `SIGHUP` (`systemctl reload satd`).
  `restart`: wired into long-lived state at startup; reported as "restart
  required" on reload, never silently ignored. TLS certificate contents reload
  via `SIGUSR1` even where the key is `restart`; see
  [Live TLS Certificate Reload](configuration.md#live-tls-certificate-reload-sigusr1).
- **Compat.** `core`: same key name and substantially the same semantics as
  Bitcoin Core. `satd`: a satd-specific extension (no Core equivalent, or
  satd-only semantics). The classification is best-effort; a key modeled on
  Core behavior but without a Core flag of the same name is `satd`.

> **Note.** Every key in the per-category tables below is honored: satd
> implements it. Recognized Core v30 keys satd does not honor are not in these
> tables. They are listed, with their warn-and-skip or fail-closed disposition,
> under [Unsupported Core keys: skipped vs
> rejected](#unsupported-core-keys-skipped-vs-rejected). A key in neither
> place is rejected as a typo.

---

## Network selection

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `regtest` | off | restart | core | Use the regtest network. |
| `testnet` | off | restart | core | Use the testnet network. |
| `testnet4` | off | restart | core | Use the testnet4 network. |
| `testnet5` | off | restart | core | Use the testnet5 network (BIP 95; Core #35861, unreleased). No seeds ship for it: give it `-addnode` or `-connect`. See [Networks](networks.md#testnet5). |
| `signet` | off | restart | core | Use the signet network. |
| `chain` | main | restart | core | Unified network selector: `main`\|`test`\|`signet`\|`regtest`\|`testnet4`\|`testnet5`. Alternative to the per-net flags. |

The bare selectors (`signet=1`, `testnet4=1`, …) and `chain=` are honored both
on the command line and in `bitcoin.conf`, as in Bitcoin Core. Command-line
selectors take precedence over the config file. Selecting more than one network
(two bare selectors, or a `chain=` that disagrees with a bare selector) is a
startup error.

## Filesystem

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `datadir` | platform default | restart | core | Data directory. |
| `blocksdir` | `<datadir>/blocks` | restart | core | Alternative location for `blocks/` and flat-file undo data. |
| `blocksxor` | unset | restart | core | Blocks-dir `*.dat` XOR obfuscation (Core v28+ `blocks/xor.dat`). Unset: honor an existing key (an obfuscated Core v28+ `blocks/` dir reads with no config) and initialize fresh dirs plaintext. `1`: also generate a random key on a brand-new blocks dir (Core's default). `0`: demand plaintext; refuses a dir with a nonzero stored key. |
| `conf` | `bitcoin.conf` in datadir | restart | core | Config file path. |
| `includeconf` | none | restart | core | Additional config file to splice in; honored only inside a config file. |
| `pid` | none | restart | core | Write PID to file. |
| `profile` | none | restart | satd | Named preset: `archival`\|`pruned-home`\|`mining`\|`regtest-dev`\|`signet-watchtower`; CLI flags override it. |

## Daemon control

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `daemon` | off | restart | core | Run in background; accepted for compatibility (no-op; use systemd). |
| `server` | on | restart | core | Accept RPC commands; accepted for compatibility (always on). |
| `logformat` | text | restart | satd | Log output format: `text` or `json`. Only verbosity hot-reloads, not the format. |
| `logtimestamps` | on | restart | core | Prepend a timestamp to each log line. Disable (`-nologtimestamps`) when journald / the container runtime already stamps lines. |
| `logthreadnames` | off | restart | core | Prepend the originating thread name to each log line. |
| `logsourcelocations` | off | restart | core | Prepend source `file:line` to each log line. |
| `debug` | none | hot | core | Enable debug logging for a category (repeatable; bare/`all`/`1` = everything). `privatebroadcast` covers `-privatebroadcast`'s connections and queue. satd adds `stratum`, the Stratum server's per-miner lines (see [Verifying a miner](stratum.md#verifying-a-miner)). |
| `debugexclude` | none | hot | core | Disable debug logging for a category `debug` would otherwise enable. |
| `loglevel` | info | hot | core | Global verbosity (`trace`/`debug`/`info`/`warn`/`error`) or a per-category override (`net:debug`). Maps onto satd's `tracing` filter: a bare level sets the default for targets without an override, and does not lower a more specific `-debug`/`RUST_LOG` directive (`-debug=net -loglevel=error` still logs `net` at debug). A `category:level` pair overrides that subsystem. The JSON-RPC and WebSocket libraries' TRACE output (`jsonrpsee*`, `tungstenite*` targets), which prints request headers and call parameters, is never logged, whatever the level; their DEBUG output is. |
| `allowignoredconf` | off | restart | core | Suppress startup warnings about `includeconf` files satd had to ignore. |
| `maxshutdownsecs` | 30 | hot | satd | Graceful-shutdown budget (seconds), shared by the `shutdownnotify` hook (at most half of it), the wait for running RPC calls to finish (at most a quarter of what is left), the wait for the block connector to stop (at most half of what is left after that) and the final flush. An RPC call or a connector still running at the end of its share costs the clean-shutdown marker but not the flush; a flush that overruns the budget force-exits without the marker. |

## RPC server

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `rpcport` | 8332 (network-dependent) | restart | core | RPC server port. Defaults: main 8332, test 18332, testnet4 48332, testnet5 18352, signet 38332, regtest 18443. |
| `rpcbind` | `127.0.0.1:<rpcport>` and `[::1]:<rpcport>` | restart | core | Bind plain-HTTP JSON-RPC to address (repeatable). Non-loopback requires `rpcallowip`. With no `rpcbind`, a default that cannot be bound (no IPv6) is skipped. |
| `rpcallowip` | loopback only | restart | core | Per-connection source-IP allowlist for JSON-RPC (repeatable). IPv6 may be bracketed (`[::1]`). Applies to the plain-HTTP binds always, and to `rpctlsbind` only once at least one entry is set (an empty list leaves a TLS bind reachable from wherever it is bound). Loopback is always allowed. |
| `cjdnsreachable` | false | restart | core | satd has no CJDNS transport; as in Core, an `rpcallowip` in fc00::/8 is refused while it is set. |
| `rpcuser` | none | hot | core | RPC username. |
| `rpcpassword` | none | hot | core | RPC password. |
| `rpcthreads` | 16 | restart | core | Max concurrent in-flight RPC method calls. |
| `rpcworkqueue` | 64 | restart | core | Max queued RPC requests beyond `rpcthreads` before HTTP 429 (Core returns 503; documented divergence). |
| `rpcservertimeout` | 30 | restart | core | Seconds a client may take to deliver a complete request (head and body), or sit idle between keep-alive requests, before the connection is closed; also how long a write may make no progress (a client that stopped reading) before the connection is closed. 0 disables the request and idle budget; a stalled write is then closed after 60 s. Values above a year are treated as a year. An open connection holds one of the listener's 100 connection slots until it closes, so with 0 an idle client keeps its slot indefinitely; see [Scaling the API surfaces](api-scaling.md). |
| `apithreads` | `max(2, cores/4)` | restart | satd | Worker threads for the isolated API runtime (Esplora/Electrum/events gRPC/metrics). |
| `rpcreadonlybind` | none | restart | satd | Bind an opt-in read-only JSON-RPC listener (reads + mempool submit) on the API runtime. |
| `rpcreadonlyport` | 8330 | restart | satd | Default port for `rpcreadonlybind` entries without an explicit port. |
| `rpcreadonlyallowip` | loopback only | restart | satd | Source-IP allowlist for the read-only listener. |
| `rpcreadonlythreads` | = `rpcthreads` | restart | satd | Max in-flight calls on the read-only listener. |
| `rpcreadonlyworkqueue` | = `rpcworkqueue` | restart | satd | Read-only listener work-queue depth before HTTP 429. |
| `rpcreadonlytlsbind` | none | restart | satd | TLS bind for the read-only listener (requires cert+key). |
| `rpcreadonlytlscert` | none | restart | satd | PEM certificate (chain) for the read-only TLS listener. |
| `rpcreadonlytlskey` | none | restart | satd | PEM private key for the read-only TLS listener. |
| `rpcreadonlymtls` | false | restart | satd | Require a client cert (mTLS) on the read-only TLS surface. |
| `rpcreadonlymtlsclientca` | none | restart | satd | CA bundle client certs must chain to on the read-only TLS surface. |
| `rpcreadonlymtlsclientallow` | any CA-signed | restart | satd | Allowlist of client-cert subjects on the read-only TLS surface. |
| `rpcauth` | none | hot | core | HMAC-SHA256 RPC credential `user:salt$hash` (Core `rpcauth` format; repeatable). An empty or malformed entry stops startup; `-norpcauth` discards the entries before it, and the config file's unless an entry follows it. |
| `rpcwhitelist` | none | restart | core | Limit an RPC user to a list of JSON-RPC methods: `<user>:<m1>,<m2>,...` (repeatable; commas or spaces separate methods). A user listed more than once, including on the command line and in the file, keeps the intersection. A refused call is HTTP 403 with an empty body. Not combinable with `rpcdisableauth`. See [Authentication & Authorization](authentication.md#per-user-method-allowlists-rpcwhitelist). |
| `rpcwhitelistdefault` | on if any `rpcwhitelist` is set, else off | restart | core | When on, an RPC user with no `rpcwhitelist` entry may call nothing. |
| `authfile` | none | restart | satd | Path to unified-auth bearer-token file (TOML); enables the opt-in bearer-auth layer. Token contents reload live. |
| `rpcauthbearer` | false | restart | satd | Honor `Authorization: Bearer` tokens on the JSON-RPC listeners (requires `authfile`). |
| `rpccookiefile` | `$DATADIR/.cookie` | restart | core | Override the auto-generated cookie file path. `-norpccookiefile` writes no cookie. |
| `rpccookieperms` | owner (0600) | restart | core | Cookie file permissions: `owner`(0600)\|`group`(0640)\|`all`(0644). |
| `deprecatedrpc` | none | restart | core | Bring back a deprecated RPC form (repeatable). satd knows `warnings`: `getblockchaininfo`, `getnetworkinfo` and `getmininginfo` then report `warnings` as one string, the latest warning or `""`, instead of the array Core v28 and later return. Other names are warned about and ignored. |
| `rpcdefaultunits` | btc | hot | satd | Default units for RPC amount fields: `btc` (Core-compatible) or `sats`. |
| `rpcdisableauth` | false | restart | satd | Disable HTTP Basic auth on the JSON-RPC TLS surface; only valid with `rpcmtls=1`. |
| `rpcextendederrors` | off | hot | satd | Emit structured error payloads (category/suggestion/debug) on RPC errors. |

## RPC TLS

(satd-specific; Core's RPC is HTTP-only behind a TLS-terminating sidecar.)

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `rpctlsbind` | none | restart | satd | Bind the JSON-RPC TLS listener (requires cert+key). |
| `rpctlscert` | none | restart | satd | PEM TLS certificate for the JSON-RPC server. |
| `rpctlskey` | none | restart | satd | PEM TLS private key for the JSON-RPC server. |
| `rpctlshandshaketimeout` | 10 | restart | satd | Per-handshake timeout (seconds) for the JSON-RPC TLS surface. |
| `rpcmtls` | false | restart | satd | Require mutual TLS on the JSON-RPC TLS listener. |
| `rpcmtlsclientca` | none | restart | satd | PEM CA bundle to verify client certs when `rpcmtls=1`. |
| `rpcmtlsclientallow` | any CA-signed | restart | satd | Allowlist of accepted client-cert CN/DNS-SAN values. |

## P2P

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `listen` | on (see note) | restart | core | Accept P2P connections. The default is *soft*, as in Core: a node given any `connect` (including `connect=0` / `-noconnect`), or `maxconnections` ≤ 0, does not accept inbound either, since a node pinned to specific peers has not asked to be reachable. `bind` or `whitebind` raises it back, and an explicit `listen` — flag or config file — beats both. Because the value is derived, changing a *hot* key that feeds it (`connect`, `maxconnections`) over SIGHUP logs a `listen` restart-required notice; the running listener is not started or stopped until a restart. A `listen` that is off in turn soft-sets `listenonion` off, as in Core, so a pinned node does not publish a hidden service; an explicit `listenonion` beats that. A `proxy` also lowers `listen`, as in Core ("to protect privacy, do not listen by default if a default proxy server is specified"); set `listen=1` to accept inbound with a proxy. |
| `networkactive` | on | hot | core | Start with P2P networking enabled. `=0` boots with networking paused (no inbound accepts, no outbound dials); change it at runtime with the `setnetworkactive` RPC. |
| `blocksonly` | false | hot | core | Suppress P2P transaction relay; locally-submitted txs still relayed. |
| `v2transport` | true | hot | core | Offer/accept BIP 324 v2 encrypted transport (Core default since v26). |
| `v2only` | false | hot | satd | Refuse peers that do not speak BIP 324 v2 (privacy hardening). |
| `externalip` | none | hot | core | External address to advertise to peers (repeatable): an IP, `IP:port`, or a v3 `.onion` address with or without a port. An onion entry is how a hidden service run from `torrc` tells the node its address, as in Core; satd advertises one onion address, so with `listenonion` the service satd creates is advertised while it is up, and an onion `externalip` while it is not. An onion entry takes effect at startup; a reload applies only the IP entries. Hostnames are refused. An address that is not routable (private, loopback, link-local, shared or documentation space) is accepted but never advertised, as Core's `AddLocal` refuses it. |
| `discover` | false | hot | core | Announce to each outbound clearnet peer the address it reports seeing the node at (its `version` message), with the P2P `port`, when no `externalip` covers that IP family. Off by default, where Core's is on: it publishes the node's clearnet IP. Never sent on a link through the proxy, and needs `listen`. The announced address (that IP at the P2P port, not the IP at every port) is treated as the node's own, so `getaddr` replies never carry it. A peer can name another node's IP instead; if that node uses the same port, its address is left out too. At most the eight latest are kept. No interface or `bind` discovery. |
| `whitelist` | none | hot | core | Grant net permissions to peers by source subnet (repeatable). `[<perms>@]<subnet>`. **Inbound only unless the permission list carries `out`**, as in Core; an `out` entry applies only to *manual* outbound connections (`connect`, `addnode`, and `seednode`, which satd keeps as a manual connection), never to automatic ones such as the peers the node finds through gossip, `peers.dat` or a DNS seed. `@<subnet>` with an empty list matches the range and grants nothing. A peer arriving over the Tor hidden service is never matched against this — it reaches the node on a loopback socket Tor forwards to, so matching would grant an anonymous remote peer whatever you granted your own machine. The `addr` permission exempts a peer from Core's address rate limit: otherwise the node takes one address from a peer's `addr`/`addrv2` messages to start and one more every 10 seconds (a thousand more after it sends the peer `getaddr`), and `getpeerinfo` reports the rest as `addr_rate_limited`. |
| `whitelistrelay` | on | hot | core | Grant `relay` to whitelisted peers with default permissions (relay their txes even under `-blocksonly`). Entries with an explicit `perms@` prefix are unaffected. |
| `whitelistforcerelay` | off | hot | core | Grant `forcerelay` to whitelisted peers with default permissions. Entries with an explicit `perms@` prefix are unaffected. |
| `whitebind` | none | restart | core | Bind an extra permissioned P2P listener (repeatable). |
| `asmap` | none | restart | core | asmap file for ASN-based addrman bucketing (eclipse resistance). |
| `countryfile` | none | restart | satd | A MaxMind DB (`.mmdb`) country file (DB-IP IP to Country Lite, or MaxMind GeoLite2 Country) for per-country totals: the crawl's in `getcrawlinfo` and `dumpcrawlsnapshot`, and the network survey's in `getpeersurvey`. Resolved against the data directory as `asmap` is; a missing file or one that does not parse fails startup. Only a record's country code is read, and no per-node row carries it. See [Country totals](crawl.md#country-totals--countryfile). |
| `port` | network default | restart | core | P2P listen port. |
| `bind` | `0.0.0.0` | restart | core | Bind P2P to this address; **repeatable**. Accepts `addr`, `addr:port`, and `addr[:port]=onion`. An entry with a port uses it; a bare address takes `port`, and a bare `=onion` entry takes `port` + 1 (as in Core). IPv6 literals may be plain (`::1`) or bracketed. Any explicit `bind` replaces the default listener. Cannot be combined with `listen=0`. |
| `connect` | none | hot | core | Connect only to specific peer(s) (repeatable). An entry with no port takes the network's default P2P port. Any `connect` stops the node dialling addresses it learns from gossip and soft-sets `listen=0` (see `listen`); `connect=0` — and the command-line negation `-noconnect` — is Core's spelling for "open no outbound connections at all"; a literal `connect=0` mixed with a peer address is refused, since Core keeps the peer and satd will not dial the `0`. Connect-only *exclusivity* is a startup decision (restart to change). |
| `addnode` | none | hot | core | Add a node to connect to (does not disable DNS seeding, and does not affect `listen`). An entry with no port takes the network's default P2P port. As in Core, added nodes are counted apart from the automatic outbound peers and `maxconnections`: at most 8 are connected at a time, and one that is not connected is dialled again at most a minute later, however many automatic peers the node has. A ban does not stop the dial; it does stop automatic dials to that address. |
| `uacomment` | none | restart | core | Append a comment to the advertised user agent (**repeatable**; command-line and config-file values accumulate, command line first). Renders as `/satd:<version>(c1; c2)/`. A comment may contain only alphanumerics and `` .,;-_?@`` — the user agent's own delimiters `/`, `:`, `(` and `)` are refused — and the whole user agent may not exceed 256 bytes. Either violation is a startup error, as in Core. |
| `seednode` | none | hot | core | One-shot seed peer connected at startup to bootstrap discovery. |
| `maxconnections` | 200 | hot | core | Maximum total connections, at most 2000: a larger value is lowered to 2000 with the warning "Reducing -maxconnections from X to 2000.", as in Core v32.1. At startup it is also lowered to fit the file-descriptor limit, as in Core; see [Packaging](packaging.md#file-descriptors). 11 slots go to automatic outbound peers (8 full-relay, 2 block-relay-only, 1 feeler); the rest take inbound peers, of which `inboundrelaypercent` may relay transactions. With every inbound slot taken, a new inbound peer evicts an unprotected one by Core's eviction rules, or is dropped if none can be evicted. Manual connections (`connect`, `addnode`, `seednode`, `addnode onetry`) do not count against the automatic outbound peers, as in Core. `0` (or any value ≤ 0) soft-sets `listen=0`, as in Core — see `listen`. That half is a startup decision: changing `maxconnections` over SIGHUP applies the new cap but does not start or stop the listener. |
| `inboundrelaypercent` | 50 | hot | core | Percent of the inbound slots (`maxconnections` minus 11) that peers relaying transactions may hold, 0 to 100; values outside are clamped. Past it, a new transaction-relaying inbound peer evicts one of the others by Core's inbound eviction rules (`noban` peers and peers with the best ping, recent transactions or blocks, network diversity or uptime are protected), or is dropped before its `verack` if all of them are protected. Inbound peers that turned transaction relay off (block-relay-only, `-blocksonly`) are not counted. `maxconnections=125` with `inboundrelaypercent=100` restores the limits before 0.8.0. |
| `maxoutboundfullrelay` | 8 | hot | satd | Full-relay outbound peers kept once synced (Core's fixed 8). Above 8 a warning; above 16 an error unless `enable-dangerously-large-outbound-peer-limit` is set; above 64 always an error. Also sizes the automatic outbound slots, so the inbound slots are `maxconnections` less it plus 3. During IBD the target stays 64. See [Alt-slots](peer-behavior.md#the-full-relay-outbound-count). |
| `enable-dangerously-large-outbound-peer-limit` | off | hot | satd | Allow `maxoutboundfullrelay` above 16, up to 64. **Each outbound connection takes an inbound slot on another node.** |
| `altslots` | 0 | hot | satd | Fill this many full-relay outbound slots with peers matching `altprefer` instead of plain address-book selection; at most `maxoutboundfullrelay` and `maxconnections`. **The matching peers are a far smaller pool, which eases an eclipse attack on transaction and address relay**; a warning above 4. Above 0 it turns `peersurvey` on unless that is set. See [Alt-slots](peer-behavior.md#alt-slots). |
| `altprefer` | `family:non-core` | hot | satd | An alt-slot rule (**repeatable**, earlier first): `family:<name>`, `ua:<glob>`, `svc:<service>` joined by `+`, with an optional `@k` cap. An unknown term, family or service is an error. |
| `altuatrust` | `consistent` | hot | satd | How far a `ua:` term trusts the user agent: `strict` (the handshake confirms it), `consistent` (confirmed or unknown), `any` (the agent alone; flagged peers admitted too). |
| `altfillwait` | 600 | hot | satd | Seconds an alt-slot waits for a match before an ordinary fallback peer takes it, until a match turns up. |
| `altrotate` | 0 | hot | satd | Hours a matched alt-slot peer keeps its slot before another matching peer replaces it, connected first; with no other match the peer keeps it. 0 never rotates; at most 87600. See [Rotation](peer-behavior.md#rotation--altrotate). |
| `peersurvey` | off (on with `altslots` above 0) | restart | satd | Survey the network: every `peersurveyinterval` seconds, one short outbound connection, outside every connection budget, to an address drawn uniformly from the address book, recording which implementation it runs. **`peersurvey.dat` holds peer addresses** and is written with the data directory's permissions. See [Network survey](peer-behavior.md#network-survey). |
| `peersurveyinterval` | 60 (120 when `altslots` turned the survey on) | restart | satd | With `peersurvey`, seconds between survey connections; at least 1. |
| `peersurveyprobes` | on | restart | satd | With `peersurvey`, send a random subset of four probes (`ping`, `getheaders`, `getdata` for an unknown transaction, an unknown message type) on each survey connection before it closes. **They make survey connections recognisable.** Never sent to the node's own peers. |
| `crawl` | off | restart | satd | Crawl the reachable network as a declared crawler (`/satd:<version>(crawler)/`, services 0, relay off): short sessions, BIP 324 first and v1 after, to every address nodes name, outside every connection budget and never written to the address book. Not under `connect`, nor in initial block download. Supersedes `peersurvey`. **It dials tens of thousands of addresses from this host's IP**, which other operators' monitors record as a crawler; **`crawlbook.dat` holds peer addresses**. See [Network Crawl](crawl.md). |
| `crawlconcurrency` | 32 | restart | satd | With `crawl`, clearnet sessions open at once, 1 to 256. Lowered at startup, with a log line, when the file-descriptor limit cannot fit it after `maxconnections`. |
| `crawltorconcurrency` | 8 | restart | satd | With `crawl`, onion sessions open at once, 1 to 256; lowered as `crawlconcurrency` is. |
| `crawlrate` | 10 | restart | satd | With `crawl`, new sessions a second, all networks, 1 to 100. At most one session per address and two per IPv4 `/16` or IPv6 `/32` at a time. |
| `crawlliveness` | 7200 | restart | satd | With `crawl`, seconds between handshake-only checks of a reachable address; at least 7200. |
| `crawlreachablefor` | `crawlliveness` | restart | satd | With `crawl`, seconds after its last completed handshake an address still counts as reachable; at least `crawlliveness`. |
| `crawlmaxage` | 432000 | restart | satd | With `crawl`, seconds past which an address in a `getaddr` answer is ignored; at least 3600. |
| `crawlnet` | every network the node reaches | restart | satd | With `crawl`, the networks to dial (`ipv4`, `ipv6`, `onion`; repeatable or comma-separated). Only narrows: clearnet is never crawled through the proxy, so a Tor-only node crawls onions only. I2P and CJDNS are refused: they are recorded, never dialled. |
| `crawlbind` | none | restart | satd | With `crawl`, the source address of direct crawl dials: at most one IPv4 and one IPv6 (repeatable). Not applied to dials through `crawlproxy`. |
| `crawlproxy` | none | restart | satd | With `crawl`, a SOCKS5 proxy (no authentication) as an IP address and port, never a name: every IPv4 and IPv6 crawl dial goes through it, so the proxy host's address is the crawler's. Clearnet is crawled through it under `proxy` too; onion crawl dials keep `onion`/`proxy`, and the node's own connections never use it. No direct fallback: with the proxy down a dial is counted as its failure, never held against the target. Refused at startup at the address of `proxy` or `onion` (a host name there is resolved for the check). See [Crawling through a proxy](crawl.md#crawling-through-a-proxy--crawlproxy). |
| `crawlseed` | none | restart | satd | With `crawl`, an IP address or onion to start from, at the network's port unless one is given (repeatable). No names. |
| `crawluacomment` | none | restart | satd | With `crawl`, a comment for the crawler's user agent: `/satd:<version>(crawler; <comment>)/`. Core's `uacomment` characters only. |
| `crawlprobes` | on | restart | satd | With `crawl`, send the four `peersurveyprobes` probes on each discovery session. |
| `crawlexportkeyfile` | `crawlexport.key` | restart | satd | With `crawl`, the 32-byte key a keyed `dumpcrawlsnapshot` computes node IDs under. A relative path is under the network's data directory. satd creates only the default file (mode 0600, on the first keyed export), never this one, and never rotates either: replacing the file is the rotation. See [Snapshots and export](crawl.md#snapshots-and-export). |
| `crawlexportmink` | 10 | restart | satd | With `crawl`, an autonomous system with fewer nodes than this in a keyed `dumpcrawlsnapshot` is listed as `"other"`; 1 to 100000. |
| `peerflagpolicy` | `observe` | restart | satd | What the peer behaviour flags change. `observe`: nothing. `evict`: an inbound peer flagged `C`, `S` or `F` loses its eviction protection and goes first when an inbound slot is needed; never while slots are free, never a ban, never an outbound peer or one with `noban`, `relay` or `forcerelay` permission. See [Soft enforcement](peer-behavior.md#soft-enforcement--peerflagpolicy). |
| `maxinboundperip` | 3 | hot | satd | Max simultaneous inbound peers from one source IP (Core-style flood guard; no Core flag). |
| `cmpctblockprefill` | false | restart | satd | Announce a new block as a `cmpctblock` with the transactions this node lacked when it arrived prefilled, so a peer that lacks them too rebuilds the block without a `getblocktxn` round trip. Bitcoin Core's proposed design (#35558, not yet merged in Core); off until measurement says otherwise. |
| `cmpctblockprefillbytes` | 8192 | restart | satd | Transaction bytes a `cmpctblockprefill` announcement may carry beyond the coinbase. Transactions nobody relayed to this node go first, then replaced or policy-refused ones; one that does not fit is skipped. `0` prefills nothing. |
| `blockreconstructionextratxn` | 100 | restart | core | Recently seen transactions that are not in the mempool — replaced, or refused by policy — kept so a compact block that includes one still reconstructs without a round trip. `0` keeps none. |
| `maxuploadtarget` | 0 (unlimited) | hot | core | Soft cap (bytes/24h) on historical block upload. |
| `dns` | true | restart | core | Allow DNS lookups for `-addnode`/`-seednode`/`-connect`. With `dns=0` those options accept only literal IP addresses and `.onion` targets; a hostname is refused. |
| `dnsseed` | true | restart | core | Query DNS seeds for peer addresses (requires `dns`). With nothing reachable in the address book the seeds are queried at startup; otherwise the node tries the book first and queries them if it has fewer than two full-relay outbound peers after 11 seconds (5 minutes with 1,000 or more addresses), as Core does. Off by default when `onlynet` leaves out both IPv4 and IPv6; `dnsseed=1` with such an `onlynet` is refused at startup, as in Core. |
| `forcednsseed` | false | restart | core | Query DNS seeds at startup even with a populated address book. |
| `fixedseeds` | true | restart | core | Allow the compiled-in fixed-seed fallback: added a minute after startup if the address book still has nothing reachable, or at startup when DNS seeding is off and no `seednode` or `addnode` is set, as in Core. |
| `bantime` | 86400 | hot | core | Default duration in seconds of a `setban` ban. A misbehaving peer is discouraged instead, which has no duration. |
| `timeout` | 5000 ms | hot | core | P2P connection timeout in milliseconds (accepts `5s`/`5000ms`). Through a SOCKS5 proxy it bounds the connect to the proxy; the SOCKS5 exchange that follows gets 20 seconds or this value, whichever is larger, as Core gives each SOCKS5 reply 20 seconds. |
| `onlynet` | all | restart | core | Make automatic outbound connections only to these networks (repeatable): `ipv4`, `ipv6`, `onion`, `cjdns`, `i2p`. Gossiped addresses on other networks are not kept. Inbound and manual connections (`connect`, `addnode`, `seednode`) are not affected. Refused at startup as in Core: an unknown name; `onion` with neither `proxy` nor `onion` (Core also takes `listenonion`; satd cannot reach Tor through it), or with `onion=0`; `cjdns` without `cjdnsreachable`; `i2p` (satd has no I2P transport). |
| `signetseednode` | built-in seeds | restart | core | Additional signet seed node (repeatable; signet only). |
| `signetchallenge` | default signet | restart | core | Custom signet challenge script, hex (BIP 325; signet only). Without it satd runs the default signet and verifies every block against its challenge. A custom signet keeps its data in `signet_<message start>` (the signet's 4-byte P2P magic in hex, logged at startup), as in Bitcoin Core's next release; the default challenge, given or not, keeps `signet`. An empty value is a custom signet, as in Core. A node that ran a custom signet in `signet/` before 0.8.0 refuses to start and prints the `mv` to make (see the 0.8.0 release notes). Its block files are framed with the same message start, as Core writes them; a blocks directory from before 0.8.0 also holds records framed with the default signet's, which satd reads and Core refuses, so sync it again before Core uses it. `sat-cli` and `sat-tui` take `-signetchallenge` too, to find its cookie. |

> **Note.** satd answers a peer's BIP35 `mempool` message (a request to
> announce our entire mempool) only for peers granted the `mempool` net
> permission: `-whitelist=mempool@<subnet>`, `all@<subnet>`, or a bare
> `-whitelist=<subnet>` entry, whose implicit permission set includes
> `mempool`, as in Core. The permission is not implied by `noban@`. The
> response honors the requesting peer's fee filter, and dumps to one peer
> are rate-limited to at most one per 30 s. satd does not advertise
> `NODE_BLOOM` (BIP37 bloom filters are unsupported). `mempool` requests
> from peers without the permission are ignored, which is softer than
> Bitcoin Core with bloom disabled: Core disconnects such peers unless
> they have `noban`.

## Proxy / Tor

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `proxy` | none | restart | core | SOCKS5 proxy for all outbound connections; `proxy=0` is none. Lowers `listen` by default (see `listen`). Nothing is looked up on the local resolver while this is set: that lookup would leak the peer names the proxy is there to hide. The DNS seeds, and a **hostname** in `-seednode`, are handed to the proxy by name instead, as short-lived `addr-fetch` connections that ask for addresses and close, as Core does. A hostname in `-addnode`/`-connect` is refused; use a literal IP or a `.onion` address. |
| `proxyrandomize` | on | restart | core | Use fresh random SOCKS5 credentials per connection so Tor isolates each peer on its own circuit (`IsolateSOCKSAuth`). Relies on Tor's default SocksPort isolation; a no-op on a non-Tor SOCKS proxy (or one with `IsolateSOCKSAuth` disabled), where credentials are not negotiated. Set `=0` to opt out. |
| `privatebroadcast` | off | restart | core | Broadcast locally submitted transactions privately, as Core's `-privatebroadcast`: `sendrawtransaction`, Esplora `POST /tx`, Electrum `blockchain.transaction.broadcast` and MCP `send_transaction` check the transaction as `testmempoolaccept` would, keep it out of the mempool and send it only over short-lived connections through Tor, three per transaction, each to one random peer (an onion; or, once an onion handshake has shown the proxy is Tor, an IPv4/IPv6 address reached through a Tor exit). Each connection sends a blank `version`, the transaction and a `ping`, and closes on the `pong`; up to 64 are open at once, outside `maxconnections`. Every connection gets SOCKS credentials of its own whatever `proxyrandomize` says. The transaction enters the mempool, and is relayed as usual, when a peer sends it back; its three initial connections still complete. One not seen again gets another connection, while it stays valid, once five minutes have passed since it was added (with no confirmation) or a minute since its last confirmation, checked every 2 to 3 minutes, up to 1,000 connections in all; submitting it again after that starts it over. The queue holds at most 10,000 transactions (more are refused with `-37`) and is memory only. `getprivatebroadcastinfo` lists it and `abortprivatebroadcast` stops it. Packages (`submitpackage`, Electrum `broadcast_package`) are refused while it is on. Refused at startup unless onion is reachable through `proxy` or `onion` (satd cannot take the proxy from `torcontrol`), and with `connect`. Logs under `debug=privatebroadcast`. |
| `onion` | = `-proxy` | restart | core | SOCKS5 proxy for `.onion` connections. `onion=0` (`-noonion`) never reaches `.onion`, even through `proxy`. |
| `torcontrol` | `127.0.0.1:9051` | restart | core | Tor control port for the hidden service. Auth is negotiated via `PROTOCOLINFO`: SAFECOOKIE (stock-Tor default) when no password is set, else password, else null. |
| `torpassword` | none | restart | core | Tor control port password (for a `HashedControlPassword` setup). Leave unset to use SAFECOOKIE cookie auth. |
| `listenonion` | off (on if `torcontrol` set) | restart | core | Create a Tor v3 hidden service via the control port. Soft-set off when `listen` is off, as in Core; state it explicitly to keep the service on a non-listening node. Gets its own P2P listener on `127.0.0.1:<port+1>` unless a `bind=<addr>:<port>=onion` entry names one, matching Core's `onion_binds`; peers arriving there are exempt from `whitelist` matching. The service's private key is kept in `onion_v3_private_key` in the network's data directory (mode 0600), as Core keeps it, and reused, so the onion address stays the same across restarts; delete the file to get a new address. Anyone who can read the file can run the node's onion address. A key that is not `ED25519-V3:` followed by the base64 of 64 bytes, saved or returned by Tor, is refused with a warning and never sent, and an onion address Tor returns that is not a valid v3 address is not advertised. When Tor stops or restarts, the address is withdrawn and satd reconnects to `torcontrol`, waiting 1 s, then half as long again each time up to 10 minutes, and adds the service again, as Core does; it also retries a failed authentication or `ADD_ONION` that way. |

## Consensus

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `assumevalid` | per-network hash (none on a custom signet) | restart | core | Skip script verification for HASH's buried ancestors on the best-header chain (`0`=verify all, `all`=skip old blocks). |
| `assumevalidage` | 86400 | restart | satd | With `assumevalid=all`, still verify scripts for blocks newer than SECS. |
| `checkpoints` | on | restart | core | Enforce the built-in block checkpoints (mainnet and the default signet; a custom signet has none). A block at a checkpoint height must match it, and a new header forking below the highest checkpoint the block index holds is refused (`bad-fork-prior-to-checkpoint`). `-checkpoints=0` disables both. |
| `stopatheight` | none | restart | core | Stop once the active-chain tip reaches HEIGHT, during initial block download too, where the node stops at HEIGHT itself. `0` is off, as in Core. |
| `test` | none | restart | core | Regtest only (refused elsewhere, as in Core): pass a test-only option, repeatable. satd supports `bip94`, which enforces BIP 94's timewarp rule as on testnet4, and `bip54` (satd's own; Core #35793 has BIP 54 always on for regtest), which enforces BIP 54 as on testnet5, and Core's `addrman`, which makes the address book deterministic (a fixed slot key and seeded random choices). Core's `reindex_after_failure_noninteractive_yes` is refused by name; an unknown name is warned about and ignored, as in Core. |
| `testactivationheight` | none | restart | core | Regtest only (warned and ignored elsewhere): `name@height` buried-deployment override (`bip34`\|`dersig`\|`cltv`\|`csv`\|`segwit`), repeatable. Note Core's own asymmetry, which satd matches: this option takes `dersig`/`cltv`, while `getdeploymentinfo` *reports* the same deployments as `bip66`/`bip65`; command-line and config-file occurrences merge, last wins per name. |
| `vbparams` | none | restart | core | Regtest only (warned and ignored elsewhere): `deployment:start:end[:min_activation_height]` BIP 9 window override. Only `testdummy` is accepted — satd activates taproot at a fixed height and counts no signalling, so an override for it would be reported and not honoured, and is refused by name. |
| `consensus` | cpp-shadow | restart | satd | Script-verification engines: `cpp-shadow`\|`rust-shadow`\|`rust`\|`cpp`. In `<engine>-shadow` the named engine is the shadow that only checks; the other one decides. The default `cpp-shadow` has Rust deciding and C++ checking. See [Consensus Engines](consensus.md). |

## Indexing

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `txindex` | off | restart | core | Maintain a full transaction index. |
| `addressindex` | on | restart | satd | Maintain an address-history index (backs native Electrum/Esplora). |
| `addrindexfullrecomputebudget` | 2000 | hot | satd | Milliseconds per block for recomputing the subscribed scripthashes the block did not touch; what is left continues on the next block. Checked between scripthashes: one busy history can overrun it. `0` = no limit. A value that is no whole number, an empty one included, refuses to start. |
| `addrindexmaxfullrecompute` | 1000 | hot | satd | Most distinct subscribed scripthashes for which every connected block recomputes all of them; above it, only the ones the block touched. `0` = always only the touched ones. Never limits subscribing. A value that is no whole number, an empty one included, refuses to start. See the Electrum chapter's Subscription limits. |
| `addrindexmaxhistory` | 200000 | restart | satd | Largest scripthash history (transactions) the Electrum and Esplora address queries serve; a busier script is refused. `0` = no cap, which restores whole-history reads. See the Electrum chapter's History cap. |
| `addrindexsubscriptions` | 50000 | hot | satd | Max concurrent per-scripthash status subscriptions, server-wide: shared by Electrum connections and Esplora SSE streams. See the Electrum chapter for sizing it against `electrummaxconns` × `electrummaxsubsperconn`. |
| `blockfilterindex` | off | restart | core | BIP 158 compact-block-filter index (`basic`/`0`/`1`, or no value for `basic`). |
| `peerblockfilters` | off | hot | core | Advertise `NODE_COMPACT_FILTERS` and serve BIP 157 filters; implies `blockfilterindex=basic`. |
| `silentpaymentindex` | off | restart | satd | BIP 352 silent-payment tweak index (`sp_tweaks`); backs the streaming `tweaks` firehose and scan-key-watch rescan. Backfill an existing datadir with `backfillindex silentpayment`. |
| `coinstatsindex` | off | restart | core | Accepted so a Core `bitcoin.conf` drops in unchanged. satd implements no UTXO-set hash index: the key sets nothing, and `getindexinfo` reports the index as never synced rather than claiming a readiness it cannot deliver. |
| `txospenderindex` | off | restart | core | `gettxspendingprevout` also finds spenders in blocks, as in Core. satd answers from the address index's spend rows, which back Esplora's outspend endpoints, so the key needs `addressindex` and adds no index of its own. Refused with `prune`, as in Core. |

## Mempool / relay policy

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `mempoolfullrbf` | on | hot | satd | Enable full replace-by-fee. Core removed this flag in v28 (full-RBF is now unconditional there); satd retains the flag. |
| `maxmempool` | 300 MB | hot | core | Maximum mempool size in MB, measured by the serialized size of the transactions held. Bitcoin Core measures its memory use instead, so at the same setting satd holds more transactions than Core and uses more memory than the figure. At least 5, or 0, as in Core: a smaller value refuses to start. |
| `minrelaytxfee` | 1000 sat/kvB | hot | core | Minimum relay fee rate. A bare integer is sat/kvB; a decimal is BTC/kvB, Bitcoin Core's spelling (`0.00001` = 1000 sat/kvB). |
| `dustrelayfee` | 3000 sat/kvB | hot | core | Dust relay fee rate. A bare integer is sat/kvB; a decimal is BTC/kvB, Bitcoin Core's spelling (`0.00003` = 3000 sat/kvB). |
| `datacarrier` | on | hot | core | Accept `OP_RETURN` outputs. |
| `datacarriersize` | 100000 bytes | hot | core | Maximum total size in bytes of a transaction's `OP_RETURN` output scripts, all of them together, as in Core v30 (`0` = reject all). |
| `limitclustercount` | 64 | hot | core | Do not accept a transaction whose cluster, the unconfirmed transactions connected to it through spends in either direction and itself included, would hold more than this many; it is rejected as `too-large-cluster`. 64 is both the default and the maximum, so the option can only lower it; a larger value is a startup error. |
| `limitclustersize` | 101 kvB | hot | core | Do not accept a transaction whose cluster would come to more than this many kilobytes of sigop-adjusted virtual size; it is rejected as `too-large-cluster`. `maxmempool` must leave room for 40 such clusters. |
| `limitancestorcount` | 25 | hot | core | Maximum unconfirmed ancestor count. Deprecated in Bitcoin Core v31 and superseded by `limitclustercount`; accepted for config compatibility but no longer gates admission. |
| `limitdescendantcount` | 25 | hot | core | Maximum unconfirmed descendant count. Deprecated alongside `limitancestorcount`, and likewise no longer gates admission. |
| `mempoolexpiry` | 336 h | hot | core | Mempool entry expiry in hours. |
| `maxtipage` | 86400 s | restart | core | A tip older than this keeps the node in initial block download. Once the node has left IBD, a tip that goes stale does not bring it back, as in Core. |
| `minimumchainwork` | per network | restart | core | The chain work, in hex (up to 64 digits, optional `0x`), a best header must have before `-assumevalid` skips scripts and before the node asks peers for header announcements, a header chain must claim before its headers are stored (headers presync), and the active tip must have before the node leaves initial block download. |
| `persistmempool` | on | hot | core | Persist the mempool to `mempool.dat` across restarts. |
| `rebroadcastinterval` | 0 (auto) | hot | satd | Seconds between rebroadcasts of unconfirmed *local* transactions (those submitted here via `sendrawtransaction`, the MCP tool, Esplora `POST /tx`, or Electrum `transaction.broadcast`). `0` = auto: a randomized 10–15 min interval per pass, matching Bitcoin Core. A locally-submitted tx is queued again for every peer that has not yet been announced it, until enough peers take it (see `broadcastconfirmpeers`) or it leaves the mempool, so it still propagates if no peer was connected at submit time; the pending set is persisted in `mempool.dat` so it also survives restarts. A SIGHUP interval change applies after the in-flight sleep completes. |
| `txannouncedelay` | 1 | hot | satd | `1`: announce transactions to each peer on Bitcoin Core's random timers, every 2 s on average to an outbound peer and every 5 s to inbound peers (one shared timer per network and listener), so a peer cannot tell from the timing when a transaction arrived. `0`: announce to every peer as soon as a transaction is queued, as Core announces to a `noban` peer; transactions spread faster but peers learn when each one arrived here, which helps locate where it was first broadcast. Either way each peer is announced each transaction once, parents first, at most 70 per message (more for a long queue). To skip the wait for chosen peers only, give them `noban` (`whitelist`/`whitebind`) instead. |
| `broadcastconfirmpeers` | 1 | hot | satd | Distinct peer IPs that must take a locally-broadcast tx before it counts as propagated and rebroadcast stops. A peer takes a tx by fetching it via `getdata` (the primary signal) or announcing it back via `inv`. Counted per IP, not per connection, so a reconnecting host is one witness. Raising it demands wider observed propagation before retries stop. |
| `permitbaremultisig` | on | hot | core | Allow bare multisig outputs. |
| `bytespersigop` | 20 | restart | core | Vbytes charged per unit of sigop cost when the mempool and block template price a transaction: its size is the larger of its vsize and its sigop cost times this. |
| `acceptnonstdtxn` | off | hot | core | Relay and accept non-standard transactions (bypass the standardness relay checks: oversize, dust, OP_RETURN/datacarrier, non-standard scripts). Consensus rules are never relaxed. Intended for test/dev networks. |

## Esplora

(satd-specific; native Esplora REST server. See [Esplora REST API](esplora.md).)

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `esplora` | on | restart | satd | Run the native Esplora REST server (requires `addressindex=1`). |
| `esplorabind` | `127.0.0.1:3000` | restart | satd | Bind the Esplora REST listener. |
| `esploratlsbind` | none | restart | satd | Bind the Esplora TLS listener (requires cert+key). |
| `esploratlscert` | none | restart | satd | PEM TLS certificate for the Esplora server. |
| `esploratlskey` | none | restart | satd | PEM TLS private key for the Esplora server. |
| `esploramtls` | false | restart | satd | Require mutual TLS on the Esplora TLS listener. |
| `esploramtlsclientca` | none | restart | satd | PEM CA bundle to verify client certs when `esploramtls=1`. |
| `esploramtlsclientallow` | any CA-signed | restart | satd | Allowlist of accepted client-cert CN/DNS-SAN values. |
| `esploraprefix` | `/` | restart | satd | URL prefix to mount the API under (`/api` for blockstream-style). |
| `esploracors` | none | restart | satd | Allowed CORS origin (repeatable). |
| `esplorarequesttimeout` | 30 | restart | satd | Per-request handler timeout (seconds), answered `503` with the body `Request timed out after <n>s`; also the TLS handshake budget and the idle budget between keep-alive requests. With `0` idle connections stay open and the TLS handshake gets 30 s. Values above a year are treated as a year. Writes that wait 60 s on a client reading under 1 KiB/s close the connection. A `POST /tx` body must arrive within this timeout (else `408`) and is read before the request takes an `esploramaxconns` slot. |
| `esploramaxconns` | 256 | restart | satd | Hard cap on concurrent in-flight Esplora requests. |
| `esplorasseconns` | = `esploramaxconns` | restart | satd | Hard cap on simultaneously-open SSE streams (`0` disables SSE). |
| `esploramaxsockets` | 1024 | restart | satd | Hard cap on open sockets across both Esplora listeners, counted at accept with idle keep-alive connections included; over the cap a socket is dropped. `esploramaxconns` bounds requests in flight and never sees a socket that sends nothing. `0` disables. A keep-alive connection idle for longer than `esplorarequesttimeout` is closed. |
| `esploraproxyprotocol` | false | restart | satd | Read a PROXY protocol (v1/v2) header at the start of every Esplora connection, from loopback peers only, and apply the per-client limits to the client it names; a connection without a valid header within 5 s is closed. For an onion service or reverse proxy in front of Esplora. |
| `esploraproxybind` | none | restart | satd | Repeatable. An extra Esplora listener that requires a PROXY protocol (v1/v2) header on every connection, as `esploraproxyprotocol=1` does for the others (loopback peers only, the header within 5 s), with the per-client limits at their PROXY-on defaults. Must be a loopback address distinct from the other listeners'. Shares routes, prefix, CORS and the server-wide caps; the other listeners are unchanged. |
| `esploraproxyauth` | inherit | restart | satd | Auth on the `esploraproxybind` listeners: `inherit` (the server's `esploraauth` / `esploraauthbearer`) or `none` (no credentials there; the other listeners keep theirs). `none` requires `esploraproxybind`. |
| `esploraratelimit` | 50 with `esploraproxyprotocol=1` or on an `esploraproxybind` listener, else 0 | restart | satd | Esplora requests a second per client, 20 s' worth at once; past it 429 with `Retry-After`. Loopback exempt unless through a PROXY listener. `0` disables. |
| `esploramaxinflightperclient` | 16 with `esploraproxyprotocol=1` or on an `esploraproxybind` listener, else 0 | restart | satd | Esplora requests in flight per client; past it 429. Loopback exempt unless through a PROXY listener. `0` disables. |
| `esploramaxsseperclient` | 8 with `esploraproxyprotocol=1` or on an `esploraproxybind` listener, else 0 | restart | satd | Esplora SSE streams per client; past it 429. Loopback exempt unless through a PROXY listener. `0` disables. |
| `broadcastratelimit` | 30 | restart | satd | Transactions a minute one client may broadcast through Electrum (`broadcast`, `broadcast_package`, each transaction counted) and Esplora `POST /tx` together; every attempt counts, refused or malformed ones included. Loopback exempt unless through a PROXY listener. `0` disables. |
| `broadcastratelimittotal` | 300 | restart | satd | Transactions a minute all non-exempt clients together may broadcast through Electrum and Esplora. `0` disables. |
| `esploraauth` | none | restart | satd | Esplora auth mode: `none`\|`cookie`\|`userpass`. |
| `esploraauthbearer` | false | restart | satd | Honor bearer tokens (`esplora:read`) on the Esplora server (requires `authfile`). |
| `esploracookiefile` | shared `.cookie` | restart | satd | Cookie file when `esploraauth=cookie`. |
| `esplorauserpass` | none | restart | satd | Static `user:pass` when `esploraauth=userpass`. |

## Electrum

(satd-specific; native Electrum protocol server.)

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `electrum` | off | restart | satd | Run the native Electrum protocol server (requires `addressindex=1` and `txindex=1`). |
| `electrumbind` | `127.0.0.1:50001`, or none with `electrumproxybind` | restart | satd | Bind the Electrum plain-TCP listener. When `electrumproxybind` is given and this is not, no plain listener opens. |
| `electrumtlsbind` | none (std port 50002) | restart | satd | Bind the Electrum TLS listener (requires cert+key). |
| `electrumtlscert` | none | restart | satd | PEM TLS certificate for the Electrum server. |
| `electrumtlskey` | none | restart | satd | PEM TLS private key for the Electrum server. |
| `electrummtls` | false | restart | satd | Require mutual TLS on the Electrum TLS listener. |
| `electrummtlsclientca` | none | restart | satd | PEM CA bundle to verify client certs when `electrummtls=1`. |
| `electrummtlsclientallow` | any CA-signed | restart | satd | Allowlist of accepted client-cert CN/DNS-SAN values. |
| `electrummaxconns` | 64 | restart | satd | Hard cap on simultaneously-open Electrum connections. |
| `electrummaxsubsperconn` | 10000 | restart | satd | Per-connection scripthash subscription cap. |
| `electrumproxyprotocol` | false | restart | satd | Read a PROXY protocol (v1/v2) header at the start of every Electrum connection (plain and TLS, before TLS), from loopback peers only, and apply the per-client limits, `electrummaxconnsperip` included, to the client it names; a connection without a valid header within 5 s is closed. |
| `electrumproxybind` | none | restart | satd | Repeatable. An extra Electrum plain-TCP listener that requires a PROXY protocol (v1/v2) header on every connection, as `electrumproxyprotocol=1` does for the others (loopback peers only, the header within 5 s, `electrummaxconnsperip` counting the header's client), with the per-client limits at their PROXY-on defaults. Must be a loopback address distinct from the other listeners'. Without `electrumbind`, the only plain listeners. |
| `electrumratelimit` | 100 with `electrumproxyprotocol=1` or on an `electrumproxybind` listener, else 0 | restart | satd | Electrum requests a second per client, each request in a batch counted, 20 s' worth at once. Loopback exempt unless through a PROXY listener. `0` disables. |
| `electrummaxsubsperclient` | 10000 with `electrumproxyprotocol=1` or on an `electrumproxybind` listener, else 0 | restart | satd | Scripthash subscriptions per client across its Electrum connections. Loopback exempt unless through a PROXY listener. `0` disables. |
| `electrumrequesttimeout` | 30 | restart | satd | Per-request handler timeout (seconds). Past it the client gets a `request timed out` error under the request's `id` (one per request in a batch) and the connection is closed; the connection keeps its slot until the handler's work ends. |
| `electrummaxconnsperip` | 12 | restart | satd | Most connections per IPv4 address or IPv6 /64 (an IPv6 host usually holds a whole /64; ElectrumX groups sessions by subnet too), over the plain and TLS listeners together (Fulcrum's `max_clients_per_ip`). One past it is closed at accept and takes no `electrummaxconns` slot. Loopback (`127.0.0.0/8`, `::1`) is exempt, so onion clients arriving from the local Tor daemon are not capped together; with `electrumproxyprotocol=1` it counts the PROXY header's client instead and nothing is exempt. `0` disables. |
| `electrumidletimeout` | 600 | restart | satd | Close a connection that completes no request for this many seconds (ElectrumX's `SESSION_TIMEOUT`). Notifications sent to it and part of a line do not count. `0` keeps idle connections open. |
| `electrummaxbatchrequests` | 345 | restart | satd | Max requests per JSON-RPC batch line; a batch over it is refused whole. Sparrow sends up to 250 `get_merkle` calls in one batch. 345 is Fulcrum's default. |
| `electrummaxreplybytes` | 16777216 | restart | satd | Max bytes in one JSON-RPC batch reply; a batch over it is answered with one `response too large` error. 16 MiB clears Sparrow's largest page and a batch with the largest possible transaction. |
| `electrummaxbroadcastpackagetxs` | 25 | restart | satd | Max txs per `blockchain.transaction.broadcast_package`. |
| `electrumfeehistogramttl` | 10 | restart | satd | TTL (seconds) for the `mempool.get_fee_histogram` cache. |
| `electrumbanner` | `powered by satd <ver>` | restart | satd | Override for `server.banner`. |
| `electrumservername` | `satd-electrs-electrumx-compatible/<ver>` | restart | satd | Name reported by `server.version` and `server.features.server_version`. The default carries `electrs` and `electrumx` compatibility tokens because Electrum clients feature-detect by matching on this string (Cake Wallet probes silent-payment tweaks only when it contains `electrs`; Sparrow batches only when it contains `electrumx`). Affects the Electrum surface only — the P2P user agent stays `/satd:<ver>/`. |
| `stratum` | off | restart | satd | Run the Stratum V1 solo-mining server. Refused on signet. See [Stratum Mining Server](stratum.md). |
| `stratumbind` | `127.0.0.1:3333` | restart | satd | Bind the plaintext Stratum listener. A non-loopback address needs `stratumtlsbind` or `stratumallowplaintextremote=1`. |
| `stratumtlsbind` | none (conventional port 4333) | restart | satd | Bind the Stratum TLS listener (requires cert+key). |
| `stratumtlscert` | none | restart | satd | PEM TLS certificate (or full chain) for the Stratum server. |
| `stratumtlskey` | none | restart | satd | PEM TLS private key for the Stratum server. |
| `stratummtls` | false | restart | satd | Require mutual TLS on the Stratum TLS listener. |
| `stratummtlsclientca` | none | restart | satd | PEM CA bundle to verify client certs when `stratummtls=1`. |
| `stratummtlsclientallow` | any CA-signed | restart | satd | Allowlist of accepted client-cert CN/DNS-SAN values. |
| `stratumaddress` | none | restart | satd | Payout address for a miner whose username is not a valid address for this network. |
| `stratumdifficulty` | 10000 mainnet, 1000 testnet, 1 regtest | restart | satd | Initial Stratum share difficulty. |
| `stratummaxconns` | 64 | restart | satd | Hard cap on simultaneous Stratum connections across both listeners. |
| `stratumallowplaintextremote` | false | restart | satd | Accept a non-loopback `stratumbind` with no TLS listener. |
| `stratumv2bind` | none | restart | satd | Bind the Stratum V2 listener (Noise-encrypted; requires `stratum=1`). |
| `stratumv2key` | `<datadir>/stratum_v2.key` | restart | satd | Stratum V2 authority key file, created if absent. Back it up with the datadir: miners pin the key. |
| `stratumv2maxchannels` | 16 | restart | satd | Channels one Stratum V2 connection may open. |
| `stratumv2jd` | false | restart | satd | Serve Stratum V2 Job Declaration on the V2 listener (requires `stratumv2bind`). |

## Storage / pruning / reindex

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `prune` | 0 (no pruning) | restart | core | Prune block data to target size in MB. |
| `pruneopreturn` | 0 (off) | restart | satd | Strip OP_RETURN payloads from stored blocks more than N blocks deep (minimum 288; `1`/`all` = 288). Blocks are still fully validated; the node stops serving historical blocks (NODE_NETWORK_LIMITED). One-way: see [OP_RETURN data pruning](disk-footprint.md#opreturn-data-pruning). |
| `pruneopreturnpeers` | limited | restart | satd | What a stripping node serves to peers. `limited`: only the last 288 blocks, as a pruned Core node. `intact`: any block it still holds intact, at any depth; `notfound` for stripped ones. Both advertise only NODE_NETWORK_LIMITED. |
| `pruneopreturnsize` | 4096 | restart | satd | Strip only OP_RETURN outputs whose scriptPubKey is at least this size. Bytes, or with a suffix: `k`/`M` (1000s), `KiB`/`MiB` (1024s). |
| `restoreopreturns` | 0 (off) | restart | satd | Download the blocks OP_RETURN pruning stripped again, from peers that keep every block, until none is left; the node then serves the full chain (NODE_NETWORK) without a restart. Refused with any `pruneopreturn*` option. Does nothing on a node with no stripped block. See [Restoring stripped blocks](disk-footprint.md#restoring-stripped-blocks). |
| `reindex` | off | restart | core | Rebuild block index and chain state from block files on disk. Set in the config file, it rebuilds on every start, as in Core: remove it once the rebuild is done. |
| `reindexchainstate` | off | restart | core | Rebuild the UTXO set from existing block files (Core `-reindex-chainstate`). Same rule in the config file as `reindex`. |
| `upgradechainstate` | off | restart | satd | Rebuild the UTXO set from the block files, unprompted, when the datadir's chainstate schema is older than this satd's or a previous rebuild did not finish; otherwise nothing. Safe to leave on. Pruned nodes are refused (they must resync), and a newer schema is never downgraded. The app-store packages set it. |
| `checkblockindex` | off (on for regtest) | restart | core | Audit block-index / active-chain consistency at startup (Core `-checkblockindex`). |
| `dbcache` | 450 MB (or `auto`) | restart | core | Total write-cache size in MB, or `auto` for adaptive sizing within host memory and the node's memory cgroup limit. |
| `storageprofile` | ssd | restart | satd | Storage class for chainstate tuning: `ssd` (aliases `nvme`, `fast`) or `hdd` (aliases `rotational`, `slow`). Any other value refuses startup. |
| `prefetchworkers` | CPU cores | restart | satd | Number of IBD prefetch worker threads. |
| `maxahead` | 50000 | restart | satd | Max blocks ahead during IBD: number, `N%`, or `all`. |
| `maxopenfiles` | 2048 | restart | satd | RocksDB `max_open_files` cap; `-1` = unlimited. |
| `rocksdbbackgroundjobs` | from `storageprofile` | restart | satd | Override RocksDB `max_background_jobs` (advanced). |
| `rocksdbsubcompactions` | from `storageprofile` | restart | satd | Override RocksDB `max_subcompactions` (advanced). |
| `rocksdbwalmb` | from `storageprofile` | restart | satd | Override RocksDB `max_total_wal_size` in MB (advanced). |
| `compactiondiagintervalsecs` | 60 (`0` disables) | restart | satd | Per-CF pending-compaction diagnostic log interval. |
| `compactionintervalsecs` | 1800 (`0` disables) | restart | satd | Periodic forced-compaction interval in seconds. |
| `compactionl0at` | 16 | restart | satd | Force chainstate compaction when L0 SST count ≥ N. |
| `ibdl0pauseat` | 64 (`0` disables) | restart | satd | Pause the IBD connector when chainstate L0 SST count ≥ N. |
| `stallwatchdogsecs` | 300 (`0` disables) | restart | satd | Stall-watchdog forensic-dump threshold (seconds without tip advance, connector progress or script inputs verified). |
| `stallabortsecs` | 300 | restart | satd | Additional grace after the forensics dump before `abort()`. |
| `shadowqueuesize` | 4194304 | restart | satd | Shadow-verification queue capacity. |
| `shadowqueuemb` | 128 (`0` disables) | restart | satd | Memory the shadow-verification queue may hold, in MiB; work past it is dropped. |
| `shadowworkers` | 4 | restart | satd | Shadow-verification worker threads. |

## Mining

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `blockmaxweight` | 4000000 | restart | core | Maximum block weight for templates, coinbase reserve included (Core's `-blockmaxweight`). Applies to `getblocktemplate`, `generatetoaddress` / `generatetodescriptor` and Stratum jobs (not to `generateblock`, whose caller lists the transactions, as in Core); a transaction package that would bring the template to the cap is left out, as in Core. Above 4,000,000 is refused at startup; below the 8,000 WU coinbase reserve is raised to it, which leaves room for no transactions. `getblocktemplate`'s `weightlimit` still reports the consensus limit, as Core's does. |
| `blockmintxfee` | 1 sat/kvB | restart | core | Minimum fee rate for a transaction (judged with its package) to enter the block template. A bare integer is sat/kvB; a decimal is BTC/kvB, Bitcoin Core's spelling (`0.00001` = 1000 sat/kvB). |
| `blockversion` | computed | restart | core | Regtest only, as in Core: the version stamped on block templates. Ignored on other networks. |
| `par` | unset | restart | core | Script-verification threads (Core name). When `shadowworkers` is unset, a positive value sets the shadow-verification worker count. It does not size the connect path. |

## Node attestation (NAP)

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `nap` | off | restart | satd | Publish Node Attestation Protocol attestations: enables `createnapattestation`, `submitnapattestation`, `listnapattestations` and `removenapattestation`, keeps the attestations submitted in `<datadir>/nap/attestations.dat` and its journal `attestations.journal`, serves the valid ones to peers that ask, and advertises the experimental `NODE_NAP` service bit (bit 30). See [Node Attestation (NAP)](nap.md). |
| `napaggregator` | off | restart | satd | Collect Node Attestation Protocol attestations from publishers over P2P: pulls from connected peers that advertise `NODE_NAP` and opens short `nap-pull` connections to the ones the address book knows, verifies what they serve, keeps the set in `<datadir>/nap/aggregate/aggregate.dat`, and enables `listnapaggregate`, `getnapreport` and `exportnapsnapshot`. Independent of `nap`. See [Node Attestation (NAP)](nap.md#aggregating). |
| `napaggregatormax` | 1000000 | restart | satd | With `napaggregator`, the most attestations the collected set holds; 0 is no limit. When full, coin-and-key pairs new to the set are refused and counted (`listnapaggregate`'s `full`); pairs already held still take newer attestations. A set already larger, after the limit is lowered, keeps what fits. |
| `napmaxattestations` | 0 (no limit) | restart | satd | With `nap`, the most attestations the store holds. A submission that would add one more is refused (`-26`, `store-full`); replacing a stored one is allowed. A store already larger, after the limit is lowered, is kept whole. |
| `napstorerecover` | off | restart | satd | With `nap`, an attestation store that does not read back at startup is renamed, `attestations.dat` and `attestations.journal` each with a `.bad-<unix time>` suffix, with a warning, and the node starts with an empty one. Off: startup fails, naming the file. |

## Events

(satd-specific event bus. The `eventszmq*` keys configure satd's own ZMQ
socket, which carries the event envelope; for Bitcoin Core's ZMQ topics, use
the `zmqpub*` keys in [Bitcoin Core ZMQ](#bitcoin-core-zmq) below.)

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `eventsnodeid` | auto (persisted to `<datadir>/node_id`) | restart | satd | Stable per-node identifier (32-char hex) stamped on events envelopes. |
| `eventsregion` | none | restart | satd | Optional region tag (≤8 ASCII bytes) on events envelopes. |
| `eventsgrpcbind` | off | restart | satd | host:port to bind the events gRPC streaming server. |
| `eventsgrpclocalbind` | none | restart | satd | Repeatable. An extra events gRPC listener beside `eventsgrpcbind`, for a gateway or reverse proxy on the same host: same service, same `eventsgrpcauth`, the server-wide `eventsgrpcmaxconns` and `eventsgrpcmaxsubscriptions` shared with the main listener, but always plain h2c (never TLS, even with `eventsgrpctlscert` set). Must be a loopback address distinct from `eventsgrpcbind`; requires `eventsgrpcbind`. |
| `eventsgrpcallowremote` | false | restart | satd | Permit `eventsgrpcbind` on a non-loopback address (requires `eventsgrpcauth` or `eventsgrpcmtls`; with `eventsgrpcauth`, also requires `eventsgrpctlscert`/`eventsgrpctlskey` so the bearer token is never sent in cleartext). |
| `eventsgrpcauth` | false | restart | satd | Require bearer tokens (`stream:subscribe`) on events gRPC (requires `authfile`). |
| `eventsgrpcmaxconns` | 64 (`0` disables) | restart | satd | Hard cap on simultaneously-open events gRPC connections. |
| `eventsgrpcmaxsubscriptions` | 256 (`0` disables) | restart | satd | Hard cap on concurrent events gRPC `Subscribe` and `Watch` streams. |
| `eventsgrpctlscert` | off | restart | satd | PEM TLS certificate. Set with `eventsgrpctlskey` to terminate TLS in-process on the `eventsgrpcbind` listener (no separate TLS bind). |
| `eventsgrpctlskey` | off | restart | satd | PEM TLS private key (required with `eventsgrpctlscert`). |
| `eventsgrpcmtls` | false | restart | satd | Require mutual TLS (client certificates). Requires `eventsgrpctlscert`/`key` and `eventsgrpcmtlsclientca`. |
| `eventsgrpcmtlsclientca` | off | restart | satd | PEM CA bundle verifying client certs when `eventsgrpcmtls=1`. |
| `eventsgrpcmtlsclientallow` | empty (any CA-signed cert) | restart | satd | Allowlist of accepted client-cert CN / DNS-SAN values (repeatable, comma-separated). Requires `eventsgrpcmtls=1`. |
| `eventsgrpctlshandshaketimeout` | 30 | restart | satd | Per-handshake timeout (seconds) for the events gRPC TLS surface. |
| `streamws` | off | restart | satd | host:port for the streaming JSON-over-WebSocket + SSE transport (`/ws` + `/sse`). |
| `streamwsallowremote` | false | restart | satd | Permit `streamws` on a non-loopback address (requires `streamwsauth`). |
| `streamwsauth` | false | restart | satd | Require bearer tokens (`stream:subscribe`) on `streamws` (requires `authfile`). |
| `streamwsmaxconns` | 256 | restart | satd | Hard cap on simultaneously-open `streamws` connections. |
| `streamwsmaxsockets` | 1024 | restart | satd | Hard cap on open sockets on the `streamws` listener, counted at accept before any request is parsed and held until the socket closes, so an open WebSocket keeps its slot; over the cap a socket is dropped. `streamwsmaxconns` is taken inside the handlers and never sees a socket that sends nothing. `0` disables. A keep-alive connection idle for 30 s between requests is closed (an open `/ws` or `/sse` stream is not idle). |
| `streamwsmaxsubscriptions` | 256 | restart | satd | Hard cap on watch-set entries per `streamws` connection. |
| `streamwsmaxmessagebytes` | 262144 | restart | satd | Cap on a single inbound WebSocket message/frame in bytes. |
| `streammaxresyncblocks` | 10000 (`0` disables) | restart | satd | Max blocks the watch matcher re-scans in one catch-up after lagging. |
| `streamprefixminbits` | 8 | restart | satd | Minimum bit-length for a privacy-preserving script-prefix watch. |
| `streamprefixmaxbits` | 32 | restart | satd | Maximum bit-length for a script-prefix watch (range `[min, 32]`). |
| `eventszmqbind` | off | restart | satd | ZMQ endpoint for the events PUB sink. |
| `eventszmqhashtx` | on when bound | restart | satd | Enable the Core wire-format `hashtx` topic. |
| `eventszmqhashblock` | on when bound | restart | satd | Enable the Core wire-format `hashblock` topic. |
| `eventszmqmpevict` | on when bound | restart | satd | Enable `mpevict` topic (mempool eviction w/ reason; JSON). |
| `eventszmqmpreplace` | on when bound | restart | satd | Enable `mpreplace` topic (RBF replacement; JSON). |
| `eventszmqmpconfirm` | on when bound | restart | satd | Enable `mpconfirm` topic (mempool tx confirmed; JSON). |
| `eventszmqnodeevent` | on when bound | restart | satd | Enable `nodeevent` topic (full envelope JSON). |

## Bitcoin Core ZMQ

Bitcoin Core's ZMQ notifications, with Core's messages byte for byte. Each
address key may be given more than once; every value is a notifier, and
notifiers on the same address share a socket. `unix:<path>` binds a Unix
socket (reported as `ipc://<path>`); `ipc://<path>` is also accepted. An
address that cannot be bound turns ZMQ off and the node keeps running, as in
Core; an address with one `:` and an invalid port stops startup. See
[Bitcoin Core ZMQ compatibility](streaming.md#bitcoin-core-zmq-compatibility)
for what each topic publishes and the ordering guarantee.

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `zmqpubhashblock` | off | restart | core | Publish each new tip's hash on `hashblock` at `<address>` (not during initial block download). |
| `zmqpubhashtx` | off | restart | core | Publish the txid of each mempool admission and of each transaction in a connected or disconnected block on `hashtx`. |
| `zmqpubrawblock` | off | restart | core | Publish each new tip's serialized block on `rawblock` (not during initial block download). |
| `zmqpubrawtx` | off | restart | core | Publish each mempool admission and each transaction in a connected or disconnected block, serialized with its witness, on `rawtx`. |
| `zmqpubsequence` | off | restart | core | Publish `sequence` records: `C`/`D` for a connected/disconnected block, `A`/`R` with the mempool sequence number for a mempool admission/removal. |
| `zmqpubhashblockhwm` | 1000 | restart | core | Outbound high-water mark of the `hashblock` notifiers, in messages per subscriber; 0 is unlimited. A value that is not a number reads as 0 and a negative one keeps 1000, as in Core. |
| `zmqpubhashtxhwm` | 1000 | restart | core | As `zmqpubhashblockhwm`, for `hashtx`. |
| `zmqpubrawblockhwm` | 1000 | restart | core | As `zmqpubhashblockhwm`, for `rawblock`. |
| `zmqpubrawtxhwm` | 1000 | restart | core | As `zmqpubhashblockhwm`, for `rawtx`. |
| `zmqpubsequencehwm` | 1000 | restart | core | As `zmqpubhashblockhwm`, for `sequence`. |

A socket shared by several topics takes the first one's high-water mark, in
the order the table lists them. On top of it, a subscriber with more than
256 MiB of unsent messages loses further ones until it catches up.

## Webhooks / notifications

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `blocknotify` | none | restart | core | Shell command run on each new best block; `%s` is replaced by the block hash. Commands run serially on a dedicated subscriber task; a slow hook never stalls block connection, because notifications coalesce instead. The command body is not logged (it may embed credentials). |
| `alertnotify` | none | restart | core | Shell command run on each *new* node warning; `%s` is replaced by the warning text. Deduped by warning id (a repeated condition fires once, not per repeat). One-shot events such as `deep_reorg` have no standing condition to dedupe, so they are rate-limited instead: one exec per minute per event id, reporting the **worst** occurrence in the window rather than the first. Runs serially like `blocknotify`. Live from the start of chain loading, so warnings raised during startup (a `-reindex` that halts or ends short) fire it too. See [Observability → Node-health alerts](observability.md#node-health-alerts). |
| `startupnotify` | none | restart | core | Shell command run once after the node finishes starting up (no `%s`). Detached, so a slow hook does not delay startup. Prefer a systemd `ExecStartPost=`. |
| `shutdownnotify` | none | restart | core | Shell command run once at the start of a graceful shutdown, before the final flush (no `%s`). Bounded by `maxshutdownsecs` so a hung hook can't wedge teardown. Prefer a systemd `ExecStopPost=`. |
| `reorgwebhook` | none | hot | satd | HTTP(S) endpoint receiving a POST on reorg detection. |
| `reorgwebhooksecret` | none | hot | satd | HMAC-SHA256 secret signing webhook bodies via `X-Satd-Signature`. |

## Health alerts

Thresholds for the node-health detectors. Each raises a `status` event on the
[Streaming Consumption API](streaming.md) and an entry in `getwarnings` (which
also fires `alertnotify`) when its condition is entered, and retracts both when
it recovers. Every one is hot-reloadable — retuning an alert should not need a
restart, since you are usually retuning it *because* it is firing.

Set a threshold to `0` to disable that detector. See
[Observability → Node-health alerts](observability.md#node-health-alerts) for
the taxonomy and the details each event carries.

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `alertfile` | none | path restart, contents hot | satd | TOML file describing outbound alert webhooks. Must be mode `0600` — it holds signing secrets. The *path* is read once at startup; the file's *contents* are re-read on every SIGHUP, so a hook can be added, edited, or removed live. A parse error keeps the last-good hook set. See [Observability → Alert webhooks](observability.md#alert-webhooks). |
| `alerttipstallseconds` | `3600` (`0` on regtest) | hot | satd | Raise `tip_stall` after this many seconds with no connected block. Defaults to disabled on regtest only, where blocks exist just when a test mines them and an idle chain is normal; every other network — test networks included — keeps the hour, since going an hour without a block is not an ordinary property of thin hashrate the way a shallow reorg is. *Not* suppressed during initial block download — `is_initial_block_download()` compares the tip header's timestamp against the wall clock rather than tracking sync progress, so a node that was caught up and then wedged re-enters it precisely when you need paging. A node that is genuinely syncing moves its tip continuously and so never crosses the threshold: the detector watches the tip itself, not just block-connected notifications, because the block-download path connects without emitting any. Cleared the moment a block connects — or, if the tip moved without a notification, or you raise this value past the current tip age, on the next detector poll. |
| `alertdiskfreemb` | `10240` | hot | satd | Raise `disk_low` below this many MiB free on the blocks directory (or the data directory when `blocksdir` is not split out). Clears at 1.5× the floor, or as soon as you lower the floor below the current reading. |
| `alertmempoolfullpct` | `90` | hot | satd | Raise `mempool_congested` at this percentage of `maxmempool`. Clears below 75 % of the raise line, or as soon as you raise the threshold above the current occupancy. Values above 100 are clamped. |
| `alertpeerfloor` | `3` (`0` on regtest; capped by the `-connect=` count) | hot | satd | Raise `peer_floor` below this many connected peers (inbound + outbound). The count must hold for 60 s in either direction, so ordinary peer churn does not page you, and it does not raise until 90 s after startup or the first peer, whichever is sooner. Defaults to disabled on regtest only, where a node with no peers is normal; **signet keeps the floor** — set `alertpeerfloor=0` explicitly on a deliberately isolated signet node. When `connect=` is set the default drops to that many peers (never above `3`), since `connect=` suppresses DNS and fixed seeds and the node can never exceed the addresses you named — an explicit value here still overrides it. |
| `alertreorgdepth` | `3` (`10` on test networks, `0` on regtest) | hot | satd | Emit the one-shot `deep_reorg` event for a reorg that rolls back at least this many blocks. Depth 3 is an incident on mainnet and ordinary on a chain with thin, volatile hashrate, so signet/testnet/testnet4/testnet5 default to `10` — above the 6-confirmation convention, so a reorg that invalidated something a wallet called final still reports. Regtest defaults off: its test suites reorg deliberately. |

> **Note.** The `*notify` shell hooks (`blocknotify`, `alertnotify`,
> `startupnotify`, `shutdownnotify`) exist for drop-in Bitcoin Core
> compatibility and quick scripts. They are best-effort shell execs with no
> delivery guarantee, no replay, and no reorg awareness. To build on satd, use
> the [Streaming Consumption API](streaming.md) (gRPC, WebSocket, or ZMQ): it
> is reorg-safe, offers durable cursor replay, and is decoupled from
> consensus. For lifecycle actions, prefer your service manager (systemd
> `ExecStartPost=` / `ExecStopPost=`). satd honors these four hooks. Only
> `walletnotify` is unsupported: satd is keyless, so watch scripts via the
> streaming or Esplora API. A node started with any of these hooks logs this
> guidance at startup.

## MCP

(satd-specific; Model Context Protocol server.)

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `mcp` | off | restart | satd | Enable the MCP server. |
| `mcpport` | none | restart | satd | Enable the MCP HTTP transport on this port. |
| `mcpbind` | `127.0.0.1` | restart | satd | MCP HTTP bind address (non-loopback requires auth + TLS). |
| `mcpcert` | none | restart | satd | PEM TLS certificate for the MCP server (enables HTTPS; requires `mcpkey`). Required for any non-loopback bind. |
| `mcpkey` | none | restart | satd | PEM TLS private key for the MCP server (requires `mcpcert`). |
| `mcpmtls` | false | restart | satd | Require mutual TLS on the MCP listener (requires `mcpcert`/`mcpkey` + `mcpmtlsclientca`). |
| `mcpmtlsclientca` | none | restart | satd | PEM CA bundle that client certs must chain to when `mcpmtls`. |
| `mcpmtlsclientallow` | any | restart | satd | Allowlist of accepted client-cert CN / DNS-SAN values. |
| `mcpauth` | false | restart | satd | Require bearer tokens (`mcp:*`, or `mcp:read` for the read-only tools) on the MCP HTTP server (requires `authfile`). |
| `mcpallowremote` | false | restart | satd | Permit a non-loopback MCP HTTP bind (requires `mcpauth` + TLS). |
| `mcpallowedhost` | loopback only | restart | satd | Extra `Host` values the MCP listener accepts, as `host` or `host:port` (repeatable, comma-separated). Loopback names are always accepted. Required to reach MCP by hostname. |

## Metrics / health

| Key | Default | Reload | Compat | Description |
|---|---|---|---|---|
| `metricsport` | none | restart | satd | Enable Prometheus `/metrics` + `/healthz` + `/readyz` on this port (unauthenticated). |
| `metricsbind` | `127.0.0.1` | restart | satd | Metrics/health HTTP bind address. The listener serves at most 64 connections at once and closes one that sends no request head within 30 s. |
| `metricstlsbind` | none | restart | satd | Also serve the metrics/health endpoints over TLS on this `addr:port` (requires `metricsport`, cert and key). |
| `metricstlscert` | none | restart | satd | PEM certificate for the metrics TLS listener. |
| `metricstlskey` | none | restart | satd | PEM private key for the metrics TLS listener. |
| `metricsmtls` | false | restart | satd | Require a client certificate on the metrics TLS listener (requires `metricsmtlsclientca`). |
| `metricsmtlsclientca` | none | restart | satd | PEM CA bundle client certs must chain to when `metricsmtls=1`. |
| `metricsmtlsclientallow` | any | restart | satd | Allowlist of accepted client-cert CN / DNS-SAN values on the metrics TLS listener. |
| `statuspage` | `0` | restart | satd | Serve the [status page](observability.md#status-page) at `/status`, `/status.json` and `/status.js` on the metrics listener. Requires `metricsport`. |
| `statusadvertise` | none | restart | satd | Repeatable, one per surface. `<surface>=<url>`, where surface is `electrum`, `esplora`, `rpc` or `mcp`: a connection string the status page shows, e.g. `electrum=ssl://node.local:50002`. |

---

## Unsupported Core keys: skipped vs rejected

A Core v30 option satd doesn't [honor](#how-satd-reads-configuration) is handled
one of two ways so that an existing `bitcoin.conf` still drops in.

### Skipped with a warning (the node still starts)

Recognized Core v30 options satd doesn't implement, but that are safe to skip,
are ignored with a startup `WARN` line; the node boots without them. The
warning names the satd equivalent where one exists. This covers the long tail:

| Key(s) | Warning guidance |
|---|---|
| `rest` | satd ships native Esplora REST instead of Core's `/rest/`; enable with `-esplora` (on by default). |
| `peerbloomfilters` | BIP37 unsupported (privacy/DoS); use BIP157/158 (`-blockfilterindex`/`-peerblockfilters`). |
| `natpmp` | satd doesn't implement PCP/NAT-PMP port mapping; configure port forwarding externally. (`upnp` was removed in Core v29 and is rejected as unknown, as in Core v30.) |
| `debuglogfile`, `shrinkdebugfile`, `printtoconsole`, `logratelimit` | satd logs to stdout/journald; no `debug.log`. |
| `logtimemicros` | satd's logger always emits sub-second timestamps; there is no seconds-only mode, so the option has no effect. Use `-logtimestamps=0` to drop timestamps entirely. |
| `maxorphantx` | Removed in Core v30 too. |
| `wallet`, `walletdir`, `walletnotify`, … | satd is keyless (no wallet); use external wallets + PSBT, and watch scripts via the streaming/Esplora API. |
| `coinstatsindex`, `loadblock`, `checkblocks`/`checklevel`, `maxsigcachesize`, `printpriority`, `txreconciliation`, `persistmempoolv1`, `acceptstalefeeestimates`, `settings`, `daemonwait`, `rpcdoccheck`, … | Recognized Core v30 options satd does not implement; skipped (generic warning). |

### Rejected at load (fail-closed)

A small set stays fatal, because silently skipping them would mislead you
about the node's security, exposure, or privacy posture. Each rejects with an
actionable message:

| Key(s) | Reason |
|---|---|
| `i2psam`, `i2pacceptincoming` | I2P is out of scope; skipping would route traffic over clearnet instead of the privacy network you configured. Tor is satd's anonymity network (`-proxy`/`-onion`/`-torcontrol`). |

### Typos

A key that is neither a satd option nor a known Core v30 option is rejected at
load as a likely typo. This is what stops a mistyped `rpcusser=` from silently
disabling authentication. The same rule catches Core v31+ keys: the
compatibility surface is frozen at v30, so a key Core only added later is
treated as unknown until the pin is bumped.

> **Note.** "Supported" means the commonly used Core v30 operator surface,
> with semantics pinned to Core v30 (not later releases). The long tail is
> skipped with a warning rather than honored. To consume node events from your
> own software, use the [Streaming Consumption API](streaming.md) instead of
> the `*notify` hooks or RPC polling.

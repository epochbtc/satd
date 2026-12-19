# Rust SDK (`satd-events-client`)

`satd-events-client` is the async Rust client for the [Streaming Consumption
API](streaming.md). The gRPC contract is fully specified and a generated tonic
client exists, but the generated client is raw. Every consumer otherwise
hand-writes the same channel wiring, `authorization` metadata injection, cursor
capture and persistence, lag recovery, reconnect with backoff, and, for prefix
watches, local re-filtering. The SDK absorbs all of that behind a small typed
surface. A consumer can watch outpoints in ten lines instead of a hundred.

It is the recommended way to consume the streaming API from Rust. Go consumers
have a full-parity sibling in the [Go SDK (`satdevents`)](go-sdk.md); every
other language uses the gRPC/WebSocket surface directly against the
[`.proto`](https://github.com/epochbtc/satd/blob/master/satd-events-proto/proto/satd/events/v1/events.proto)
contract.

> **Note.** [Getting Started: Consuming Events](streaming-tutorial.md) walks
> the whole sequence, from connect through firehose, durable watch, and prefix
> privacy, one runnable step at a time. This chapter is the per-method
> reference it links back to.

## Crate layout

The wire types are generated once in `satd-events-proto`, a thin tonic/prost
crate shared by the node's server and this client. The SDK therefore pulls in
no server glue: no `node` crate, no RocksDB. On top of the proto crate,
`satd-events-client` depends on `tonic`, `prost`, `tokio`, `tokio-stream`,
`thiserror`, `tracing`, an optional `bitcoin`, and (for the `socks` feature)
`tokio-socks` and `hyper-util`.

```toml
[dependencies]
satd-events-client = "0.6"
```

> **Note.** The crate is not yet on crates.io. Until the published release
> lands, depend on it via git and read its API docs locally:
>
> ```toml
> satd-events-client = { git = "https://github.com/epochbtc/satd", branch = "master" }
> ```
>
> ```sh
> cargo doc -p satd-events-client --no-deps --all-features --open
> ```

The default build includes the `bitcoin` feature, which provides the
prefix-watch re-filter and the scripthash helpers. For a minimal dependency
tree that hands you raw bytes to filter yourself:

```toml
satd-events-client = { version = "0.6", default-features = false }
```

Note that this also drops the default-on `tls` feature, which is not merely a
smaller dependency tree — it is a plaintext-only client. Keep `tls` unless the
node is genuinely reachable over loopback only:

```toml
satd-events-client = { version = "0.6", default-features = false, features = ["tls"] }
```

## Connecting

```rust,ignore
use satd_events_client::{StreamClient, SubscribeOptions, Categories, Event};

let mut client = StreamClient::builder("https://node:50051")
    .tls()
    .bearer_token(token)     // sent as `authorization: Bearer …` on every call
    .keepalive_default()     // http2 keepalive matching the server (30s/20s)
    .connect()
    .await?;
```

The bearer token is honored only when the server enforces auth
(`-eventsgrpcauth`). The client's `Debug` impl redacts the token and never
prints TLS key material.

### A token requires an encrypted endpoint

`connect()` returns `StreamError::InsecureCredential` for a bearer token
combined with a non-`https://` endpoint, rather than putting the credential on
the wire in the clear. Anyone who captures the token can subscribe to the
firehose and register watches; on a Tier 2 scan-key watch the same stream also
carries BIP 352 scan secrets, which disclose which outputs belong to the
receiver.

tonic selects TLS from the URI scheme alone, so `https://` is the thing that
decides — a scheme-less `node:50051` is plaintext even with `.tls()` called (and
is rejected for that separately).

For loopback and test harnesses, `insecure_bearer_token(token)` is the same
thing with the risk accepted explicitly. It is a separate method rather than a
flag so the unsafe choice has to be named at the call site, and so that
switching back to `bearer_token` cannot silently leave the waiver behind.

## TLS / mTLS

The default `tls` feature encrypts the transport, so neither the token nor the
event stream crosses the network in the clear. The node terminates TLS
natively (`eventsgrpctlscert`/`eventsgrpctlskey`; see the
[Streaming chapter](streaming.md)).

```rust,ignore
// Public-CA server: trust the bundled Mozilla roots.
let client = StreamClient::builder("https://node.example:50051")
    .tls()
    .bearer_token(token)
    .connect()
    .await?;

// satd node with its own (self-signed) CA: pin it.
let ca = std::fs::read("node-ca.pem")?;
let client = StreamClient::builder("https://10.0.0.5:50051")
    .tls_ca_pem(ca)
    .tls_domain("node.example")          // when connecting by IP / through a proxy
    .bearer_token(token)
    .connect()
    .await?;

// Mutual TLS (server set with `eventsgrpcmtls=1`): present a client certificate.
let client = StreamClient::builder("https://node.example:50051")
    .tls_ca_pem(std::fs::read("node-ca.pem")?)
    .tls_client_identity(std::fs::read("client-cert.pem")?, std::fs::read("client-key.pem")?)
    .connect()
    .await?;
```

`tls_ca_pem` pins exactly that authority; the bundled public roots are then
not used. Plain `tls()` uses the public roots. TLS uses the `ring` rustls
provider. For a plaintext-only minimal build, depend with
`default-features = false`.

In a build without the `tls` feature, no endpoint is encrypted — including an
`https://` one. tonic gates its own https handling behind its `tls` feature, so
without it an `https://` URI opens a plain TCP connection and speaks cleartext
h2c rather than failing. `bearer_token()` therefore refuses *every* endpoint in
such a build; if you need a token, keep the `tls` feature.

## Through a SOCKS5 proxy (Tor)

`socks5_proxy(addr)` opens every connection the client makes, reconnects
included, through a SOCKS5 proxy at `host:port` (also accepted as
`socks5h://host:port`). The endpoint's host name goes to the proxy
unresolved, so the proxy does the lookup: that is what reaches a node behind
an onion service through Tor's SOCKS port, and no DNS query for the node
leaves the machine.

```rust
let client = StreamClient::builder("http://<56 characters>.onion")
    .socks5_proxy("127.0.0.1:9050") // Tor; Tor Browser listens on 9150
    .bearer_token(token) // no TLS needed: Tor encrypts the circuit
    .connect()
    .await?;
```

Tor encrypts the circuit to an onion service, so `bearer_token` accepts an
`http://` endpoint when it is a v3 onion address and the proxy is a loopback IP
address (`127.0.0.1`, not `localhost`). The proxy must be Tor, which the SDK
cannot check: another SOCKS proxy on the machine, such as `ssh -D`, may look the
onion name up in DNS and send the token to whatever answers.
A proxy on another machine (a Tor container with its own address, for example)
would get the token in the clear, so that still needs TLS or
`insecure_bearer_token`, as does any other host name. An `https://` endpoint with TLS works through the
proxy too, with TLS end to end inside the proxied connection. No proxy
authentication is sent. `connect_timeout` bounds the connect to the proxy and
its handshake as well. The method comes with the `socks` feature, on by
default; `default-features = false` drops it.

## Firehose: `subscribe`

```rust,ignore
let mut events = client.subscribe(SubscribeOptions {
    categories: Categories::MEMPOOL | Categories::CHAIN,
    from_cursor: persisted_cursor, // durable replay anchor; None = forward-only
    since_seq:   None,             // forward-only dedup within the broadcast window
}).await?;

while let Some(event) = events.message().await? {
    match event {
        Event::BlockConnected { height, .. } => println!("block {height}"),
        Event::MempoolEnter { txid, fee, vsize, .. } => { /* … */ }
        Event::Lagged { resume_cursor, .. } => { /* reconnect from resume_cursor */ }
        _ => {}
    }
}
```

`Event` is a flat enum mirroring the proto `oneof body`, so you `match`
instead of unwrapping nested `Option`s. As confirmed events flow, the stream
captures their durable `Cursor`, and `events.cursor()` returns the latest.
Persist it and present it again as `from_cursor` to resume exactly where you
left off — persist the cursor of the last event you have **finished
processing**, since anything written ahead of the work it stands for is skipped
outright after a crash. `resilient_subscribe` (below) does that sequencing for
you.

## Durable firehose: `resilient_subscribe`

For a long-lived consumer, `resilient_subscribe` wraps the firehose in a
`ResilientSubscription` that handles the failure modes:

```rust,ignore
use std::sync::Arc;
use satd_events_client::{ResilientConfig, FileCursorStore, Event};

let config = ResilientConfig::new()
    .cursor_store(Arc::new(FileCursorStore::new("/var/lib/app/satd.cursor")));

let mut sub = client.resilient_subscribe(opts, config);
loop {
    match sub.next().await? {
        Event::ReplayGap { resume_height, first_height } => {
            // replay was clamped: blocks (resume_height, first_height) were
            // skipped; full-resync them from another source
        }
        event => handle(event),
    }
}
```

What it absorbs:

- **Reconnect with backoff.** Transport errors and clean server closes trigger
  an exponential-backoff reconnect (`Backoff`, capped, optionally bounded by
  `max_retries`). `next()` returns `Err` only on a permanent failure or
  exhausted retries.
- **Cursor persistence, committed on poll.** Confirmed cursors are written to a
  `CursorStore`. The default is `NoopCursorStore`; use `FileCursorStore` for
  restart-durable resume, or your own impl over a database. A reconnect and a
  process restart both resume from the stored anchor. A delivered event's cursor
  is persisted only when you call `next()` again — an implicit ack — so the store
  never advances past an event you have not finished handling, and a crash
  mid-processing replays it. That makes delivery **at-least-once, not
  at-most-once**: dedup on your side if you need exactly-once. `commit()` writes
  the pending anchor before a clean shutdown, so the last event handled is not
  replayed on the next start.
- **Lag recovery.** Under the default `LagPolicy::AutoResume`, a `Lagged`
  notice becomes a reconnect from its `resume_cursor`. `LagPolicy::Surface`
  hands the notice to you instead.
- **Replay-truncation detection.** The server clamps a far-behind cursor's
  replay to the most recent `MAX_REPLAY_BLOCKS` (10,000) blocks. When that
  happens, the SDK emits a synthetic `Event::ReplayGap` before the first
  replayed block, naming the skipped range, so you can full-resync it rather
  than silently receiving a gap.
- **`instance_id` handling.** The full cursor replays verbatim. On a restart
  mismatch the server discards a stale `mempool_seq`; confirmed (height)
  replay is unaffected.

## Watches: `watch`

`watch` opens the bidirectional stream and returns a `WatchHandle` plus the
event stream. The handle has a typed helper for every watch kind. Empty inputs
are no-ops, and dropping the handle tears the stream down.

```rust,ignore
let (watch, mut events) = client.watch().await?;

watch.add_scripts([(scripthash, Some(100_000))]).await?;  // per-script min_value floor (sat)
watch.add_outpoints([(txid, vout)]).await?;
watch.add_tx_lifecycle([txid], AutoClose::AtDepth(6)).await?;
watch.add_depth_alarms([txid], [1, 3]).await?;            // cross product txids × depths
watch.add_descriptor(descriptor, /*gap*/ 20, /*start*/ 0).await?;  // multipath <0;1> ⇒ 2×gap scripts
watch.add_script_prefixes([(prefix_bytes, 16)]).await?;   // privacy-preserving prefix
watch.set_categories(mask).await?;
watch.set_cursor(cursor).await?;                          // mid-stream re-anchor (best-effort)
watch.remove_scripts([scripthash]).await?;                // releases quota immediately
```

The helpers absorb some sharp edges of the wire protocol:

- **Depth alarms versus lifecycle.** `add_tx_lifecycle` sends an empty
  `min_depths`, which the server reads as a lifecycle add. `add_depth_alarms`
  sends the depths and filters out `depth < 1` client-side, so an all-invalid
  call is a true no-op rather than an accidental lifecycle add.
- **`min_value` floors.** The floors run parallel to the scripthashes. A
  `None` floor delivers everything, a floor of 0 also delivers everything, and
  a non-zero floor suppresses matches below it server-side, symmetric across
  funding and spend sides.
- **`set_cursor` reports its outcome in-band.** `Ok(())` means the re-anchor
  was sent, not that it ran. The server answers on the event stream with
  exactly one `Event::CursorAccepted { clamped, earliest_replayed, .. }`
  (admitted and replaying; `clamped` flags an authoritative replay-window gap)
  or `Event::CursorRejected { reason, .. }` with reason `RateLimited`,
  `ConcurrentReanchor`, `EmptyCursor`, or `NoSource`. Drive your catch-up off
  those events rather than treating `Ok(())` as success, or use
  `resilient_watch` (below), which does this for you.

## Durable watch: `resilient_watch`

`watch` gives you the raw bidirectional stream; `resilient_watch` wraps it the
way `resilient_subscribe` wraps the firehose, plus the extra work the `Watch`
stream needs. The watch-set is per-connection: when the stream drops, the
server discards your watch-set and quota leases, so a bare reconnect comes
back blind.

`ResilientWatch` closes that gap:

- **Watch-set mirror.** It records every `add_*` / `remove_*` /
  `set_categories` you make and re-registers the whole set on each reconnect.
  You keep calling the same typed helpers, now on `ResilientWatch`.
- **Re-anchor off the deterministic result.** After re-registering, it
  `set_cursor`s to the persisted high-water mark and drives catch-up off the
  in-band ack. A transient `CursorRejected` (`RateLimited` /
  `ConcurrentReanchor`) is backed off and retried in place. A
  `CursorAccepted { clamped: true, .. }` or a terminal reject (`NoSource`) is
  surfaced so you can resnapshot; that path is the exception, not the everyday
  fallback.
- **Cursor persistence and backoff.** It reuses the same `CursorStore` and
  `Backoff` as `resilient_subscribe`, committing confirmed cursors on poll.

```rust,ignore
use satd_events_client::{ResilientWatchConfig, FileCursorStore, Event, AutoClose};
use std::sync::Arc;

let config = ResilientWatchConfig::new()
    .cursor_store(Arc::new(FileCursorStore::new("/var/lib/app/watch.cursor")));
let mut watch = client.resilient_watch(config);

// Register interest once; it is replayed automatically across reconnects.
watch.add_scripts([(scripthash, None)]).await?;
watch.add_tx_lifecycle([txid], AutoClose::AtDepth(6)).await?;

loop {
    match watch.next().await? {
        // `descriptors` attributes a descriptor-derived hit back to its
        // descriptor + (branch, derivation_index) (empty for a direct watch).
        Event::ScriptMatched { txid, descriptors, .. } => { let _ = descriptors; }
        Event::CursorAccepted { clamped: true, earliest_replayed, .. } => {
            // Authoritative gap: full-resync confirmed history below
            // `earliest_replayed` from another source.
        }
        Event::CursorRejected { reason, .. } => { /* escalate to a resnapshot */ }
        _ => {}
    }
}
```

It is single-task, like `ResilientSubscription`: interleave watch-set edits
with `next()` calls from one task, reacting to a match and then adjusting the
watch-set. A descriptor replays from its latest `(gap_limit, start)`, so
advance `start` to slide the window across reconnects; the server reconciles
the slid window. `remove_descriptor(descriptor)` drops the descriptor and
releases every scripthash whose last owner it was. A script shared with a
direct add or another descriptor stays.

### Watch-set loader

The mirror above is authoritative only when you build the watch-set once at
startup and never change it during the process lifetime. Often the watch-set
has a durable source of truth outside the wrapper: a database table, a config
file, an upstream service. The mirror is then a cache of that truth, and two
gaps open. A process restart starts with an empty mirror, so there is nothing
to replay. And a change to the truth while the stream is down (an entity
added, removed, or rekeyed through your own API) leaves the mirror stale until
the next in-process edit happens to touch it.

`watch_set_loader` closes both gaps. It runs once after every (re)connect,
before the event stream resumes, and rebuilds the canonical set from your
truth into a fresh `WatchSetBuilder`. The first events after a reconnect land
on a fully populated subscription, and a restart rehydrates from truth instead
of from an empty mirror:

```rust,ignore
use satd_events_client::{ResilientWatchConfig, FileCursorStore, WatchSetBuilder};
use std::sync::Arc;

let db = Arc::new(my_watch_db());
let config = ResilientWatchConfig::new()
    .cursor_store(Arc::new(FileCursorStore::new("/var/lib/app/watch.cursor")))
    .watch_set_loader({
        let db = db.clone();
        move |builder: WatchSetBuilder| {
            let db = db.clone();
            async move {
                // Query the source-of-truth and declare the canonical set.
                for row in db.load_watched_scripts().await? {
                    builder.add_scripts([(row.scripthash, row.min_value)]);
                }
                Ok(())
            }
        }
    });
let mut watch = client.resilient_watch(config);
```

Semantics:

- **Canonical on every connect.** The loaded set replaces the mirror. You can
  still call `add_*` / `remove_*` for live edits within the current
  connection, but the next reconnect re-derives the set from the loader. Your
  truth, not the accumulated in-process edits, is the record across
  reconnects. Persist a hot-add to your truth and the loader picks it up on
  the next connect.
- **The cursor is independent.** Resume still comes from the `CursorStore` /
  `from_cursor`. The re-anchor runs after the loaded set is registered,
  exactly as without a loader.
- **Loader errors are transient.** A failure maps to
  `StreamError::WatchSetLoader` and is backed off and retried on the next
  connect. A momentary outage of your source of truth must not crash an
  at-least-once consumer.

`WatchSetBuilder` exposes the declarative `add_*` / `set_categories` surface.
There is no `remove_*`, because you are building a complete set into an empty
mirror. Omit the loader and behavior is exactly the mirror replay described
above.

#### Reloading mid-stream: `reload()`

The loader fires on every reconnect. Sometimes the durable truth changes while
the stream is up: a bulk import writes rows outside your hot-add path, an
admin rotates keys, or an operator wants the wire to match truth now.
`reload()` re-runs the loader and pushes the freshly loaded set as a single
atomic `SetWatchSet`:

```rust,ignore
let summary = watch.reload().await?;   // ReloadSummary { added, removed, unchanged, applied }
tracing::info!(?summary, "watch-set realigned with truth");
```

- **One atomic replace, server-reconciled.** `reload()` sends the whole
  desired set in one `SetWatchSet` message. The server reconciles it under its
  watch-set lock, by effective scripthash coverage (descriptors expanded). The
  client never sends a computed `Add*`/`Remove*` delta, so no message ordering
  can strand coverage or over-charge at quota. An item watched in both the old
  and new set is kept without a re-registration, even if its mechanism changes
  (a direct script becoming descriptor-covered, or the reverse), so the
  matcher sees no gap. Quota is all-or-nothing on the whole target.
- **Deterministic result.** The outcome arrives in-band on `next()` as
  `Event::WatchSetReplaced { added, removed, unchanged }` with the server's
  authoritative counts, or
  `Event::WatchSetRejected { reason, required, quota }`. `reason` is
  `QuotaExceeded` (the target does not fit quota; shed and retry),
  `CapExceeded` (more entries than the per-connection cap, which applies even
  with no quota; shed and retry), or `Malformed` (the server could not parse
  an element of the snapshot; this is a client bug, and retrying the same set
  will not help). In every case the live set is left unchanged. The
  `ReloadSummary` returned by `reload()` carries advisory client-side counts;
  the `Event` is the source of truth.
- **Atomic with respect to your task.** `&mut self` serializes `reload()`
  against your `add_*` / `next()` on the single task.
- **Disconnected defers, never errors.** With the stream down there is nothing
  to apply now. The mirror is still updated, and the next reconnect's loader
  re-registers it. `ReloadSummary::applied` tells you which happened.
- Returns `ReloadError::NoLoader` if no loader is configured, or
  `ReloadError::Loader` if the loader itself fails. A loader failure is
  surfaced, not retried; you decide whether to call again.

`reload()` reuses the wrapper's backoff, cursor re-anchor, and loader
plumbing, so there is no need to drop and rebuild the wrapper to force a full
re-push.

## Prefix watches (privacy-preserving)

A prefix watch registers a coarse `bits`-bit prefix of `sha256(scriptPubKey)`.
The server delivers every transaction in that `2^-bits` bucket, so it learns
only the bucket, never your exact script. You filter the decoys out locally.
`PrefixWatcher` (the `bitcoin` feature) is that filter:

```rust,ignore
use satd_events_client::{PrefixWatcher, Event};

let mut watcher = PrefixWatcher::new();
watcher.watch_script(&my_script_pubkey);

let (watch, mut events) = client.watch().await?;
watch.add_script_prefixes(watcher.prefixes(16)).await?;   // dedup'd bucket set

while let Some(event) = events.message().await? {
    if let Event::PrefixMatched(m) = event {
        let hits = watcher.filter(&m)?;     // decodes raw_tx, recomputes sha256(spk)
        for f in &hits.funding { /* true output match */ }
        for s in &hits.spending { /* true spend match */ }
        if hits.has_unresolved() {
            // spend-side prevout the server didn't retain (mempool below the
            // `full` tier): resolve the outpoint yourself before concluding
            // non-match; never treat absent as zero
        }
    }
}
```

`prefixes(bits)` derives the deduplicated bucket set to register; scripts
sharing a bucket collapse to one. `filter` returns only genuine matches plus
the outpoints it could not resolve locally. It never issues a precise
follow-up fetch, which would re-leak the interest the bucket exists to hide.
See the [Streaming API chapter](streaming.md) for the `streamprevoutmeta`
retention tiers, which govern what the spend side carries.

## Errors

`StreamError` classifies the conditions that stop forward progress. The
`Lagged` notice is not among them; it is a normal, recoverable `Event`. Use
`StreamError::is_retryable()` to decide whether to back off and retry
(`Connect`, transient transport codes, `QuotaExhausted`) or give up
(`PermissionDenied`, a bad URL or token, client-side argument errors).
`Unauthenticated` is reported non-retryable: re-auth and reconnect rather than
blind-retrying the same token. `QuotaExhausted` is treated as retryable
because both of its causes, the subscription cap and the per-principal rate
limit when a stream is opened, are transient.

A watch add the server refuses is not an error. It arrives on `next()` as
`Event::WatchAddRejected`, which names the kind, the reason (`QuotaExceeded`,
`RateLimited`, `CapExceeded`, `PermissionDenied` or `Malformed`), the numbers
behind it and the refused items; none of those items is watched. An add that
registers produces no event.

`ResilientWatch` treats a `RateLimited` refusal as transient: it keeps the items
in its mirror, re-sends them after `retry_after_secs` (or the backoff delay, if
longer), and absorbs the event. Only when an item has used up the backoff
budget (`Backoff::max_retries`) is the event handed on. Then, and for every
other reason, the refused items leave the mirror before the event reaches you,
so a reconnect does not re-register them (a refused descriptor slide falls back
to the window the server kept). Re-add them yourself if you want another try.

## Stability & versioning

The crate's version is the satd version it was released with (it inherits the
workspace version), and it follows [semver](https://semver.org/). Pick an SDK
whose minor version is at or below your node's: `satd-events-client` 0.6 is
built for satd 0.6 and works unchanged against 0.7, 0.8 and later nodes, which
only add fields and event kinds within `schema_version` 1.

Each time `subscribe` or `watch` opens a stream, the SDK reads the version
the node advertises in its `satd-version` response header and compares it with
its own:

| Node | Result |
|---|---|
| Same or newer | Opens silently. |
| One minor version behind | Opens and logs a `tracing` warning (target `satd_events_client::compat`), once per client per node version. |
| Two or more minor versions, or a major version, behind | Refused with `StreamError::NodeTooOld`. |
| Different event schema | Refused with `StreamError::SchemaMismatch`. |

A node older than 0.6.0 sends no header and counts as 0.5. The warning means
"upgrade the node": features added after the node's release are unavailable,
and request fields it does not recognise are ignored. For a rolling upgrade
where clients go first, `StreamClient::builder(..).allow_old_node()` turns
`NodeTooOld` into the same warning. Nothing bypasses a schema mismatch. Both
errors are non-retryable, so the resilient layers surface them instead of
reconnecting. `StreamClient::node_version()` returns what the node last
advertised. The full rule is in
[`STABILITY_POLICY.md`](https://github.com/epochbtc/satd/blob/master/STABILITY_POLICY.md#streaming-api--sdk-compatibility).

The generated wire types are
re-exported under `proto`, so you can pin to the schema directly when a typed
helper does not yet cover your case. The minimum supported Rust version
(**MSRV**) is 1.93; an MSRV bump is treated as a minor-version change. The
underlying gRPC contract is the [streaming spec](streaming.md).

## Examples

Runnable examples live in
[`satd-events-client/examples/`](https://github.com/epochbtc/satd/tree/master/satd-events-client/examples):
`firehose_tail`, `resilient_tail`, `resilient_watch`, `watch_outpoints`,
`descriptor_wallet`, `lifecycle_alarms`, `prefix_privacy`, `health_watch`, plus
`tls_tail` and `mtls_tail` over an encrypted transport.

`health_watch` is the alerting shape: subscribe with `Categories::STATUS`,
track raise/clear pairs to hold "what is wrong right now", and route by
severity so a condition your build predates still reaches the right place.

```sh
cargo run -p satd-events-client --example resilient_tail -- http://127.0.0.1:50051 /tmp/satd.cursor
cargo run -p satd-events-client --example resilient_watch -- http://127.0.0.1:50051 /tmp/satd-watch.cursor
cargo run -p satd-events-client --example tls_tail -- https://node.example:50051 ./node-ca.pem
cargo run -p satd-events-client --example health_watch -- http://127.0.0.1:50051
```

# sat-tui

`sat-tui` is the operator dashboard for satd: a curses-style terminal UI
that connects over JSON-RPC and shows what the node is doing. It is
read-only. The TUI cannot change node state. Bitcoin Core ships no
equivalent surface.

This document is the reference for what the TUI shows. It is not a
walkthrough. For guidance on what to look at first, see
[Observability & Metrics](observability.md).

## Running

`sat-tui` is built as part of the workspace and ships in every release
tarball alongside `satd` and `sat-cli`.

```sh
sat-tui                        # mainnet, default RPC port (8332)
sat-tui --regtest              # regtest, port 18443
sat-tui --testnet              # testnet, port 18332
sat-tui --testnet4             # testnet4, port 48332
sat-tui --testnet5             # testnet5, port 18352
sat-tui --signet               # signet, port 38332
sat-tui --signet --signetchallenge=<hex>   # a custom signet
```

### Authentication

Same precedence as `sat-cli`:

1. `--rpcuser` + `--rpcpassword` if both provided.
2. Cookie file at `--rpccookiefile` if provided.
3. Auto-detected cookie under `--datadir` (default `~/.bitcoin`) for the
   active network.

If the cookie rotates while the TUI is running, for example because satd
restarted, the RPC client re-reads the cookie file and retries once. If
the retry also fails, the TUI falls back to the "Connecting to satd…"
splash.

### Other CLI flags

| Flag | Default | Meaning |
|---|---|---|
| `--rpcconnect <host>` | `127.0.0.1` | RPC host. |
| `--rpcport <port>` | per-network default | Override the auto-detected port. |
| `--datadir <path>` | `~/.bitcoin` | Used to locate the cookie file. |
| `--rpcuser <user>` | (none) | Userpass auth (with `--rpcpassword`). |
| `--rpcpassword <pass>` | (none) | Userpass auth (with `--rpcuser`). |
| `--rpccookiefile <path>` | auto | Override cookie path. |
| `--signetchallenge <hex>` | (none) | A custom signet's challenge. Its cookie is in `signet_<message start>`, as satd and Bitcoin Core name the directory. |

The TUI exits cleanly on `q` or `Ctrl-C` and restores the terminal mode.

## Connection states

Before any view is shown, `sat-tui` is in one of three connection states:

- **"Connecting to satd…"** (yellow, centered): RPC is unreachable, or
  has returned only failures so far. Common during cold start, satd
  restart, or misconfigured auth.
- **Startup splash**: satd is up but still starting (header scan,
  reindex, address-index backfill). The splash is sourced from satd's
  `getstartupinfo` RPC; see [Startup splash](#startup-splash) below.
- **Active view**: `getblockchaininfo` succeeded and one of the four
  main views is rendered.

A red `✕ stale` indicator in the title bar means the last successful
poll is more than about 3 seconds old. It means RPC is degraded right
now. The TUI recovers on its own when polling resumes.

## Views

There are four main views, a fifth while the node has NAP on, plus a
startup splash and three modal overlays.

The active view is auto-selected from chain state (`is_ibd`): the IBD
view during initial block download, the Steady view once synced. Press
`1` / `2` / `3` / `4` (and `5`, see [NAP view](#nap-view-5)) to force a
view. Press the same key again to return to auto-detect.

### Startup splash

Shown while satd is in startup (header scan, reindex, address-index
backfill). The splash is one panel:

| Field | Meaning |
|---|---|
| **Phase** | Current startup phase (e.g. `reindex_scan`, `reindex_connect`, `headers`, `verify`). |
| **Status** | Free-form human-readable description from satd. |
| **Gauge** | Progress through the current phase, 0–100%. |
| **Elapsed** | Wall-clock time since this phase began. |
| **Rate** | Items per second: blocks, headers, or whatever the phase iterates over. |
| **ETA** | Estimated remaining time for this phase only, not whole startup. |

ETAs cover one phase at a time because per-item costs differ sharply
between phases. During a reindex, the header scan and the block replay
proceed at unrelated rates, so a whole-startup estimate would mislead
until the replay dominates.

### IBD view (`1`)

Shown while the node is in initial block download. Five panels stacked
vertically:

#### Title bar
Chain name, satd version, `is_ibd` indicator.

#### Progress block
- **Blocks / target**: connected blocks vs. the highest block any peer
  has advertised.
- **blk/s**: blocks connected per second, EMA-smoothed.
- **hdr/s**: headers received per second.
- **ETA**: server-side estimate from satd's `getibdprogress` RPC.
  Per-block validation cost varies about 50× across history, from early
  empty blocks to modern weight-bound blocks. A naive "blocks remaining
  ÷ blk/s" calculation is wildly wrong, especially in the first few
  hundred thousand blocks.
- **Peers**: connected peer count.

#### Block map
A bitmap of download state per block group (one cell ≈ many blocks):

| Glyph | Color | Meaning |
|---|---|---|
| `█` | green | **Connected**: validated and in the chain. |
| `░` | cyan | **Downloaded**: on disk, waiting for sequential connection. |
| `▓` | yellow | **In flight**: requested from a peer, not yet received. |
| `·` | dim | **Pending**: queued for download, not yet requested. |

A healthy IBD shows a leading wave of `█` followed by `░`, with a
narrow `▓` band at the frontier. Long stretches of `▓` mean a peer is
slow or unresponsive. Long stretches of `·` mean the node is
bandwidth-bound or short on peers.

#### Sync rate + stats

Two sparklines (about 90 seconds of history):

- **blk/s connected** (yellow): rate of blocks fully validated.
- **blk/s downloaded** (cyan): rate of blocks pulled from peers, all
  peers summed.

Plus a stats panel: Headers, Connected, Stored, In-Flight, Remaining.

#### Peers table

| Column | Meaning |
|---|---|
| **Addr** | Peer IP and port. |
| **Agent** | Subversion string (`/Satoshi:25.1.0/`, `/satd:0.1.0/`, …). |
| **Recv** | Blocks received from this peer this session. |
| **Assigned** | Blocks currently assigned to this peer for download. |
| **Rate** | Per-peer blk/s, EMA-smoothed. Shows `—` below 0.1 blk/s. |

`Up` / `Down` highlights a row.

#### Peer behaviour

On a satd that serves [`getpeerbehavior`](./peer-behavior.md), polled
about every 5 seconds, both peers tables (this one and the Steady
view's) show what the node judged about each peer:

- **Flags**, a 7-cell column right of **Agent**, holds the peer's flag
  codes: `C` crawler, `S` spy, `F` fingerprint mismatch, `A` addr abuse,
  `H` height lie, `N` notfound pattern, `T` stalling. One flag is
  yellow; `S`, or two flags or more, is red; no flag leaves it empty. On
  a terminal too narrow for every column, Flags takes the place of
  **Recv**.
- `≠` after the agent means the handshake matches another
  implementation than the one the user agent names. The agent is the
  peer's own text, escaped before it is drawn.
- `Enter` opens the **Peer detail** overlay for the highlighted row:
  connection type, transport (`v1` / `v2`), how long it has been
  connected, the claimed agent, the observed family (with its
  confidence, the family the agent claimed on a mismatch, or `unknown;
  the user agent names core (claimed)` when no row matched), the
  handshake commands, each flag with its evidence (`key=value`), and the
  raw counters. `Esc` (or `q`) closes it.
- `f` toggles a filter showing only flagged peers; the table title then
  reads `Peers (N connected, M flagged)`.
- An [alt-slot](./peer-behavior.md#alt-slots) peer carries `alt` ahead
  of its codes in the Flags column, `alt*` for a fallback; the overlay
  names the rule it matched and how far its user agent was trusted, and
  the Chain view's Peer clients panel adds an `alt-slots: M matched, F
  fallback` line while any are connected.

A node without the method answers "method not found": the column, the
marker, the overlay and the filter key are not shown, and the tables are
as described above. The flag thresholds are provisional; see
[Peer Behaviour Flags](./peer-behavior.md).

### Steady view (`2`)

Default view once `is_ibd=false`. Six stacked panels.

#### Title bar
Health dot, uptime.

| Symbol | Meaning |
|---|---|
| `● ready` (green) | Polling is fresh, node is at tip. |
| `○ syncing` (yellow) | Polling is fresh, node is catching up a small lag. |
| `✕ stale` (red) | Last poll is older than about 3 s. RPC may be degraded. |

#### Chain + Latest block (split)

Chain (left half):

- **Height**: current tip height.
- **Difficulty**: raw difficulty value.
- **Hash Rate**: network hashrate from `getmininginfo` (H/s).
- **Last Block**: seconds since the tip block's timestamp. More than an
  hour is unusual.

Latest block (right half):

- **Hash**: tip hash, truncated.
- **Txs**: transaction count.
- **Size / Weight**: bytes / weight units.
- **Fees**: total miner fees collected (BTC).
- **Avg Rate**: average effective fee rate across all txs (sat/vB).

#### Mempool + Fees (split)

Mempool (left half):

- **Txs**: unconfirmed transactions. While a transaction-filtering policy
  is loaded, the quarantined count follows (`12,345  +87 quarantined`): the
  first number, like **Size**, covers the transactions the node relays and
  mines, and leaves the quarantined ones out.
- **Size**: total bytes.
- **Min Rate**: current mempool minimum fee. `0.0` is the default, the
  min-relay floor of about 1 sat/vB. A non-zero value means the mempool
  is full and is evicting low-fee txs. New txs need at least this rate
  to enter.
- **Tx Rate**: transactions per second over the last month of blocks, from `getchaintxstats` with its default window.
- **Size distribution**: bar chart of transactions per vbyte bucket (0,
  100, 250, 500, 1k, 5k, 10k, 50k+), each bar labelled with its lower edge
  and its count. The bar heights are on a log scale, so a bucket of a few
  transactions stays visible next to one of tens of thousands; read the
  counts, not the heights, to compare buckets.

Fees (right half), fee tier estimates from `estimatefees`
(mempool.space convention):

- **High**: next-block target (1-block confirmation), shown as
  `default / median`, for example `5.0 / 6.0`. The first figure is the
  node's default answer, the rate at the 75% point of the projected next
  block (Core's economical); the second is its `conservative` answer, the
  block's median (or the recent-blocks estimate when that is higher),
  close to what mempool.space quotes as high priority.
  The bar is the default. A node that gives no median shows the default
  alone.
- **Medium**: about 30 minutes (3-block target).
- **Low**: about 1 hour (6-block target).
- **None**: economy / min-relay floor.
- **Mode**: the estimator's data source: `historical`, `mempool`, or
  `blend`.
- **Confidence**: `high` (green) / `medium` (yellow) / `low` (red), for
  the High tier specifically.

#### UTXO + Network (split)

UTXO (left half):

- **UTXOs**: total unspent outputs.
- **Total**: sum of UTXO values (BTC).
- **Supply**: fraction of the 21M cap. Asymptotic; never reaches 100%.
- **Age distribution**: bar chart of UTXOs by age, from
  `gettxoutsetinfo`: <1h, 1h–1d, 1d–1w, 1w–1mo, 1mo–6mo, 6mo–1y, 1y–3y,
  3y+. Log-scaled heights with the count on each bar, as above. The four
  youngest buckets are exact counts. The four older ones are estimated from
  1000-block chunks, so they can be off by up to a chunk's worth of coins
  at each edge. After upgrading an existing datadir the node builds its
  exact counts with a one-time background scan; until it finishes, the
  heading reads **Age Distribution: (est.)** and the four youngest bars are
  yellow.

Network (right half):

- **Peers**: inbound and outbound counts.

#### Peers table
Same controls as IBD's table; columns differ:

| Column | Meaning |
|---|---|
| **Addr** | Peer IP:port. |
| **Agent** | Subversion. |
| **Height** | Peer's best-known block height. |
| **Recv** | Total bytes transferred with this peer. |

The Flags column, the `≠` marker, the detail overlay (`Enter`) and the
flagged-peers filter (`f`) work as in the IBD view; see
[Peer behaviour](#peer-behaviour).

#### Services row

A single line summarizing satd's wallet-server surfaces, sourced from
`getserverstatus` and `getsatdindexinfo`:

```
addr-idx <state>   [sp-idx <state>]   esplora <state>   electrum <state>
```

The `sp-idx` column appears only when the silent-payment index is
enabled, so nodes not using it keep the three-column row.

Every column's dot follows one rule: green when done or serving, yellow while
work is pending (a sync, backfill, scan or restore, or a pause or wait in
one), red when it failed, dim when off or unknown.

`addr-idx` states:

| Display | Meaning |
|---|---|
| `⬤ synced` (green) | Address-history index is at tip. Esplora and Electrum are safe to serve history. |
| `⬤ syncing` (yellow) | Backfill in progress. Address queries may return partial history. |
| `⬤ backfill pass N/2 XX% (C/S) ETA …` (yellow) | Active backfill with progress. `C/S` is cursor / snapshot height. The `ETA` is omitted for the first few seconds after a start, resume, or daemon restart — it is measured over the current working span, so it has nothing to report until that span has run (see [Disk footprint](./disk-footprint.md)). |
| `⬤ backfill paused …` (yellow) | Backfill paused. Resume with `sat-cli resumeindex address`. |
| `⬭ backfill FAILED — <err>` (red) | Backfill errored. Check `journalctl` or the satd logs. |
| `⬭ off` (gray) | Address index disabled (`-addressindex=0`). |
| `⬭ -` (dim) | Status unknown: older satd, or a transient RPC error. |

`sp-idx` states (BIP 352 tweak index, served via
[`getsilentpaymentblockdata`](./json-rpc-extensions.md#silent-payment-block-data)
and the streaming [`tweaks`](./streaming.md) category):

| Display | Meaning |
|---|---|
| *(column absent)* | Index disabled (`-silentpaymentindex=0`, the default), or a satd too old to report it. Exception: on an older satd with a backfill mid-flight, the backfill itself is proof the index is on, so the column shows (without a percentage — see below). |
| `⬤ synced` (green) | Tweak index is at tip. `getsilentpaymentblockdata` and the streaming `tweaks` category return data. |
| `⬤ syncing` (yellow) | Enabled but not caught up: fresh sync, or a backfill is still owed. Tweak-serving surfaces do not return data yet. |
| `⬤ backfill XX% (C/S) ETA …` (yellow) | Active backfill with progress. `C/S` is cursor / snapshot height, and the percentage is the daemon-reported ratio over the taproot-era walk — **not** `C/S`, which would measure from genesis and overstate progress. Unlike the address index this is a **single** pass, so there is no pass counter. On a satd too old to report the ratio, the counts show with no percentage. |
| `⬤ backfill paused …` (yellow) | Backfill paused. Resume with `sat-cli resumeindex silentpayment`. |
| `⬭ backfill FAILED — <err>` (red) | Backfill errored. Check `journalctl` or the satd logs. |

The silent-payment backfill is CPU-bound and can run for hours on mainnet;
see [Disk footprint](./disk-footprint.md) for measured timings.

`op-prune` and `op-restore` states ([OP_RETURN data
pruning](./disk-footprint.md#opreturn-data-pruning), from
`getblockchaininfo.opreturn_prune`):

| Display | Meaning |
|---|---|
| *(column absent)* | No block is stripped and pruning is off: an ordinary node, or one whose restore has finished. |
| `⬤ op-prune scanning XX% (E/T), N stripped` (yellow) | `pruneopreturn` is on and the worker is still working through the chain: every block below height E examined, of the T past the strip depth. N blocks stripped so far. |
| `⬤ op-prune N blocks stripped` (green) | The worker has caught up (within a few blocks of T) and keeps up with the tip; N blocks are stripped. |
| `⬤ op-prune N blocks stripped, paused (…)` (yellow) | The worker waits for IBD, a reindex or an AssumeUTXO background validation to finish. |
| `⬭ op-prune N blocks stripped, off` (dim) | Pruning is off but N stripped blocks remain; `restoreopreturns` downloads them again. |
| `⬤ op-restore XX% (D/T) P peers ETA …` (yellow) | `restoreopreturns` is downloading: D of the pass's T stripped blocks restored, from P full peers. The percentage and ETA are the daemon's. |
| `⬤ op-restore waiting for … (D/T)` (yellow) | The restore waits for a full peer (`NODE_NETWORK`), for disk space, or for the tip to catch up. |

`esplora` and `electrum` states:

| Display | Meaning |
|---|---|
| `⬭ <bind:port>` (green) | Bound and serving. |
| `(tls <bind:port>)` (cyan) | Electrum TLS bind, additional column. |
| `⬭ off` (gray) | Disabled in config, or auto-disabled (e.g. address index off). |
| `⬭ -` (dim) | Unknown. |

#### Footer
Keybindings hint, plus an unclean-shutdown indicator
(`⚠ unclean shutdown`) if `last_shutdown` from `getsysteminfo` is dirty.

### Mempool view (`3`)

Drill-down on unconfirmed transactions. Five panels, and a sixth, the
quarantine panel, while a transaction-filtering policy is loaded.

#### Title bar
Health dot, uptime.

#### Summary strip
- **Txs**: unconfirmed transaction count.
- **Bytes**: total mempool bytes.
- **Min / Max fees**: feerate range across mempool entries.
- **Δ last Ns**: entries added and removed in the last polling window.

#### Quarantine (only with a filtering policy)

Appears under the summary strip while a ruleset is loaded (see
[Transaction filtering policy](policy.md)). The rest of the view counts
the acting class only, as `getmempoolinfo` does; this panel is where the
transactions the policy holds back show up.

- **Held**: quarantined transactions and bytes, against the
  `quarantinemempool` budget.
- **Confirmed anyway**: quarantined transactions later seen in a block,
  since satd started.
- **Foregone fees**: the fees, above the template floor, of transactions
  withheld from block templates. Relay-only quarantine is still mined, so
  it is not counted.
- **fuel exhausted** (red, only when non-zero): evaluations that ran out
  of fuel and were quarantined fail-safe.
- **⚠ rules withhold Lightning enforcement relay** (only when non-zero):
  see `allowdangerousfilters` in the policy chapter.

| Column | Meaning |
|---|---|
| `rule` | The rule holding the transactions. `(infectious: quarantined ancestor)` holds descendants of quarantined transactions that matched no rule themselves. |
| `held` | Transactions held under the rule. |
| `bytes` | Their serialized size. |
| `sat/vB` | Their fee-rate range. |
| `matched` | Times the rule matched since the ruleset loaded; `-` for a name that is not a rule in the loaded ruleset. |

Rows are ordered by bytes held. Every quarantine rule gets a row, a dimmed
one when it holds nothing; past five rows, the last line counts the rest.

#### Feerate histogram
Bars per feerate bucket (`1–2`, `2–5`, `5–10`, `10–20`, `20–50`,
`50–100`, `100–200`, `200–500`, `500+` sat/vB) with vbyte counts.
Bars are colored by fee tier, matching the Steady view's Fees panel.

#### Trend + Top-N (split)

Trend (left): sparklines for Bytes, Txs, MinFee over about 40 minutes.

Top-N (right): scrollable table of the top 50 unconfirmed txs by
ancestor feerate.

| Column | Meaning |
|---|---|
| `#` | Rank within top 50. |
| `vsize` | Virtual size (vbytes). |
| `anc sat/vB` | Ancestor-adjusted effective feerate. Accounts for CPFP: a low-fee child gets pulled in by a high-fee parent. |
| `A/D` | Ancestor count / descendant count (chain depth in either direction). |
| `age` | Time since the tx entered the mempool. |

`Up` / `Down` scroll.

#### Footer
Keybindings.

### Chain view (`4`)

Long-horizon information that does not change every block. Three rows
of two panels each.

#### Halvings | Retarget

Halvings:

- **Subsidy epoch**: index (0 = pre-first-halving).
- **Subsidy**: current block reward in BTC. Formula `50 >> halvings`,
  saturates at 0 after halving 64.
- **Halving in**: blocks until the next halving.
- **Halving ETA**: estimated wall-clock time at the 10-minute target.
- Progress bar through the current 210,000-block subsidy era.

Retarget:

- **Blocks to retarget**: blocks until the next 2,016-block boundary.
- **Retarget ETA**: wall-clock estimate at the 10-minute target.
- **Block time (epoch)**: observed average seconds per block within the
  current 2,016-block epoch. Empty at the start of an epoch.
- **Δ Est**: predicted difficulty adjustment at the next retarget,
  clamped to ±300% (Bitcoin's hard limit). A positive value means
  blocks arrive faster than the 10-minute target, so difficulty will
  rise.
- Progress bar through the current 2,016-block epoch.

#### Supply | Chain Security

Supply:

- **Issued**: BTC currently in the UTXO set.
- **% issued**: fraction of the 21M cap.
- **Remaining**: `21M − issued`.
- **Inflation: realized / forward**: annualized issuance rate at the
  current subsidy and at the post-next-halving subsidy.

Chain Security:

- **Chain work**: cumulative work, in `log₂(work)` bits. Computed from
  the RPC's 256-bit `chainwork` hex string without materializing the
  full integer.
- **Rewrite at hashrate**: wall-clock seconds for the current network
  hashrate to redo the entire chain's work. Formula
  `2^(bits − log₂(hps))`. This is a back-of-envelope rewrite cost;
  reorgs of any meaningful depth are economically and physically
  infeasible.
- **Network hashrate**: same number as the Steady view's Chain panel.

#### Peer clients | Trivia

Peer clients: distribution of peers by user-agent string. Top 5 agents,
plus an "other" bucket. Useful for spotting an unusually homogeneous
peer set or an unexpected dominant client.

On a node that serves `getpeerbehavior`, the panel counts peers by the
family their handshake matched instead (`core`, `btcd`, `bitcoin-seeder`,
…; `unknown` while a peer's handshake is unsettled or matches no
family): top 4 plus "other", then `fingerprint mismatches: N`. A peer
whose agent names another family is counted under the observed one,
with the claimed family in brackets: `btcd [core]`. A peer whose
handshake matched no row while its agent names a family (`claimed`) is
counted as `unknown [core]`: a claim is never drawn as an observed
family.

Trivia: subsidy era name, halving date, next halving block height.
Light reading.

#### Network survey | Survey detail

A fourth row, drawn only on a node running the
[network survey](./peer-behavior.md#network-survey) (`-peersurvey=1`).
The TUI polls `getpeersurvey` for its aggregate, about every 5 seconds,
and never asks for the per-address rows (`getpeersurvey true`), which
hold peer addresses. With it, it asks for `getpeersurveyuseragents 5`,
the unknown records' most common user agents: peer text, drawn printable
ASCII only, and left out where the node refuses it.

Network survey:

- `1,204 addrs, last 30 d`: the addresses the survey reached that the
  node still keeps (it drops a record not seen for 30 days).
- One bar per family, the 8 largest, then "other", each with its count
  (observed and claimed together) after the name and its share of the
  addresses. A bar is the family's observed addresses (full
  blocks) followed by its claimed ones (dark shade): those no handshake
  row matched whose user agent names the family. `unknown` is a handshake
  that matched no family under a user agent that names none. Fake and
  closed-early addresses (below) are in no family's bar.
- **(fake)** and **(closed early)**: after the family bars, a red row for the
  fake addresses and a grey one for the closed-early addresses, in
  parentheses because neither is a family or a user agent, each
  with its count and share, where there are any. They are in the
  address count, so with them the shares add up to 100 %. A node from
  before these counts gets neither row.
- **non-Core**: the share whose handshake matched a family other than
  Core's. Core's forks, Knots among them, share its networking code and
  count as Core; `unknown` and claimed families are not counted.
- **unknown user agents**: the five most common user agents of the
  records in the `unknown` bar, with their counts, then `other`, from
  `getpeersurveyuseragents`, drawn as the crawl row draws its own.

Survey detail:

- **v2**: the share reached over BIP 324, with the count.
- **mismatches**: the share whose user agent names one family while the
  handshake matches another.
- **claimed**: the share, with the count, of the addresses no handshake
  row matched whose user agent names a family (`claimed` in
  `getpeersurvey`), then the 3 largest such families, each with its share
  and count: the dark part of those families' bars. Drawn only when there
  is one.
- **fake**: the share and count of the
  [fake](./peer-behavior.md#closed-early-and-fake) addresses, then the 3
  largest families they claim.
- **closed early**: the share and count of the addresses whose peer
  closed the survey connection before its handshake was complete,
  usually a node with full inbound slots evicting its newest connection.
  The fake and closed-early lines are drawn for a node that reports them,
  zero or not; an older node reports neither, and for it the TUI takes
  the claimed addresses out of the `unknown` bar, which such a node
  counted them in.
- **top AS**: the 5 autonomous systems with the most addresses, by
  number and share. Without `-asmap` the node knows none.
- **countries**: with the node's `-countryfile`, the 2 largest named
  countries of its totals (`countries` in `getpeersurvey`), each with its
  share, on one line; `none named` when every address is `other`,
  `unknown` or `onion`. Not drawn without a country file.
- **last survey**: when the last survey connection ended, and whether
  it completed or failed at the dial or the handshake.
- **connections**: survey connections since the node started, completed
  (`ok`) and failed.
- **probed**: with `-peersurveyprobes` on, the addresses that carry at
  least one probe outcome.

On a terminal too short for the row it collapses to one line above the
footer: `survey: 1,204 addrs, non-Core 6.1 %, v2 41 %`. The row is not
drawn, and nothing is shown as failing, when the survey is off, when the
node does not serve `getpeersurvey` ("method not found"), and when it
refuses it: the method is operator control, so the read-only listener
and a bearer token without `rpc:write` are refused it. The TUI keeps
polling, so the row appears once the survey runs or the credentials
allow it.

With the [network crawl](./crawl.md) on, the survey opens no connection
and `getpeersurvey` says it is superseded. Where `-peersurvey` was asked
for too, the row is then one line above the footer,
`survey: superseded by the crawl, 1,204 addrs kept`, the records the
survey kept; where it was not, no survey row is drawn.

#### Network crawl | Crawl detail

A row of its own, drawn only on a node running the
[network crawl](./crawl.md) (`-crawl=1`), below the survey's place. The
TUI polls `getcrawlinfo`, which carries counts only, about every 5
seconds, and never asks for `getcrawlnodes` or `dumpcrawlsnapshot`,
whose output holds peer addresses. A family or hold reason the node
names is drawn only when it is a plain word (letters, digits, `_`, `-`),
so no address reaches the screen. With it, the TUI asks for
`getcrawluseragents 5`, the unknown nodes' most common user agents: peer
text, drawn as the Peers table draws a user agent (printable ASCII only,
anything else as `?`). The node serves it to the operator only; over the
read-only listener or with a read-only token the list is not drawn.

Network crawl:

- The crawl's state: **running**; **held**, with each reason (initial
  block download, `-connect`, networking off), when no session may
  start; or **stopped**, after a panic in a crawl task.
- `23,400 in census`: the nodes of the last completed
  [census pass](./crawl.md#census-passes), every node reached during one
  pass over the whole book; the bars below and the Crawl detail panel
  count the same nodes. Before a pass completes it reads
  `21,000 reachable`, the addresses with a completed handshake inside the
  reachable window (`-crawlreachablefor`), and the counts are of those.
- With a census, one line: the pass the counts are of and how long it
  took, the live count (reachable within `-crawlreachablefor`), and how far
  the pass under way is, as `pass 3, 4.4 h; live 7,241; pass 4 25 %`.
- One bar per family, the 8 largest, then "other", each with its count
  after the name and its share of the reachable addresses, and the **non-Core** share, counted as in
  the survey row. As in the survey row, a bar is the family's observed
  addresses in full blocks, then in the dark shade those no handshake
  row matched whose user agent names the family (`claimed` in
  `getcrawlinfo`); the share is of both. The `unknown` bar holds only the
  addresses no family is named for, and fake and closed-early addresses
  are in no family's bar: each has a row of its own after the family
  bars where there are any, as in the survey row, since the reachable
  count includes them. The non-Core share counts observed families only.
- **unknown user agents**: the five most common user agents of the
  addresses in the `unknown` bar, each with its count, then `other` for
  the rest; `(none)` for an address with no observation yet, `(empty)`
  for an empty user agent. A long user agent is cut to the panel. Not
  drawn when there is no unknown address or the node does not serve
  `getcrawluseragents` to this connection.

Crawl detail:

- **ipv4**, **ipv6**, **onion**: the reachable addresses on each network,
  by share and count.
- **v2 + v1**, **v1 only**, **v1 no v2 ad**, **v2 only**, **v2 unchecked**:
  the reachable addresses by transport. A v1-only node did v1 after a
  failed BIP 324 attempt; a "v1 no v2 ad" node did v1 and was never tried
  over BIP 324, as it did not advertise it. A v2-only node did BIP 324 and
  then failed a v1 handshake within the liveness window; an unchecked one
  did BIP 324 and has not had its v1 check yet. The five add up to the
  reachable count.
- **mismatches**: the reachable addresses whose user agent names one
  family while the handshake matches another.
- **claimed**: the share, with the count, of the reachable addresses no
  handshake row matched whose user agent names a family, then the 3
  largest such families: the dark part of those families' bars. Drawn
  only when there is one.
- **fake**: the share and count of the
  [fake](./crawl.md#how-it-tells-implementations-apart) addresses, then the 3 largest
  families they claim.
- **closed early**: the share and count of the reachable addresses whose
  peer closed the crawl's last session before its handshake was complete,
  usually a node with full inbound slots evicting its newest connection.
  The fake and closed-early lines are drawn for a node that reports them,
  zero or not; an older node reports neither, and for it the TUI takes
  the claimed addresses out of the `unknown` bar, which such a node
  counted them in.
- **reached**, **unreached**: crawl sessions since the node started that
  completed a handshake, and that did not.
- **in flight**: sessions open now, clearnet and Tor, against the
  concurrency limits in force.
- **book**: the addresses in the crawl's book, against its cap.

On a terminal too short for the row it collapses to one line above the
footer, below the survey's line if there is one:
`crawl: running, 21,000 reachable, non-Core 1.4 %, v2-only 40`. The row
is not drawn, and nothing is shown as failing, when the crawl is off and
when the node does not serve `getcrawlinfo` ("method not found"); a
refusal is treated as the survey row treats one, though satd serves the
method on the read-only listener and to an `rpc:read` token.

### NAP view (`5`)

The [Node Attestation Protocol](nap.md) as this node runs it. The view is
offered only while the node has `nap=1`, `napaggregator=1`, or both: on
any other node `5` does nothing, and neither the help screen nor the
footer lists it. If the node restarts with both off, the TUI goes back to
the automatic view. The TUI learns this from the replies to the two RPCs
below, which it asks once the node is synced.

It is the only report renderer satd ships. It shows what the node says
and checks nothing itself.

#### NAP panel

- **Publisher**: `on` with how many attestations the node serves and how
  many of them are valid at the tip, or `off`.
- **Aggregator**: `on` with the tip the report was computed at, or `off`.
- **Held / counting / invalid**: attestations the aggregator holds, the
  ones that count at the tip, and those whose signatures failed.
- **UTXO total**: the value of every coin at the tip, which coverage is a
  part of; and the **digest** of the held set.

#### Report

From `getnapreport`. Each key in bold with its participating weight (in
BTC), coverage and the weight of coins that withdrew from it; under it,
its values, heaviest first, with each value's **share** of the key,
weight, coverage and number of coins. Shares and coverage are the node's
parts per million shown as percentages rounded down; weights are the
node's satoshis shown as BTC with all eight decimals, so nothing is
rounded through floating point.

#### Breakdown

For the value selected with `Up` / `Down`: its weight by coin value tier,
anchor age, coin age and script type, each bucket as a share of the value
with its coin count, and the share held by its 10 and 100 heaviest coins.

#### Published

From `listnapattestations`: the first six attestations the node serves,
with outpoint, key, value, anchor height, the coin's value and `valid` or
the rule the attestation fails.

Keys and values are chosen by holders. satd accepts only printable ASCII
in them, but the TUI does not count on the node it talks to: it draws
anything else as `?`, so no escape sequence reaches the terminal.

## Modal overlays

Modals are drawn over the active view. `Esc` or the toggle key closes
them.

### Help (`h` / `?`)
Context-sensitive keybindings for the active view. `Enter` and `f` are
listed in the IBD and Steady views only on a node with `getpeerbehavior`,
as `5` is only while the node has NAP on.

### Reorg history (`r`)
Last 7 days of reorg events from `getreorghistory`. Up to 40 entries.

| Column | Meaning |
|---|---|
| **depth** | Blocks displaced. Colored: 1 = yellow, 2–3 = light red, 4+ = red. |
| **fork height** | Height at which the old and new chains diverged. |
| **old tip / new tip** | Block hashes, truncated. |
| **−N +M blocks** | Disconnected vs. reconnected counts. |
| **age** | Time since the reorg. |

A persistent copy lives at `$datadir/<network>/reorg.log`, in the
network-specific datadir subdirectory. On mainnet the file sits
directly under `$datadir`. satd writes this log whether or not the TUI
is running; the modal is a viewer of it.

### Warnings
A centered overlay (80% × 70%) that appears automatically when
`getwarnings` reports visible warnings. The border is red if any
warning has Error severity, otherwise yellow.

| Field | Meaning |
|---|---|
| `[ERROR]` / `[WARN]` | Severity. |
| **ID** | Warning identifier (cyan). |
| `first seen Ns ago · ×count` | Age and recurrence. |
| **message** | Human-readable description. |

Press `a` to acknowledge and dismiss every currently visible warning
for this session. Press `w` to re-show everything previously dismissed.

Dismissal is per-session. If satd clears a warning ID and re-emits it,
the modal reappears.

## Keybindings

| Key | Effect |
|---|---|
| `q` | Quit. Closes Help / Reorg modal or the Peer detail overlay first if open. |
| `Ctrl-C` | Quit. |
| `h` or `?` | Toggle Help overlay. |
| `r` | Toggle Reorg history. |
| `1` | IBD view (or back to auto). |
| `2` | Steady view (or back to auto). |
| `3` | Mempool view (or back to auto). |
| `4` | Chain view (or back to auto). |
| `5` | NAP view (or back to auto). Only while the node has NAP on. |
| `a` | Acknowledge all visible warnings. |
| `w` | Re-show dismissed warnings. |
| `Esc` | Close Help or Reorg modal, or the Peer detail overlay. |
| `Up` / `Down` | Scroll peers (IBD / Steady / Chain) or top-N (Mempool), or select a value (NAP). |
| `Enter` | Peer detail overlay for the highlighted peer (IBD / Steady). Only on a node with `getpeerbehavior`. |
| `f` | Show only flagged peers, or all again (IBD / Steady). Only on a node with `getpeerbehavior`. |

## Polling and refresh

The TUI does not push commands to satd; it polls. The render loop runs
every 250 ms regardless of polling state, so the UI stays responsive
even when RPC is slow.

| Cadence | RPC calls |
|---|---|
| **1.5 s** | `getblockchaininfo`, `getpeerinfo`, `getmempoolinfo`, `getconnectioncount`, `getsysteminfo`, `getwarnings`. |
| **3 s** | `getibdprogress`. During IBD only; the reply is heavy (full bitmap and per-peer breakdown). |
| **~5 s** | `getsatdindexinfo`, `getserverstatus`, `getnetworkinfo`, `getpeerbehavior`, `getpeersurvey` and `getcrawlinfo` (all three also during IBD, each with its `getpeersurveyuseragents` or `getcrawluseragents`), plus the steady-state batch (`estimatefees`, `getmininginfo`, `getchaintxstats`, `uptime`, `getblockstats`, `getmempoolsummary`, `gettxoutsetinfo`, `getreorghistory`, `getmempoolhistory`, `getpolicyinfo`), and `getquarantineinfo` while `getpolicyinfo` reports a loaded ruleset; and `listnapattestations` and `getnapreport`, which also tell the TUI whether NAP is on. |
| **per epoch** | `getblockhash` + `getblockheader` to anchor the current 2,016-block epoch's start time. Refreshed only when the epoch floor advances. |

If a steady-state RPC has not returned within about 3 s, the title bar
shows `stale`. The view continues to render; the indicator shows that
the data on screen is older than the polling cadence implies.

The health dot tracks the *connection*. A single RPC can fail while the
connection is healthy — an unknown method against an older node, or one whose
reply the node refuses to build — and that failure has its own indicator:
`rpc failing: <method>` in the title bar, naming each method whose last poll
errored. The panel fed by that method keeps its last value rather than
blanking, so the indicator is the only thing distinguishing stale data from
live data.

## Failure modes

| What you see | What it means |
|---|---|
| `Connecting to satd…` | RPC unreachable, returning errors, or only `getstartupinfo` is responding. |
| `rpc failing: <method>` in the title bar | That method's last poll returned an error while the connection stayed up. The panels it feeds are showing their last good value. |
| Auth retry, then `Connecting…` | The cookie rotated and the retry also failed, which is common during a satd restart. Recovers on its own. |
| Stale indicator (`✕ stale`) | Polling is alive but a recent call has not returned. Investigate if persistent. |
| Empty / dashed fields (`—`, `-`) | The RPC backing that field has not returned yet, or returned an error. |
| Warnings modal won't dismiss | The warning is still active in satd. Dismissal is per-session; resolve at the source. |

The TUI does not panic on RPC errors. It shows them and keeps polling.

## See also

- [Observability & Metrics](observability.md) and [Configuration, Tuning &
  Reload](configuration.md): the broader operator surfaces (CLI, RPC,
  observability, tuning).
- [`CORE_DIFFERENCES.md`](https://github.com/epochbtc/satd/blob/master/CORE_DIFFERENCES.md):
  what satd does differently from Bitcoin Core.
- [Esplora REST API](esplora.md): Esplora REST endpoint reference.
- `sat-cli help`: every JSON-RPC method exposed by satd, including the
  ones the TUI uses.

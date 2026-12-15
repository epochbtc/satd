mod alert;
mod config;
mod fast_start;
mod fd_budget;
mod logcontrol;
mod notify;
mod notifyhooks;
mod reload;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Tune jemalloc: return freed pages to the OS faster to reduce RSS bloat.
// Default decay is 10s; under heavy alloc/free churn (LRU eviction, HashMap
// resize) dirty pages accumulate faster than they decay, inflating RSS by 2-3x.
#[allow(non_upper_case_globals)]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static malloc_conf: &[u8] = b"dirty_decay_ms:1000,muzzy_decay_ms:2000\0";

use config::Config;
use config::ConsensusEngine;
use node::chain::Chain;
use node::chain::state::ChainState;
use node::mempool::fee::FeeEstimator;
use node::mempool::pool::Mempool;
use node::rpc::auth::RpcAuth;
use node::storage::Store;
use node::storage::flatfile::FlatFileManager;
use node::storage::rocksdb_store::RocksDbStore;
use node::validation::script::{ConsensusVerifier, RustVerifier, ScriptVerifier, ShadowVerifier};
use std::net::SocketAddr;
use std::sync::Arc;

/// Exit status for "the chainstate on disk is damaged and I will not serve it".
/// Startup uses a bare `exit(1)` for the ordinary refusals — bad config, an
/// unwritable datadir — and this condition needs a different response from an
/// operator (stop, audit, reindex) than those do, so it gets its own code.
const EXIT_CHAINSTATE_DAMAGED: i32 = 3;

/// Watchdog probe over the shared chain state. Uses `is_responsive`
/// (non-blocking try_read on the tip lock) so a wedged writer in
/// connect/disconnect-block suppresses watchdog pings — systemd kills
/// the unit at the WatchdogSec deadline and Restart=always brings us
/// back. Complementary to stall_watchdog: stall_watchdog catches
/// "alive but chain not advancing"; this probe catches "tip lock held
/// by a wedged writer."
struct ChainStateProbe(Arc<ChainState>);

impl notify::WatchdogProbe for ChainStateProbe {
    fn healthy(&self) -> bool {
        self.0.is_responsive()
    }
    fn name(&self) -> &'static str {
        "chainstate"
    }
}

/// Owns the isolated API runtime and tears it down on **any** exit path.
///
/// `main` runs inside the core runtime's `block_on`, so dropping a tokio
/// runtime directly here panics ("Cannot drop a runtime in a context where
/// blocking is not allowed"). `main` also has several early `return`s (e.g.
/// reindex `-stopatheight`), each of which would unwind and drop the
/// runtime. This guard funnels every such drop onto a plain OS thread —
/// where dropping a runtime is allowed — and bounds the wait so a wedged
/// streaming client can't hold shutdown open. (`exit_now` paths
/// skip the destructor entirely, which is fine: no drop, no panic.)
struct ApiRuntimeGuard(Option<tokio::runtime::Runtime>);

impl Drop for ApiRuntimeGuard {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            let _ = std::thread::spawn(move || {
                rt.shutdown_timeout(std::time::Duration::from_secs(5));
            })
            .join();
        }
    }
}

/// Print the operator-facing FATAL block for a tip whose ancestry the
/// chainstate never fully connected. Split out because it is needed twice:
/// once before the reindex replay and once after it, so a replay that
/// rebuilds a hole is caught in the same run rather than on the next start.
/// Whether to refuse startup because the cumulative transaction-count
/// series is incomplete.
///
/// The counts stopped being a `getchaintxstats` nicety in chainstate
/// schema 4: they are the series every index row's ordinal is offset
/// from, and `connect_block` fails closed rather than guess a base.
///
/// The asymmetry is deliberate. A validating-only node keeps the
/// long-standing warn-and-continue — a gap there costs it one wrong RPC
/// field. A node that will *write* index rows must not start, because the
/// rows it writes are indistinguishable from correct ones and nothing
/// downstream could tell that a lookup answered from the wrong
/// transaction.
fn index_refuses_incomplete_chain_tx(complete: bool, txindex: bool, addressindex: bool) -> bool {
    !complete && (txindex || addressindex)
}

/// What to do at startup about the marker an unfinished rebuild left behind
/// (see `node::rebuild_marker`).
#[derive(Debug, PartialEq, Eq)]
enum InterruptedRebuild {
    /// An explicit `-reindex` / `-reindex-chainstate` starts a new rebuild,
    /// which clears whatever the old one left.
    Proceed,
    /// A full `-reindex` interrupted after its wipe had finished: continue it
    /// from what it flushed (#906), on any start.
    ContinueFullReindex,
    /// A full `-reindex` interrupted before its wipe had finished, or by a
    /// satd that did not record whether it had (0.6.0), or at another
    /// chainstate schema: run it again from genesis, on any start.
    RestartFullReindex,
    /// `-upgradechainstate`: restart the chainstate rebuild from genesis.
    RestartChainstateRebuild,
    /// Refuse to start, with this message.
    Refuse(String),
}

/// Decide what a start does with an unfinished rebuild's marker. The UTXO
/// set and indexes on disk end wherever the last durable flush reached, but
/// were stamped complete before the rebuild began, so nothing else would
/// stop them being served as whole.
///
/// A full `-reindex` is finished on any start, whatever the flags: the
/// operator asked for it, it downloads nothing, and refusing would leave a
/// node that a package passing `--reindex` once can never start again. It
/// continues from what it flushed when its marker says the wipe had
/// finished at this chainstate schema, and runs again from genesis
/// otherwise. A chainstate rebuild cannot finish it: the block index itself
/// was being rebuilt, and a chainstate rebuild trusts the block index.
///
/// An interrupted chainstate rebuild refuses a plain start; its flags
/// restart it. An unreadable marker says a rebuild did not finish without
/// saying which, so only an explicit flag (the operator's call) gets past
/// it.
fn interrupted_rebuild_action(
    found: &node::rebuild_marker::Found,
    reindex: bool,
    reindex_chainstate: bool,
    upgradechainstate: bool,
    now_unix: u64,
) -> InterruptedRebuild {
    use node::rebuild_marker::{Found, RebuildKind};
    match found {
        Found::Marker(m) if m.kind == RebuildKind::Full => {
            if m.resumable && m.schema == node::storage::rocksdb_store::CURRENT_SCHEMA_VERSION {
                InterruptedRebuild::ContinueFullReindex
            } else {
                InterruptedRebuild::RestartFullReindex
            }
        }
        Found::Marker(m) => {
            if reindex || reindex_chainstate {
                InterruptedRebuild::Proceed
            } else if upgradechainstate {
                InterruptedRebuild::RestartChainstateRebuild
            } else {
                let prev = m
                    .prev_tip_height
                    .map(|h| format!(" (the tip was at height {h})"))
                    .unwrap_or_default();
                InterruptedRebuild::Refuse(format!(
                    "Error: a chainstate rebuild started by satd {} {}{prev} did not finish: it \
                     was interrupted, or -stopatheight stopped it short of the chain's tip. The \
                     UTXO set and indexes on disk end partway, and satd cannot connect the rest \
                     by itself, so it will not serve them. Restart with --reindex-chainstate to \
                     rebuild them, or set upgradechainstate=1 to let satd restart an unfinished \
                     rebuild by itself.",
                    m.satd_version,
                    describe_ago(now_unix.saturating_sub(m.started_unix)),
                ))
            }
        }
        Found::Unreadable(e) => {
            if reindex || reindex_chainstate {
                InterruptedRebuild::Proceed
            } else {
                InterruptedRebuild::Refuse(format!(
                    "Error: the rebuild marker {} exists, so a rebuild did not finish, but it \
                     cannot be read ({e}). Restart with --reindex-chainstate to rebuild the \
                     chainstate, or with --reindex if the unfinished rebuild was a full one.",
                    node::rebuild_marker::MARKER_FILENAME,
                ))
            }
        }
    }
}

/// Record that a rebuild is starting, before its wipe. Fails closed: a
/// rebuild whose marker cannot be written does not start, since an
/// interruption would then leave nothing to say the result is partial.
///
/// The previous tip height is carried over from an earlier unfinished
/// rebuild's marker when that one saw a higher tip: a restarted rebuild
/// starts from the partial tip the interrupted one left, and the height the
/// operator had before any of this is the useful one to report.
fn write_rebuild_marker(
    net_datadir: &std::path::Path,
    kind: node::rebuild_marker::RebuildKind,
    prev_tip_height: Option<u32>,
    unfinished: Option<&node::rebuild_marker::Found>,
    auth: &node::rpc::auth::RpcAuth,
) {
    let earlier = match unfinished {
        Some(node::rebuild_marker::Found::Marker(m)) => m.prev_tip_height,
        _ => None,
    };
    let marker = node::rebuild_marker::RebuildMarker::now(
        kind,
        node::VERSION,
        node::storage::rocksdb_store::CURRENT_SCHEMA_VERSION,
        prev_tip_height.max(earlier),
    );
    if let Err(e) = node::rebuild_marker::write(net_datadir, &marker) {
        eprintln!(
            "Error: cannot write the rebuild marker {} ({e}); not starting the rebuild. \
             Nothing has been cleared.",
            node::rebuild_marker::path(net_datadir).display()
        );
        auth.cleanup();
        node::shutdown::exit_now(1);
    }
}

/// `path` quoted for a POSIX shell, so the printed command can be pasted.
fn shell_quote(path: &std::path::Path) -> String {
    let s = path.display().to_string();
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+:@,".contains(&b))
    {
        s
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// A custom signet's datadir is `signet_<message start>`, as in Core's
/// `GetSignetDataDir` (#1271). Earlier releases kept every signet in
/// `signet/`. When this signet's own directory holds no chainstate yet and
/// `signet/` does, look at its tip: if its solution satisfies this node's
/// challenge and not the default one, `signet/` is this signet's chain, and
/// starting in the new directory would sync it again from genesis. Refuse
/// instead, with the commands that move it. Nothing is moved or written
/// here; the chainstate is opened read-only.
///
/// A `signet/` holding only genesis, the default signet or another signet is
/// left alone, and the node starts in its own directory. So does one that
/// cannot be read, with a warning that names the move.
fn check_old_signet_datadir(config: &Config, net_datadir: &std::path::Path) {
    use node::chain::signet_datadir::{SignetDirContents, inspect};
    use std::path::{Path, PathBuf};

    let Some(challenge) = config.signet_challenge.as_deref() else {
        return;
    };
    let old_name = "signet";
    let Some(new_name) = net_datadir.file_name().map(|n| n.to_os_string()) else {
        return;
    };
    if config.chain != Chain::Signet
        || new_name == old_name
        // A directory left by an aborted start, or made by hand, holds no
        // chainstate and does not count as this signet's.
        || net_datadir.join("chainstate").exists()
    {
        return;
    }
    if !config.datadir.join(old_name).join("chainstate").is_dir() {
        return;
    }
    // The printed commands use canonical paths: they work from any working
    // directory, and a `-blocksdir` that names the datadir by another
    // spelling is recognised as the same directory.
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let datadir = canonical(&config.datadir);
    let blocksdir = config.blocksdir.as_deref().map(canonical);
    let old_datadir = datadir.join(old_name);
    let net_datadir = &datadir.join(&new_name);
    // Where the old directory's blocks can be: under it, or under
    // `-blocksdir`, which may have been added or dropped since it ran.
    let old_blocks_root = blocksdir.as_deref().map(|r| r.join(old_name));
    let mut candidates = vec![old_datadir.join("blocks")];
    if let Some(root) = &old_blocks_root
        && !candidates.contains(&root.join("blocks"))
    {
        candidates.push(root.join("blocks"));
    }
    let contents = inspect(&old_datadir.join("chainstate"), &candidates, challenge);

    // The moves, as commands. A target that already exists (it can only
    // lack a chainstate, see above) is moved aside first, so `mv` renames
    // rather than nesting the source inside it.
    let new_blocks = config::resolve_blocks_dir(
        blocksdir.as_deref(),
        &datadir,
        Chain::Signet,
        Some(challenge),
    );
    let found_blocks = match &contents {
        SignetDirContents::ThisSignet { blocks_dir, .. } => blocks_dir.clone(),
        _ => candidates
            .iter()
            .rev()
            .find(|d| d.exists())
            .cloned()
            .unwrap_or_else(|| candidates[0].clone()),
    };
    let mut commands: Vec<String> = Vec::new();
    let mv = |commands: &mut Vec<String>, from: &Path, to: &Path| {
        if to.exists() {
            // A name nothing holds yet: `mv` into an existing directory
            // would nest instead of renaming.
            let aside = (1..)
                .map(|n| {
                    let mut a = to.as_os_str().to_os_string();
                    a.push(if n == 1 {
                        ".unused".to_string()
                    } else {
                        format!(".unused.{n}")
                    });
                    PathBuf::from(a)
                })
                .find(|a| !a.exists())
                .expect("an unused name");
            commands.push(format!("mv {} {}", shell_quote(to), shell_quote(&aside)));
        }
        commands.push(format!("mv {} {}", shell_quote(from), shell_quote(to)));
    };
    mv(&mut commands, &old_datadir, net_datadir);
    // Where a path is once the first move has run: a `-blocksdir` inside the
    // old directory moves with it.
    let after_first_move = |p: &Path| -> PathBuf {
        match p.strip_prefix(&old_datadir) {
            Ok(rel) => net_datadir.join(rel),
            Err(_) => p.to_path_buf(),
        }
    };
    let blocks_after_first_move = after_first_move(&found_blocks);
    // Blocks that are nowhere (an unreadable directory) get no command: a
    // move of a missing path would stop the script halfway.
    if found_blocks.exists() && blocks_after_first_move != new_blocks {
        match (&old_blocks_root, blocksdir.as_deref()) {
            // The usual `-blocksdir` case: its `signet/` subtree is renamed
            // whole.
            (Some(old_root), Some(root)) if found_blocks == old_root.join("blocks") => {
                mv(
                    &mut commands,
                    &after_first_move(old_root),
                    &after_first_move(root).join(&new_name),
                );
            }
            _ => {
                if let Some(parent) = new_blocks.parent()
                    && !parent.exists()
                    && parent != net_datadir
                {
                    commands.push(format!("mkdir -p {}", shell_quote(parent)));
                }
                mv(&mut commands, &blocks_after_first_move, &new_blocks);
            }
        }
    }
    let commands: String = commands.iter().map(|c| format!("  {c}\n")).collect();

    match contents {
        SignetDirContents::ThisSignet { height, hash, .. } => {
            eprintln!(
                "Error: a custom signet (-signetchallenge) keeps its data in {}, as in Bitcoin \
                 Core (bitcoin/bitcoin#34566), but this signet's chain is in {} (its tip, \
                 block {height} {hash}, carries a solution for this challenge). Stop anything \
                 else using it, then move it:\n{commands}\
                 and start again. Nothing was changed.",
                net_datadir.display(),
                old_datadir.display(),
            );
            node::shutdown::exit_now(1);
        }
        SignetDirContents::Genesis | SignetDirContents::DefaultSignet => {
            tracing::info!(
                old = %old_datadir.display(),
                new = %net_datadir.display(),
                "custom signet: starting in its own datadir; the old signet directory holds no \
                 chain of this signet and is left as it is"
            );
        }
        SignetDirContents::OtherSignet => {
            tracing::warn!(
                old = %old_datadir.display(),
                new = %net_datadir.display(),
                "custom signet: starting in its own datadir; the old signet directory holds \
                 another signet's chain and is left as it is"
            );
        }
        SignetDirContents::Unreadable(e) => {
            tracing::warn!(
                old = %old_datadir.display(),
                new = %net_datadir.display(),
                error = %e,
                "custom signet: could not tell which signet the old signet directory holds; \
                 starting in its own datadir. If it holds this signet's chain, stop satd and \
                 move it:\n{commands}"
            );
        }
    }
}

/// The coverage floor a full `-reindex` replay is held to (issue #504): the
/// highest tip the node is known to have reached before the wipe. Three
/// places can know it, and any of them can be absent: the chain database's
/// own tip; an unfinished rebuild's marker, when the database holds only the
/// partial tip that run left; and the clean-shutdown marker, which survives
/// the chain database being deleted by hand.
///
/// A pruned node gets none. Pruning deletes the oldest block files on
/// purpose, so its reindex always ends low and downloads the chain again, as
/// Core's does.
fn reindex_coverage_floor(
    store_tip_height: Option<u32>,
    unfinished: Option<&node::rebuild_marker::Found>,
    prior_shutdown_height: Option<u32>,
    pruning: bool,
) -> Option<u32> {
    if pruning {
        return None;
    }
    let earlier = match unfinished {
        Some(node::rebuild_marker::Found::Marker(m)) => m.prev_tip_height,
        _ => None,
    };
    store_tip_height.max(earlier).max(prior_shutdown_height)
}

/// The rebuild finished: remove its marker. Fails closed, like the write:
/// a marker left behind would make the next start refuse a good datadir, so
/// say so now rather than then.
fn remove_rebuild_marker(net_datadir: &std::path::Path, auth: &node::rpc::auth::RpcAuth) {
    if let Err(e) = node::rebuild_marker::remove(net_datadir) {
        eprintln!(
            "Error: the rebuild finished, but its marker {} cannot be removed ({e}). Remove \
             it by hand, then start satd again.",
            node::rebuild_marker::path(net_datadir).display()
        );
        auth.cleanup();
        node::shutdown::exit_now(1);
    }
}

/// Act on SIGTERM and SIGINT until startup finishes (#907).
///
/// During a block replay a stop is left to the replay, which polls
/// `startup_stop` between blocks and while it connects one, and stops at the
/// last block it connected, flushed.
/// If it has not stopped within `replay_stop_budget` seconds
/// (`-maxshutdownsecs`), the process exits without it, as the running node's
/// shutdown does when its flush overruns. Anywhere else in startup the
/// process ends at once, as it did before satd handled these signals during
/// startup; see `node::shutdown::exit_by_signal`. Once startup has finished,
/// the wait loop's own registrations take the signals and this returns.
///
/// The signals are registered when this is called, not when the returned
/// future first runs, so none sent in between is missed.
fn startup_signals(
    startup_stop: node::shutdown::StartupStop,
    replay_stop_budget: Arc<std::sync::atomic::AtomicU64>,
) -> impl std::future::Future<Output = ()> {
    use node::shutdown::StopRequest;
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate()).expect("Failed to register SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("Failed to register SIGINT handler");
    async move {
        let mut deadline: Option<tokio::time::Instant> = None;
        loop {
            let overrun = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let (name, kind) = tokio::select! {
                _ = sigterm.recv() => ("SIGTERM", SignalKind::terminate()),
                _ = sigint.recv() => ("SIGINT", SignalKind::interrupt()),
                () = overrun => {
                    tracing::error!(
                        budget_secs = replay_stop_budget.load(std::sync::atomic::Ordering::Relaxed),
                        "The block replay did not stop within -maxshutdownsecs; exiting without \
                         it. What it connected since its last flush is lost."
                    );
                    node::shutdown::exit_now(1);
                }
            };
            match startup_stop.request() {
                StopRequest::ReplayStops => {
                    if deadline.is_none() {
                        let secs = replay_stop_budget
                            .load(std::sync::atomic::Ordering::Relaxed)
                            .max(1);
                        tracing::info!(
                            signal = name,
                            budget_secs = secs,
                            "Stop requested; the block replay stops at the last block it connected"
                        );
                        deadline = Some(
                            tokio::time::Instant::now() + std::time::Duration::from_secs(secs),
                        );
                    }
                }
                StopRequest::ExitNow => {
                    tracing::info!(signal = name, "Stop requested during startup; exiting");
                    node::shutdown::exit_by_signal(kind.as_raw_value());
                }
                StopRequest::StartupFinished => return,
            }
        }
    }
}

/// Record in the rebuild marker whether an interrupted full `-reindex` can be
/// continued (#906). Not fatal: a marker left saying `false` costs a restart
/// from genesis, and one left saying `true` is checked against the block
/// files before anything is built on it.
fn set_rebuild_marker_resumable(net_datadir: &std::path::Path, resumable: bool) {
    let result = match node::rebuild_marker::read(net_datadir) {
        Some(node::rebuild_marker::Found::Marker(mut m)) => {
            m.resumable = resumable;
            node::rebuild_marker::write(net_datadir, &m).map_err(|e| e.to_string())
        }
        Some(node::rebuild_marker::Found::Unreadable(e)) => Err(e),
        None => Err("it is missing".to_string()),
    };
    if let Err(e) = result {
        tracing::warn!(
            resumable,
            error = %e,
            "Could not update the rebuild marker; an interruption may restart the reindex \
             from genesis instead of continuing it"
        );
    }
}

/// "3 hours ago", for a message about something that started `secs` ago.
fn describe_ago(secs: u64) -> String {
    let (n, unit) = match secs {
        0..=119 => return "moments ago".to_string(),
        120..=7_199 => (secs / 60, "minutes"),
        7_200..=172_799 => (secs / 3_600, "hours"),
        _ => (secs / 86_400, "days"),
    };
    format!("{n} {unit} ago")
}

fn report_ancestry_damage(
    audit: &node::chain::tip_ancestry::TipAncestryAudit,
    prune_mb: u64,
    net_datadir: &std::path::Path,
) {
    const SHOW: usize = 16;
    // The two faults are not mutually exclusive — the walk can
    // classify holes and then hit a broken pointer below them — and
    // they do not have the same remedy. Report each one that is
    // present, then give a single remedy, because the stronger fault
    // dictates it: -reindex-chainstate trusts the block index, so a
    // broken pointer makes it a multi-hour replay that ends where it
    // started.
    eprintln!("FATAL: this node's UTXO set does not agree with the chain its tip claims.\n");
    if let Some(broken) = &audit.broken {
        eprintln!(
            "  * The tip's ancestry could not be walked: {:?}\n    \
                 The block index disagrees with itself, so this node cannot establish\n    \
                 which blocks its UTXO set was built from.\n    \
                 Walked {} block(s) down to height {} before stopping.\n",
            broken, audit.blocks_checked, audit.lowest_height,
        );
    }
    if !audit.holes.is_empty() {
        eprintln!(
            "  * The tip stands on {} block(s) that were never connected.\n    \
                 The UTXO set is missing every output those blocks created, so this\n    \
                 node would answer gettxout and every wallet-facing index incorrectly\n    \
                 while reporting a healthy synced tip.\n    \
                 Affected heights: {:?}{}\n",
            audit.holes.len(),
            audit
                .holes
                .iter()
                .take(SHOW)
                .map(|a| a.height)
                .collect::<Vec<_>>(),
            if audit.holes.len() > SHOW {
                " (truncated)"
            } else {
                ""
            },
        );
    }
    if audit.broken.is_some() {
        eprintln!(
            "Refusing to start. Rebuild the block index with -reindex.\n\
                 -reindex-chainstate will NOT fix this: it trusts the same block index."
        );
    } else {
        eprintln!("Refusing to start. Rebuild the UTXO set with -reindex-chainstate.");
    }
    if prune_mb > 0 {
        // Every remedy above replays blocks from the flat files, and a
        // pruned node has deleted them. -reindex-chainstate refuses
        // outright (its replay plan skips Pruned entries), -reindex
        // rebuilds a truncated chain from what is left, and the audit
        // tool cannot read blocks that are gone.
        eprintln!(
            "\n\
                 This node is pruned (-prune={}), so none of the above can replay the\n\
                 missing blocks — their data has been deleted. Fetch the affected\n\
                 heights back from a peer with getblockfrompeer and repair them, or\n\
                 resync from scratch.",
            prune_mb,
        );
    } else {
        eprintln!(
            "\n\
                 Before reindexing, you can see exactly what disagrees without starting\n\
                 the node — it reads the blocks back and checks them against the UTXO set:\n\
                 \n\
                 \x20   satd-chainstate-audit --datadir {}\n\
                 \n\
                 A small hole may be cheaper to repair with satd-chainstate-repair than to\n\
                 reindex. Both tools require the node to be stopped.",
            net_datadir.display(),
        );
    }
}

/// How long the core runtime is given, once `run` has returned, to finish
/// the tasks still holding the chainstate: dropping it would otherwise wait
/// without limit for every blocking task.
const CORE_RUNTIME_SHUTDOWN: std::time::Duration = std::time::Duration::from_secs(5);

/// How long shutdown waits for the stall watchdog, periodic compactor and
/// compaction diagnostic to exit. They are woken as shutdown starts, so this
/// only matters for a forced compaction still running.
const MAINTENANCE_THREADS_SHUTDOWN: std::time::Duration = std::time::Duration::from_secs(5);

/// Worker threads for the core runtime: tokio's default (one per CPU), but
/// never fewer than 2. With one worker, a single blocking call on it stops
/// JSON-RPC and P2P together; on a 1-CPU host during IBD that froze both for
/// minutes at a time (#1144). The blocking call itself is still a defect;
/// this keeps one stall from taking every surface down with it.
fn core_runtime_workers() -> usize {
    core_runtime_workers_for(std::thread::available_parallelism().map_or(1, |n| n.get()))
}

fn core_runtime_workers_for(cpus: usize) -> usize {
    cpus.max(2)
}

/// The core runtime is built here rather than by `#[tokio::main]` so that the
/// process ends with a bounded runtime shutdown and `_exit`, not with libc's
/// `exit()`. `exit()` runs the C++ static destructors, RocksDB's among them,
/// and any thread still inside RocksDB then fails with SIGSEGV (#868).
/// `run` stops and joins the node's own threads first; `_exit` covers
/// whatever outlives them. A panic in `run` and every fatal error exit take
/// `_exit` too.
fn main() {
    node::set_private_umask();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(core_runtime_workers())
        .enable_all()
        .build()
        .expect("Failed to build the core runtime");
    let chainstate_db = node::shutdown::exit_now_on_panic(|| runtime.block_on(run()));
    // Drops every task, and with them their references to the chainstate.
    runtime.shutdown_timeout(CORE_RUNTIME_SHUTDOWN);
    if let Some(db) = chainstate_db {
        match db.strong_count() {
            0 => tracing::info!("Chainstate database closed"),
            held => tracing::warn!(
                held,
                "Chainstate database still referenced at exit; exiting without closing it"
            ),
        }
    }
    node::shutdown::exit_now(0);
}

/// The node, from config load to the end of a graceful shutdown. Returns a
/// weak reference to the chainstate store, if one was opened, for `main` to
/// report whether its database closed.
async fn run() -> Option<std::sync::Weak<node::storage::coin_cache::CoinCache>> {
    // SIGHUP (config reload) and SIGUSR1 (TLS certificate reload) terminate
    // the process by default, so both are registered first thing in `run`;
    // only building the runtime comes before. One sent while the node is
    // still starting is then held and handled when the wait loop at the end
    // of startup first polls it, instead of killing the node. That window is
    // wide: the RPC server answers long before startup finishes, so anything
    // that waits for RPC and then reloads (a test, `systemctl reload`) can
    // land in it. A reload sent to a startup that never finishes is held
    // forever rather than killing it; SIGTERM and SIGINT still stop it.
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .expect("Failed to register SIGHUP handler");
    // SIGUSR1 reloads TLS certificates from their configured paths (the leaf
    // cert/key only — same paths, no rebind). Dedicated signal, separate from
    // SIGHUP config reload, so automated short-TTL cert rotation (cert-manager
    // hooks, systemd path units) can refresh certs cheaply and without running
    // the full config diff/apply machinery.
    let mut sigusr1 = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
        .expect("Failed to register SIGUSR1 handler");
    // SIGTERM and SIGINT, for the wait loop at the end of startup. They are
    // registered here, not there, because startup can run for days: the
    // block replays of -reindex, -reindex-chainstate and -upgradechainstate
    // run inside it. With no handler until the loop, a stop signal during a
    // replay killed it mid-batch, or, with satd as PID 1 of its PID
    // namespace, was dropped until the supervisor's SIGKILL (#907).
    // `startup_signals` acts on them until startup finishes.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("Failed to register SIGTERM handler");
    // SIGINT (Ctrl+C) registered as a persistent `Signal` rather than a fresh
    // `tokio::signal::ctrl_c()` future per loop iteration. A recreated-each-
    // iteration future can miss a SIGINT delivered while the loop is busy in a
    // SIGHUP reload: the new receiver subscribes after the signal driver has
    // already broadcast, so the delivery is lost. A long-lived `Signal`
    // coalesces and yields it on the next poll.
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .expect("Failed to register SIGINT handler");
    let startup_stop = node::shutdown::StartupStop::default();
    // How long a replay gets to stop once asked: `-maxshutdownsecs`, set once
    // the config is read.
    let replay_stop_budget = Arc::new(std::sync::atomic::AtomicU64::new(0));
    tokio::spawn(startup_signals(
        startup_stop.clone(),
        replay_stop_budget.clone(),
    ));

    // Config must be parsed before tracing init so --log-format can select
    // the formatter. Config parse errors go to stderr as plain text. The
    // parsed CLI is retained (`cli_snapshot`) so SIGHUP config reload can
    // re-merge the config file against the same authoritative CLI flags.
    let (mut config, cli_snapshot) = match Config::load_with_cli() {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("Error: {}", e);
            node::shutdown::exit_now(1);
        }
    };
    // -crawlproxy against -proxy/-onion given as host names: resolved once,
    // here, never on a SIGHUP reload.
    if let Err(e) = config.check_crawlproxy_tor_names() {
        eprintln!("Error: {}", e);
        node::shutdown::exit_now(1);
    }
    replay_stop_budget.store(
        config.max_shutdown_secs,
        std::sync::atomic::Ordering::Relaxed,
    );

    // Install the user agent (built from -uacomment, already validated during
    // config load) before anything can advertise or report it: peers read it
    // from the version message and getnetworkinfo reports it as `subversion`.
    // Infallible here: this is the process's only call site, it runs once, and
    // the value came from `format_user_agent`. Checked rather than discarded
    // so that stops being an assumption if either changes.
    if !node::set_user_agent(config.user_agent.clone()) {
        eprintln!("Error: could not install user agent {}", config.user_agent);
        node::shutdown::exit_now(1);
    }

    // Install `-testactivationheight` overrides (regtest only, enforced by
    // config) before anything touches validation. Infallible here: this is
    // the process's only call site and it runs once.
    if let Some(overrides) = config.test_activation_overrides {
        node::validation::script::set_test_activation_overrides(overrides)
            .expect("test activation overrides installed twice");
    }

    // Same for `-vbparams` (regtest only, `testdummy` only).
    if let Some(dep) = config.vbparams_testdummy {
        node::validation::versionbits::set_testdummy_override(dep)
            .expect("vbparams override installed twice");
    }

    // Same for `-test=bip94` (regtest only).
    if config.regtest_bip94 {
        node::validation::pow::set_regtest_bip94().expect("regtest BIP 94 installed twice");
    }

    // Same for `-test=bip54` (regtest only).
    if config.regtest_bip54 {
        node::validation::pow::set_regtest_bip54().expect("regtest BIP 54 installed twice");
    }

    // Same for `-test=checksigmux` (regtest only, `-consensus=rust` only).
    if config.regtest_checksigmux {
        node::validation::checksigmux::set_regtest_checksigmux()
            .expect("regtest CHECKSIGMUX installed twice");
        if let Some(flags) = &config.checksigmux_relay {
            node::validation::checksigmux::set_relay(flags)
                .expect("CHECKSIGMUX relay set installed twice");
        }
        tracing::warn!(
            "Prototype: P2MR and CHECKSIGMUX leaves are enforced on this regtest chain \
             (-test=checksigmux). Draft rules, unaudited cryptography."
        );
    }

    // `-mocktime=N`: install the mock clock at startup (regtest only).
    if let Some(t) = config.mocktime
        && t > 0
        && node::time::clock_is_mockable(config.chain)
    {
        node::time::set_mock_time(Some(t));
    }

    // Base log filter (see `config::build_env_filter` for the full precedence
    // rules). The filter is wrapped in a `reload::Layer` so SIGHUP can change
    // log verbosity live (`reload::LogReloadHandle`). Only the EnvFilter is
    // reloadable; the fmt layer stays static, which keeps both the json and
    // text branches yielding the same handle type.
    let env_filter = config::build_env_filter(&config);
    let (filter_layer, filter_reload_handle) = tracing_subscriber::reload::Layer::new(env_filter);
    {
        use std::io::IsTerminal as _;
        use tracing_subscriber::Layer as _;
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        // `request_dump_guard` keeps the RPC and WebSocket libraries' TRACE
        // output, which prints request headers and parameters, out of the
        // log whatever the filter above allows.
        let registry = tracing_subscriber::registry()
            .with(filter_layer)
            .with(config::request_dump_guard());
        // Only colorize when stdout is an actual terminal and the operator
        // hasn't opted out via NO_COLOR (https://no-color.org). Under journald
        // / a pipe, `is_terminal()` is false, so we don't leak ANSI escapes
        // into captured logs.
        let ansi = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        // Shared fmt knobs (`-logthreadnames` / `-logsourcelocations`) are
        // plain runtime bools on the same layer type; `-logtimestamps=0`
        // toggles `.without_time()`, which changes the layer's type, so each
        // branch is `.boxed()` to a single `Box<dyn Layer>`.
        let fmt_layer = match config.log_format {
            config::LogFormat::Json => {
                // Stable JSON shape: `timestamp`, `level`, `target`,
                // `fields.message`, plus any per-event structured fields.
                let l = tracing_subscriber::fmt::layer()
                    .json()
                    .with_ansi(ansi)
                    .with_current_span(true)
                    .with_span_list(false)
                    .with_thread_names(config.log_thread_names)
                    .with_file(config.log_source_locations)
                    .with_line_number(config.log_source_locations);
                if config.log_timestamps {
                    l.boxed()
                } else {
                    l.without_time().boxed()
                }
            }
            config::LogFormat::Text => {
                let l = tracing_subscriber::fmt::layer()
                    .with_ansi(ansi)
                    .with_thread_names(config.log_thread_names)
                    .with_file(config.log_source_locations)
                    .with_line_number(config.log_source_locations);
                if config.log_timestamps {
                    l.boxed()
                } else {
                    l.without_time().boxed()
                }
            }
        };
        registry.with(fmt_layer).init();
    }
    let log_reload_handle = reload::LogReloadHandle::new(filter_reload_handle);
    // The `logging` RPC's live surface. Owns the category state *and* the
    // reload handle, so what the RPC reports is what the node logs through.
    let log_control = Arc::new(logcontrol::LiveLogControl::new(
        log_reload_handle.clone(),
        config.clone(),
    ));

    // Drain config-load notes (Esplora ↔ txindex reconciliation,
    // prune auto-disable). These were collected before tracing was
    // initialized; emit them now so the operator can see them
    // (round-3 M2).
    for note in config.take_pending_notes() {
        match note.level {
            config::NoteLevel::Info => tracing::info!("{}", note.message),
            config::NoteLevel::Warn => tracing::warn!("{}", note.message),
        }
    }

    tracing::info!(
        version = node::VERSION,
        network = %config.chain.network(),
        datadir = %config.datadir.display(),
        rpcport = config.rpcport,
        "satd v{} starting",
        node::VERSION
    );

    // Separate, bounded tokio runtime for the remotely-consumed *read*
    // surfaces — Esplora, Electrum, events gRPC, and metrics. The
    // consensus/P2P core keeps the `#[tokio::main]` runtime, and so do the
    // control-plane surfaces that can mutate chain state (JSON-RPC and MCP,
    // which carry block-connecting methods): originating block connection
    // from the API runtime would reorder the address-index status notifier.
    // Isolating the high-volume read surfaces onto their own bounded worker
    // pool means a flood on any of them can never starve block connection or
    // mempool acceptance — the isolation is structural, not policy.
    // `--api-threads` sizes this pool; the signal handlers and SIGHUP/SIGUSR1
    // reload stay on the core runtime, reaching the relocated surfaces
    // through the shared Arc/atomic handles they already hold.
    let api_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.api_threads)
        .thread_name("satd-api")
        .enable_all()
        .build()
        .expect("Failed to build API runtime");
    let api_handle = api_runtime.handle().clone();
    // The guard tears the runtime down off-thread on every drop path (normal
    // shutdown AND early returns), avoiding the async-context drop panic.
    let _api_runtime_guard = ApiRuntimeGuard(Some(api_runtime));
    tracing::info!(
        api_threads = config.api_threads,
        "isolated API runtime started (Esplora/Electrum/events-gRPC/metrics)"
    );

    // Configure server-wide structured-error switch before any RPC handlers run.
    node::rpc::error::set_extended_enabled(config.rpc_extended_errors);
    if config.rpc_extended_errors {
        tracing::info!(
            "RPC extended errors enabled — responses include data.category/suggestion/debug (non-Core-compat wire format)"
        );
    }

    // Configure server-wide default RPC amount unit before any RPC starts.
    node::rpc::amounts::set_default(config.rpc_default_units);
    // `-deprecatedrpc`, read by the RPC handlers from here on.
    node::rpc::deprecated::set(&config.deprecatedrpc);
    if config.rpc_default_units != node::rpc::amounts::AmountUnit::Btc {
        tracing::info!(
            units = config.rpc_default_units.as_str(),
            "RPC default units: integer satoshis (non-Core-compat; clients expecting BTC will see numeric differences)"
        );
    }

    if config.max_ahead < 1000 && config.max_ahead != u32::MAX {
        tracing::warn!(
            max_ahead = config.max_ahead,
            "Low --maxahead value may cause slow IBD block assignment. Consider >= 1000."
        );
    }

    // File-descriptor budget, Core's `AppInitParameterInteraction`
    // (`src/init.cpp`): raise the soft limit toward satd's needs plus every
    // automatic peer, and refuse to start if the hard minimum (fixed needs,
    // every cap the operator set, a floor for each cap left at its default)
    // does not fit. Then `-maxconnections` is fitted as Core does, and the
    // caps left at their defaults share what is left. Done before the
    // chainstate opens, since RocksDB's table files are part of the need.
    // `config.maxconnections` keeps the operator's value so a SIGHUP diffs
    // against what was configured; the peer manager gets the fitted one.
    let fd_needs = fd_budget::needs(&config);
    let fd_available =
        fd_budget::raise_fd_limit(fd_budget::wanted(&fd_needs, config.maxconnections));
    let fd_plan = match fd_budget::plan(&fd_needs, config.maxconnections, fd_available) {
        Ok(plan) => plan,
        Err(e) => {
            tracing::debug!(needs = ?fd_needs, "file-descriptor budget");
            eprintln!("Error: {e}");
            node::shutdown::exit_now(1);
        }
    };
    tracing::debug!(needs = ?fd_needs, "file-descriptor budget");
    if let Some(note) = &fd_plan.max_connections_note {
        tracing::warn!("{note}");
    }
    for cap in &fd_plan.fitted {
        tracing::warn!("{}", cap.note());
    }
    fd_budget::apply(&mut config, &fd_plan.fitted);
    let max_connections = fd_plan.max_connections;
    let fd_budget = fd_plan.budget;
    tracing::info!(
        "Using at most {} automatic connections ({} file descriptors available)",
        max_connections,
        fd_available
    );

    // Create network-specific data directory
    let net_datadir = config.network_datadir();
    // A custom signet has a datadir of its own (#1271); one this signet ran
    // in before, `signet/`, is moved by the operator, never by satd.
    check_old_signet_datadir(&config, &net_datadir);
    if let Err(e) = std::fs::create_dir_all(&net_datadir) {
        eprintln!(
            "Error creating data directory {}: {}",
            net_datadir.display(),
            e
        );
        node::shutdown::exit_now(1);
    }

    // Consume the clean-shutdown marker from the previous run (if any), BEFORE
    // opening the chain database. Unlinking happens first so a crash during
    // startup always results in "dirty" on the next run.
    let prior_shutdown = node::shutdown::consume_marker(&net_datadir);
    let last_shutdown_clean = prior_shutdown.is_some();
    // A datadir with no chainstate has had no previous run to shut down. The
    // marker is absent there too, which reads as unclean; the status page
    // must not warn a new install about a crash it never had.
    let first_run = !net_datadir.join("chainstate").exists();
    match &prior_shutdown {
        Some(rec) => tracing::info!(
            tip_height = rec.tip_height,
            tip_hash = %rec.tip_hash,
            "Clean shutdown marker observed — previous exit flushed cleanly"
        ),
        None => tracing::warn!(
            "No clean-shutdown marker — previous exit was dirty or this is a fresh datadir. \
             Block-index replay will run lazily as needed via DataStored→Valid path."
        ),
    }

    // Detect legacy redb database and fail fast. Done before auth/RPC
    // setup so the legacy-detect error doesn't write to the cookie file
    // or bind a port unnecessarily.
    //
    // `blocks_dir` resolves --blocksdir per Bitcoin Core semantics: the
    // flag is the ROOT under which the chain-specific `blocks/` subtree
    // lives, so `-blocksdir=/data` yields `/data/blocks` on mainnet and
    // `/data/regtest/blocks` on regtest — block files for different
    // networks never collide. Unset => `<net_datadir>/blocks`.
    let blocks_dir = config.blocks_dir();
    let legacy_redb = net_datadir.join("chainstate.redb");
    if legacy_redb.exists() {
        eprintln!(
            "Error: found legacy redb database at {}.\n\
             The storage engine has changed to RocksDB. To continue:\n\
             1. Delete the old chainstate: rm {}\n\
             2. Restart with --reindex to rebuild from block files, or\n\
             3. Start fresh with a new datadir.",
            legacy_redb.display(),
            legacy_redb.display(),
        );
        node::shutdown::exit_now(1);
    }

    // Partition dbcache budget: 1/3 to RocksDB block cache, 2/3 to CoinCache overlays
    let rocksdb_cache_mb = config.dbcache / 3;
    let coincache_mb = config.dbcache - rocksdb_cache_mb;

    // The effective `-reindex-chainstate`. `-upgradechainstate` can turn it
    // on below, so everything from here on reads this, never
    // `config.reindex_chainstate`.
    let mut reindex_chainstate = config.reindex_chainstate;
    // The effective `-reindex`: an interrupted full reindex turns it on
    // below, so everything from here on reads this, never `config.reindex`.
    let mut reindex = config.reindex;
    // Set when that reindex continues from what it flushed (#906) rather
    // than starting from genesis.
    let mut continue_reindex = false;
    let explicit_rebuild = config.reindex || config.reindex_chainstate;

    // A rebuild that did not finish. Its wipe stamped the schema and marked
    // every index complete before the replay connected a block, so without
    // this check the truncated state would start as if it were whole.
    let unfinished_rebuild = node::rebuild_marker::read(&net_datadir);
    match &unfinished_rebuild {
        None => {}
        Some(_) if !net_datadir.join("chainstate").is_dir() => {
            // The chainstate it described is gone (removed to resync), so
            // there is nothing partial left to protect.
            if let Err(e) = node::rebuild_marker::remove(&net_datadir) {
                eprintln!("Error removing a stale rebuild marker: {e}");
                node::shutdown::exit_now(1);
            }
            tracing::info!("Removed a rebuild marker left by a chainstate that no longer exists");
        }
        Some(found) => match interrupted_rebuild_action(
            found,
            config.reindex,
            config.reindex_chainstate,
            config.upgradechainstate,
            node::time::now_secs(),
        ) {
            InterruptedRebuild::Proceed => {}
            InterruptedRebuild::ContinueFullReindex => {
                tracing::warn!(
                    "A full -reindex was interrupted before it finished; continuing it from the \
                     block files where it stopped. Nothing is downloaded."
                );
                reindex = true;
                continue_reindex = true;
                // The full reindex rebuilds the chainstate too.
                reindex_chainstate = false;
            }
            InterruptedRebuild::RestartFullReindex => {
                tracing::warn!(
                    "A full -reindex was interrupted before it finished, at a point it cannot \
                     be continued from; running it again from genesis. Nothing is downloaded."
                );
                reindex = true;
                reindex_chainstate = false;
            }
            InterruptedRebuild::RestartChainstateRebuild => {
                tracing::warn!(
                    "A chainstate rebuild was interrupted before it finished; restarting it \
                     from genesis (upgradechainstate=1). Nothing is downloaded."
                );
                reindex_chainstate = true;
            }
            InterruptedRebuild::Refuse(msg) => {
                eprintln!("{msg}");
                node::shutdown::exit_now(1);
            }
        },
    }

    let storage_tuning = node::storage::profile::StorageTuning::for_profile(config.storage_profile)
        .with_background_jobs(config.rocksdb_background_jobs)
        .with_subcompactions(config.rocksdb_subcompactions)
        .with_wal_mb(config.rocksdb_wal_mb);
    let open_store = |reindex: bool| {
        RocksDbStore::open_with_tuning(
            &net_datadir,
            config.txindex,
            rocksdb_cache_mb,
            reindex,
            config.max_open_files,
            storage_tuning,
        )
    };
    // A continued reindex opens its own chainstate, at this schema, and keeps
    // it: the schema check applies.
    let raw_store = match open_store((reindex && !continue_reindex) || reindex_chainstate) {
        Ok(s) => s,
        // `-upgradechainstate`: an older schema is rebuilt, unprompted, by
        // the `-reindex-chainstate` path below. Only when older: a newer
        // stamp is a downgrade, which is never automatic. And not when the
        // operator already asked for a rebuild (that open skipped the check).
        Err(node::storage::StoreError::SchemaMismatch { stored, expected })
            if config.upgradechainstate
                && !explicit_rebuild
                && stored.is_none_or(|v| v < expected) =>
        {
            let stored_desc = stored.map_or("an unversioned".to_string(), |v| format!("v{v}"));
            // The replay needs every block, and a pruned node has deleted
            // some. The refusing open above changed nothing on disk, so the
            // datadir stays as the release that wrote it left it.
            if config.prune > 0 || config.prune_manual {
                eprintln!(
                    "Error: this datadir's chainstate is {stored_desc} schema and this satd \
                     needs v{expected}, but the node is pruned (-prune), so the UTXO set \
                     cannot be rebuilt from its block files. A pruned node must resync: stop \
                     satd, remove {} and {}, and start again. The chainstate was not changed.",
                    net_datadir.join("chainstate").display(),
                    config.blocks_dir().display(),
                );
                node::shutdown::exit_now(1);
            }
            tracing::warn!(
                "Chainstate is {stored_desc} schema, older than this satd's v{expected}; \
                 rebuilding the UTXO set from the block files (upgradechainstate=1). Nothing \
                 is downloaded. This takes about as long as an assumevalid sync of this chain."
            );
            reindex_chainstate = true;
            match open_store(true) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Error opening chain database: {}", e);
                    node::shutdown::exit_now(1);
                }
            }
        }
        Err(
            e @ node::storage::StoreError::SchemaMismatch {
                stored: Some(v),
                expected,
            },
        ) if config.upgradechainstate && v > expected => {
            eprintln!(
                "Error opening chain database: {e}\nThis datadir was written by a newer satd. \
                 -upgradechainstate never downgrades a chainstate; run with \
                 --reindex-chainstate to rebuild it at this version."
            );
            node::shutdown::exit_now(1);
        }
        Err(e) => {
            eprintln!("Error opening chain database: {}", e);
            node::shutdown::exit_now(1);
        }
    };

    // A datadir from another network is refused here, before
    // `-reindex-chainstate` (or `-upgradechainstate`) clears its UTXO set
    // and before a cookie is written into it (#1270). `ChainState::new`
    // checks again for every other caller. A full `-reindex` wipes the block
    // index first, as Core's does, so there is nothing to check.
    if (!reindex || continue_reindex)
        && let Err(e) = node::chain::state::check_genesis(&raw_store, config.chain)
    {
        eprintln!("Error: {e}");
        node::shutdown::exit_now(1);
    }

    // Beyond this point we're committing to daemon startup. Set up
    // authentication: cookie (always written unless rpcuser is set),
    // plus any --rpcauth lines, plus the optional plain --rpcuser /
    // --rpcpassword pair. Bitcoin Core's policy is "any valid
    // credential opens the door" — we mirror that exactly so an
    // operator pasting their Core rpcauth.py output works unchanged.
    let mut credentials = node::rpc::auth::Credentials::default();
    // Cookie auth: generated unless the operator has set a static
    // rpcuser+rpcpassword (which is the legacy Core "I don't want a
    // cookie" signal). Operators who want both can always set
    // rpcauth=... explicitly instead — that keeps the cookie file
    // for sat-cli's no-flag default while still allowing user/pass.
    if !(config.rpc_cookie_disabled || config.rpcuser.is_some() && config.rpcpassword.is_some()) {
        let cookie_path = config
            .rpc_cookie_file
            .clone()
            .unwrap_or_else(|| net_datadir.join(".cookie"));
        match node::rpc::auth::RpcAuth::generate_cookie_with(
            cookie_path,
            config.rpc_cookie_perms.as_mode(),
        ) {
            Ok(node::rpc::auth::RpcAuth::Verify(c, _)) => {
                credentials.cookie = c.into_inner().cookie;
            }
            Ok(_) => unreachable!("generate_cookie_with always returns Verify"),
            Err(e) => {
                // Core's startup error for a cookie it cannot write, with the
                // reason in the log.
                println!("Unable to open cookie authentication file for writing: {e}");
                eprintln!("Error: Unable to start HTTP server. See debug log for details.");
                node::shutdown::exit_now(1);
            }
        }
    }
    if let (Some(user), Some(pass)) = (&config.rpcuser, &config.rpcpassword) {
        credentials
            .userpass
            .push(node::rpc::auth::UserPassCredential {
                username: user.clone(),
                password: pass.clone(),
            });
    }
    for entry in &config.rpcauth {
        credentials
            .rpcauth
            .push(node::rpc::auth::RpcAuthCredential {
                username: entry.username.clone(),
                salt: entry.salt.clone(),
                hash: entry.hash.clone(),
            });
    }
    // Operator-lockout guard: enabling the unified auth layer must never strip
    // the operator's own Core-compatible credential path. In normal flows the
    // cookie (or an rpcuser/rpcpassword pair) always provides one; assert it
    // explicitly so an `authfile`-only misconfiguration can't lock out
    // bitcoin-cli / sat-cli.
    if config.authfile.is_some() && credentials.is_empty() {
        eprintln!(
            "Error: authfile is set but no operator credential (cookie / rpcuser+rpcpassword / \
             rpcauth) is configured — refusing to start to avoid locking out bitcoin-cli/sat-cli"
        );
        node::shutdown::exit_now(1);
    }
    let auth = Arc::new(RpcAuth::Verify(
        parking_lot::RwLock::new(credentials),
        config.rpc_whitelist.clone(),
    ));

    // Unified-auth bearer-token store (opt-in via `authfile`). Loaded here so a
    // bad file — missing, group/world-readable, malformed, or carrying an
    // unknown capability — aborts startup loudly rather than silently leaving
    // the auth layer disabled. No surface honors bearer tokens yet; the store is
    // held for the per-surface carriers (later) and re-read on SIGHUP for live
    // revocation (see `reload::ReloadHandles::token_store`).
    let token_store: Option<Arc<satd_auth::TokenStore>> = match &config.authfile {
        Some(path) => match satd_auth::TokenStore::load(path) {
            Ok(store) => {
                tracing::info!(
                    path = %path.display(),
                    tokens = store.snapshot().len(),
                    "Loaded unified-auth token file"
                );
                // Attach the in-process accounting backend so per-token
                // rate-limit / watch-quota state is tracked and enforced.
                let store =
                    store.with_accounting(std::sync::Arc::new(satd_auth::LocalAccounting::new()));
                Some(Arc::new(store))
            }
            Err(e) => {
                eprintln!("Error loading authfile {}: {}", path.display(), e);
                node::shutdown::exit_now(1);
            }
        },
        None => None,
    };

    // Start a lightweight startup-status RPC server on each operator-
    // configured bind. The TUI talks to it via the first loopback
    // bind in the list; non-loopback binds are accepted too so a
    // remote operator can also see "Loading database..." instead of
    // "Connection refused" during long startups.
    let mut rpc_binds: Vec<SocketAddr> = config.rpcbind.clone();
    if config.rpcbind_is_default {
        // Core binds both loopbacks by default and carries on when one of
        // them fails; on a host without IPv6, ::1 cannot be bound.
        rpc_binds.retain(|addr| {
            if addr.is_ipv4() {
                return true;
            }
            match std::net::TcpListener::bind(addr) {
                Ok(_) => true,
                Err(e) => {
                    tracing::warn!(%addr, error = %e, "cannot bind the default RPC address; skipping it");
                    false
                }
            }
        });
    }
    let startup_progress = node::startup_progress::StartupProgress::new();
    let startup_handle = {
        // Like the full JSON-RPC server, the IBD-phase RPC stays on the
        // consensus (core) runtime — it's the control plane and must remain
        // reachable independently of API-surface load.
        let progress = startup_progress.clone();
        let auth_clone = auth.clone();
        start_startup_rpc(
            rpc_binds.clone(),
            config.rpcallowip.clone(),
            auth_clone,
            progress,
            config.rpc_threads,
            config.rpc_workqueue,
        )
        .await
    };
    // The metrics listener answers from here on (#841). Until the node is
    // running — for hours during a `-reindex-chainstate` — a startup status
    // server serves `/healthz`, `/readyz`, `/metrics` and the status page
    // from `startup_progress`, then hands its listeners to the running
    // node's server below.
    let mut metrics_startup =
        start_metrics_startup(&config, &auth, &api_handle, &startup_progress).await;

    // Service-manager heartbeat. On systemd this prevents the unit from
    // hitting TimeoutStartSec during long-running startup phases like
    // `--reindex-chainstate` (hours on mainnet). Each tick reads the
    // shared StartupProgress snapshot and emits both
    //   STATUS=<phase: progress>
    //   EXTEND_TIMEOUT_USEC=120000000
    // The unit file ships TimeoutStartSec=infinity; the heartbeat IS
    // the liveness check — silence for >120s and systemd kills us.
    // No-op on non-systemd hosts (NOTIFY_SOCKET unset) so the same
    // binary works under OpenRC, runit, macOS, plain shell, etc.
    notify::notify_status("Starting up");
    let (heartbeat_stop_tx, heartbeat_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let heartbeat_handle =
        notify::spawn_startup_heartbeat(startup_progress.clone(), heartbeat_stop_rx);

    // Round-1 review H2: tell the Store whether the address + filter
    // indexes are active so `write_batch_mode` can clear the
    // corresponding `*.complete` markers atomically with any
    // connect-with-index-off batch.
    let store = Box::new(
        raw_store
            .with_addressindex_enabled(config.addressindex)
            .with_blockfilterindex_enabled(config.blockfilterindex)
            .with_silentpaymentindex_enabled(config.silentpaymentindex),
    );

    // The tip the chainstate was on before `-reindex-chainstate` cleared it:
    // hash and height. The replay must reach that height again or fail closed,
    // and the hash is the tie-break incumbent — it must be the authoritative
    // one from the metadata CF, never re-derived from the height→hash index,
    // which is the derived state this whole replay path exists to distrust.
    // `None` when not doing a chainstate reindex, or when there was no tip.
    let mut prev_chainstate_tip: Option<(bitcoin::BlockHash, u32)> = None;
    // The height a full `-reindex` replay must reach before it calls itself
    // complete; see `reindex_coverage_floor`.
    let mut reindex_floor: Option<u32> = None;

    // Handle -reindex: clear everything, will rebuild from flat files
    if reindex {
        let prev_height = store
            .get_tip()
            .and_then(|h| store.get_block_index(&h).map(|e| e.height));
        reindex_floor = reindex_coverage_floor(
            prev_height,
            unfinished_rebuild.as_ref(),
            prior_shutdown.as_ref().map(|r| r.tip_height),
            config.prune > 0 || config.prune_manual,
        );
    }
    if reindex && continue_reindex {
        // Keep what the interrupted run flushed; the replay checks it against
        // the block files before connecting anything on top of it.
        tracing::info!(
            height = ?store.get_tip().and_then(|h| store.get_block_index(&h).map(|e| e.height)),
            "Reindexing: keeping the chainstate the interrupted reindex flushed"
        );
    } else if reindex {
        startup_progress.set_phase("clearing_db", "Clearing chain database for reindex...");
        tracing::info!("Reindexing: clearing database, will rebuild from block files");
        let prev_height = store
            .get_tip()
            .and_then(|h| store.get_block_index(&h).map(|e| e.height));
        write_rebuild_marker(
            &net_datadir,
            node::rebuild_marker::RebuildKind::Full,
            prev_height,
            unfinished_rebuild.as_ref(),
            &auth,
        );
        if let Err(e) = store.clear_all() {
            eprintln!("Error clearing database for reindex: {}", e);
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
    } else if reindex_chainstate {
        // Handle -reindex-chainstate: clear UTXO/undo, keep block index.
        //
        // Capture the tip BEFORE clearing: it lives in the metadata column
        // family, which `clear_chainstate` drops.
        prev_chainstate_tip = store
            .get_tip()
            .and_then(|h| store.get_block_index(&h).map(|e| (h, e.height)));

        // Then prove the replay can actually rebuild it — BEFORE clearing.
        //
        // The replay selects its chain from the block index, and an index with
        // a hole (a `HeaderOnly` gap, a pruned range) yields a chain that stops
        // short, or never leaves genesis. Reporting success there leaves the
        // node serving a truncated or empty UTXO set while `clear_chainstate`
        // has already stamped the tx, address and filter indexes complete — so
        // Electrum and Esplora answer "no history" for every address.
        //
        // Checking here rather than after the clear is what makes the guard
        // idempotent. Deriving the floor from a tip that this same run then
        // destroys means the check can only ever fire once: the retry — an
        // operator re-running, or `Restart=always` in the systemd unit bringing
        // it straight back — reads the genesis tip that the failed run left
        // behind, computes a floor of 0, and sails through. The guard would be
        // absent exactly when it is needed a second time. Nothing is cleared
        // until the replay is known to be possible, so a retry re-runs this
        // check against the same inputs and reaches the same answer.
        //
        // Costs one extra block-index scan (seconds) on a job measured in
        // minutes to hours.
        if let Some((prev_hash, prev_height)) = prev_chainstate_tip {
            let genesis = config.chain.genesis_hash();
            match node::chain::replay_plan::plan_replay_from_block_index(
                &*store,
                genesis,
                Some(prev_hash),
            ) {
                Ok(plan) if plan.tip_height() < prev_height => {
                    eprintln!(
                        "Error: -reindex-chainstate cannot rebuild this datadir. The block \
                         index has no fully-connectable chain reaching height {prev_height} \
                         (best is {}); a pruned range or a hole in the index breaks the \
                         ancestry. The chainstate has NOT been cleared. Run a full --reindex \
                         to rebuild the block index from the block files.",
                        plan.tip_height()
                    );
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("Error planning chainstate reindex: {}", e);
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            }
        }

        tracing::info!(
            prev_height = ?prev_chainstate_tip.map(|(_, h)| h),
            "Reindexing chainstate: clearing UTXO set, will rebuild from block files"
        );
        write_rebuild_marker(
            &net_datadir,
            node::rebuild_marker::RebuildKind::Chainstate,
            prev_chainstate_tip.map(|(_, h)| h),
            unfinished_rebuild.as_ref(),
            &auth,
        );
        if let Err(e) = store.clear_chainstate() {
            eprintln!("Error clearing chainstate for reindex: {}", e);
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
    }

    // Blocks-dir obfuscation (Core v28+ `xor.dat`): unset honors whatever
    // key the dir carries (plaintext for fresh dirs); explicit
    // -blocksxor=1/0 maps to Core's enable/disable semantics.
    let xor_mode = match config.blocksxor {
        None => node::storage::flatfile::XorMode::Auto,
        Some(true) => node::storage::flatfile::XorMode::Enabled,
        Some(false) => node::storage::flatfile::XorMode::Disabled,
    };
    let mut flat_files = match FlatFileManager::with_xor_mode(&blocks_dir, xor_mode) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Error initializing block storage: {}", e);
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
    };
    flat_files.set_fast_prune(config.fastprune);
    if config.allow_test_strip && config.chain != Chain::Regtest {
        eprintln!("Error: -allowteststrip is a test option and is only accepted with -regtest");
        auth.cleanup();
        node::shutdown::exit_now(1);
    }

    // -reindex used to eagerly slurp every block into a `Vec` here so the
    // FlatFileManager could be moved into ChainState; on a fully-synced
    // mainnet that path needs ~900 GB RSS and OOM-kills the process. The
    // reindex now streams directly from disk inside ChainState — no upfront
    // scan needed.

    // Parse assumevalid: Core-compatible semantics + "all" extension
    //   (none)       → per-network default hash
    //   <hash>       → skip scripts at or below that hash
    //   0            → disable (verify all scripts)
    //   all          → skip scripts for ALL blocks (trust network)
    let assumevalid = match config.assumevalid.as_deref() {
        None | Some("") => {
            let av = node::chain::state::default_assumevalid(
                config.chain,
                config.signet_challenge.is_some(),
            );
            match &av {
                node::chain::state::AssumeValid::Hash(h) => {
                    tracing::info!(%h, "Using default assumevalid hash");
                }
                node::chain::state::AssumeValid::Disabled => {
                    tracing::info!("No default assumevalid for this network");
                }
                _ => {}
            }
            av
        }
        Some("0") => {
            tracing::info!("assumevalid disabled — verifying all scripts");
            node::chain::state::AssumeValid::Disabled
        }
        Some("all") => {
            tracing::info!(
                max_age_secs = config.assumevalidage,
                "assumevalid=all — skipping script verification for blocks older than {}s",
                config.assumevalidage,
            );
            node::chain::state::AssumeValid::All {
                max_age_secs: config.assumevalidage,
            }
        }
        Some(hash_str) => match hash_str.parse::<bitcoin::BlockHash>() {
            Ok(h) => {
                tracing::info!(%h, "Assuming blocks valid up to hash");
                node::chain::state::AssumeValid::Hash(h)
            }
            Err(e) => {
                eprintln!("Error: invalid assumevalid hash '{}': {}", hash_str, e);
                node::shutdown::exit_now(1);
            }
        },
    };

    // Initialize chain state with script verification
    startup_progress.set_phase("chain_init", "Initializing chain state...");
    let verifier: Box<dyn ScriptVerifier> = match config.consensus {
        ConsensusEngine::Cpp => {
            tracing::warn!(
                "Consensus: cpp (single engine, no shadow cross-check). Default 'cpp-shadow' \
                 runs two independent engines and is recommended."
            );
            Box::new(ConsensusVerifier::new(config.chain))
        }
        ConsensusEngine::Rust => {
            tracing::warn!(
                "Consensus: rust (single engine, no shadow cross-check). The Rust engine passes \
                 Bitcoin Core's script test suite and is shadow-validated against Core's C++ \
                 interpreter across mainnet history with zero divergence — but running \
                 either engine alone forgoes the dual-engine cross-check. Default 'cpp-shadow' \
                 is recommended."
            );
            Box::new(RustVerifier::new(config.chain))
        }
        ConsensusEngine::RustShadow => {
            tracing::info!("Consensus: rust-shadow (cpp authoritative, rust shadow)");
            Box::new(
                ShadowVerifier::new(
                    Box::new(ConsensusVerifier::new(config.chain)),
                    Box::new(RustVerifier::new(config.chain)),
                    "cpp",
                    "rust",
                    config.shadow_queue_size,
                    config.shadow_workers,
                )
                .with_queue_bytes(config.shadow_queue_mb.saturating_mul(1 << 20)),
            )
        }
        ConsensusEngine::CppShadow => {
            tracing::info!("Consensus: cpp-shadow (rust authoritative, cpp shadow)");
            Box::new(
                ShadowVerifier::new(
                    Box::new(RustVerifier::new(config.chain)),
                    Box::new(ConsensusVerifier::new(config.chain)),
                    "rust",
                    "cpp",
                    config.shadow_queue_size,
                    config.shadow_workers,
                )
                .with_queue_bytes(config.shadow_queue_mb.saturating_mul(1 << 20)),
            )
        }
    };
    let chain_state = match ChainState::new_with_signet_challenge(
        store,
        flat_files,
        config.chain,
        verifier,
        assumevalid,
        coincache_mb as u64,
        config.prefetch_workers,
        node::index::address::AddressIndexConfig {
            enabled: config.addressindex,
            max_subscriptions: config.addrindexsubscriptions,
            max_history_entries: config.address_history_cap(),
            ..Default::default()
        },
        // BIP 158 filter index: gated on `--blockfilterindex=basic`.
        // When `enabled = false`, the per-block emit helper is a
        // no-op and the open-time consistency check stamps the
        // completeness marker false on the next connect. The
        // `peer_serve` knob (`--peerblockfilters=1`) gates the BIP
        // 157 P2P service handlers.
        node::index::filter::FilterIndexConfig {
            enabled: config.blockfilterindex,
            peer_serve: config.peerblockfilters,
        },
        // BIP 352 silent-payment tweak index: off unless
        // `--silentpaymentindex=1`. When disabled the per-block emit is a
        // no-op and defaults are byte-identical to a node that never set
        // it.
        node::index::silent_payments::SpIndexConfig {
            enabled: config.silentpaymentindex,
        },
        // Custom signet (BIP 325): block-solution validation, the custom
        // P2P magic, and the message start framing block records, genesis
        // included (#1283).
        config.signet_challenge.clone(),
    ) {
        Ok(mut cs) => {
            node::chain::state::ChainState::set_max_tip_age(config.maxtipage);
            cs.set_minimum_chain_work(config.minimumchainwork);
            if config.allow_test_strip {
                cs.allow_test_strip();
            }
            // OP_RETURN pruning (plan §2.1). The peers mode is set either
            // way: it governs a node that still holds stripped blocks after
            // the option is turned off.
            cs.set_opreturn_prune_peers(config.opreturn_prune_peers);
            if config.restore_opreturns {
                cs.request_opreturn_restore();
            }
            if config.opreturn_prune_depth > 0 {
                cs.configure_opreturn_prune(node::chain::state::StripConfig {
                    depth: config.opreturn_prune_depth,
                    size_threshold: config.opreturn_prune_size,
                });
                if let Err(e) = cs.probe_opreturn_strip() {
                    eprintln!(
                        "Error: -pruneopreturn needs a filesystem with hole-punch support (ext4, XFS, \
                         btrfs, ZFS, tmpfs, APFS); the probe in {} failed: {e}",
                        cs.blocks_dir().display()
                    );
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            }
            if let Err(e) = cs.load_opreturn_strip_state() {
                eprintln!("Error reading the OP_RETURN strip records: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
            if config.opreturn_prune_depth > 0 {
                tracing::info!(
                    depth = config.opreturn_prune_depth,
                    min_size = config.opreturn_prune_size,
                    peers = config.opreturn_prune_peers.as_str(),
                    fs_block = cs.opreturn_strip_fs_block(),
                    "OP_RETURN pruning on: payloads of OP_RETURN outputs of at least min_size bytes \
                     are stripped from blocks more than depth blocks deep"
                );
                if config.opreturn_prune_size < cs.opreturn_strip_fs_block().unwrap_or(4096) {
                    tracing::warn!(
                        min_size = config.opreturn_prune_size,
                        "-pruneopreturnsize is below one filesystem block: outputs this small free \
                         little or no disk, and each costs ~100 bytes of index"
                    );
                }
            } else if cs.opreturn_restore_pending() {
                let summary = cs.opreturn_strip_summary_last();
                tracing::info!(
                    blocks = summary.blocks,
                    "-restoreopreturns: the stripped blocks are downloaded again from peers that keep \
                     every block, once the tip is caught up; the node stays NODE_NETWORK_LIMITED until \
                     the last one is restored"
                );
            } else if cs.opreturn_prune_active() {
                tracing::info!(
                    "-pruneopreturn is off, but stripped blocks remain: the node stays \
                     NODE_NETWORK_LIMITED until the last one is restored (-restoreopreturns downloads \
                     them all again; getblockfrompeer restores one)"
                );
            } else if config.restore_opreturns {
                tracing::info!("-restoreopreturns: no block is stripped, nothing to restore");
            } else if config.opreturn_prune_peers
                != node::storage::opreturn_strip::PrunePeers::default()
            {
                tracing::warn!(
                    "-pruneopreturnpeers={} is ignored: -pruneopreturn is off and no block is stripped",
                    config.opreturn_prune_peers.as_str()
                );
            }
            if cs.chain == Chain::Signet {
                tracing::info!(
                    "Signet derived magic (message start): {}",
                    hex::encode(cs.p2p_magic().to_bytes())
                );
            }
            // -checkpoints=0 disables built-in checkpoint validation.
            cs.set_enforce_checkpoints(config.enforce_checkpoints);
            if !config.enforce_checkpoints {
                tracing::warn!(
                    "checkpoint validation disabled (-checkpoints=0); blocks are accepted \
                     without checking the built-in checkpoint set"
                );
            }
            cs.set_startup_stop(startup_stop.clone());
            Arc::new(cs)
        }
        Err(e) => {
            eprintln!("Error initializing chain state: {}", e);
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
    };

    tracing::info!(
        height = chain_state.tip_height(),
        tip = %chain_state.tip_hash(),
        "Chain state initialized"
    );

    // -alertnotify: run a shell command whenever the node raises a new
    // operational warning, with `%s` replaced by the warning text (Bitcoin
    // Core parity — Core fires this on `DoWarning`). Warnings are deduped by
    // id in `NodeWarnings`, so the hook fires once per *new* warning, not on
    // every repeat. Serial dispatch via the same primitive as blocknotify.
    //
    // Installed as soon as the warnings registry exists, before the snapshot
    // resume and the reindex (#884): Core's hook is live for the whole of
    // startup, so a `reindex.halted` or `reindex.short` must fire it too. A
    // warning `ChainState::new` itself recorded is sent on install.
    if let Some(cmd_template) = config.alert_notify.clone().filter(|c| !c.trim().is_empty()) {
        tracing::warn!(
            "-alertnotify configured; running a command on each new node warning. {}",
            notifyhooks::STREAMING_API_NOTICE
        );
        let (alert_tx, alert_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        chain_state.warnings().set_alert_notifier(alert_tx);
        notifyhooks::spawn_alert_notifier(alert_rx, cmd_template);
    }
    // The chainstate database closes when the last reference to its store is
    // dropped; `main` checks this at exit.
    let chainstate_db = Arc::downgrade(chain_state.store_ref());

    // AssumeUTXO: re-attach a pending background validator left by a prior
    // run, or refuse to start if that snapshot was proven invalid. A
    // completed handoff removes `chainstate_background/`, so its presence
    // means validation was still in progress (or failed).
    match chain_state.resume_pending_snapshot(&net_datadir, 256, -1) {
        Ok(node::chain::state::SnapshotResume::None) => {}
        Ok(node::chain::state::SnapshotResume::Resumed { height }) => {
            tracing::warn!(
                snapshot_height = height,
                "AssumeUTXO: resumed pending background validation; this node is serving an \
                 assumed-valid snapshot until validation completes"
            );
        }
        Ok(node::chain::state::SnapshotResume::Rejected) => {
            eprintln!(
                "FATAL: the loaded AssumeUTXO snapshot FAILED background validation in a prior \
                 run. Refusing to serve a known-invalid UTXO set. Recover by reindexing \
                 (--reindex) or removing the datadir's chainstate and reloading a valid snapshot."
            );
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
        Err(e) => {
            eprintln!("FATAL: cannot resume pending AssumeUTXO snapshot: {e}");
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
    }

    // Audit the height→hash index for gaps at or below the tip. Derived
    // state, fully rebuildable by walking the tip's ancestry, so a gap is
    // repaired in place rather than requiring a reindex. One sequential scan;
    // on a clean node it writes nothing.
    //
    // Placed here so it completes before the node serves RPC or connects to
    // peers, i.e. before anything can observe a damaged index. It is
    // deliberately NOT ordered against `repair_block_index_holes` below —
    // that pass only inspects heights strictly above the tip, and this one
    // only writes heights at or below it, so the two ranges are disjoint.
    //
    // Announced before it runs: on a damaged index the ancestry walk can be
    // deep, and a walk this early in startup with no line in the journal
    // reads as a wedged node.
    tracing::info!("Auditing the height index for gaps below the tip");
    match chain_state.repair_height_index() {
        Ok(audit) => {
            // Cap what we print: these can carry thousands of heights and a
            // log line is not a data dump.
            const SHOW: usize = 16;
            if audit.skipped_bulk {
                // Most of the range absent is a rebuild, not a repair, and a
                // startup pass does not undertake one unasked. Whether that
                // is damage depends on state this function CAN know: with a
                // background snapshot chainstate attached, wholesale absence
                // is the expected shape of unvalidated history and the
                // validator fills the rows itself — advising a -reindex
                // there would cost the operator the snapshot's entire
                // benefit, on a healthy node, at every restart.
                if chain_state.background().is_some() {
                    tracing::info!(
                        missing = audit.missing.len(),
                        of_heights = audit.tip_height as u64 + 1,
                        "Height index is missing most heights at or below the \
                         tip; expected while the AssumeUTXO snapshot's history \
                         is validated — the background validator writes these \
                         rows itself"
                    );
                } else {
                    tracing::warn!(
                        missing = audit.missing.len(),
                        of_heights = audit.tip_height as u64 + 1,
                        "Height index is missing most heights at or below the \
                         tip. Rebuilding it wholesale is not this pass's job; \
                         getblockhash will fail at those heights until a \
                         -reindex"
                    );
                }
            } else if !audit.is_clean() {
                if !audit.repaired.is_empty() {
                    tracing::warn!(
                        repaired = audit.repaired.len(),
                        heights = ?audit.repaired.iter().take(SHOW).collect::<Vec<_>>(),
                        elapsed_secs = audit.elapsed_secs,
                        "Height index had gaps at or below the tip; rederived \
                         from the tip's ancestry"
                    );
                }
                if !audit.pending_validation.is_empty() {
                    // Not a fault: the blocks exist but this chainstate has
                    // not validated them, which is the ordinary state of an
                    // AssumeUTXO snapshot's history. The background validator
                    // writes these rows itself.
                    tracing::info!(
                        count = audit.pending_validation.len(),
                        "Height index rows absent for blocks not yet validated \
                         by this chainstate; leaving them to the validator"
                    );
                }
                if !audit.mismatched.is_empty() {
                    tracing::error!(
                        count = audit.mismatched.len(),
                        heights = ?audit.mismatched.iter().take(SHOW).collect::<Vec<_>>(),
                        "Height index rows disagree with the tip's ancestry. \
                         NOT corrected — resolving these means choosing between \
                         branches by chainwork. A -reindex rebuilds them"
                    );
                }
                if !audit.unrepairable.is_empty() {
                    tracing::error!(
                        count = audit.unrepairable.len(),
                        heights = ?audit.unrepairable.iter().take(SHOW).collect::<Vec<_>>(),
                        bad_key_rows = audit.scan_stats.skipped_bad_key,
                        bad_value_rows = audit.scan_stats.skipped_bad_value,
                        "Height index gaps could NOT be rederived; \
                         getblockhash will fail at these heights until a \
                         -reindex"
                    );
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "Height index audit failed; continuing startup");
        }
    }

    // The rows ABOVE the tip are the best-header chain, and a previous satd
    // wrote them for every accepted header, fork or not, so a datadir can
    // carry a row that names a block no peer serves. Every reader of "the
    // next block to fetch" trusts that row; on testnet4 it held one node at
    // the same height for a day with a full peer set. Re-derive them from the
    // best header's ancestry before the scheduler snapshots them. Runs ahead
    // of the block-index hole repair below, which reads this region.
    match chain_state.repair_header_rows_above_tip() {
        Ok((0, 0)) => {}
        Ok((rewritten, removed)) => {
            tracing::warn!(
                rewritten,
                removed,
                "Height index rows above the tip did not follow the best-header \
                 chain; re-derived them from the best header's ancestry"
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "Header-row repair above the tip failed; continuing startup");
        }
    }

    // Check that the tip is standing on blocks this chainstate actually
    // connected. Unlike the height index above, this is not derived state that
    // can be rewritten: a hole means the UTXO set is missing those blocks'
    // deltas, and the only remedy is to replay them. So this refuses to serve
    // rather than repairing.
    //
    // It runs after the AssumeUTXO resume above, so a node with a pending
    // snapshot has its background chainstate attached and its base is
    // recognised rather than mistaken for damage.
    {
        let audit = chain_state.audit_tip_ancestry();
        const SHOW: usize = 16;
        if !audit.is_intact() {
            if let Some(broken) = &audit.broken {
                tracing::error!(
                    ?broken,
                    checked = audit.blocks_checked,
                    "Tip ancestry walk hit a broken parent pointer"
                );
            }
            if !audit.holes.is_empty() {
                let heights: Vec<u32> = audit.holes.iter().take(SHOW).map(|a| a.height).collect();
                tracing::error!(
                    holes = audit.holes.len(),
                    heights = ?heights,
                    lowest_checked = audit.lowest_height,
                    "Tip is standing on blocks this node never connected"
                );
            }
            report_ancestry_damage(&audit, config.prune, &net_datadir);
            auth.cleanup();
            // Distinct from the generic exit(1) used throughout startup, so an
            // operator's alerting can tell "chainstate is damaged" apart from
            // "the config file has a typo" without scraping stderr.
            node::shutdown::exit_now(EXIT_CHAINSTATE_DAMAGED);
        }
        if !audit.unvalidated_floor.is_empty() {
            // Normal on an AssumeUTXO node: history below the snapshot base
            // that the background chainstate has not reached yet.
            tracing::info!(
                count = audit.unvalidated_floor.len(),
                "Tip ancestry includes blocks not yet validated by this chainstate"
            );
        }
    }

    // Repair any HeaderOnly block-index entries above tip whose data is
    // actually present in the flat files. Idempotent: when there are no
    // holes (the healthy case) it's just one cheap index walk over
    // (tip..headers_tip). When there ARE holes, the scan is bounded by
    // total flat-file size — ~20 min for ~670 GB at SSD bandwidth.
    // Without this, a corruption episode caused by the historical
    // accept_headers→inner-store HeaderOnly clobber leaves the connect
    // loop wedged forever; peer-driven redelivery isn't reliable enough
    // under churn to fill ~hundreds of holes one at a time.
    match chain_state.repair_block_index_holes() {
        Ok(outcome) => {
            if outcome.holes_found > 0 {
                tracing::info!(
                    holes_found = outcome.holes_found,
                    repaired = outcome.repaired,
                    still_missing = outcome.still_missing,
                    elapsed_secs = outcome.elapsed_secs,
                    "Block-index hole repair finished"
                );
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "Block-index hole repair failed; continuing startup");
        }
    }

    // One-shot cumulative-tx-count backfill (chain_tx CF) for datadirs
    // that predate it. Index-only walk — no block reads, no validation —
    // gated by a marker so it runs at most once. Non-fatal: a failure just
    // means getchaintxstats omits txcount until a later start succeeds.
    match chain_state.backfill_chain_tx_counts() {
        Ok(0) => {}
        Ok(written) => {
            tracing::info!(blocks = written, "Cumulative tx-count backfill finished");
        }
        Err(e) => {
            tracing::warn!(error = %e, "Cumulative tx-count backfill failed; continuing startup");
        }
    }

    // The cumulative counts stopped being a `getchaintxstats` nicety in
    // schema 4: they are the series every index row's key is numbered
    // from. A validating-only node still treats a gap as cosmetic and
    // keeps the warn-and-continue above, but a node that will write index
    // rows must not start on a chainstate whose numbering has holes — the
    // rows it wrote would be indistinguishable from correct ones, and
    // nothing downstream could tell that a lookup answered from the wrong
    // transaction.
    if index_refuses_incomplete_chain_tx(
        chain_state.store_ref().chain_tx_backfill_complete(),
        config.txindex,
        config.addressindex,
    ) {
        tracing::error!(
            "Cumulative transaction counts are incomplete on this datadir and the \
             transaction/address indexes key on them. Run with --reindex-chainstate \
             to rebuild, or start with --txindex=0 --addressindex=0 to run as a \
             validating-only node."
        );
        auth.cleanup();
        node::shutdown::exit_now(EXIT_CHAINSTATE_DAMAGED);
    }

    // Reloadable reorg-webhook target, shared with the dispatcher. Stays `None`
    // if the reorg log fails to open below — there's no dispatcher to feed, so a
    // webhook config change can't take effect and `apply_webhook` warns instead
    // of claiming success. Handed to `ReloadHandles` further down.
    let mut reorg_webhook_handle: Option<reload::SharedWebhook> = None;

    // Shared per-hook delivery counters, rendered on `/metrics`. Created here
    // because both the legacy reorg hook (below) and the alertfile dispatcher
    // (further down) register into it; a node with neither configured leaves it
    // empty, and an empty registry renders nothing.
    let webhook_metrics = Arc::new(node::metrics::WebhookMetrics::new());

    // Open reorg log + webhook dispatcher. Failure is non-fatal — the node
    // still runs, just without persistent reorg history (and, since reorgs are
    // then not recorded, without webhook delivery either).
    match node::chain::reorg_log::ReorgLog::open(
        &net_datadir,
        node::chain::reorg_log::DEFAULT_RING_CAPACITY,
    ) {
        Ok(log) => {
            let reorg_log = Arc::new(log);
            // Always wire the dispatcher (even with no webhook configured) so a
            // SIGHUP can turn the webhook on without a restart. The dispatcher
            // reads the live target per record and idles (drains and drops) when
            // it is `None`; `record()` only enqueues on actual reorgs, so an
            // unconfigured webhook costs one idle task and nothing on the hot
            // path.
            let shared: reload::SharedWebhook = Arc::new(parking_lot::RwLock::new(
                reload::webhook_target_from(&config),
            ));
            let (tx, rx) = tokio::sync::mpsc::channel::<node::chain::reorg_log::ReorgRecord>(64);
            reorg_log.set_webhook_sender(tx);
            // On the API runtime, not the consensus core: this task does
            // outbound HTTP to an endpoint satd does not control, and the
            // previous placement (a plain `tokio::spawn` here) put that on the
            // same runtime as block connection.
            {
                let _api_guard = api_handle.enter();
                tokio::spawn(alert::legacy_reorg_dispatcher(
                    shared.clone(),
                    rx,
                    webhook_metrics.hook(alert::LEGACY_REORG_HOOK_ID),
                ));
            }
            chain_state.attach_reorg_log(reorg_log);
            reorg_webhook_handle = Some(shared);
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "Failed to open reorg log; running without persistent reorg history \
                 (reorg webhook delivery is also disabled until restart)"
            );
        }
    }

    // Run reindex replay if requested
    if reindex {
        // From here an interruption can be continued (#906): the wipe has
        // finished, and genesis, which `ChainState::new` seeded, is indexed,
        // so a continued run never appends it to the block files again. The
        // seed went to the database with its write-ahead log on, which a
        // kill does not lose; the durable flush makes it survive a power cut
        // too. A run that is already continuing has this set.
        if !continue_reindex {
            if let Err(e) = chain_state.flush_durable() {
                eprintln!("Error flushing the cleared chain database before the reindex: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
            set_rebuild_marker_resumable(&net_datadir, true);
        }
        startup_progress.set_phase("reindex_scan", "Scanning block files (phase 1/2)");
        startup_stop.begin_replay();
        let end = if continue_reindex {
            chain_state.resume_reindex_from_flat_files(
                config.stopatheight,
                Some(startup_progress.clone()),
                reindex_floor,
            )
        } else {
            chain_state.reindex_from_flat_files(
                config.stopatheight,
                Some(startup_progress.clone()),
                reindex_floor,
            )
        };
        let stop_requested = startup_stop.end_replay();
        match end {
            Err(node::chain::state::ChainError::ReindexCannotResume(reason)) => {
                // Nothing was changed. The next start runs the reindex again
                // from genesis instead.
                set_rebuild_marker_resumable(&net_datadir, false);
                eprintln!(
                    "Error: the interrupted reindex cannot be continued: {reason}. Nothing was \
                     changed. Start satd again to run the reindex from genesis."
                );
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
            Err(e) => {
                eprintln!("Error during reindex: {}", e);
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
            Ok(node::chain::state::FlatFileReindexEnd::Stopped { height }) => {
                // The marker stays: the rebuild is not finished.
                tracing::info!(
                    height,
                    "Reindex stopped on request before it finished; the next start continues it \
                     from the block files"
                );
                auth.cleanup();
                return Some(chainstate_db);
            }
            Ok(node::chain::state::FlatFileReindexEnd::Finished) => {}
        }
        // Finished, even when `-stopatheight` cut the connect short or the
        // block files ended below the previous tip: the block index then
        // ends where the chainstate does, which is an ordinary node P2P can
        // extend.
        remove_rebuild_marker(&net_datadir, &auth);
        if stop_requested {
            // Asked to stop after the replay's last poll: it finished anyway.
            tracing::info!("Reindex finished; stopping as requested");
            auth.cleanup();
            return Some(chainstate_db);
        }
        // Mirror PR #185's IBD behavior: when `-stopatheight` is set
        // and reindex halts at the target, exit cleanly. The operator's
        // intent is "bring the chainstate to height H and stop"; if we
        // continued startup we'd stand up RPC + P2P only to have the
        // chain-event watcher tear them down on the first peer-driven
        // block. Restart without `-stopatheight` (and typically with
        // `-connect=0`) to dump or otherwise inspect the result.
        if config.stopatheight.is_some() {
            tracing::info!(
                stop_at = config.stopatheight,
                "Exiting after reindex reached -stopatheight"
            );
            auth.cleanup();
            return Some(chainstate_db);
        }
    } else if reindex_chainstate {
        startup_progress.set_phase("reindex_chainstate", "Replaying UTXO set");
        startup_stop.begin_replay();
        let outcome = chain_state.reindex_chainstate(
            config.stopatheight,
            Some(startup_progress.clone()),
            prev_chainstate_tip,
        );
        let stop_requested = startup_stop.end_replay();
        let outcome = match outcome {
            Ok(o) => o,
            Err(e) => {
                eprintln!("Error during chainstate reindex: {}", e);
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        };
        if outcome.stopped {
            // The marker stays: the rebuild is not finished.
            tracing::info!(
                tip_height = outcome.tip_height,
                chain_tip_height = outcome.plan_tip_height,
                "Chainstate rebuild stopped on request before it finished; restart with \
                 --reindex-chainstate, or set upgradechainstate=1, to rebuild it from genesis"
            );
            auth.cleanup();
            return Some(chainstate_db);
        }
        // Only a replay that reached the chain's tip is finished. One that
        // `-stopatheight` cut short is the truncated state the marker exists
        // to catch: the blocks above it read as connected in the block index,
        // so nothing would ever connect them.
        if outcome.is_complete() {
            remove_rebuild_marker(&net_datadir, &auth);
        } else {
            tracing::info!(
                tip_height = outcome.tip_height,
                chain_tip_height = outcome.plan_tip_height,
                "Chainstate rebuild stopped short of the chain's tip; it is not finished"
            );
        }
        if stop_requested {
            // Asked to stop after the replay's last poll: it finished anyway.
            tracing::info!("Chainstate rebuild finished; stopping as requested");
            auth.cleanup();
            return Some(chainstate_db);
        }
        if config.stopatheight.is_some() {
            tracing::info!(
                stop_at = config.stopatheight,
                "Exiting after chainstate reindex reached -stopatheight"
            );
            auth.cleanup();
            return Some(chainstate_db);
        }
    }

    // A reindex rebuilds the active chain via the replay path, which never
    // touches the in-memory best-header pointer (seeded at genesis when the
    // index started empty). Re-seed it from the rebuilt tip before the audit
    // below, so the pointer is never left behind the active chain.
    if reindex || reindex_chainstate {
        chain_state.refresh_best_header_to_tip();

        // Re-run the ancestry audit on what the replay actually rebuilt, for
        // the same reason -checkblockindex runs after a reindex rather than
        // before: the pre-replay run passed trivially (clear_chainstate drops
        // the tip pointer, so it walked a one-block chain), and a replay that
        // stopped short or rebuilt a chain with a hole in it would otherwise
        // serve for a full uptime before the next startup caught it. This is
        // the operator's remedy failing silently, which is the worst time not
        // to say so.
        let audit = chain_state.audit_tip_ancestry();
        if !audit.is_intact() {
            tracing::error!(
                holes = audit.holes.len(),
                broken = ?audit.broken,
                "Reindex finished but the rebuilt tip's ancestry is still incomplete"
            );
            eprintln!(
                "The reindex completed, but the chain it rebuilt is still not one this\n\
                 node connected end to end.\n"
            );
            report_ancestry_damage(&audit, config.prune, &net_datadir);
            auth.cleanup();
            node::shutdown::exit_now(EXIT_CHAINSTATE_DAMAGED);
        }
    }

    // Structural block-index audit (-checkblockindex): on every startup when
    // enabled (default on for regtest/CI), and crucially *after* a reindex —
    // so a reindex that rebuilt a corrupt index is caught here, before the
    // node serves, instead of days later when something trips over it. Fail
    // closed: refuse to serve an index we can't prove self-consistent.
    if config.check_block_index {
        match chain_state.check_block_index(Some(startup_progress.clone())) {
            Ok(height) => tracing::info!(height, "Block-index consistency check passed"),
            Err(e) => {
                eprintln!(
                    "FATAL: block-index consistency check failed: {e}\n\
                     The on-disk block index is structurally inconsistent with the active \
                     chain. Recover by rebuilding it from the block files: restart with \
                     --reindex. (--reindex-chainstate will NOT fix this — it trusts the \
                     same block index.) If this appeared immediately after a clean reindex, \
                     please report it with the message above."
                );
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        }
    }

    // AssumeUTXO --fast-start: download the snapshot now, as a pre-RPC
    // startup phase, so its progress renders in the same TUI gauge a
    // reindex uses (the snapshot is the big, slow part). The load itself
    // is deferred to after P2P comes up, because loadtxoutset requires
    // headers synced past the anchor — see the load task below. On a node
    // that already has chainstate the flag is a logged no-op (so it can
    // be left in a systemd unit indefinitely). Any failure here exits
    // before the node advertises readiness, honoring the operator's
    // explicit request rather than silently falling back to a genesis IBD.
    let fast_start_path: Option<std::path::PathBuf> = if let Some(ref src) = config.fast_start {
        if fast_start::node_is_fresh(&chain_state, &net_datadir) {
            match fast_start::download_phase(
                src,
                &net_datadir,
                startup_progress.clone(),
                config.fast_start_sha256.as_deref(),
            )
            .await
            {
                Ok(path) => Some(path),
                Err(e) => {
                    eprintln!("FATAL: --fast-start: {e}");
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            }
        } else {
            tracing::info!(
                "--fast-start ignored: chainstate is already initialized (tip past genesis or a \
                 background snapshot validation is pending)"
            );
            None
        }
    } else {
        None
    };

    // Shutdown channel — created before the mempool so the snapshotter
    // task can subscribe to it.
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    // Initialize mempool with policy from config
    // Built via the shared `reload::mempool_config_from` so startup and SIGHUP
    // reload use one mapping and cannot drift.
    // `-blockmintxfee` is restart-only, so the block assembler reads it from a
    // value recorded once here rather than carrying it through every mining
    // entry point.
    node::mining::template::set_block_min_tx_fee(config.blockmintxfee);
    // `-blockmaxweight` likewise. Core clamps a cap below the coinbase reserve
    // up to the reserve, which leaves no room for any transaction; say so, or
    // an operator who typed `100` gets empty templates with no reason given.
    let block_max_weight = node::mining::template::set_block_max_weight(config.blockmaxweight);
    if block_max_weight != config.blockmaxweight {
        tracing::info!(
            configured = config.blockmaxweight,
            applied = block_max_weight,
            "-blockmaxweight is below the coinbase reserve and was raised to it; \
             block templates will carry no transactions"
        );
    }
    // Core applies `-blockversion` only under `MineBlocksOnDemand()`, which is
    // regtest alone: it exists to test forking scenarios, and honouring it on a
    // live network would signal for deployments the node knows nothing about.
    node::mining::template::set_block_version_override(if config.chain == Chain::Regtest {
        config.blockversion
    } else {
        None
    });

    // Core's `nBytesPerSigOp`, process-wide, before anything is priced.
    node::mempool::policy::set_bytes_per_sigop(config.bytespersigop);
    let mempool = Arc::new(Mempool::with_config(reload::mempool_config_from(&config)));

    // Transaction-filtering policy ruleset (opt-in via `policyfile`). Compiled
    // here so a bad ruleset — parse error, type error, or over-budget — aborts
    // startup loudly with a file-anchored diagnostic, rather than silently
    // leaving the engine disabled (fail-loud, §8/I7). Unset ⇒ engine compiled
    // out, behavior byte-identical to today (I8). SIGHUP reload (PR 6) will
    // keep-last-good on a bad reload; startup is strict.
    if let Some(path) = &config.policyfile {
        match mempool.load_policy_file(path) {
            Ok(load) => {
                tracing::info!(
                    path = %path.display(),
                    rules = load.rules,
                    total_cost = load.total_cost,
                    version = load.version,
                    sha256 = %load.sha256,
                    "Loaded transaction-filtering policy ruleset"
                );
            }
            Err(e) => {
                eprintln!("Error loading policyfile {}:\n{}", path.display(), e);
                node::shutdown::exit_now(1);
            }
        }
    }

    let fee_estimator = Arc::new(FeeEstimator::new());

    // Wire the mempool event broadcaster used by `subscribemempool`
    // AND by the address-index mempool variant (M4). The address index
    // task subscribes before any tx admission so it observes every
    // Enter/Leave event from startup onward.
    //
    // Only the index task subscribes to mempool events — the M5
    // notifier piggybacks on the index task (mutate-then-notify in the
    // same tokio arm) so chain/mempool ordering is deterministic.
    let (mempool_event_tx, _) = tokio::sync::broadcast::channel::<
        node::mempool::events::MempoolEvent,
    >(node::mempool::pool::EVENT_BROADCAST_CAPACITY);
    let addr_index_mempool_event_rx = mempool_event_tx.subscribe();
    let events_bus_mempool_rx = mempool_event_tx.subscribe();
    mempool.set_event_sender(mempool_event_tx);

    // Wire the chain-event broadcaster used by the address-index
    // notifier (M5) and any future observability subscribers.
    let (chain_event_tx, _) = tokio::sync::broadcast::channel::<node::chain::events::ChainEvent>(
        node::chain::events::CHAIN_EVENT_BROADCAST_CAPACITY,
    );
    let addr_notifier_chain_event_rx = chain_event_tx.subscribe();
    let events_bus_chain_rx = chain_event_tx.subscribe();
    // Drives P2P block announcement: on each new connected tip, satd
    // tells its peers (BIP 130 `headers` / legacy `inv`) so they fetch
    // the block. Subscribed here, before the sender is handed to the
    // chain state, and consumed by a task spawned once the peer manager
    // exists (below).
    let block_announce_chain_event_rx = chain_event_tx.subscribe();

    // -stopatheight watcher: subscribe to chain events and broadcast
    // graceful shutdown when the active-chain tip first reaches the
    // configured height. Matches Bitcoin Core's `-stopatheight`. Uses
    // the chain-event channel rather than polling so the latency
    // between block-connected and shutdown is bounded by the broadcast
    // delivery (microseconds) rather than a polling interval.
    //
    // The IBD connector emits no chain event. It checks the target itself
    // (the peer manager is built with it, below), between one block and the
    // next, so that IBD stops at the target rather than past it (#873). The
    // stored-tail drain emits one (#900) and checks the target as well, so
    // by the time its event lands here shutdown may already be asked for;
    // the watcher then leaves it alone rather than announcing it twice.
    if let Some(target_height) = config.stopatheight {
        let mut rx = chain_event_tx.subscribe();
        let stop_tx = shutdown_tx.clone();
        let chain_state_for_stop = std::sync::Arc::clone(&chain_state);
        tracing::info!(
            target = target_height,
            "-stopatheight configured; will shut down when tip reaches this height"
        );
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(node::chain::events::ChainEvent::BlockConnected { height, .. }) => {
                        if height >= target_height {
                            if stop_tx.send_if_modified(|stop| !std::mem::replace(stop, true)) {
                                tracing::info!(
                                    target = target_height,
                                    tip = height,
                                    "-stopatheight reached; broadcasting shutdown"
                                );
                            }
                            return;
                        }
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // We don't lose correctness — every chain event
                        // is also reflected in the tip atomic. On lag,
                        // re-check the current tip explicitly so we
                        // don't miss the boundary.
                        if chain_state_for_stop.tip_height() >= target_height {
                            if stop_tx.send_if_modified(|stop| !std::mem::replace(stop, true)) {
                                tracing::info!(
                                    target = target_height,
                                    tip = chain_state_for_stop.tip_height(),
                                    "-stopatheight reached after lag-recovery; broadcasting shutdown"
                                );
                            }
                            return;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        });
    }

    // -blocknotify: run a shell command on each new connected block, with
    // `%s` replaced by the block hash (Bitcoin Core parity). The dispatcher
    // runs commands SERIALLY on a dedicated broadcast subscriber — never a
    // detached spawn-per-block — so an IBD/`-reindex` replay (thousands of
    // blocks/sec from disk) can't fork-bomb the host. See `notifyhooks` for
    // the full rationale. An empty/blank command is treated as unset.
    if let Some(cmd_template) = config.block_notify.clone().filter(|c| !c.trim().is_empty()) {
        tracing::warn!(
            "-blocknotify configured; running a command on each new best block. {}",
            notifyhooks::STREAMING_API_NOTICE
        );
        notifyhooks::spawn_block_notifier(chain_event_tx.subscribe(), cmd_template);
    }

    // -startupnotify / -shutdownnotify fire once per process (at ready / at
    // graceful shutdown — see the call sites below). Warn here at startup so
    // the operator sees the steer toward the service manager / Streaming API
    // regardless of when the hook itself runs.
    if config
        .startup_notify
        .as_deref()
        .is_some_and(|c| !c.trim().is_empty())
    {
        tracing::warn!(
            "-startupnotify configured; running a command once after startup. {}",
            notifyhooks::LIFECYCLE_NOTICE
        );
    }
    if config
        .shutdown_notify
        .as_deref()
        .is_some_and(|c| !c.trim().is_empty())
    {
        tracing::warn!(
            "-shutdownnotify configured; running a command once at graceful shutdown. {}",
            notifyhooks::LIFECYCLE_NOTICE
        );
    }

    chain_state.set_chain_event_sender(chain_event_tx);

    // Stand up the pluggable transport bus.
    //
    // Always-on, even when no external sink is configured: the daemon
    // resolves (and on first start, persists) a UUIDv4 to
    // `<datadir>/node_id`, spawns the mempool / chain bridges, and runs
    // a 1 Hz heartbeat task. With zero external sinks, the resulting
    // envelope `broadcast::send` calls return `Err(SendError)` (no
    // receivers) and are silently dropped — work per event is small
    // but not strictly zero. The trade-off is that operators can enable
    // a sink with a single restart flag, no code path changes.
    let edge_identity = match node::events::EdgeIdentity::resolve(
        &net_datadir,
        config.events_node_id.as_deref(),
        config.events_region.as_deref(),
    ) {
        Ok(id) => id,
        Err(e) => {
            tracing::error!("events bus: failed to resolve edge identity: {e}");
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
    };
    tracing::info!(
        target: "events",
        node_id = %edge_identity.node_id_hex(),
        region = edge_identity.region_str().unwrap_or(""),
        "events bus edge identity resolved",
    );
    let event_publisher =
        node::events::EventPublisher::new(edge_identity, node::events::ENVELOPE_BROADCAST_CAPACITY);
    // Silent-payment tweak index read handle, wired only when
    // `silentpaymentindex=1`. `None` ⇒ the index is off: the chain bridge emits
    // no `BlockTweaks`, and the gRPC carrier rejects a `tweaks`-category
    // subscription in-band. ChainState implements the read trait over the same
    // durable rows the connect path commits atomically with the chainstate.
    let sp_tweak_source: Option<std::sync::Arc<dyn node::index::silent_payments::SpIndex>> =
        if chain_state.silent_payment_index_enabled() {
            Some(chain_state.clone() as std::sync::Arc<dyn node::index::silent_payments::SpIndex>)
        } else {
            None
        };
    // Mempool-tweak firehose source (Tier 1.5): the mempool serves the tweak it
    // cached at each admission, keyed by txid. Always wired — emission is gated
    // by the `mempool_tweaks` subscriber count, which only rises for an accepted
    // `tweaks`-category subscription (itself rejected in-band without the index).
    let mempool_tweak_source: Option<std::sync::Arc<dyn node::events::MempoolTweakSource>> =
        Some(mempool.clone() as std::sync::Arc<dyn node::events::MempoolTweakSource>);
    // Share the publisher's `mempool_tweaks` subscriber count with the mempool as
    // its second admission gate, so a firehose subscriber's presence is what
    // makes admission compute the cached tweak (even with no Tier-2 SP watch).
    mempool.set_mempool_tweaks_gate(event_publisher.mempool_tweaks_gate());
    event_publisher.spawn_bridges_with_sp(
        events_bus_mempool_rx,
        events_bus_chain_rx,
        sp_tweak_source.clone(),
        mempool_tweak_source,
        shutdown_rx.clone(),
    );
    event_publisher.spawn_heartbeat(
        node::events::publisher::HEARTBEAT_INTERVAL,
        shutdown_rx.clone(),
    );

    // Live outpoint/script watch registry, shared between the gRPC `Watch`
    // RPC (client-facing control + match delivery) and the decoupled matcher
    // task (consumes block/mempool events, scans against the registry). The
    // matcher is spawned below once the mempool handle is wired.
    let watch_registry = std::sync::Arc::new(node::events::WatchRegistry::new());

    // Share the registry's silent-payment gate with the mempool (D7). While any
    // connection has an SP scan-key watch live, admission retains resolved
    // prevout scripts on each entry so the unconfirmed SP matcher can classify
    // inputs; cold, the mempool event path is byte-identical to a node without
    // silent payments. Same atomic on both sides — no second counter to sync.
    mempool.set_sp_gate(watch_registry.sp_gate());

    // Validate + clamp the script-prefix watch granularity bounds (§7.5) once,
    // shared by the gRPC `Watch` and `--streamws` carriers. Invariant:
    // 1 <= min <= max <= 32 (the bucket key is the top 32 bits of the
    // scripthash). A misconfiguration is clamped (not fatal) with a warning so a
    // bad value cannot silently reject every prefix or collapse all buckets.
    let (prefix_min_bits_cfg, prefix_max_bits_cfg) = {
        let max = config.stream_prefix_max_bits.clamp(1, 32) as u8;
        let min = config.stream_prefix_min_bits.clamp(1, 32) as u8;
        let min = min.min(max);
        if (min as u32, max as u32)
            != (config.stream_prefix_min_bits, config.stream_prefix_max_bits)
        {
            tracing::warn!(
                target: "events",
                requested_min = config.stream_prefix_min_bits,
                requested_max = config.stream_prefix_max_bits,
                min, max,
                "streamprefix bounds out of range; clamped to 1 <= min <= max <= 32",
            );
        }
        (min, max)
    };

    // Build configured external sinks. Each sink is feature-gated in
    // the `satd-events` crate; this match enables what the operator
    // asked for via CLI / `bitcoin.conf`.
    let mut event_sinks: Vec<Box<dyn node::events::EventSink>> = Vec::new();
    // Runtime-bound addresses of the streaming listeners, captured here and
    // reported via `getserverstatus` once `listener_status` exists (it is
    // constructed later, for the RPC server). Capturing the post-bind
    // address means an OS-assigned `:0` port surfaces concretely.
    let mut events_grpc_bound: Option<String> = None;
    let mut events_grpc_local_bound: Vec<String> = Vec::new();
    let mut streamws_bound: Option<String> = None;
    if let Some(bind) = config.events_grpc_bind.as_deref() {
        match satd_events::GrpcEventSink::bind(
            bind,
            config.events_grpc_allow_remote,
            event_publisher.clone(),
            satd_events::GrpcLimits {
                max_conns: config.events_grpc_max_conns,
                max_subscriptions: config.events_grpc_max_subscriptions,
                prefix_min_bits: prefix_min_bits_cfg,
                prefix_max_bits: prefix_max_bits_cfg,
            },
            // Bearer auth (stream:subscribe) when `-events-grpc-auth` is set
            // (which requires `authfile`).
            if config.events_grpc_auth {
                token_store.clone()
            } else {
                None
            },
            // Block source for durable cursor replay: ChainState gives the
            // gRPC `Subscribe` RPC read-only access to the active chain so a
            // client can resume from a `from_cursor` (snapshot→live handoff).
            // Read-only; never on the consensus hot path.
            Some(chain_state.clone() as std::sync::Arc<dyn node::events::BlockCursorSource>),
            // Scan source for bounded historical rescan (§6.1): ChainState gives
            // the `Watch` RPC read-only block-body + undo access to reproduce
            // confirmed watch-matches over a closed height range. Read-only;
            // never on the consensus hot path.
            Some(chain_state.clone() as std::sync::Arc<dyn node::events::BlockScanSource>),
            // Live watch registry backing the bidirectional `Watch` RPC.
            Some(watch_registry.clone()),
            // Silent-payment tweak index read handle for the `tweaks` firehose
            // category (Tier 1): index-backed cursor replay + the completeness
            // gate for the deep-replay exemption. `None` when the index is off,
            // which the carrier reports as an in-band rejection of any
            // `tweaks`-category subscription.
            sp_tweak_source.clone(),
            // In-process TLS / mTLS termination when a cert+key are configured.
            // `Config::load` already validated that the cert and key are set
            // together and that mTLS implies a client CA, so a present cert is
            // sufficient to build the params here.
            config
                .events_grpc_tls_cert
                .as_ref()
                .map(|cert| satd_events::GrpcTlsParams {
                    cert_path: cert.clone(),
                    key_path: config
                        .events_grpc_tls_key
                        .clone()
                        .expect("config validated cert+key are set together"),
                    mtls_enabled: config.events_grpc_mtls,
                    mtls_client_ca: config.events_grpc_mtls_client_ca.clone(),
                    mtls_client_allow: config.events_grpc_mtls_client_allow.clone(),
                    handshake_timeout: std::time::Duration::from_secs(
                        config.events_grpc_tls_handshake_timeout,
                    ),
                }),
        )
        .await
        {
            Ok(mut sink) => {
                events_grpc_bound = sink.local_addr().ok().map(|a| a.to_string());
                // `--events-grpc-local-bind`: plain loopback listeners beside
                // the main one, same service, auth and caps. `Config::load`
                // already refused a non-loopback, repeated or colliding bind;
                // `bind_local` refuses off-loopback again on its own.
                for local in &config.events_grpc_local_binds {
                    match sink.bind_local(local).await {
                        Ok(addr) => events_grpc_local_bound.push(addr.to_string()),
                        Err(e) => {
                            tracing::error!("events gRPC local listener: {e}");
                            auth.cleanup();
                            node::shutdown::exit_now(1);
                        }
                    }
                }
                tracing::info!(
                    target: "events",
                    bind,
                    local_binds = ?events_grpc_local_bound,
                    allow_remote = config.events_grpc_allow_remote,
                    tls = config.events_grpc_tls_cert.is_some(),
                    mtls = config.events_grpc_mtls,
                    "events gRPC sink configured",
                );
                event_sinks.push(Box::new(sink));
            }
            Err(e) => {
                tracing::error!("events gRPC sink: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        }
    }
    if let Some(bind) = config.events_zmq_bind.as_deref() {
        let topics = satd_events::ZmqTopicConfig {
            hashtx: config.events_zmq_hashtx,
            hashblock: config.events_zmq_hashblock,
            mpevict: config.events_zmq_mpevict,
            mpreplace: config.events_zmq_mpreplace,
            mpconfirm: config.events_zmq_mpconfirm,
            nodeevent: config.events_zmq_nodeevent,
        };
        match satd_events::ZmqEventSink::bind(bind, topics).await {
            Ok(sink) => {
                tracing::info!(target: "events", bind, "events ZMQ sink configured");
                event_sinks.push(Box::new(sink));
            }
            Err(e) => {
                tracing::error!("events ZMQ sink: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        }
    }
    // Bitcoin Core's `-zmqpub*` notifications. Bound here, before the mempool
    // is loaded from mempool.dat and before P2P starts, so that a transaction
    // re-admitted from disk publishes its `sequence A`, as in Core. A failed
    // bind is not fatal: Core logs it and runs with ZMQ off, and
    // `getzmqnotifications` answers `[]`. (`-eventszmqbind` stays fatal.)
    let mut core_zmq_status: Option<Arc<node::events::core_zmq::CoreZmqStatus>> = None;
    if !config.zmq_pub.is_empty() {
        use node::events::core_zmq::CoreZmqTopic;
        // `rawtx` must publish a transaction even if it has left the mempool
        // by the time its event is read, so the event carries it. `hashtx`
        // needs only the txid the event already has.
        let wants_tx = config
            .zmq_pub
            .iter()
            .any(|(t, _)| matches!(t, CoreZmqTopic::RawTx));
        mempool.set_emit_raw_tx(wants_tx);
        // Bound on the API runtime, so the listener and every subscriber's
        // tasks run there rather than on the consensus core.
        let notifiers = config.zmq_notifiers();
        let chain: Arc<dyn satd_events::CoreZmqChain> = chain_state.clone();
        let pool: Arc<dyn satd_events::CoreZmqMempool> = mempool.clone();
        let bound = api_handle
            .spawn(async move { satd_events::CoreZmqSink::bind(notifiers, chain, pool).await })
            .await;
        match bound {
            Ok(Ok(sink)) => {
                tracing::info!(
                    target: "events",
                    endpoints = ?sink.local_endpoints(),
                    notifiers = config.zmq_pub.len(),
                    "Bitcoin Core ZMQ notifications enabled",
                );
                core_zmq_status = Some(sink.status());
                event_sinks.push(Box::new(sink));
            }
            Ok(Err(e)) => {
                tracing::error!(
                    "{e}; Bitcoin Core ZMQ notifications are disabled (as Bitcoin Core does on a \
                     failed bind)"
                );
                mempool.set_emit_raw_tx(false);
            }
            Err(e) => {
                tracing::error!(
                    "Bitcoin Core ZMQ bind task failed: {e}; ZMQ notifications are disabled"
                );
                mempool.set_emit_raw_tx(false);
            }
        }
    }
    if !event_sinks.is_empty() {
        // Spawn the external sink tasks (events gRPC server, ZMQ PUB) on the
        // isolated API runtime: `attach_sinks` calls `tokio::spawn`
        // synchronously, so entering the API runtime's context here routes
        // those spawns — and every per-connection task they later spawn — to
        // the API pool rather than the consensus core.
        let count = {
            let _api_guard = api_handle.enter();
            event_publisher.attach_sinks(event_sinks, shutdown_rx.clone())
        };
        tracing::info!(target: "events", sinks = count, "events bus external sinks attached");
    }

    // Hook the mempool back into ChainState so `perform_reorg` can
    // re-add disconnected non-coinbase txs after a reorg (Bitcoin Core
    // semantics). Without this, every reorg would silently drop
    // unconfirmed-but-still-valid user txs.
    chain_state.set_mempool(mempool.clone());

    // Watch matcher task (registry created above, shared with the gRPC
    // `Watch` RPC). Fully decoupled from consensus: it consumes the existing
    // chain/mempool event broadcasts and re-reads the (already durable)
    // block / accepted tx the node already holds — it adds no code to the
    // connect or mempool-accept hot paths, and is gated by a lock-free
    // watcher count so it does zero extra work when nothing is watched.
    // Spawned on the API runtime, like the event sinks.
    if let (Some(chain_rx), Some(mempool_rx)) = (
        chain_state.subscribe_chain_events(),
        mempool.subscribe_events(),
    ) {
        let _api_guard = api_handle.enter();
        tokio::spawn(node::events::run_watch_matcher(
            watch_registry.clone(),
            chain_state.clone(),
            mempool.clone(),
            chain_rx,
            mempool_rx,
            config.stream_max_resync_blocks,
            shutdown_rx.clone(),
        ));
        tracing::info!(target: "events", "watch matcher started");
    }

    // Streaming JSON-over-WebSocket + SSE transport (`--streamws`). A
    // dedicated listener on the API runtime (never the consensus core),
    // serving the same event schema as the gRPC NodeEventStream mapped to
    // JSON: /ws (bidi firehose + watch-set control + matches) and /sse
    // (read-only firehose). Shares the publisher + watch registry.
    if let Some(bind) = config.streamws_bind.as_deref() {
        match satd_events::WsStreamServer::bind(
            bind,
            config.streamws_allow_remote,
            event_publisher.clone(),
            watch_registry.clone(),
            // Bearer auth (stream:subscribe) when --streamws-auth is set
            // (which requires --authfile).
            if config.streamws_auth {
                token_store.clone()
            } else {
                None
            },
            // Block source for durable `?from_cursor` replay on /ws and /sse:
            // ChainState gives read-only active-chain access for the
            // snapshot→live handoff. Read-only; never on the consensus hot path.
            Some(chain_state.clone() as std::sync::Arc<dyn node::events::BlockCursorSource>),
            satd_events::WsLimits {
                max_conns: config.streamws_max_conns,
                max_sockets: config.streamws_max_sockets,
                max_subscriptions: config.streamws_max_subscriptions,
                max_message_bytes: config.streamws_max_message_bytes,
                prefix_min_bits: prefix_min_bits_cfg,
                prefix_max_bits: prefix_max_bits_cfg,
            },
        )
        .await
        {
            Ok(server) => {
                streamws_bound = server.local_addr().ok().map(|a| a.to_string());
                tracing::info!(
                    target: "events",
                    bind,
                    allow_remote = config.streamws_allow_remote,
                    "streamws transport configured",
                );
                let _api_guard = api_handle.enter();
                tokio::spawn(server.serve(shutdown_rx.clone()));
            }
            Err(e) => {
                tracing::error!("streamws transport: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        }
    }

    // Shared MempoolAddrIndex handle. Both the read-side
    // RocksAddressIndex (for RPC queries) and the background
    // event-loop task hold the same Arc<RwLock<...>>.
    let mempool_addr_index = std::sync::Arc::new(parking_lot::RwLock::new(
        node::index::address::MempoolAddrIndex::new(),
    ));

    // Construct the read-side RocksAddressIndex up front so its
    // `subscription_registry()` handle is available to the mempool
    // index task (which fires status-update notifications inline with
    // each event mutation — see `NotifyBundle`).
    let address_index_store: std::sync::Arc<dyn node::storage::Store> =
        chain_state.store_ref().clone();
    let address_index_concrete =
        std::sync::Arc::new(node::index::address::RocksAddressIndex::with_mempool_index(
            address_index_store,
            node::index::address::AddressIndexConfig {
                enabled: config.addressindex,
                max_subscriptions: config.addrindexsubscriptions,
                max_full_recompute: config.addrindexmaxfullrecompute,
                full_recompute_budget_ms: config.addrindexfullrecomputebudget,
                max_history_entries: config.address_history_cap(),
                ..Default::default()
            },
            mempool_addr_index.clone(),
        ));
    let address_index: std::sync::Arc<dyn node::index::address::AddressIndex> =
        address_index_concrete.clone();

    // BIP 158 filter index. Built unconditionally (the runtime knob
    // gates per-block emission); the `Arc<dyn FilterIndex>` is shared
    // by the BIP 157 P2P arms in `PeerManager` and the
    // `getblockfilter` RPC (PR-5). Reads `config.blockfilterindex` so
    // `is_complete()` correctly returns true once the on-disk marker
    // is stamped — without this, the predicate gating the version
    // handshake's `NODE_COMPACT_FILTERS` advertisement would never
    // fire even with the operator opting in via `--peerblockfilters=1`.
    let filter_index_store: std::sync::Arc<dyn node::storage::Store> =
        chain_state.store_ref().clone();
    let filter_index: std::sync::Arc<dyn node_filter_index::FilterIndex> =
        std::sync::Arc::new(node::index::filter::RocksFilterIndex::new(
            filter_index_store,
            node_filter_index::FilterIndexConfig {
                enabled: config.blockfilterindex,
                peer_serve: config.peerblockfilters,
            },
        ));

    {
        let task_index = mempool_addr_index.clone();
        let task_mempool = mempool.clone();
        let task_chain = chain_state.clone();
        let task_shutdown = shutdown_rx.clone();
        let notify = node::index::address::NotifyBundle {
            index: address_index_concrete.clone(),
            registry: address_index_concrete.subscription_registry(),
        };
        tokio::spawn(async move {
            node::index::address::mempool_index_task(
                task_index,
                task_mempool,
                task_chain,
                addr_index_mempool_event_rx,
                task_shutdown,
                Some(notify),
            )
            .await;
        });
    }

    // Open the mempool history ring + spawn the snapshotter task.
    // Failure is non-fatal — the node still runs, but the
    // `getmempoolhistory` RPC reports `available: false` so operators
    // know the feature is off, not just quiet. 10 s cadence × 256-entry
    // ring ≈ 40 min of coverage.
    let mempool_history: Option<Arc<node::mempool::history::MempoolHistory>> =
        match node::mempool::history::MempoolHistory::open(
            &net_datadir,
            node::mempool::history::DEFAULT_RING_CAPACITY,
        ) {
            Ok(h) => {
                let arc = Arc::new(h);
                let snap_arc = arc.clone();
                let snap_mempool = mempool.clone();
                let mut snap_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
                    loop {
                        tokio::select! {
                            _ = snap_shutdown.changed() => break,
                            _ = interval.tick() => {
                                let snap = node::mempool::history::snapshot_from_mempool(&snap_mempool);
                                snap_arc.record_if_changed(snap);
                            }
                        }
                    }
                });
                Some(arc)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "Failed to open mempool history; getmempoolhistory will report available=false"
                );
                None
            }
        };

    // Initialize P2P peer manager
    let peer_manager = node::net::manager::PeerManager::with_config(
        chain_state.clone(),
        mempool.clone(),
        fee_estimator.clone(),
        shutdown_rx.clone(),
        config.prune,
        max_connections,
        config.maxinboundperip,
        config.bantime,
        config.proxy.clone(),
        config.onion.clone(),
        config.prefetch_workers,
        config.max_ahead,
        config.ibd_l0_pause_at,
        // -stopatheight on the connects the watcher above never hears of.
        // Given here, not set afterwards: the constructor starts the IBD
        // connector, which on a restart with blocks already stored ahead of
        // the tip is connecting before this call returns.
        config
            .stopatheight
            .map(|height| (height, shutdown_tx.clone())),
    );

    // A headers sync that finds the clock far behind the chain asks for a
    // clean shutdown on this, where Core aborts.
    peer_manager.set_shutdown_sender(shutdown_tx.clone());
    // Bitcoin Core's `-timeout` bounds the version/verack handshake.
    // `config.timeout` is already normalised to milliseconds.
    peer_manager.set_connect_timeout_ms(config.timeout);
    peer_manager.set_peer_connect_timeout_secs(config.peertimeout as u64);
    peer_manager.set_prune_manual(config.prune_manual);
    // Per-connection SOCKS credential randomization (Tor stream isolation).
    peer_manager.set_proxy_randomize(config.proxyrandomize);
    // -privatebroadcast: set before any submission surface starts, so no
    // local transaction is ever announced in the clear.
    if config.privatebroadcast {
        peer_manager.enable_private_broadcast();
    }
    peer_manager.set_dns_enabled(config.dns);
    // -inboundrelaypercent: the share of inbound slots tx-relaying peers hold.
    peer_manager.set_inbound_relay_percent(config.inboundrelaypercent);

    // -blocksonly: suppress P2P transaction relay.
    peer_manager.set_blocksonly(config.blocksonly);
    // -blockreconstructionextratxn: the compact block extra-transaction ring.
    peer_manager.set_block_reconstruction_extra_txn(config.blockreconstructionextratxn);
    // -cmpctblockprefill / -cmpctblockprefillbytes: opt-in outbound prefill.
    peer_manager.set_compact_block_prefill(config.cmpctblockprefill, config.cmpctblockprefillbytes);

    // -v2transport / -v2only: BIP 324 encrypted transport. -v2only implies
    // the transport is enabled (it just additionally refuses v1 peers).
    peer_manager.set_v2transport(config.v2transport || config.v2only);
    peer_manager.set_v2only(config.v2only);

    // -maxuploadtarget: cap historical block upload per 24h (0 = off).
    peer_manager.set_max_upload_target(config.max_upload_target);

    // -networkactive=0: boot with P2P networking paused (no inbound accepts,
    // no outbound dials) until `setnetworkactive true`. Default true is the
    // PeerManager's own default, so only the disabled case needs applying.
    if !config.networkactive {
        peer_manager.set_network_active(false);
        tracing::warn!(
            "-networkactive=0: P2P networking is paused at startup; enable it with the \
             setnetworkactive RPC"
        );
    }

    // -asmap: install ASN-based addrman bucketing before loading the
    // address book so it buckets by AS. A bad asmap file is fatal (the
    // config layer already verified the path exists).
    if let Some(ref asmap_path) = config.asmap {
        match node::net::asmap::AsMap::load(asmap_path) {
            Ok(map) => {
                let map = std::sync::Arc::new(map);
                peer_manager.set_asmap(map.clone());
                peer_manager.set_addrman_group_fn(Box::new(move |ip| map.group_key(ip)));
                tracing::info!(path = %asmap_path.display(), "Loaded asmap for ASN-based peer bucketing");
            }
            Err(e) => {
                eprintln!("Error loading asmap: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        }
    }

    // -countryfile: read the country file into memory once. A file that
    // does not parse as a MaxMind DB is fatal, as a bad asmap is (the config
    // layer already verified the path exists).
    if let Some(ref country_path) = config.countryfile {
        match node::net::country::CountryMap::load(country_path) {
            Ok(map) => {
                tracing::info!(
                    path = %country_path.display(),
                    database_type = map.database_type(),
                    build_epoch = map.build_epoch(),
                    "Loaded the country file for the crawl's and the survey's per-country totals"
                );
                peer_manager.set_country_map(std::sync::Arc::new(map));
            }
            Err(e) => {
                eprintln!("Error loading the country file: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        }
    }

    // Load the persistent address book (peers.dat), which the automatic
    // dials draw from, so we don't have to re-bootstrap from DNS seeds on
    // every restart. `-test=addrman` makes the book deterministic first, as
    // Core builds its addrman deterministic before reading the file.
    if config.test_addrman {
        peer_manager.set_addrman_deterministic();
    }
    peer_manager.load_addrman(&net_datadir.join("peers.dat"));

    // `-connect` (any form) means: dial these and nothing else. Recorded on
    // the manager so gossiped addresses are learned but never dialled, and
    // before the anchors, which `-connect` leaves unread.
    peer_manager.set_automatic_outbound(config.automatic_outbound);

    // The block-relay-only peers held at the last clean shutdown, dialled
    // first (#1150). Read before RPC answers, as Core reads them before its
    // warmup ends: the file is gone by the time a client can see the node.
    peer_manager.load_anchors(&net_datadir.join(node::net::anchors::ANCHORS_FILE));

    // `-maxoutboundfullrelay` and the alt-slots (#1355). Both default to
    // the outbound selection Core makes: 8 full-relay peers, none set
    // aside.
    peer_manager.set_max_outbound_full_relay(config.maxoutboundfullrelay);
    peer_manager.set_alt_slots(config.alt_slot_config());
    for w in
        node::net::altslots::outbound_limit_warnings(config.maxoutboundfullrelay, config.altslots)
    {
        tracing::warn!("{w}");
    }
    if config.altslots > 0 {
        tracing::info!(
            slots = config.altslots,
            rules = %config.alt_slot_config().rules.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(" "),
            ua_trust = %config.altuatrust,
            "Alt-slots enabled"
        );
    }

    // `-peerflagpolicy` (#1356). Under `observe`, the default, the flags
    // change nothing and the inbound eviction is Core's.
    peer_manager.set_flag_policy(config.flag_policy());
    if config.flag_policy() == node::net::flags::FlagPolicy::Evict {
        tracing::info!(
            "Peer flag policy evict: inbound peers flagged C, S or F are evicted first when an inbound slot is needed"
        );
    }

    // The crawl, off unless asked for: its book, then its loop, which waits
    // for the node to leave initial block download. Enabled before the
    // survey, which it supersedes.
    if config.crawl {
        let crawl_config = config.crawl_config(Some(&net_datadir));
        let limits = crawl_config.limits;
        if limits.clearnet == 0 && limits.tor == 0 {
            tracing::warn!(
                "The crawl is off: the file-descriptor limit leaves no room for a crawl session"
            );
        } else if let Err(e) = peer_manager.enable_crawl(crawl_config) {
            tracing::warn!("The crawl is off: {e}");
        } else {
            peer_manager.spawn_crawl();
            if config.crawlproxy.is_some() {
                // The proxy's address stays out of the log line: the line
                // is about whose address the crawl shows.
                tracing::warn!(
                    "Crawl enabled: its IPv4 and IPv6 dials, tens of thousands of addresses, leave through the crawl \
                     proxy (-crawlproxy), from the proxy host's address; other operators' monitors will record that \
                     address as a crawler, and its hosting provider may receive abuse reports. With the proxy down \
                     no clearnet dial is made. Onion dials go through -onion/-proxy as before."
                );
            } else {
                let from = match config.crawlbind.as_slice() {
                    [] => "this host's IP address".to_string(),
                    binds => binds
                        .iter()
                        .map(|ip| ip.to_string())
                        .collect::<Vec<_>>()
                        .join(" and "),
                };
                tracing::warn!(
                    "Crawl enabled: it will dial tens of thousands of addresses from {from}; other operators' monitors \
                     will record that address as a crawler, and hosting providers may receive abuse reports. A dedicated \
                     host, -crawlproxy, or -crawlbind keeps the node's own address out of it."
                );
            }
            if config.peersurvey {
                tracing::info!(
                    "-peersurvey is superseded by -crawl: the survey opens no connection"
                );
            }
        }
    }
    // `fingerprintnode` with the crawl off: a run that dials as the crawl
    // would (its proxy, its networks), with nothing recorded.
    if !peer_manager.crawl_enabled()
        && let Err(e) = peer_manager.enable_fingerprint(config.crawl_config(None))
    {
        tracing::warn!("fingerprintnode is off: {e}");
    }

    // The network survey (#1353), off unless asked for or turned on by
    // `-altslots` (D26), whose trials draw on it: its store, then its loop,
    // whose first connection waits one interval.
    if config.peersurvey {
        peer_manager.enable_survey(node::net::manager::SurveyConfig {
            interval: std::time::Duration::from_secs(config.peersurveyinterval),
            probes: config.peersurveyprobes,
            path: Some(net_datadir.join(node::net::survey::SURVEY_FILE)),
            country_min_k: config.crawlexportmink,
        });
        peer_manager.spawn_survey();
        tracing::info!(
            interval_secs = config.peersurveyinterval,
            probes = config.peersurveyprobes,
            "Network survey enabled{}",
            if config.peersurvey_implied {
                " for the alt-slots (-peersurvey=0 turns it off)"
            } else {
                ""
            }
        );
    }

    // Load the persistent ban list (banlist.json). A file that cannot be read
    // or parsed is recreated, as Core's `BanMan::LoadBanlist` does — never a
    // reason to stop persisting, which is what leaves `setban` silently inert.
    {
        let (recreated, why) = peer_manager.load_banlist(&net_datadir);
        if let Some(why) = why {
            tracing::warn!("{why}");
        }
        if recreated {
            tracing::info!("Recreating the banlist database");
        }
    }

    // -externalip: addresses advertised to peers.
    if !config.externalip.is_empty() {
        peer_manager.set_external_addrs(config.externalip.clone());
    }

    // -discover: announce the address outbound peers report seeing us at.
    peer_manager.set_listen_port(config.listen.then_some(config.port));
    peer_manager.set_discover(config.discover);

    // -whitelist: per-subnet net permissions (noban, relay, ...).
    if !config.whitelist.is_empty() {
        peer_manager.set_whitelist(config.whitelist.clone());
    }

    // Wire the BIP 158 filter index into the peer manager so the BIP
    // 157 service arms can read filter rows and the version handshake
    // can advertise `NODE_COMPACT_FILTERS` when both runtime knobs say
    // yes (`--blockfilterindex=basic` AND `--peerblockfilters=1`) AND
    // the on-disk completeness marker is true.
    peer_manager.set_filter_index(filter_index.clone(), config.peerblockfilters);

    // Durable local-tx broadcast: rebroadcast cadence + the distinct-witness
    // count that confirms propagation. Read by the rebroadcast task below
    // and by the getdata/inv witness paths in the peer manager.
    peer_manager.set_rebroadcast_config(config.rebroadcastinterval, config.broadcastconfirmpeers);
    peer_manager.set_tx_announce_delay(config.txannouncedelay);

    // Periodic rebroadcast of unconfirmed local txs. A tx submitted via any
    // broadcast surface is announced once on submit; if we had no
    // fee-permitting peers then (or the peer we reached died before
    // relaying), this task re-announces it until enough peers fetch/echo it
    // or it leaves the mempool. The interval is randomized per pass (Core's
    // 10-15 min) unless an operator pins `-rebroadcastinterval`. Each pass
    // is panic-contained: this detached task is the only thing driving
    // rebroadcast for the life of the process, so one bad pass must not
    // silently disable the feature (the node would otherwise keep running
    // with `unbroadcastcount` claiming retries that never happen).
    {
        let pm = peer_manager.clone();
        let mut task_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                let delay = std::time::Duration::from_secs(pm.next_rebroadcast_delay_secs());
                tokio::select! {
                    _ = task_shutdown.changed() => break,
                    _ = tokio::time::sleep(delay) => {
                        let pass = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            pm.rebroadcast_unbroadcast_txs()
                        }));
                        if pass.is_err() {
                            tracing::error!("rebroadcast pass panicked; continuing on next interval");
                        }
                    }
                }
            }
        });
    }

    // Promotion-INV drain (§8). A `policyfile` reload that promotes transactions
    // out of the quarantine class enqueues them for re-announcement; this task
    // drains the backlog at a bounded rate (token-bucket-capped per tick) so a
    // worst-case mass promotion spreads over minutes instead of bursting every
    // peer. Idle (one cheap lock check) when the queue is empty.
    {
        let pm = peer_manager.clone();
        let mut task_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let interval =
                std::time::Duration::from_secs(node::net::manager::PROMOTION_DRAIN_INTERVAL_SECS);
            loop {
                tokio::select! {
                    _ = task_shutdown.changed() => break,
                    _ = tokio::time::sleep(interval) => {
                        let drained = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            pm.drain_promotion_queue()
                        }));
                        match drained {
                            Ok(n) if n > 0 => tracing::debug!(count = n, "promotion-INV drain tick"),
                            Ok(_) => {}
                            Err(_) => tracing::error!(
                                "promotion drain tick panicked; continuing on next interval"
                            ),
                        }
                    }
                }
            }
        });
    }

    // P2P block announcement task. Each `BlockConnected` event triggers
    // an announcement of the new tip to connected peers; `announce_block`
    // itself suppresses announcements while bulk-syncing. Lagged events
    // are harmless here — a missed announcement is recovered by the
    // peer's own `getheaders`, and `announce_block` always reflects the
    // current tip.
    {
        let pm = peer_manager.clone();
        let mut rx = block_announce_chain_event_rx;
        let mut task_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = task_shutdown.changed() => break,
                    ev = rx.recv() => match ev {
                        Ok(node::chain::events::ChainEvent::BlockConnected { hash, .. }) => {
                            pm.block_connected(hash);
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
        });
    }

    if config.prune > 0 || config.prune_manual {
        if config.prune_manual {
            // Core's `-prune=1`: prune mode is on and nothing is deleted
            // until `pruneblockchain` asks.
            tracing::info!("Block pruning enabled (manual)");
        } else {
            tracing::info!(target_mb = config.prune, "Block pruning enabled");
        }
        // A datadir pruned before satd kept a floor has no `pruneheight`
        // record; establish one from the block index so the RPC does not
        // answer `0` for a node that has deleted blocks.
        chain_state.refresh_prune_height_if_unset();
    }

    if config.proxy.is_some() {
        tracing::info!(
            proxy = config.proxy.as_deref().unwrap(),
            "SOCKS5 proxy enabled for outbound connections"
        );
    }

    // Start a Tor hidden service when -listenonion is on. The control
    // port address comes from -torcontrol, defaulting to Bitcoin Core's
    // 127.0.0.1:9051 when unset. `Config::load` resolves listenonion:
    // off by default, implicitly on when -torcontrol is set (the legacy
    // satd trigger), and forced off by an explicit -listenonion=0.
    //
    // `-externalip=<x>.onion` is a hidden service the operator runs in
    // `torrc`. satd advertises one onion address: its own service's while
    // that is up, the `-externalip` one otherwise (#973).
    let externalip_onion = config.externalip_onion.first().cloned();
    if config.listenonion {
        // Point Tor at the *onion* bind when the operator named one
        // (`-bind=addr:port=onion`), as Core does with `onion_binds`. That
        // listener is the one whose peers are exempt from `-whitelist`
        // matching, so targeting the clearnet port instead is what made an
        // anonymous inbound Tor peer inherit a loopback whitelist entry.
        let onion_bind = config.binds.iter().find(|b| b.onion).map(|b| b.addr);
        let target = match onion_bind {
            Some(addr) => addr.to_string(),
            None => format!("127.0.0.1:{}", config.port),
        };
        // The service lives as long as the control connection that added
        // it (no `Detach` flag); the task holds that connection, adds the
        // service again when Tor restarts, and withdraws the address while
        // it is down. Pass the optional -torpassword through; the
        // controller prefers SAFECOOKIE (the stock-Tor default) when no
        // password is set, so -listenonion works without a torrc
        // HashedControlPassword.
        node::net::tor::HiddenService {
            control: config
                .torcontrol
                .clone()
                .unwrap_or_else(|| "127.0.0.1:9051".to_string()),
            password: config.torpassword.clone(),
            virtual_port: config.port,
            target,
            net_datadir: net_datadir.clone(),
            fallback: externalip_onion.clone(),
        }
        .start(peer_manager.clone())
        .await;
    } else if let Some((host, port)) = &externalip_onion {
        peer_manager.set_advertised_onion(host.clone(), *port);
    }
    peer_manager.add_own_onions(config.externalip_onion.iter().map(|(h, _)| h.clone()));
    if config.externalip_onion.len() > 1 {
        tracing::warn!(
            "satd advertises one onion address; the other -externalip .onion entries are not advertised"
        );
    }

    // Stop the startup status server before the full RPC answers, so a client
    // that has seen the node come up reaches the running node's metrics
    // listener: its connection waits in the listen backlog until that
    // listener starts, below, rather than reaching the startup server.
    let metrics_listeners = match metrics_startup.take() {
        Some(m) => Some(m.stop().await),
        None => None,
    };

    // Stop the startup RPC server and hand its listening sockets, still
    // bound, to the full one (#1503): a connection made in between waits in
    // the listen queue for the full server rather than being reset or
    // refused.
    let rpc_handed_over = startup_handle.hand_off().await;

    let effective_config_view = config.effective_view();

    // Spawn the chain-driven status-update notifier (M5). The mempool-
    // driven path is folded into `mempool_index_task` above so the
    // index mutation and notification fire as a single unit; this
    // task only handles `BlockConnected` / `BlockDisconnected` events
    // that affect every subscribed scripthash with confirmed history.
    // Both tasks stay on the core runtime, where block connection emits
    // the events they consume, but run their status recomputes (a read of
    // every subscribed history) on the blocking pool, so a heavy
    // subscription set never occupies a core worker.
    {
        let task_index = address_index_concrete.clone();
        let task_registry = address_index_concrete.subscription_registry();
        let task_chain = chain_state.clone();
        let task_mempool = mempool.clone();
        let task_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            node::index::address::notifier_task(
                task_index,
                task_registry,
                task_chain,
                task_mempool,
                addr_notifier_chain_event_rx,
                task_shutdown,
            )
            .await;
        });
    }

    // Backfill handle (M7). Initial cursor is loaded from persisted
    // metadata so a restart resumes from the last batch boundary
    // (state == Running) or stays idle (state == Idle/Completed/etc).
    let initial_cursor = chain_state.store_ref().read_backfill_cursor();
    if !matches!(
        initial_cursor.state,
        node::index::address::BackfillState::Idle
    ) {
        tracing::info!(
            state = %initial_cursor.state.label(),
            pass = initial_cursor.pass,
            cursor_height = initial_cursor.cursor_height,
            snapshot_height = initial_cursor.snapshot_height,
            "addr-index backfill cursor restored from metadata"
        );
    }
    let backfill_handle =
        std::sync::Arc::new(node::index::address::BackfillHandle::new(initial_cursor));

    // Orphan-temp-CF cleanup: if the persisted cursor isn't actively
    // mid-backfill (Running/Paused) but the temp CF still exists,
    // drop it. This handles the "crashed between mark_completed and
    // drop_cf" window — without this, the temp CF would survive
    // forever after a clean Completed run that was interrupted at
    // exactly the wrong moment.
    if !matches!(
        initial_cursor.state,
        node::index::address::BackfillState::Running | node::index::address::BackfillState::Paused
    ) && chain_state.store_ref().backfill_temp_cf_exists()
        && let Err(e) = chain_state.store_ref().drop_backfill_temp_cf()
    {
        tracing::warn!(error = %e, "failed to drop orphan addr-index backfill temp CF at startup");
    }

    // Backfill supervisor: receives RPC commands, spawns at most one
    // runner at a time. Crash recovery: if persisted cursor.state ==
    // Running on startup AND the address index is enabled, immediately
    // spawn a runner so backfill resumes after a kill -9. `Paused` is
    // sticky — operator must `resumeindex` to continue. `Failed` and
    // other terminal states require a fresh `backfillindex` call.
    let (backfill_cmd_tx, backfill_cmd_rx) =
        tokio::sync::mpsc::channel::<node::index::address::BackfillCommand>(1);
    {
        let handle = backfill_handle.clone();
        let chain = chain_state.clone();
        let addr_cfg = node::index::address::AddressIndexConfig {
            enabled: config.addressindex,
            max_subscriptions: config.addrindexsubscriptions,
            max_history_entries: config.address_history_cap(),
            ..Default::default()
        };
        let shutdown = shutdown_rx.clone();
        // Auto-resume on Running OR Paused with the index actually
        // enabled. Skipping the auto-resume when --addressindex=0
        // prevents the supervisor from advancing the cursor through a
        // runner that would refuse to write rows (silently leaving
        // history gaps — see review-1 finding #4).
        //
        // Paused is included so a sticky-paused cursor across restart
        // has a live runner to observe `resumeindex`/`cancelindex`. The
        // runner enters check_pause_loop immediately (paused atomic is
        // initialized from the cursor in BackfillHandle::new) and waits
        // there until the operator hits resume/cancel — see review-2
        // finding #3.
        let auto_resume_state = matches!(
            handle.cursor().state,
            node::index::address::BackfillState::Running
                | node::index::address::BackfillState::Paused
        );
        let resume_on_start = config.addressindex && auto_resume_state;
        if !resume_on_start && auto_resume_state && !config.addressindex {
            tracing::warn!(
                state = %handle.cursor().state.label(),
                "addr-index backfill cursor is active but --addressindex=0; \
                 supervisor will NOT auto-resume — re-enable the index and restart"
            );
        }
        tokio::spawn(async move {
            backfill_supervisor(
                handle,
                chain,
                addr_cfg,
                backfill_cmd_rx,
                shutdown,
                resume_on_start,
            )
            .await;
        });
    }

    // Filter-index backfill state machine. Mirrors the address-index
    // setup above: read persisted cursor, build handle, log on
    // restored state, conditionally auto-resume. The runtime knob
    // comes from `config.blockfilterindex` (added in PR-3 via the
    // `--blockfilterindex=basic|0|1` CLI flag). PR-5 layers the
    // bitcoin.conf alias and the `peerblockfilters` companion knob.
    let blockfilterindex_runtime: bool = config.blockfilterindex;

    let filter_initial_cursor = chain_state.store_ref().read_filter_backfill_cursor();
    if !matches!(
        filter_initial_cursor.state,
        node::index::filter::cursor::BackfillState::Idle
    ) {
        tracing::info!(
            state = %filter_initial_cursor.state.label(),
            cursor_height = filter_initial_cursor.cursor_height,
            snapshot_height = filter_initial_cursor.snapshot_height,
            "filter-index backfill cursor restored from metadata"
        );
    }
    let filter_backfill_handle = std::sync::Arc::new(node::index::filter::BackfillHandle::new(
        filter_initial_cursor,
    ));

    let (filter_backfill_cmd_tx, filter_backfill_cmd_rx) =
        tokio::sync::mpsc::channel::<node::index::filter::BackfillCommand>(1);
    {
        let handle = filter_backfill_handle.clone();
        let chain = chain_state.clone();
        let filter_cfg = node::index::filter::FilterIndexConfig {
            enabled: blockfilterindex_runtime,
            peer_serve: false,
        };
        let shutdown = shutdown_rx.clone();
        let auto_resume_state = matches!(
            handle.cursor().state,
            node::index::filter::cursor::BackfillState::Running
                | node::index::filter::cursor::BackfillState::Paused
        );
        let resume_on_start = blockfilterindex_runtime && auto_resume_state;
        if !resume_on_start && auto_resume_state && !blockfilterindex_runtime {
            tracing::warn!(
                state = %handle.cursor().state.label(),
                "filter-index backfill cursor is active but blockfilterindex=0; \
                 supervisor will NOT auto-resume — re-enable the index and restart"
            );
        }
        tokio::spawn(async move {
            filter_backfill_supervisor(
                handle,
                chain,
                filter_cfg,
                filter_backfill_cmd_rx,
                shutdown,
                resume_on_start,
            )
            .await;
        });
    }

    // BIP 352 SP-index backfill state machine. Mirrors the filter-index
    // setup above: read persisted cursor, build handle, log on restored
    // state, conditionally auto-resume. Always compiled (runtime opt-in
    // via `--silentpaymentindex=1`), so no cargo gate.
    let silentpaymentindex_runtime: bool = config.silentpaymentindex;

    let sp_initial_cursor = chain_state.store_ref().read_sp_backfill_cursor();
    if !matches!(
        sp_initial_cursor.state,
        node::index::silent_payments::BackfillState::Idle
    ) {
        tracing::info!(
            state = %sp_initial_cursor.state.label(),
            cursor_height = sp_initial_cursor.cursor_height,
            snapshot_height = sp_initial_cursor.snapshot_height,
            "sp-index backfill cursor restored from metadata"
        );
    }
    let sp_backfill_handle = std::sync::Arc::new(
        node::index::silent_payments::BackfillHandle::new(sp_initial_cursor),
    );

    let (sp_backfill_cmd_tx, sp_backfill_cmd_rx) =
        tokio::sync::mpsc::channel::<node::index::silent_payments::BackfillCommand>(1);
    {
        let handle = sp_backfill_handle.clone();
        let chain = chain_state.clone();
        let sp_cfg = node::index::silent_payments::SpIndexConfig {
            enabled: silentpaymentindex_runtime,
        };
        let shutdown = shutdown_rx.clone();
        let auto_resume_state = matches!(
            handle.cursor().state,
            node::index::silent_payments::BackfillState::Running
                | node::index::silent_payments::BackfillState::Paused
        );
        let resume_on_start = silentpaymentindex_runtime && auto_resume_state;
        if !resume_on_start && auto_resume_state && !silentpaymentindex_runtime {
            tracing::warn!(
                state = %handle.cursor().state.label(),
                "sp-index backfill cursor is active but silentpaymentindex=0; \
                 supervisor will NOT auto-resume — re-enable the index and restart"
            );
        }
        tokio::spawn(async move {
            sp_backfill_supervisor(
                handle,
                chain,
                sp_cfg,
                sp_backfill_cmd_rx,
                shutdown,
                resume_on_start,
            )
            .await;
        });
    }

    // Recent-height UTXO window: exact per-height counts for the youngest
    // `gettxoutsetinfo` age buckets. A datadir that has not got one yet (or
    // was last run by a binary that did not maintain it) gets it from one
    // scan of the coins, on its own thread so startup does not wait. Blocks
    // connect normally meanwhile; the store folds their writes in at the
    // end. A fresh or just-reindexed datadir is already live and returns at
    // once. Until it lands, the RPC reports the young buckets as an
    // estimate (`exact: false`). A failed scan is retried a few times with
    // growing waits, then left until the next start.
    // The OP_RETURN strip worker (plan §2.6), when -pruneopreturn is on, or
    // when it is off on a node that holds stripped blocks: there it only
    // keeps the totals current as records go. A thread of its own: every
    // pass is blocking I/O, paced by the tip.
    let strip_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let strip_thread = if chain_state.opreturn_prune_active() {
        let chain = chain_state.clone();
        let stop = strip_stop.clone();
        match std::thread::Builder::new()
            .name("opreturn-strip".into())
            .spawn(move || node::chain::state::run_strip_worker(chain, stop))
        {
            Ok(handle) => Some(handle),
            Err(e) => {
                tracing::error!(error = %e, "could not start the OP_RETURN strip worker; nothing will be stripped");
                None
            }
        }
    } else {
        None
    };

    let recent_window_cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let recent_window_thread =
        {
            let chain = chain_state.clone();
            let cancel = recent_window_cancel.clone();
            std::thread::Builder::new()
            .name("utxo-recent-window".into())
            .spawn(move || match node::storage::build_recent_window_with_retries(
                || chain.build_recent_window(&cancel),
                &cancel,
                &node::storage::RECENT_WINDOW_BUILD_RETRY_DELAYS,
            ) {
                Ok(node::storage::RecentWindowBuild::Cancelled) => {
                    tracing::info!(
                        "utxo recent-height window build cancelled by shutdown; \
                         it resumes from scratch on the next start"
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        attempts = node::storage::RECENT_WINDOW_BUILD_RETRY_DELAYS.len() + 1,
                        "utxo recent-height window build failed on every attempt; \
                         gettxoutsetinfo reports the recent age buckets as estimates \
                         until the next start"
                    );
                }
            })
            .map_err(|e| {
                tracing::warn!(
                    error = %e,
                    "could not start the utxo recent-height window build"
                );
            })
            .ok()
        };
    {
        let cancel = recent_window_cancel.clone();
        let mut shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let _ = shutdown.wait_for(|v| *v).await;
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }

    // Keep a clone of the shutdown sender in main so Ctrl-C / SIGTERM
    // can broadcast shutdown to all watch receivers (including the
    // backfill supervisor + runner). The RPC server takes its own
    // clone for the `stop` RPC path. Without this, signal-driven
    // shutdown would proceed to the flush phase without notifying
    // long-running blocking tasks like the backfill runner, which
    // would keep the Tokio runtime alive past the deadline.
    let shutdown_signal_tx = shutdown_tx.clone();
    // Live listener status — populated as each optional server (Esplora,
    // Electrum, Electrum TLS) successfully binds below. Read by the
    // `getserverstatus` RPC. Created before rpc::start so the RPC
    // handler holds the same Arc the bind sites mutate.
    let listener_status = node::rpc::server::ServerListenerStatus::new();
    // Publish the streaming listeners' runtime-bound addresses (captured at
    // bind time, above) now that the status record exists.
    if let Some(addr) = events_grpc_bound {
        listener_status.set_events_grpc(addr);
    }
    if !events_grpc_local_bound.is_empty() {
        listener_status.set_events_grpc_local(events_grpc_local_bound);
    }
    if let Some(addr) = streamws_bound {
        listener_status.set_streamws(addr);
    }
    if let Some(status) = core_zmq_status {
        listener_status.set_core_zmq(status);
    }

    // Optional JSON-RPC TLS surface. Bitcoin Core's RPC is HTTP-only;
    // this is a satd-specific addition for operators who want native
    // TLS without a reverse proxy. Partial-config (bind without
    // cert/key, or vice versa) was already rejected at config-load
    // time; here we just parse the bind addr.
    let rpc_tls = match (
        config.rpc_tls_bind.as_deref(),
        config.rpc_tls_cert.as_deref(),
        config.rpc_tls_key.as_deref(),
    ) {
        (Some(addr_str), Some(cert), Some(key)) => match addr_str.parse::<SocketAddr>() {
            Ok(bind_addr) => Some(node::rpc::server::RpcTlsConfig {
                bind_addr,
                cert_path: cert.to_path_buf(),
                key_path: key.to_path_buf(),
                mtls_enabled: config.rpc_mtls,
                mtls_client_ca: config.rpc_mtls_client_ca.clone(),
                mtls_client_allow: config.rpc_mtls_client_allow.clone(),
                handshake_timeout: std::time::Duration::from_secs(config.rpc_tls_handshake_timeout),
                // Socket-level connection cap. Derived from the single
                // source of truth (`RPC_MAX_CONNECTIONS`) so the plain-HTTP
                // and TLS surfaces provably share one number rather than two
                // hand-synced literals. This is the raw-socket cap; the
                // request-concurrency budget is `-rpcthreads`/`-rpcworkqueue`.
                max_connections: node::rpc::server::RPC_MAX_CONNECTIONS as usize,
            }),
            Err(e) => {
                eprintln!("Error: invalid --rpctlsbind {addr_str:?}: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        },
        (None, None, None) => None,
        _ => {
            // Should be unreachable given config-load validation, but
            // be explicit so a future refactor doesn't silently drop the
            // partial-config gate.
            eprintln!("Error: --rpctlsbind requires --rpctlscert AND --rpctlskey");
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
    };

    // Optional TLS surface for the read-only listener, built the same way as
    // the main RPC TLS surface above. Independent cert/key/mTLS (per-surface
    // convention); the handshake timeout is shared with the main RPC TLS
    // surface. Partial-config and mTLS validation already ran in Config::load.
    let rpc_readonly_tls = match (
        config.rpc_readonly_tls_bind.as_deref(),
        config.rpc_readonly_tls_cert.as_deref(),
        config.rpc_readonly_tls_key.as_deref(),
    ) {
        (Some(addr_str), Some(cert), Some(key)) => match addr_str.parse::<SocketAddr>() {
            Ok(bind_addr) => Some(node::rpc::server::RpcTlsConfig {
                bind_addr,
                cert_path: cert.to_path_buf(),
                key_path: key.to_path_buf(),
                mtls_enabled: config.rpc_readonly_mtls,
                mtls_client_ca: config.rpc_readonly_mtls_client_ca.clone(),
                mtls_client_allow: config.rpc_readonly_mtls_client_allow.clone(),
                handshake_timeout: std::time::Duration::from_secs(config.rpc_tls_handshake_timeout),
                max_connections: node::rpc::server::RPC_MAX_CONNECTIONS as usize,
            }),
            Err(e) => {
                eprintln!("Error: invalid --rpcreadonlytlsbind {addr_str:?}: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        },
        (None, None, None) => None,
        _ => {
            eprintln!(
                "Error: --rpcreadonlytlsbind requires --rpcreadonlytlscert AND --rpcreadonlytlskey"
            );
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
    };

    // When `--rpcdisableauth=1` is combined with `--rpcmtls=1`, the
    // TLS surface gets a separate "auth disabled" handle so the
    // rustls handshake is the only gate. The plain-HTTP surface
    // always retains full auth — config-load validation enforces that
    // `rpc_disable_auth` requires `rpc_mtls`, so this branch only
    // fires when both are set.
    let tls_auth = if config.rpc_disable_auth {
        Some(std::sync::Arc::new(node::rpc::auth::RpcAuth::Disabled))
    } else {
        None
    };
    let allowip = config.rpcallowip.clone();

    // Register the `-addnode` entries before RPC serves, so the first
    // `getaddednodeinfo` lists them all (#876). Nothing is looked up yet:
    // the entries are dialled, and the names looked up, once the node is up
    // (below).
    let addnode_dials = peer_manager.register_config_addnodes(&config.addnode);

    // -nap: load the publisher's store and judge it at the tip before RPC
    // serves. A store that does not read back is fatal rather than started
    // empty, since it holds the operator's signed attestations, unless
    // -napstorerecover asks for it to be moved aside.
    let nap = if config.nap {
        let path = net_datadir.join("nap").join("attestations.dat");
        let opened = if config.napstorerecover {
            node::nap::Publisher::open_recovering(path, &*chain_state).map(|(p, aside)| {
                if let Some((aside, why)) = aside {
                    let moved: Vec<String> =
                        aside.iter().map(|p| p.display().to_string()).collect();
                    tracing::warn!(
                        target: "nap",
                        "NAP: the attestation store did not read back ({why}); moved it to {} \
                         and started with an empty one",
                        moved.join(" and ")
                    );
                }
                p
            })
        } else {
            node::nap::Publisher::open(path, &*chain_state)
        };
        let publisher = match opened {
            Ok(p) => Arc::new(p.with_max_attestations(config.napmaxattestations)),
            Err(e) => {
                eprintln!("Error loading the NAP attestation store: {e}");
                eprintln!(
                    "Move the file aside to start without it, or start with -napstorerecover=1 to \
                     have satd do that."
                );
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        };
        tracing::info!(target: "nap", count = publisher.serving().len(), "NAP publisher enabled");
        tokio::spawn(node::nap::chain::follow_tip(
            publisher.clone(),
            chain_state.clone(),
            shutdown_rx.clone(),
        ));
        // Serve it over P2P and advertise NODE_NAP, before P2P starts.
        peer_manager.set_nap_publisher(publisher.clone());
        Some(publisher)
    } else {
        None
    };
    // Kept for shutdown, which folds the publisher's journal into its file.
    let nap_at_shutdown = nap.clone();

    // -napaggregator: load the collected set, judge it at the tip, and start
    // collecting. The set is rebuilt by collection, so a file that does not
    // read back is moved aside rather than refusing to start.
    let nap_aggregator = if config.napaggregator {
        let path = net_datadir
            .join("nap")
            .join("aggregate")
            .join("aggregate.dat");
        let max = config.napaggregatormax;
        let aggregate = match node::nap::aggregate::Aggregate::open_with_max(
            path.clone(),
            &*chain_state,
            max,
        ) {
            Ok(a) => a,
            Err(why) => {
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let mut aside = path.clone().into_os_string();
                aside.push(format!(".bad-{secs}"));
                if let Err(e) = std::fs::rename(&path, &aside) {
                    eprintln!(
                        "Error loading the NAP aggregate ({why}); moving it aside failed: {e}"
                    );
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
                tracing::warn!(
                    target: "nap",
                    "NAP: the aggregate did not read back ({why}); moved it to {} and started empty",
                    std::path::PathBuf::from(&aside).display()
                );
                match node::nap::aggregate::Aggregate::open_with_max(path, &*chain_state, max) {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("Error opening an empty NAP aggregate: {e}");
                        auth.cleanup();
                        node::shutdown::exit_now(1);
                    }
                }
            }
        };
        // A node that also publishes counts what its own store holds, from
        // before RPC serves: no pull brings a node its own attestations.
        let mut collector = node::nap::collect::Collector::new(aggregate);
        if let Some(publisher) = &nap {
            collector = collector.with_own_store(publisher.clone());
        }
        let collector = Arc::new(collector);
        let own = collector.sync_own(&*chain_state);
        tracing::info!(
            target: "nap",
            held = collector.aggregate().len(),
            own_added = own.added,
            own_removed = own.removed,
            "NAP aggregator enabled"
        );
        let puller = Arc::new(node::nap::pull::Puller::new(collector.clone()));
        tokio::spawn(node::nap::chain::follow_tip_aggregate(
            collector,
            chain_state.clone(),
            shutdown_rx.clone(),
        ));
        peer_manager.set_nap_aggregator(puller.clone());
        tokio::spawn(peer_manager.clone().run_nap_collection(shutdown_rx.clone()));
        Some(puller)
    } else {
        None
    };

    // JSON-RPC stays on the consensus (core) runtime — it is the control
    // plane and carries the chain-mutating methods (generate*/submitblock/
    // invalidateblock/reconsiderblock). Keeping it here both avoids
    // originating block-connection from the API runtime (which would
    // reorder the address-index status notifier and corrupt subscriber
    // status) and makes it a "break glass" admin endpoint that API-surface
    // load cannot starve. A scalable read-only RPC listener on the API
    // runtime is a planned follow-up.
    let server_handle = match node::rpc::server::start(
        rpc_handed_over,
        allowip,
        rpc_tls,
        auth.clone(),
        tls_auth,
        // Bearer-token store for the full read/write JSON-RPC listeners, present
        // only when `-rpcauthbearer` is set (which requires `authfile`). The
        // operator credential keeps full access; bearer tokens are capability-
        // scoped per method.
        if config.rpc_auth_bearer {
            token_store.clone()
        } else {
            None
        },
        config.rpc_threads,
        config.rpc_workqueue,
        config.rpc_server_timeout,
        chain_state.clone(),
        mempool.clone(),
        peer_manager.clone(),
        fee_estimator.clone(),
        shutdown_tx,
        last_shutdown_clean,
        effective_config_view,
        mempool_history.clone(),
        address_index.clone(),
        config.addressindex,
        Some(backfill_handle.clone()),
        Some(backfill_cmd_tx.clone()),
        // BIP 352 SP index: always compiled (runtime opt-in), passed
        // unconditionally like the address-index handle.
        config.silentpaymentindex,
        Some(sp_backfill_handle.clone()),
        Some(sp_backfill_cmd_tx.clone()),
        config.txindex,
        config.coinstatsindex,
        config.txospenderindex,
        listener_status.clone(),
        // Live `logging` control. The filter-reload handle is here, not in
        // `node`, so the RPC reaches it through a trait -- and this is the one
        // object holding both the category state the RPC reports and the
        // filter the node logs through, so they cannot drift.
        Some(log_control.clone() as Arc<dyn node::rpc::logging::LogControl>),
        // BIP 158 filter index: passed unconditionally because `node`'s
        // `block-filter-index` feature is always on in any workspace
        // build of `satd` (esplora-handlers / electrum-proto pull node
        // in without `default-features = false`, so Cargo unifies the
        // feature on regardless of satd's per-binary feature gate).
        config.blockfilterindex,
        Some(filter_index.clone()),
        Some(filter_backfill_handle.clone()),
        Some(filter_backfill_cmd_tx.clone()),
        // Opt-in read-only listener: served on the bounded API runtime
        // (`api_handle`) so consumer read traffic can never starve block
        // connection. Enabled by a plain `-rpcreadonlybind` and/or a TLS
        // `-rpcreadonlytlsbind`; `None` when neither is configured.
        if config.rpc_readonly_bind.is_empty() && rpc_readonly_tls.is_none() {
            None
        } else {
            Some(node::rpc::server::ReadOnlyListener {
                bind_addrs: config.rpc_readonly_bind.clone(),
                allowip: config.rpc_readonly_allowip.clone(),
                rpc_threads: config.rpc_readonly_threads,
                rpc_workqueue: config.rpc_readonly_workqueue,
                tls: rpc_readonly_tls,
                api_handle: api_handle.clone(),
            })
        },
        nap,
        nap_aggregator.clone(),
    )
    .await
    {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Error starting RPC server: {}", e);
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
    };

    tracing::info!(
        binds = ?rpc_binds.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
        "RPC server listening"
    );
    // Core's end-of-init line, which tooling waits for.
    tracing::info!("init message: Done loading");

    // Node-health detectors (A3). Always on: the conditions they watch are the
    // ones an operator gets paged about, the poll is a handful of atomic reads
    // plus one statvfs every 15s, and nothing leaves the node unless a `status`
    // subscriber or a webhook asks. Individual detectors are disabled by
    // setting their threshold to 0.
    //
    // Spawned on the API runtime, never the consensus core: a stall detector
    // whose poll can be delayed by block connection is the one thing it must
    // not be. The thresholds live behind an Arc so SIGHUP can retune them
    // without a restart.
    let alert_thresholds = std::sync::Arc::new(node::health::AlertThresholds::new(
        config.alert_tip_stall_seconds,
        config.alert_disk_free_mb,
        config.alert_mempool_full_pct,
        config.alert_peer_floor,
        config.alert_reorg_depth,
    ));
    let health_state = match chain_state.subscribe_chain_events() {
        Some(chain_rx) => {
            let _api_guard = api_handle.enter();
            let state = node::health::spawn_health_detectors(
                node::health::HealthInputs {
                    chain_state: chain_state.clone(),
                    mempool: mempool.clone(),
                    peer_manager: peer_manager.clone(),
                    publisher: event_publisher.clone(),
                    warnings: chain_state.warnings().clone(),
                    thresholds: alert_thresholds.clone(),
                    // Watch whatever directory actually grows. With a split
                    // `-blocksdir` that is the blocks volume, which is the one
                    // that fills; the chainstate volume rarely does.
                    disk_watch_path: config
                        .blocksdir
                        .clone()
                        .unwrap_or_else(|| net_datadir.clone()),
                },
                chain_rx,
                shutdown_rx.clone(),
            );
            tracing::info!(
                target: "health",
                tip_stall_seconds = config.alert_tip_stall_seconds,
                disk_free_mb = config.alert_disk_free_mb,
                mempool_full_pct = config.alert_mempool_full_pct,
                peer_floor = config.alert_peer_floor,
                reorg_depth = config.alert_reorg_depth,
                "health detectors started",
            );
            Some(state)
        }
        None => {
            // No chain-event broadcast means no block-connect signal, so
            // `tip_stall` could never clear and `deep_reorg` could never fire.
            // Running half the detectors would be worse than running none.
            tracing::warn!(
                target: "health",
                "chain-event broadcast unavailable; health detectors not started"
            );
            None
        }
    };

    // Chain-history fee estimate (fee plan F3): each recent block's hurdle,
    // rebuilt from block and undo data after IBD and kept on the active
    // chain. It reads blocks on the API runtime's blocking pool, off the
    // consensus core. It answers `fee_rate_estimator=block_policy`. The
    // history is saved to `fees/fee_history.dat`; a start loads it and
    // reads from the blocks only what it lacks.
    let fee_history_file = (
        net_datadir.join(node::mempool::fee_history::FEE_HISTORY_FILE),
        chain_state.p2p_magic().to_bytes(),
    );
    {
        let (path, magic) = &fee_history_file;
        match fee_estimator.history().write().load(path, *magic) {
            Ok(0) => {}
            Ok(n) => {
                tracing::info!(target: "fees", blocks = n, "Loaded fee history from {}", path.display())
            }
            Err(e) => tracing::warn!(
                target: "fees",
                file = %path.display(),
                error = %e,
                "fee history file unusable; rebuilding it from the blocks",
            ),
        }
    }
    {
        let _api_guard = api_handle.enter();
        let mp = mempool.clone();
        node::mempool::fee_history::spawn_fee_history(
            chain_state.clone(),
            fee_estimator.history(),
            move || mp.min_fee_rate(),
            Some(fee_history_file.clone()),
            chain_state.subscribe_chain_events(),
            shutdown_rx.clone(),
        );
    }

    // Block-template validity (`mining::validity`). A template that fails its
    // check is a node bug worth paging on, so it goes through the same alert
    // path as the detectors. The background full check runs on the API
    // runtime, off the consensus core, and does nothing until a template is
    // queued for it.
    chain_state
        .template_validity()
        .install_alert_sink(node::mining::validity::AlertSink {
            warnings: chain_state.warnings().clone(),
            publisher: event_publisher.clone(),
            health: health_state.clone(),
        });
    // AssumeUTXO background validation (catch-up stalled, handoff failing,
    // snapshot proven invalid) reports through the same path. Anything it
    // raised before this point is sent out now.
    chain_state
        .background_alerts()
        .install_sink(node::health::AlertSink {
            warnings: chain_state.warnings().clone(),
            publisher: event_publisher.clone(),
            health: health_state.clone(),
        });
    {
        let _api_guard = api_handle.enter();
        chain_state.template_validity().install_full_checker(
            node::mining::validity::FullChecker::spawn(chain_state.clone(), shutdown_rx.clone()),
        );
    }

    // Outbound alert webhooks (`alertfile=`). The dispatcher is a plain event-bus
    // consumer: it starts only when a file is configured, so a node without one
    // spawns no tasks and its `/metrics` page is unchanged.
    //
    // A bad alertfile is fatal AT STARTUP (the operator explicitly configured
    // alerting; coming up "successfully" with none is the failure they would
    // notice last), but only a warning on SIGHUP, where the last-good set keeps
    // running.
    let alert_reloader = config.alertfile.clone().map(|path| {
        std::sync::Arc::new(alert::AlertReloader::new(
            path,
            api_handle.clone(),
            event_publisher.clone(),
            // Read-only active-chain access, used only to answer "is this node
            // still in initial block download" for the firehose gate.
            Some(chain_state.clone() as std::sync::Arc<dyn node::events::BlockCursorSource>),
            webhook_metrics.clone(),
            shutdown_rx.clone(),
        ))
    });
    if let Some(reloader) = &alert_reloader {
        match reloader.apply() {
            Ok(hooks) => tracing::info!(
                target: "alert",
                hooks,
                path = %reloader.path().display(),
                "alertfile loaded",
            ),
            Err(e) => {
                tracing::error!(target: "alert", error = %e, "alertfile is unusable");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        }
    }

    // Start MCP server if enabled
    if config.mcp {
        let mcp_ctx = std::sync::Arc::new(satd_mcp::McpContext {
            chain_state: chain_state.clone(),
            mempool: mempool.clone(),
            peer_manager: peer_manager.clone(),
            fee_estimator: fee_estimator.clone(),
            start_time: std::time::Instant::now(),
            network: config.chain.network(),
            effective_config: config.effective_view(),
            mempool_history: mempool_history.clone(),
            addr_enabled: config.addressindex,
            sp_enabled: config.silentpaymentindex,
            filter_enabled: config.blockfilterindex,
            addr_subs: Some(address_index_concrete.subscription_registry()),
            health: health_state.clone(),
            webhooks: Some(webhook_metrics.clone()),
            shutdown: Some(shutdown_rx.clone()),
            nap_aggregator: nap_aggregator.clone(),
        });

        // `--mcp` only enables the feature; `--mcpport` provides the transport.
        // Without a port there is nothing to serve, so warn rather than silently
        // doing nothing.
        if config.mcp_port.is_none() {
            tracing::warn!(
                "--mcp is set but --mcpport is not; the MCP server has no transport and will not \
                 start. Set --mcpport=<port> to enable the HTTP(S) listener."
            );
        }

        if let Some(mcp_port) = config.mcp_port {
            // Operator input: report it, never abort on a stack trace. An
            // unbracketed IPv6 literal is the common way to get here
            // (`-mcpbind=::1` joins to `::1:<port>`, which is not an address).
            let mcp_bind: SocketAddr =
                match crate::config::parse_p2p_bind(&config.mcp_bind, mcp_port) {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("Error: -mcpbind/-mcpport: {e}");
                        auth.cleanup();
                        node::shutdown::exit_now(1);
                    }
                };
            let tls_configured = config.mcp_tls_cert.is_some() && config.mcp_tls_key.is_some();
            // Safety guard: MCP exposes block-connecting tools. A non-loopback
            // bind is refused unless the operator opted into authenticated
            // remote exposure (`-mcpallowremote`, which requires `-mcpauth` +
            // `authfile`). This closes the prior gap where `mcpbind=0.0.0.0`
            // would serve MCP unauthenticated.
            if !mcp_bind.ip().is_loopback() && !config.mcp_allow_remote {
                eprintln!(
                    "Error: MCP HTTP bind {mcp_bind} is non-loopback but --mcpallowremote is not \
                     set. A remote MCP listener must be authenticated; set --mcpallowremote \
                     (which requires --mcpauth and --authfile), or bind to loopback."
                );
                node::shutdown::exit_now(1);
            }
            // A remote MCP listener must use TLS so the bearer token is never
            // sent in cleartext. Config-load validation already enforces this
            // when `mcpallowremote` is set, but re-check against the resolved
            // bind IP so a non-loopback `mcpbind` is covered even if the
            // operator reached it some other way.
            if !mcp_bind.ip().is_loopback() && !tls_configured {
                eprintln!(
                    "Error: MCP HTTP bind {mcp_bind} is non-loopback but no TLS is configured. \
                     A remote MCP listener must use TLS so the bearer token is not sent in \
                     cleartext; set --mcpcert and --mcpkey, or bind to loopback."
                );
                node::shutdown::exit_now(1);
            }
            // Build the rustls acceptor when cert+key are present. mTLS adds
            // client-cert verification + the subject allowlist on top.
            let mcp_tls = if tls_configured {
                let cert = config.mcp_tls_cert.clone().expect("cert present");
                let key = config.mcp_tls_key.clone().expect("key present");
                let policy = match (config.mcp_mtls, config.mcp_mtls_client_ca.as_ref()) {
                    (true, Some(ca)) => tls_config::ClientAuthPolicy::Required {
                        ca_path: ca.clone(),
                    },
                    (true, None) => {
                        eprintln!("Error: --mcpmtls=1 requires --mcpmtlsclientca");
                        node::shutdown::exit_now(1);
                    }
                    (false, _) => tls_config::ClientAuthPolicy::Disabled,
                };
                let acceptor = match tls_config::build_acceptor(&cert, &key, &policy) {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("Error: failed to build MCP TLS acceptor: {e}");
                        node::shutdown::exit_now(1);
                    }
                };
                let allow =
                    tls_config::ClientAllowList::new(config.mcp_mtls_client_allow.iter().cloned());
                Some(std::sync::Arc::new(satd_mcp::McpTls {
                    acceptor,
                    allow,
                    mtls_enabled: config.mcp_mtls,
                    handshake_timeout: std::time::Duration::from_secs(10),
                }))
            } else {
                None
            };
            let mcp_auth = if config.mcp_auth {
                token_store.clone()
            } else {
                None
            };
            let ctx = mcp_ctx.clone();
            let rx = shutdown_rx.clone();
            // The MCP transport validates `Host` against a loopback-only
            // allowlist. A listener reached by hostname — which is every
            // reverse-proxied or appliance deployment — answers 403 to every
            // request until the operator names that hostname.
            if !mcp_bind.ip().is_loopback() && config.mcp_allowed_hosts.is_empty() {
                tracing::warn!(
                    "MCP is bound to {mcp_bind} but --mcpallowedhost is not set. Only requests \
                     whose Host header is a loopback name are accepted; a client reaching this \
                     listener by hostname will get 403. Set --mcpallowedhost=<hostname> for each \
                     name clients use."
                );
            }
            let mcp_allowed_hosts = config.mcp_allowed_hosts.clone();
            // MCP HTTP stays on the consensus runtime: it exposes a
            // block-connecting `generate_blocks` tool, so — like JSON-RPC — it
            // must not originate block connection from the API runtime.
            tokio::spawn(async move {
                if let Err(e) =
                    satd_mcp::serve_http(ctx, mcp_bind, mcp_auth, mcp_tls, &mcp_allowed_hosts, rx)
                        .await
                {
                    tracing::error!("MCP HTTP server error: {}", e);
                }
            });
        }
    }

    // Start metrics/health HTTP server if enabled (unauthenticated — bind to
    // loopback by default, or firewall externally).
    if let Some(metrics) = metrics_listeners {
        let metrics_ctx = node::metrics::MetricsContext {
            chain_state: chain_state.clone(),
            mempool: mempool.clone(),
            peer_manager: peer_manager.clone(),
            chain: config.chain,
            start_time: std::time::Instant::now(),
            version: node::VERSION,
            addr_subs: Some(address_index_concrete.subscription_registry()),
            addr_enabled: config.addressindex,
            sp_enabled: config.silentpaymentindex,
            filter_enabled: config.blockfilterindex,
            health: health_state.clone(),
            webhooks: Some(webhook_metrics.clone()),
            // Off unless `statuspage=1`: the routes 404 without it.
            status: config.statuspage.then(|| {
                Arc::new(node::status::StatusSources::new(
                    listener_status.clone(),
                    Some(backfill_handle.clone()),
                    Some(sp_backfill_handle.clone()),
                    // Unconditional, as for `RpcContext`: `node`'s
                    // `block-filter-index` feature is unified on in every
                    // workspace build of satd.
                    Some(filter_backfill_handle.clone()),
                    fee_estimator.clone(),
                    config.esplora,
                    config.electrum,
                    last_shutdown_clean || first_run,
                    config.statusadvertise.clone(),
                ))
            }),
            listeners: Some(listener_status.clone()),
        };
        // The TLS listener is set up before the plain one is spawned, and
        // every failure in it is fatal: an operator who asked for a
        // LAN-facing encrypted scrape endpoint must not get a node that came
        // up without one. The certificate was loaded, and the listener bound,
        // fatally at startup (`start_metrics_startup`); the listener is the
        // startup status server's, bound again here only if its accept loop
        // was lost.
        if let Some(tls) = metrics.tls {
            let tls_listener = match tls.listener {
                Some(l) => l,
                None => match tokio::net::TcpListener::bind(tls.bind).await {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!(
                            "Error: metrics TLS listener could not bind to {}: {e}",
                            tls.bind
                        );
                        auth.cleanup();
                        node::shutdown::exit_now(1);
                    }
                },
            };
            let tls_ctx = metrics_ctx.clone();
            let rx = shutdown_rx.clone();
            let acceptor = tls.acceptor;
            api_handle.spawn(async move {
                if let Err(e) =
                    node::metrics::serve_metrics_https(tls_ctx, tls_listener, acceptor, rx).await
                {
                    tracing::error!("Metrics HTTPS server error: {}", e);
                }
            });
        }
        let plain_listener = match metrics.plain {
            Some(l) => Some(l),
            None => match tokio::net::TcpListener::bind(metrics.plain_bind).await {
                Ok(l) => Some(l),
                Err(e) => {
                    tracing::error!("Metrics HTTP server error: {}", e);
                    None
                }
            },
        };
        if let Some(listener) = plain_listener {
            let rx = shutdown_rx.clone();
            api_handle.spawn(async move {
                if let Err(e) = node::metrics::serve_metrics_http(metrics_ctx, listener, rx).await {
                    tracing::error!("Metrics HTTP server error: {}", e);
                }
            });
        }
    }

    // One broadcast limit shared by Electrum and Esplora, so a client
    // cannot double its budget by using both.
    let broadcast_limiter = node::client_limits::BroadcastLimiter::new(
        config.broadcast_rate_limit,
        config.broadcast_rate_limit_total,
    );

    // Start the Esplora REST server if enabled. Refuses to bind when
    // `--addressindex=0` so operators don't end up with an HTTP
    // surface that 503's every read-side endpoint. Also requires
    // `--txindex=1` (review H3) — without it, confirmed tx lookups
    // would 404 silently and fees would report as null. Auth init
    // failure, CORS validation, and the listener bind itself are ALL
    // fatal at startup (review H1, H4); an operator who explicitly
    // enabled Esplora must not see the daemon come up "successfully"
    // without the listener.
    if config.esplora {
        if !config.addressindex {
            tracing::warn!(
                "esplora server requested but --addressindex=0; refusing to start (Esplora reads through the address index)"
            );
        } else {
            // The esplora ↔ txindex coupling is reconciled in
            // config::from_cli (review-2 H3): by the time we get
            // here, config.esplora=true implies config.txindex=true.
            debug_assert!(
                config.txindex,
                "config invariant: esplora=true must imply txindex=true after Config::load"
            );
            // Round-3 H1: txindex completeness check.
            //
            // The runtime flag tells us txindex is enabled, but the
            // families could be partially populated from a previous run
            // with both transaction-index consumers off. With Esplora
            // on, that produces false 404s for historical confirmed txs
            // — exactly the failure mode round-1's H3 hard-fail was
            // designed to prevent. Refuse to start the listener and tell
            // the operator how to fix.
            if !chain_state.store_ref().tx_index_complete() {
                eprintln!(
                    "Error: esplora is enabled and --txindex=1, but the on-disk \n\
                     transaction index (tx_loc) is incomplete (this datadir was \n\
                     previously synced with --txindex=0 and --addressindex=0). \n\
                     Restart with --reindex-chainstate to populate historical rows, \n\
                     or set --esplora=0 to skip the tx-endpoint surface."
                );
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
            // Round-2 review H1: same address-index completeness gate
            // as the Electrum startup path. Esplora's `/address/*`
            // endpoints read through `address_index.confirmed_history`
            // and `address_index.utxos`; without this check they would
            // return well-formed but partial historical results on a
            // datadir that was previously synced with --addressindex=0.
            if !chain_state.store_ref().address_index_complete() {
                eprintln!(
                    "Error: esplora is enabled and --addressindex=1, but the on-disk \n\
                     address-history CFs are incomplete (this datadir was previously \n\
                     synced with --addressindex=0, or the backfill has not finished). \n\
                     Run the address-index backfill to completion before enabling \n\
                     Esplora, or restart with --reindex-chainstate. Set --esplora=0 \n\
                     to skip the Esplora listener."
                );
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
            let bind: SocketAddr = match config.esplora_bind.parse() {
                Ok(a) => a,
                Err(e) => {
                    eprintln!(
                        "Error: -esplorabind={} is not a valid address ({e}). Use \
                         [host]:port notation for IPv6.",
                        config.esplora_bind
                    );
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            };
            let auth_cfg = match &config.esplora_auth {
                crate::config::EsploraAuthMode::None => esplora_handlers::EsploraAuth::None,
                crate::config::EsploraAuthMode::Cookie => {
                    let path = config
                        .esplora_cookie_file
                        .clone()
                        .unwrap_or_else(|| net_datadir.join(".cookie"));
                    esplora_handlers::EsploraAuth::Cookie { path }
                }
                crate::config::EsploraAuthMode::UserPass => {
                    let (u, p) = config
                        .esplora_userpass
                        .clone()
                        .expect("esplora userpass validated at config-load");
                    esplora_handlers::EsploraAuth::UserPass {
                        username: u,
                        password: p,
                    }
                }
            };
            let esplora_cfg = esplora_handlers::EsploraConfig {
                enabled: true,
                bind: config.esplora_bind.clone(),
                tls_bind: config.esplora_tls_bind.clone(),
                tls_cert_path: config.esplora_tls_cert.clone(),
                tls_key_path: config.esplora_tls_key.clone(),
                mtls_enabled: config.esplora_mtls,
                mtls_client_ca: config.esplora_mtls_client_ca.clone(),
                mtls_client_allow: config.esplora_mtls_client_allow.clone(),
                prefix: config.esplora_prefix.clone(),
                cors_origins: config.esplora_cors.clone(),
                request_timeout: std::time::Duration::from_secs(config.esplora_request_timeout),
                max_concurrency: config.esplora_max_conns,
                max_sse_conns: config.esplora_sse_max_conns,
                auth: auth_cfg,
                // Bearer tokens (esplora:read) when `-esploraauthbearer` is set
                // (which requires `authfile`).
                auth_bearer: if config.esplora_auth_bearer {
                    token_store.clone()
                } else {
                    None
                },
                max_history_entries: config.address_history_cap(),
                proxy_protocol: config.esplora_proxy_protocol,
                rate_limit: config.esplora_rate_limit,
                max_inflight_per_client: config.esplora_max_inflight_per_client,
                max_sse_per_client: config.esplora_max_sse_per_client,
                proxy_bind_auth: config.esplora_proxy_auth,
                proxy_bind_rate_limit: config.esplora_proxy_bind_rate_limit,
                proxy_bind_max_inflight_per_client: config
                    .esplora_proxy_bind_max_inflight_per_client,
                proxy_bind_max_sse_per_client: config.esplora_proxy_bind_max_sse_per_client,
                broadcast_limiter: broadcast_limiter.clone(),
            };
            // Semaphore sized for SSE only — distinct from the request
            // concurrency layer which doesn't bound long-lived streams
            // (review M2). `0` means "no cap"; we still use a sized-1
            // semaphore + add_permits so try_acquire never fails in
            // that mode.
            let sse_cap = esplora_sse_semaphore(config.esplora_sse_max_conns);
            let state = esplora_handlers::EsploraState {
                chain: chain_state.clone(),
                mempool: mempool.clone(),
                tx_broadcaster: peer_manager.clone(),
                address_index: address_index.clone(),
                spend_index: Arc::new(node::index::outpoint_spend::lookups::RocksSpendIndex::new(
                    chain_state.store_ref().clone(),
                    Arc::new(node::index::address::AddressIndexConfig {
                        enabled: config.addressindex,
                        max_subscriptions: config.addrindexsubscriptions,
                        max_history_entries: config.address_history_cap(),
                        ..Default::default()
                    }),
                )),
                fee_estimator: fee_estimator.clone(),
                network: config.chain.network(),
                config: Arc::new(esplora_cfg),
                sse_semaphore: sse_cap,
                work_permits: esplora_handlers::work_permits_for(config.esplora_max_conns),
            };
            // Auth/CORS/prefix validation surfaces here. A misconfigured
            // auth scheme is a user-visible exit, not a silent fall-back
            // to no-auth (review H1, L2).
            let routers = match esplora_handlers::build_routers(state) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Error: esplora startup failed: {e}");
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            };
            // Bind synchronously so a port conflict / permissions error
            // becomes a daemon startup failure rather than a logged
            // warning in a detached task (review H4).
            let listener = match tokio::net::TcpListener::bind(bind).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("Error: esplora listener could not bind to {bind}: {e}");
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            };
            // `-esploraproxybind` listeners, validated as loopback
            // `addr:port` values at config load.
            let mut proxy_listeners = Vec::with_capacity(config.esplora_proxy_binds.len());
            for raw in &config.esplora_proxy_binds {
                let addr: SocketAddr = match raw.parse() {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("Error: invalid -esploraproxybind {raw:?}: {e}");
                        auth.cleanup();
                        node::shutdown::exit_now(1);
                    }
                };
                match tokio::net::TcpListener::bind(addr).await {
                    Ok(l) => proxy_listeners.push(l),
                    Err(e) => {
                        eprintln!("Error: esplora PROXY listener could not bind to {addr}: {e}");
                        auth.cleanup();
                        node::shutdown::exit_now(1);
                    }
                }
            }
            // TLS listener (optional). Same pattern as Electrum:
            // load the cert/key + bind the TLS port synchronously so
            // a misconfigured TLS surface is a startup-fatal error
            // rather than a logged warning on the first handshake.
            // `--esplorarequesttimeout`, or its default when that is 0 (which
            // leaves idle connections open but must not zero the handshake).
            let tls_handshake_timeout =
                esplora_handlers::tls_handshake_timeout(config.esplora_request_timeout);
            let tls_setup = match (
                config.esplora_tls_bind.as_ref(),
                config.esplora_tls_cert.as_ref(),
                config.esplora_tls_key.as_ref(),
            ) {
                (None, _, _) => None,
                (Some(_), None, _) | (Some(_), _, None) => {
                    eprintln!(
                        "Error: --esploratlsbind requires --esploratlscert AND --esploratlskey"
                    );
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
                (Some(addr_str), Some(cert), Some(key)) => {
                    let tls_bind: SocketAddr = match addr_str.parse() {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("Error: invalid --esploratlsbind {addr_str:?}: {e}");
                            auth.cleanup();
                            node::shutdown::exit_now(1);
                        }
                    };
                    // mTLS policy: when --esploramtls=1, build the
                    // acceptor with `Required` so rustls refuses any
                    // client without a CA-signed cert at handshake
                    // time. Validation above already ensured the CA
                    // path is set in that branch.
                    let policy = if config.esplora_mtls {
                        esplora_handlers::ClientAuthPolicy::Required {
                            ca_path: config
                                .esplora_mtls_client_ca
                                .clone()
                                .expect("config validation enforces CA when mtls=1"),
                        }
                    } else {
                        esplora_handlers::ClientAuthPolicy::Disabled
                    };
                    let acceptor = match esplora_handlers::build_acceptor(cert, key, &policy) {
                        Ok(a) => a,
                        Err(e) => {
                            eprintln!("Error: esplora TLS config: {e}");
                            auth.cleanup();
                            node::shutdown::exit_now(1);
                        }
                    };
                    let tls_listener = match tokio::net::TcpListener::bind(tls_bind).await {
                        Ok(l) => l,
                        Err(e) => {
                            eprintln!(
                                "Error: esplora TLS listener could not bind to {tls_bind}: {e}"
                            );
                            auth.cleanup();
                            node::shutdown::exit_now(1);
                        }
                    };
                    Some((tls_bind, tls_listener, acceptor))
                }
            };
            // Use the listener's actual bound address — when the
            // operator passes `--esplorabind=127.0.0.1:0`, the
            // configured `bind` value still reads as `:0`, but the OS
            // has assigned a real port. `getserverstatus` callers
            // (sat-tui, ops scripts, integration tests) need the
            // actual port.
            let reported_bind = listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| bind.to_string());
            let reported_proxy_binds: Vec<String> = proxy_listeners
                .iter()
                .filter_map(|l| l.local_addr().ok().map(|a| a.to_string()))
                .collect();
            tracing::info!(
                bind = %reported_bind,
                tls_bind = ?tls_setup.as_ref().map(|(a, _, _)| *a),
                proxy_binds = ?reported_proxy_binds,
                proxy_auth = ?config.esplora_proxy_auth,
                "Esplora REST listening"
            );
            listener_status.set_esplora(reported_bind);
            if !reported_proxy_binds.is_empty() {
                listener_status.set_esplora_proxy(reported_proxy_binds);
            }
            // One `--esploramaxsockets` cap shared by both listeners: the
            // limits are cloned into each, and a clone draws on the same
            // pool. Both close a keep-alive connection that idles for longer
            // than `--esplorarequesttimeout` (0 leaves idle connections open),
            // and one whose client stops reading a response or SSE stream.
            let esplora_limits = node::http_serve::ListenerLimits {
                sockets: node::http_serve::SocketCap::new(config.esplora_max_sockets),
                idle_timeout: (config.esplora_request_timeout > 0)
                    .then(|| std::time::Duration::from_secs(config.esplora_request_timeout)),
                write_timeout: Some(node::http_serve::WRITE_STALL_TIMEOUT),
            };
            // The plain and TLS arms share the same `router` (axum's
            // Router is Clone-cheap). They observe the same shutdown
            // watch, so SIGTERM stops both surfaces.
            let esplora_conn = node::http_serve::ConnOptions {
                proxy_protocol: config.esplora_proxy_protocol,
            };
            api_handle.spawn(esplora_handlers::serve_plain(
                listener,
                routers.main.clone(),
                esplora_limits.clone(),
                esplora_conn,
                shutdown_rx.clone(),
            ));
            // The PROXY listeners draw on the same socket cap.
            for proxy_listener in proxy_listeners {
                api_handle.spawn(esplora_handlers::serve_proxy(
                    proxy_listener,
                    routers.proxy.clone(),
                    esplora_limits.clone(),
                    shutdown_rx.clone(),
                ));
            }
            if let Some((_tls_bind, tls_listener, acceptor)) = tls_setup {
                let allow = esplora_handlers::ClientAllowList::new(
                    config.esplora_mtls_client_allow.iter().cloned(),
                );
                api_handle.spawn(esplora_handlers::serve_tls(
                    tls_listener,
                    acceptor,
                    tls_handshake_timeout,
                    config.esplora_mtls,
                    allow,
                    routers.main.clone(),
                    esplora_limits,
                    esplora_conn,
                    shutdown_rx.clone(),
                ));
            }
        }
    }

    // Start the Electrum server if enabled. Refuses to bind when
    // addressindex=0 (already enforced by Config::load) or when the
    // transaction index is incomplete (a datadir previously synced with
    // both transaction-index consumers off has historical gaps that
    // would 404 silently). Bind failure is fatal, mirroring the Esplora
    // pattern above.
    if config.electrum {
        if !chain_state.store_ref().tx_index_complete() {
            eprintln!(
                "Error: electrum is enabled and --txindex=1, but the on-disk \n\
                 transaction index (tx_loc) is incomplete (this datadir was \n\
                 previously synced with --txindex=0 and --addressindex=0). \n\
                 Restart with --reindex-chainstate to populate historical rows, \n\
                 or set --electrum=0 to skip the Electrum server."
            );
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
        // Round-1 review H2: refuse to bind Electrum when the
        // address-history CFs are known to be partial. Without this
        // check, a datadir previously synced with --addressindex=0
        // (then flipped on alongside --electrum=1) would serve
        // well-formed but partial scripthash histories indistinguishable
        // from real "no history" answers — a silent correctness bug.
        // The marker is set true on a fresh sync from genesis with
        // addressindex on, or after the address-index backfill
        // completes pass 2.
        if !chain_state.store_ref().address_index_complete() {
            eprintln!(
                "Error: electrum is enabled and --addressindex=1, but the on-disk \n\
                 address-history CFs are incomplete (this datadir was previously \n\
                 synced with --addressindex=0, or the backfill has not finished). \n\
                 Run the address-index backfill to completion before enabling \n\
                 Electrum, or restart with --reindex-chainstate. Set --electrum=0 \n\
                 to skip the Electrum server."
            );
            auth.cleanup();
            node::shutdown::exit_now(1);
        }
        // Bind-address parsing exits cleanly on invalid input rather
        // than panicking (review H3). The plain-bind value comes from
        // an unvalidated CLI/config string — `.expect()` would surface
        // an operator typo as a SIGABRT instead of a friendly message.
        let electrum_bind: Option<SocketAddr> = match config.electrum_bind.as_deref() {
            None => None,
            Some(raw) => match raw.parse() {
                Ok(a) => Some(a),
                Err(e) => {
                    eprintln!("Error: invalid --electrumbind {raw:?}: {e}");
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            },
        };
        // Validated as loopback `addr:port` values at config load.
        let mut electrum_proxy_binds = Vec::with_capacity(config.electrum_proxy_binds.len());
        for raw in &config.electrum_proxy_binds {
            match raw.parse::<SocketAddr>() {
                Ok(a) => electrum_proxy_binds.push(a),
                Err(e) => {
                    eprintln!("Error: invalid --electrumproxybind {raw:?}: {e}");
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            }
        }
        let electrum_tls_bind = match config
            .electrum_tls_bind
            .as_ref()
            .map(|s| (s, s.parse::<SocketAddr>()))
        {
            None => None,
            Some((_, Ok(a))) => Some(a),
            Some((raw, Err(e))) => {
                eprintln!("Error: invalid --electrumtlsbind {raw:?}: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        };
        let electrum_cfg = electrum_proto::ElectrumConfig {
            bind: electrum_bind,
            tls_bind: electrum_tls_bind,
            tls_cert_path: config.electrum_tls_cert.clone(),
            tls_key_path: config.electrum_tls_key.clone(),
            mtls_enabled: config.electrum_mtls,
            mtls_client_ca: config.electrum_mtls_client_ca.clone(),
            mtls_client_allow: config.electrum_mtls_client_allow.clone(),
            banner: config.electrum_banner.clone(),
            server_name: config.electrum_server_name.clone(),
            donation_address: String::new(),
            max_history_entries: config.address_history_cap(),
            max_headers_per_request: electrum_proto::config::MAX_HEADERS_PER_REQUEST,
            max_conns: config.electrum_max_conns,
            max_conns_per_ip: config.electrum_max_conns_per_ip,
            max_subs_per_conn: config.electrum_max_subs_per_conn,
            request_timeout: std::time::Duration::from_secs(config.electrum_request_timeout),
            idle_timeout: (config.electrum_idle_timeout > 0)
                .then(|| std::time::Duration::from_secs(config.electrum_idle_timeout)),
            max_batch_requests: config.electrum_max_batch_requests,
            max_reply_bytes: config.electrum_max_reply_bytes,
            max_broadcast_package_txs: config.electrum_max_broadcast_package_txs,
            fee_histogram_ttl: std::time::Duration::from_secs(config.electrum_fee_histogram_ttl),
            proxy_protocol: config.electrum_proxy_protocol,
            rate_limit: config.electrum_rate_limit,
            max_subs_per_client: config.electrum_max_subs_per_client,
            proxy_binds: electrum_proxy_binds,
            proxy_bind_rate_limit: config.electrum_proxy_bind_rate_limit,
            proxy_bind_max_subs_per_client: config.electrum_proxy_bind_max_subs_per_client,
            broadcast_limiter: broadcast_limiter.clone(),
        };
        // The registry of subscribed scripthashes is server-wide and shared
        // with Esplora's SSE streams. Say so when fewer connections than
        // `-electrummaxconns` can fill it at their own cap.
        if let Some(n) = electrum_proto::config::connections_to_fill_registry(
            config.electrum_max_subs_per_conn,
            config.electrum_max_conns,
            config.addrindexsubscriptions,
        ) {
            tracing::info!(
                connections = n,
                addrindexsubscriptions = config.addrindexsubscriptions,
                electrummaxsubsperconn = config.electrum_max_subs_per_conn,
                electrummaxconns = config.electrum_max_conns,
                "Electrum: {n} connections at -electrummaxsubsperconn fill the server-wide \
                 subscription registry (-addrindexsubscriptions), after which further \
                 subscribes are refused; for every connection to reach its own cap, set \
                 -addrindexsubscriptions to at least {}",
                config
                    .electrum_max_subs_per_conn
                    .saturating_mul(config.electrum_max_conns),
            );
        }
        let electrum_extras: std::sync::Arc<dyn electrum_proto::ElectrumExtras> =
            std::sync::Arc::new(electrum_proto::RocksElectrumExtras::new(
                chain_state.clone(),
            ));
        let spend_index: std::sync::Arc<dyn node_index::SpendIndex> =
            std::sync::Arc::new(node::index::outpoint_spend::lookups::RocksSpendIndex::new(
                chain_state.store_ref().clone(),
                Arc::new(node::index::address::AddressIndexConfig {
                    enabled: config.addressindex,
                    max_subscriptions: config.addrindexsubscriptions,
                    max_history_entries: config.address_history_cap(),
                    ..Default::default()
                }),
            ));
        let electrum_state = std::sync::Arc::new(electrum_proto::ElectrumState {
            chain: chain_state.clone(),
            mempool: mempool.clone(),
            tx_broadcaster: peer_manager.clone(),
            address_index: address_index.clone(),
            spend_index,
            fee_estimator: fee_estimator.clone(),
            // Same read handle the streaming tweak firehose uses, so the two
            // surfaces cannot disagree about what a block's tweaks are. `None`
            // when `silentpaymentindex=0`, which makes
            // `blockchain.tweaks.subscribe` refuse in-band.
            sp_index: sp_tweak_source.clone(),
            electrum_extras,
            network: config.chain.network(),
            config: std::sync::Arc::new(electrum_cfg.clone()),
            fee_histogram_cache: std::sync::Arc::new(
                electrum_proto::handlers::mempool::FeeHistogramCache::new(
                    electrum_cfg.fee_histogram_ttl,
                ),
            ),
        });
        let server = match electrum_proto::ElectrumServer::bind(electrum_cfg, electrum_state).await
        {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Error: electrum server bind failed: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        };
        // Mirror the Esplora fix: read back actual bound addresses
        // from the listener so `--electrumbind=127.0.0.1:0` reports
        // the OS-assigned port via `getserverstatus`. Fall back to
        // the configured value if `local_addr()` errors (rare; mostly
        // for parity with the old behaviour if the listener somehow
        // doesn't know its own address).
        let reported_electrum_bind = electrum_bind.map(|cfg| {
            server
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| cfg.to_string())
        });
        let reported_electrum_proxy_binds: Vec<String> = server
            .local_proxy_addrs()
            .map(|addrs| addrs.iter().map(ToString::to_string).collect())
            .unwrap_or_default();
        let reported_electrum_tls_bind = match (server.local_tls_addr(), electrum_tls_bind) {
            (Some(Ok(a)), _) => Some(a.to_string()),
            (Some(Err(_)), Some(cfg)) => Some(cfg.to_string()),
            (None, _) | (Some(Err(_)), None) => None,
        };
        tracing::info!(
            bind = ?reported_electrum_bind,
            tls_bind = ?reported_electrum_tls_bind,
            proxy_binds = ?reported_electrum_proxy_binds,
            "Electrum server listening"
        );
        if reported_electrum_bind.is_none() {
            tracing::info!(
                "Electrum: no plain listener (-electrumproxybind given without -electrumbind)"
            );
        }
        if let Some(bind) = reported_electrum_bind {
            listener_status.set_electrum(bind);
        }
        if !reported_electrum_proxy_binds.is_empty() {
            listener_status.set_electrum_proxy(reported_electrum_proxy_binds);
        }
        if let Some(tls_bind) = reported_electrum_tls_bind {
            listener_status.set_electrum_tls(tls_bind);
        }
        let electrum_shutdown = shutdown_rx.clone();
        api_handle.spawn(async move {
            server.serve(electrum_shutdown).await;
        });
    }

    // Stratum solo-mining server. Same startup shape as Electrum: every
    // listener binds here, so a port conflict or bad certificate is fatal,
    // then the server runs on the API runtime.
    if config.stratum {
        let parse_bind = |flag: &str, raw: &str| -> SocketAddr {
            raw.parse().unwrap_or_else(|e| {
                eprintln!("Error: invalid --{flag} {raw:?}: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            })
        };
        let stratum_bind = parse_bind("stratumbind", &config.stratum_bind);
        let stratum_tls_bind = config
            .stratum_tls_bind
            .as_deref()
            .map(|raw| parse_bind("stratumtlsbind", raw));
        let stratum_v2 = config
            .stratum_v2_bind
            .as_deref()
            .map(|raw| node::stratum::V2Config {
                bind: parse_bind("stratumv2bind", raw),
                key_path: config
                    .stratum_v2_key
                    .clone()
                    .unwrap_or_else(|| config.network_datadir().join("stratum_v2.key")),
                max_channels: config.stratum_v2_max_channels,
                job_declaration: config.stratum_v2_jd,
            });
        // Validated against the network when the config loaded.
        let fallback_address = config.stratum_address.as_deref().map(|a| {
            a.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                .expect("validated at config load")
                .assume_checked()
                .script_pubkey()
        });
        if let Some(cert) = config.stratum_tls_cert.as_ref()
            && let Ok(pem) = std::fs::read_to_string(cert)
            && let Some(size) = node::stratum::tls::oversized_miner_ca(&pem)
        {
            tracing::warn!(
                cert = %cert.display(),
                bytes = size,
                limit = node::stratum::tls::MINER_CA_PEM_LIMIT,
                "the last certificate in --stratumtlscert is larger than some miner firmware \
                 can store as a custom CA; see the Stratum chapter of the manual"
            );
        }
        let stratum_cfg = node::stratum::StratumConfig {
            chain: config.chain,
            bind: stratum_bind,
            tls_bind: stratum_tls_bind,
            tls_cert: config.stratum_tls_cert.clone(),
            tls_key: config.stratum_tls_key.clone(),
            mtls: config.stratum_mtls,
            mtls_client_ca: config.stratum_mtls_client_ca.clone(),
            mtls_client_allow: config.stratum_mtls_client_allow.clone(),
            fallback_address,
            initial_difficulty: config
                .stratum_difficulty
                .unwrap_or_else(|| node::stratum::default_initial_difficulty(config.chain)),
            max_conns: config.stratum_max_conns,
            vardiff: Default::default(),
            v2: stratum_v2,
            found_block_dir: Some(config.network_datadir().join("stratum").join("found")),
        };
        let server = match node::stratum::StratumServer::bind(
            stratum_cfg,
            chain_state.clone(),
            mempool.clone(),
            Some(peer_manager.clone()),
            // `main` runs on the core runtime.
            tokio::runtime::Handle::current(),
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Error: stratum server bind failed: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        };
        let reported_bind = server
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| stratum_bind.to_string());
        let reported_tls_bind = match (server.local_tls_addr(), stratum_tls_bind) {
            (Some(Ok(a)), _) => Some(a.to_string()),
            (Some(Err(_)), Some(cfg)) => Some(cfg.to_string()),
            (None, _) | (Some(Err(_)), None) => None,
        };
        let reported_v2_bind = server.local_v2_addr().map(|a| match a {
            Ok(a) => a.to_string(),
            Err(_) => config.stratum_v2_bind.clone().unwrap_or_default(),
        });
        tracing::info!(
            target: "node::stratum",
            bind = %reported_bind,
            tls_bind = ?reported_tls_bind,
            v2_bind = ?reported_v2_bind,
            "Stratum server listening"
        );
        listener_status.set_stratum_handle(server.handle());
        listener_status.set_stratum(reported_bind);
        if let Some(tls_bind) = reported_tls_bind {
            listener_status.set_stratum_tls(tls_bind);
        }
        if let Some(v2_bind) = reported_v2_bind {
            listener_status.set_stratum_v2(v2_bind);
        }
        let stratum_shutdown = shutdown_rx.clone();
        api_handle.spawn(async move {
            server.run(stratum_shutdown).await;
        });
    }

    // Write PID file if requested
    if let Some(ref pid_path) = config.pid
        && let Err(e) = std::fs::write(pid_path, std::process::id().to_string())
    {
        eprintln!("Warning: failed to write PID file {}: {}", pid_path, e);
    }

    // Start P2P networking. The bind is performed synchronously *before*
    // spawning the accept loop so a failure (port in use — typically a second
    // satd instance — or permission denied) is fatal at startup, matching the
    // RPC/Esplora listeners above. An operator who set -listen=1 must not see
    // the daemon report a clean start while silently accepting no inbound peers.
    if config.listen {
        // Every -bind entry gets its own listener. A node may legitimately
        // listen on several addresses, so one failure is still fatal: an
        // operator who named an address must not be told the node started
        // cleanly while that address accepts nothing.
        for spec in &config.binds {
            let p2p_addr = spec.addr;
            // Tor forwards the hidden service to this socket, so peers
            // arriving on it are remote and anonymous however local their
            // address looks. `-whitelist` must not match them.
            let onion_listener = spec.onion;
            let listener = match node::net::manager::PeerManager::bind_listener(p2p_addr).await {
                Ok(l) => l,
                // A listener satd derived rather than one the operator named
                // is satd's problem to report and step around, not a reason to
                // refuse to start. The only derived entry is the default onion
                // bind: Bitcoin Core adds its equivalent only when there is no
                // `-bind` at all, so with an explicit `-bind` this is a socket
                // Core would never have opened, and killing the node over it
                // would turn a working configuration into a startup failure.
                //
                // The degraded outcome is safe: Tor forwards onion
                // connections to a socket nothing is listening on, so they are
                // refused. Inbound Tor peers cannot arrive at all, which means
                // none can arrive indistinguishable from a local one -- the
                // property the dedicated listener exists to protect.
                Err(e) if spec.derived => {
                    tracing::warn!(
                        bind = %p2p_addr,
                        error = %e,
                        "could not bind the default Tor hidden-service listener; \
                         inbound connections over the hidden service will be refused. \
                         Name one explicitly with -bind=<addr>:<port>=onion to choose \
                         a free port."
                    );
                    continue;
                }
                Err(e) => {
                    eprintln!(
                        "Error: failed to bind P2P listener on {p2p_addr}: {e}\n\
                         Another instance of satd may already be running, or the port is in use.\n\
                         Set -port=<n>/-bind=<addr> to change it, or -listen=0 to disable inbound P2P."
                    );
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            };
            let pm = peer_manager.clone();
            tokio::spawn(async move {
                pm.accept_loop(
                    listener,
                    node::net::permissions::NetPermissions::NONE,
                    onion_listener,
                )
                .await;
            });
            tracing::info!(bind = %p2p_addr, onion = spec.onion, "Bound to {p2p_addr}");
        }
    }

    // -whitebind: extra permissioned listeners (independent of -listen). These
    // are explicitly requested, so a bind failure is fatal here too.
    for (bind_addr, perms) in &config.whitebind {
        let bind_addr = *bind_addr;
        let perms = *perms;
        let listener = match node::net::manager::PeerManager::bind_listener(bind_addr).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!(
                    "Error: failed to bind -whitebind P2P listener on {bind_addr}: {e}\n\
                     Another instance of satd may already be running, or the port is in use."
                );
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        };
        let pm = peer_manager.clone();
        tokio::spawn(async move {
            // `-whitebind` is never the hidden service's target: its
            // permissions are attached to a listener the operator named.
            pm.accept_loop(listener, perms, false).await;
        });
        tracing::info!(%bind_addr, "whitebind P2P listening");
    }

    peer_manager.set_reachable(config.reachable);
    peer_manager.set_onion_disabled(config.noonion);
    // -privatebroadcast (enabled at construction, above): the connection
    // loop and the retry timer start here. `Config::load` has refused the
    // option where onion is unreachable or with -connect.
    if config.privatebroadcast {
        peer_manager.spawn_private_broadcast();
        tracing::info!(
            "Private broadcast of locally submitted transactions is on (-privatebroadcast)"
        );
    }

    // Connect to configured peers (and register for auto-reconnect).
    //
    // The default port is the *network's*. `PeerAddr::parse` hardcodes 8333,
    // so `-connect=1.2.3.4` on signet dialled a mainnet port -- the same
    // hardcoded default by which `-connect=0` used to reach `0.0.0.0:8333`.
    // Core resolves both `-connect` and `-addnode` through `Lookup(…,
    // default_port)` with `Params().GetDefaultPort()`, which is what
    // `-seednode` already does here via `resolve_operator_seeds`.
    //
    // A host name that does not resolve yet is kept, not dropped: Core
    // resolves `-connect` and `-addnode` names on every attempt, and a
    // peer started at the same time as this node (as container
    // orchestrators do) may have no DNS record for its first seconds.
    // `refresh_manual_targets` looks such names up again on each reconnect
    // tick. Only a target that can never resolve here (malformed, `-dns=0`,
    // `-proxy`) is refused. A config reload that adds an entry registers it
    // the same way (`register_connect_target`).
    use node::net::dns::is_name_target;
    for addr_str in &config.connect {
        if let Some(addr) = peer_manager.register_connect_target(addr_str).await {
            let pm = peer_manager.clone();
            tokio::spawn(async move {
                if let Err(e) = pm.connect_peer_addr(&addr).await {
                    tracing::warn!(%addr, "Failed to connect to peer: {}", e);
                }
            });
        }
    }

    // Connect to -addnode peers (does NOT disable DNS seeding). They were
    // registered before RPC started (`register_config_addnodes`, above), in
    // Core's `m_added_nodes` list, which `getaddednodeinfo` reports. A name
    // is looked up by `refresh_manual_targets`, now and on every reconnect
    // tick until it resolves, and dialled when it does.
    for addr in addnode_dials {
        let pm = peer_manager.clone();
        tokio::spawn(async move {
            if let Err(e) = pm.connect_peer_addr(&addr).await {
                tracing::warn!(%addr, "Failed to connect to addnode peer: {}", e);
            }
        });
    }
    if config.addnode.iter().any(|a| is_name_target(a)) {
        tokio::spawn(peer_manager.clone().refresh_manual_targets());
    }

    // -seednode: operator-supplied bootstrap peers (Bitcoin Core's
    // `-seednode`, repeatable, all networks). Connected at startup like
    // addnode. (Core disconnects after pulling addresses; satd keeps the
    // connection — a harmless superset for bootstrap purposes.) These
    // apply regardless of -dnsseed so an operator can bootstrap with
    // dnsseed=0. Resolved through the shared operator-seed resolver so
    // Core-style hostnames and port-less entries (`seed.example.com`,
    // `1.2.3.4`) get the network default port instead of being rejected.
    if !config.seednode.is_empty() {
        // Under -proxy a seed host name is not looked up here: it is opened
        // by name, as an `addr-fetch` connection the proxy resolves, as Core
        // opens every `-seednode` (`AddAddrFetch`; its `ConnectNode` hands
        // the name to the proxy). Core uses none under -connect.
        if config.proxy.is_some() {
            for (host, port) in node::net::dns::operator_seed_names(&config.seednode, config.chain)
            {
                if config.automatic_outbound {
                    peer_manager.add_addr_fetch(host, port);
                } else {
                    // Core logs "-seednode is ignored when -connect is used".
                    tracing::warn!(
                        "-seednode {host} is not used: under -proxy a seed host name is fetched \
                         through the proxy as an addr-fetch connection, and -connect uses none"
                    );
                }
            }
        }
        let seed_addrs = node::net::dns::resolve_operator_seeds(
            &config.seednode,
            config.chain,
            config.proxy.as_deref(),
        )
        .await;
        for addr in seed_addrs {
            peer_manager.add_peer_addr(addr.clone());
            let pm = peer_manager.clone();
            tokio::spawn(async move {
                if let Err(e) = pm.connect_peer_addr(&addr).await {
                    tracing::warn!(%addr, "seednode connection failed: {}", e);
                }
            });
        }
    }

    // DNS and fixed seeds, as Core's `ThreadDNSAddressSeed` and the
    // fixed-seed fallback in `ThreadOpenConnections` run them: in the
    // background, trying the address book first and seeding if that does not
    // work (see `node::net::seeding`). satd seeded only at startup and only
    // for a book with nothing reachable, so a node back on a stale
    // `peers.dat` never seeded (#974). Both need automatic outbound; DNS
    // seeding also `-dns` and `-dnsseed`, the fixed seeds `-fixedseeds`.
    let dns_seeding = config.automatic_outbound && config.dns && config.dnsseed;
    // Core's `ThreadDNSAddressSeed` line when seeding is off (`-dnsseed=0`,
    // or `-connect`, which defaults it off).
    if !config.dnsseed || !config.automatic_outbound {
        tracing::info!("DNS seeding disabled");
    }
    if dns_seeding {
        let pm = peer_manager.clone();
        let chain = config.chain;
        let proxy = config.proxy.clone();
        let signet_seeds = config.signet_seed_nodes.clone();
        let force = config.forcednsseed;
        let shutdown = shutdown_rx.clone();
        // Under -proxy the DNS seeds are reached by name through it, as
        // `addr-fetch` connections, never looked up locally: Core's
        // `ThreadDNSAddressSeed` with a name proxy (#994). The built-in
        // .onion seeds are added as well.
        let fetch = if proxy.is_some() {
            node::net::dns::proxied_seed_names(chain, &signet_seeds)
        } else {
            Vec::new()
        };
        tokio::spawn(async move {
            // Learned, not named: Core adds a seed's answers to its address
            // book and dials them as automatic `outbound-full-relay`
            // connections, through the automatic dial pass, so the outbound
            // target and the one-peer-per-network-group rule hold for them.
            node::net::seeding::dns_seed(
                &pm,
                force,
                node::net::seeding::SeedTimings::CORE,
                || async move {
                    node::net::dns::resolve_seeds_with(chain, proxy.as_deref(), &signet_seeds).await
                },
                fetch,
                shutdown,
            )
            .await;
        });
    }
    if config.fixedseeds && config.automatic_outbound {
        let pm = peer_manager.clone();
        let fixed = node::net::dns::fixed_seeds_for_network(config.chain);
        // Core adds them at once only when nothing else can fill the book.
        let other_sources =
            dns_seeding || !config.seednode.is_empty() || !config.addnode.is_empty();
        let shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            node::net::seeding::fixed_seed(
                &pm,
                other_sources,
                node::net::seeding::SeedTimings::CORE,
                fixed,
                shutdown,
            )
            .await;
        });
    }

    // `<net datadir>/fees/`, where Core v32 keeps its fee estimator files
    // (`fee_estimates.dat` moved there) and where satd keeps its own. Core's
    // test framework removes it from every cached datadir, so it is expected
    // to exist on any node that has run.
    if let Err(e) = std::fs::create_dir_all(net_datadir.join("fees")) {
        tracing::warn!(error = %e, "cannot create the fees directory");
    }

    // -persistmempool: re-admit the mempool persisted at the previous
    // clean shutdown. Done here — after the address-index task is live
    // (so re-admission Enter events are observed) and before the P2P
    // loop starts accepting new transactions. Each tx is re-validated
    // against the current chainstate by `accept_transaction`; ones that
    // have since confirmed or become invalid are silently dropped.
    // Core 32's mempool health window (`fees/mempool_health.dat`), kept only
    // if it ends at the active tip.
    {
        // One read, so the height and hash are of the same tip.
        let (tip_hash, tip_height) = chain_state.tip_snapshot();
        mempool.open_health(&net_datadir, (tip_height as u64, tip_hash));
    }
    let mut mempool_file_read = false;
    if config.persistmempool {
        match node::mempool::persist::load_mempool(
            mempool.as_ref(),
            &chain_state,
            chain_state.script_verifier(),
            &net_datadir,
        ) {
            Ok(stats) => {
                mempool_file_read = stats.file_read;
                if stats.accepted > 0 || stats.skipped > 0 || stats.expired > 0 || stats.deltas > 0
                {
                    tracing::info!(
                        accepted = stats.accepted,
                        skipped = stats.skipped,
                        expired = stats.expired,
                        deltas = stats.deltas,
                        "Re-admitted persisted mempool from mempool.dat"
                    );
                }
            }
            Err(e) => tracing::warn!(error = %e, "Failed to load persisted mempool"),
        }
    }
    // No mempool came back from disk (`-persistmempool=0`, no file, or an
    // unreadable one): the health rows describe a pool this node no longer
    // has, so the mempool estimator waits for the window to refill, as in
    // Core (`MempoolLoadFailed`).
    if !mempool_file_read {
        mempool.health_load_failed();
    }
    // `getmempoolinfo.loaded`: the load attempt is over, whatever it found.
    // Core sets this after `LoadMempool` whether or not `-persistmempool` is
    // on (src/init.cpp).
    mempool.set_load_tried(true);

    // Spawn P2P event loop
    {
        let pm = peer_manager.clone();
        tokio::spawn(async move { pm.run().await });
    }

    // AssumeUTXO --fast-start: with the snapshot already downloaded (above)
    // and P2P now syncing headers, load it once headers reach the anchor.
    // loadtxoutset re-verifies the snapshot against the hardcoded anchor
    // hash and rolls back on mismatch, so a bad file is caught here. The
    // operator asked for fast-start explicitly; if the load fails we exit
    // non-zero rather than quietly serving genesis.
    if let Some(path) = fast_start_path {
        let cs = chain_state.clone();
        let dd = net_datadir.clone();
        let prune = config.prune;
        let dbcache = config.dbcache as u64;
        let sd = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(e) = fast_start::load_when_ready(cs, dd, path, prune, dbcache, sd).await {
                tracing::error!(error = %e, "FATAL: --fast-start snapshot load failed");
                node::shutdown::exit_now(1);
            }
        });
    }

    // Spawn adaptive-dbcache controller if --dbcache=auto was requested.
    // It resizes the RocksDB block cache and the CoinCache clean LRU every
    // 30 seconds based on /proc/meminfo MemAvailable, clamped to the
    // process's memory cgroup headroom.
    if config.dbcache_mode.is_auto() {
        let max_bytes = config.dbcache as u64 * 1_000_000;
        let cs = chain_state.clone();
        let rx = shutdown_rx.clone();
        node::adaptive_cache::spawn_adaptive_cache(cs, max_bytes, rx);
        tracing::info!(
            max_mb = config.dbcache,
            "Adaptive dbcache enabled — cap set to max budget, adjusted from host and cgroup memory"
        );
    }

    // Stall watchdog: dedicated OS thread that detects connector wedges
    // and dumps thread states (and after a grace period, aborts so systemd
    // restarts us). Deliberately not a tokio task — the wedge we are
    // protecting against parks every tokio worker, so a tokio-scheduled
    // watchdog would freeze with the rest.
    //
    // It and the two threads below sleep on `maintenance_stop`, which
    // shutdown sets as it starts, and are joined before the process exits.
    let maintenance_stop = node::shutdown::ThreadStop::default();
    let mut maintenance_threads: Vec<node::shutdown::NamedThread> = Vec::new();
    if let Some(handle) = node::stall_watchdog::spawn_stall_watchdog(
        chain_state.clone(),
        std::time::Duration::from_secs(config.stall_watchdog_secs),
        std::time::Duration::from_secs(config.stall_abort_secs),
        maintenance_stop.clone(),
    ) {
        maintenance_threads.push(("stall-watchdog", handle));
    }

    // Periodic forced-compaction thread: backstop for RocksDB compaction
    // falling behind. Forces a chainstate compaction when the L0 file count
    // stays above the configured threshold for a full interval. Synchronous
    // and long-running, so it gets its own OS thread rather than a tokio
    // worker.
    if let Some(handle) = node::stall_watchdog::spawn_periodic_compactor(
        chain_state.clone(),
        std::time::Duration::from_secs(config.compaction_interval_secs),
        config.compaction_l0_at,
        maintenance_stop.clone(),
    ) {
        maintenance_threads.push(("rocksdb-compactor", handle));
    }

    // Per-CF pending-compaction diagnostic. Logs one INFO snapshot
    // every `compaction_diag_interval_secs` (default 60) showing the
    // largest pending-compaction-bytes counts across all CFs.
    // Missing this observability is what turned the 2026-05-13 LSM
    // backlog into a silent disk-fill — the existing compactor reads
    // only the `coins` CF, which stayed healthy throughout while the
    // four secondary-index CFs accumulated ~370 GB of pending work.
    if let Some(handle) = node::stall_watchdog::spawn_compaction_diagnostic(
        chain_state.clone(),
        std::time::Duration::from_secs(config.compaction_diag_interval_secs),
        maintenance_stop.clone(),
    ) {
        maintenance_threads.push(("rocksdb-diag", handle));
    }

    // All listeners bound, all background tasks spawned. Tell the
    // service manager we're up. This stops the startup heartbeat and
    // transitions the systemd unit to `active (running)`; dependent
    // units (Tor onion services, watchtower processes pointing at our
    // RPC) start now. IBD continues in the background — operators that
    // care about chain-tip readiness should poll `getblockchaininfo`,
    // not the unit state.
    let _ = heartbeat_stop_tx.send(());
    let _ = heartbeat_handle.await;
    notify::notify_ready();

    // -startupnotify: run the operator's startup hook now that all listeners
    // are bound and the node is up (Bitcoin Core parity — Core fires this at
    // the end of init). Detached: a slow or hanging hook must not delay the
    // daemon entering its signal-handling loop.
    if let Some(cmd) = config
        .startup_notify
        .clone()
        .filter(|c| !c.trim().is_empty())
    {
        tokio::spawn(async move {
            notifyhooks::run_once("startupnotify", &cmd, None).await;
        });
    }

    // Post-ready watchdog. Reads WATCHDOG_USEC (set by systemd when
    // WatchdogSec= is configured in the unit) and pings WATCHDOG=1 on
    // half the interval. If WATCHDOG_USEC is unset (non-systemd host,
    // or the unit doesn't ask for watchdog), the spawned task is a
    // no-op drain.
    //
    // Probe: ChainStateProbe wraps chain_state.is_responsive(), which
    // uses try_read() on the tip lock — non-blocking and returns false
    // if a wedged writer holds it. A future stuck inside a connect-
    // block path while holding the tip write lock will suppress
    // WATCHDOG=1 sends, and systemd kills us at the WatchdogSec
    // deadline; Restart=always brings us back. Complements the chain-
    // level stall_watchdog (which catches "alive but not advancing").
    let chainstate_probe: Box<dyn notify::WatchdogProbe> =
        Box::new(ChainStateProbe(chain_state.clone()));
    let (watchdog_stop_tx, watchdog_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let watchdog_handle =
        notify::spawn_watchdog_heartbeat(vec![chainstate_probe], watchdog_stop_rx);

    // Wait for a shutdown signal (RPC stop, Ctrl+C, SIGTERM) or a SIGHUP
    // config-reload request. SIGHUP re-reads bitcoin.conf and applies the
    // hot-reloadable subset live (see `reload`), then the loop continues so the
    // daemon keeps running; a bad reload is logged and the running config is
    // kept. Shutdown signals break out of the loop into the graceful-flush path
    // below.
    // SIGHUP, SIGUSR1, SIGTERM and SIGINT were registered at the top of
    // `run`. From here on, a stop signal is this loop's, not
    // `startup_signals`'.
    startup_stop.finish();
    let reload_handles = reload::ReloadHandles {
        cli: cli_snapshot,
        mempool: mempool.clone(),
        peer_manager: peer_manager.clone(),
        chain_state: chain_state.clone(),
        log_control: log_control.clone(),
        addr_sub_registry: address_index_concrete.subscription_registry(),
        webhook: reorg_webhook_handle,
        rpc_auth: auth.clone(),
        token_store: token_store.clone(),
        alert_thresholds: alert_thresholds.clone(),
        alert_reloader: alert_reloader.clone(),
        fd_budget,
        fd_fitted: fd_plan.fitted.clone(),
    };
    loop {
        tokio::select! {
            _ = shutdown_rx.wait_for(|v| *v) => {
                tracing::info!("Shutdown signal received from RPC");
                break;
            }
            _ = sigint.recv() => {
                tracing::info!("Ctrl+C received, shutting down");
                // Broadcast shutdown so the backfill runner + supervisor
                // and any other watch subscribers exit promptly. Without
                // this, a paused or running blocking task could keep the
                // Tokio runtime alive past the flush deadline.
                let _ = shutdown_signal_tx.send(true);
                break;
            }
            _ = sigterm.recv() => {
                tracing::info!("SIGTERM received, shutting down");
                let _ = shutdown_signal_tx.send(true);
                break;
            }
            _ = sighup.recv() => {
                tracing::info!("SIGHUP received — reloading config");
                config = reload::reload_from_sighup(&reload_handles, &config);
            }
            _ = sigusr1.recv() => {
                reload_tls_certificates();
            }
        }
    }

    // Wake the stall watchdog, periodic compactor and compaction diagnostic
    // out of their sleeps; they are joined below, after the flush. The block
    // connector stops on the shutdown watch, which every exit from the loop
    // above has set.
    maintenance_stop.stop();

    // Stop the recent-height window build, if it is still scanning or
    // waiting to retry a failed scan. It checks the flag every 64k coins and
    // every 50ms of a retry wait, so this is milliseconds; the wait is
    // bounded anyway, and a scan that somehow outlives it holds nothing the
    // flush below needs (it reads a snapshot and persists nothing when
    // cancelled).
    // Stop the strip worker. It checks the flag between blocks and every
    // 500 ms of its idle wait; a block in hand finishes its punch first.
    strip_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(handle) = strip_thread {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !handle.is_finished() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        if handle.is_finished() {
            let _ = handle.join();
        } else {
            tracing::warn!("OP_RETURN strip worker did not stop within 10s; continuing shutdown");
        }
    }

    recent_window_cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(handle) = recent_window_thread {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !handle.is_finished() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        if handle.is_finished() {
            let _ = handle.join();
        } else {
            tracing::warn!(
                "utxo recent-height window build did not stop within 5s; continuing shutdown"
            );
        }
    }

    // Fold the NAP publisher's journal into its file, so the file alone
    // holds every attestation: a store too small to have been folded in as
    // it went would otherwise keep its newest ones only in the journal,
    // which an older satd does not read. One write of the store, before the
    // chain flush takes the rest of the deadline.
    if let Some(publisher) = &nap_at_shutdown {
        match publisher.fold_journal() {
            Ok(true) => tracing::info!(target: "nap", "NAP: wrote the attestation store"),
            Ok(false) => {}
            Err(e) => tracing::error!(
                target: "nap",
                "NAP: could not write the attestation store at shutdown; its journal still holds every change: {e}"
            ),
        }
    }

    // Cancel the watchdog BEFORE notify_stopping so a final missed
    // tick can't race the unit transitioning to deactivating.
    let _ = watchdog_stop_tx.send(());
    let _ = watchdog_handle.await;

    // Tell the service manager we're shutting down BEFORE the blocking
    // RocksDB flush. Operators running `systemctl stop satd` or watching
    // `systemctl status satd` see "deactivating" immediately rather than
    // staring at "active" for the full TimeoutStopSec while the flush
    // runs.
    notify::notify_stopping();

    // Single graceful-shutdown budget, shared by the -shutdownnotify hook and
    // the RocksDB flush below — so a slow hook eats *into* the deadline rather
    // than adding a second full one (worst-case teardown stays ~max_shutdown_secs,
    // not 2×). The flush is the operation that must not be starved (it writes
    // the clean-shutdown marker), so the hook is capped at half the budget and
    // the flush gets whatever remains (always ≥ half).
    let shutdown_deadline = std::time::Duration::from_secs(config.max_shutdown_secs.max(1));
    let shutdown_started = std::time::Instant::now();

    // -shutdownnotify: run the operator's shutdown hook before the blocking
    // flush (Bitcoin Core runs it at the start of Shutdown()). Capped so a
    // hanging hook can't wedge teardown or starve the flush; on a systemd host
    // TimeoutStopSec is a further backstop.
    if let Some(cmd) = config
        .shutdown_notify
        .clone()
        .filter(|c| !c.trim().is_empty())
    {
        let hook_bound = (shutdown_deadline / 2).max(std::time::Duration::from_secs(1));
        if tokio::time::timeout(
            hook_bound,
            notifyhooks::run_once("shutdownnotify", &cmd, None),
        )
        .await
        .is_err()
        {
            tracing::warn!(
                "shutdownnotify command did not finish within its share of the shutdown \
                 budget; continuing teardown"
            );
        }
    }

    // Stop the JSON-RPC server and wait for the calls it is still running,
    // before anything is persisted (#983). The shutdown watch already stopped
    // its listeners accepting, but a call in flight went on: a
    // `sendrawtransaction` admitted after the mempool dump was lost, a
    // `setban` after the banlist flush was answered and not written, and a
    // `generatetoaddress` connected blocks past the tip the clean-shutdown
    // marker recorded. Core stops its HTTP server, waiting for its workers,
    // first thing in `Shutdown()`. The `stop` call's own reply is one of the
    // calls waited for. A quarter of what is left of the budget: mining stops
    // at the next block and the wait-for RPCs return on the shutdown watch,
    // so a call still running then is a slow one, and like a connector still
    // in a block it costs the marker rather than the flush.
    let _ = server_handle.stop();
    let rpc_budget = (shutdown_deadline.saturating_sub(shutdown_started.elapsed()) / 4)
        .max(std::time::Duration::from_secs(1));
    tracing::info!(
        budget_secs = rpc_budget.as_secs(),
        "Shutdown: waiting for running RPC calls to finish"
    );
    let rpc_drained = tokio::time::timeout(rpc_budget, server_handle.stopped())
        .await
        .is_ok();
    if rpc_drained {
        tracing::info!("RPC server stopped");
    } else {
        tracing::warn!(
            waited_secs = rpc_budget.as_secs(),
            "RPC calls still running at their share of --max-shutdown-secs; \
             flushing without the clean-shutdown marker"
        );
    }

    // Wait for the block connector to stop before flushing. Until it does it
    // can still connect blocks, and a block connected after the flush is
    // past the tip the clean-shutdown marker records. It was signalled with
    // the shutdown watch and stops after the block in hand, so this is
    // usually already done; but one block of large transactions can take
    // tens of seconds to verify, so the wait gets at most half of what is
    // left of the budget, keeping the rest for the flush. A connector still
    // running then does not stop the flush, which is safe alongside it, as
    // the connector's own periodic flushes are; it costs the marker, since
    // the tip can still move. `exit_now` at the end makes a connector still
    // inside RocksDB harmless.
    let connector_budget = (shutdown_deadline.saturating_sub(shutdown_started.elapsed()) / 2)
        .max(std::time::Duration::from_secs(1));
    // Each wait that can take a while is announced before it starts, so a
    // shutdown that runs long says in its last line what it is waiting on
    // (#907).
    tracing::info!(
        tip_height = chain_state.tip_height(),
        budget_secs = connector_budget.as_secs(),
        "Shutdown: waiting for the block connector to finish the block in hand"
    );
    let connector_stopped = {
        let pm = peer_manager.clone();
        tokio::task::spawn_blocking(move || pm.join_connectors(connector_budget))
            .await
            .unwrap_or(false)
    };
    if connector_stopped {
        tracing::info!(
            tip_height = chain_state.tip_height(),
            "Block connector stopped"
        );
    } else {
        tracing::warn!(
            waited_secs = connector_budget.as_secs(),
            "Block connector still in a block at its share of --max-shutdown-secs; \
             flushing without the clean-shutdown marker"
        );
    }

    // Graceful shutdown — flush UTXO cache before stopping, bounded by
    // --max-shutdown-secs so we actually exit within the deadline no matter
    // how long the blocking flush takes.
    //
    // Implementation note: tokio::task::spawn_blocking cannot be aborted, and
    // tokio's runtime shutdown will wait for blocking tasks to complete. If
    // we only wrapped it in tokio::time::timeout, the outer await would
    // return but the process would still hang until the flush finishes (or
    // forever, on a stuck flush). To genuinely enforce the deadline we run
    // the flush on a dedicated std::thread, signal completion over a oneshot,
    // and `exit_now` on timeout — that's the only way to end the process
    // when the flush is stuck inside the rocksdb FFI, and, unlike
    // `std::process::exit`, it does not destroy RocksDB's statics under
    // the flush thread.
    //
    // Safety on timeout-forced exit: no data is lost. The next startup will
    // replay any DataStored-but-not-Valid blocks from flat files. We just
    // lose the clean-shutdown marker (which advertises "we flushed cleanly").
    // Budget = whatever the shutdownnotify hook left of the shared deadline
    // (≥ half, since the hook is capped at half), floored at 1s.
    let flush_deadline = shutdown_deadline
        .saturating_sub(shutdown_started.elapsed())
        .max(std::time::Duration::from_secs(1));
    let tip_hash = chain_state.tip_hash().to_string();
    let tip_height = chain_state.tip_height();
    tracing::info!(
        dirty_coins = chain_state.store_ref().dirty_count(),
        budget_secs = flush_deadline.as_secs(),
        "Shutdown: flushing the UTXO cache to disk"
    );
    let flush_cs = chain_state.clone();
    let (flush_tx, flush_rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        // Drain dirty cache to RocksDB memtable, THEN fsync the memtable to
        // SST. With BulkLoad mode (WAL disabled) a bare `flush_coin_cache`
        // leaves every post-last-atomic-flush mutation volatile — recovery
        // on restart replays from DataStored blocks, but only if those
        // blocks' chainstate effects were truly durable. Relying on the
        // RocksDB Drop-time flush is not safe: force-exit, SIGKILL or
        // panic skip destructors and memtable contents are lost. An
        // explicit `flush_durable` after `flush_coin_cache` guarantees the
        // tip pointer and its coin mutations are on disk together before
        // we signal shutdown-complete.
        let result = flush_cs
            .flush_coin_cache()
            .and_then(|()| flush_cs.flush_durable());
        let _ = flush_tx.send(result);
    });
    let flushed_ok = match node::shutdown::await_bounded_flush(flush_rx, flush_deadline).await {
        node::shutdown::BoundedFlushOutcome::Clean => {
            tracing::info!(
                "UTXO cache flushed cleanly within {}s deadline",
                config.max_shutdown_secs
            );
            true
        }
        node::shutdown::BoundedFlushOutcome::FlushError(e) => {
            tracing::error!("UTXO cache flush reported error on shutdown: {}", e);
            false
        }
        node::shutdown::BoundedFlushOutcome::ChannelDropped => {
            tracing::error!("UTXO cache flush sender dropped before completing");
            false
        }
        node::shutdown::BoundedFlushOutcome::TimedOut => {
            // Flush exceeded the deadline. The std::thread is still inside
            // the rocksdb FFI and we can't reach in to cancel it. Force exit
            // at the OS level so the deadline is actually honored — this is
            // the point of --max-shutdown-secs. Emit the same cleanup we
            // would have done below first (PID file, cookie) so operators
            // don't see leftover state.
            tracing::error!(
                deadline_secs = config.max_shutdown_secs,
                "UTXO cache flush exceeded --max-shutdown-secs; force-exiting. \
                 Next startup will replay DataStored blocks from flat files."
            );
            auth.cleanup();
            if let Some(ref pid_path) = config.pid {
                let _ = std::fs::remove_file(pid_path);
            }
            node::shutdown::exit_now(1);
        }
    };

    // Write the clean-shutdown marker only if the flush actually succeeded
    // and neither the connector nor an RPC call can still move the tip, so
    // the tip it records is final. If any of that does not hold, leaving the
    // marker absent is correct — it tells the next startup (and the
    // operator) that this exit was dirty.
    if flushed_ok && connector_stopped && rpc_drained {
        if let Err(e) = node::shutdown::write_marker(&net_datadir, &tip_hash, tip_height) {
            tracing::warn!(error = %e, "Failed to write clean-shutdown marker");
        } else {
            tracing::info!(tip_height, "Wrote clean-shutdown marker");
        }
    }

    // -persistmempool: dump the mempool so the next start can re-admit
    // it. Only on a clean shutdown — a dirty exit's mempool may be
    // inconsistent with the (unflushed) chainstate.
    if config.persistmempool && flushed_ok {
        match node::mempool::persist::dump_mempool(mempool.as_ref(), &net_datadir) {
            Ok(n) => tracing::info!(count = n, "Persisted mempool to mempool.dat"),
            Err(e) => tracing::warn!(error = %e, "Failed to persist mempool"),
        }
    }

    // The mempool health window, written whatever `-persistmempool` says;
    // the next start keeps it only if it ends at that start's tip.
    mempool.flush_health();

    // The fee history (fee plan F3), so the next start reads from the
    // blocks only what it lacks.
    {
        let (path, magic) = &fee_history_file;
        if let Err(e) = fee_estimator.history().read().save(path, *magic) {
            tracing::warn!(target: "fees", file = %path.display(), error = %e, "cannot save fee history");
        }
    }

    // Persist the address book so learned peers survive a restart.
    peer_manager.dump_addrman(&net_datadir.join("peers.dat"));

    // The block-relay-only peers held now, for the next start to dial first
    // (#1150). Core writes them with the address book, in `StopNodes`, and
    // only there: a node that crashes, or is killed, leaves no anchors. Nor
    // does one whose flush failed, as with the mempool dump above.
    if flushed_ok {
        peer_manager.dump_anchors(&net_datadir.join(node::net::anchors::ANCHORS_FILE));
    }

    // The network survey's records (#1353), when it ran.
    peer_manager.dump_survey();

    // The crawl's book, when it ran.
    peer_manager.dump_crawl();

    // Core dumps the ban list in `~BanMan()`. Every mutator flushes inline, so
    // the only state that can still be pending here is a re-armed dirty flag
    // from a write that failed earlier (ENOSPC, EIO). Without this the retry
    // depends on the periodic prune, which only runs while the node is below
    // its outbound target -- so on a healthy or `-connect`-pinned node it
    // never runs, and the ban is lost at shutdown having been reported as
    // accepted.
    peer_manager.flush_banlist();

    // The isolated API runtime is torn down by `ApiRuntimeGuard` when `main`
    // returns (it drains surfaces with a bounded deadline on a plain OS
    // thread). Surfaces were already told to stop via the shutdown-watch
    // broadcast at signal time, so this is a fast join in the common case.

    auth.cleanup();
    if let Some(ref pid_path) = config.pid {
        let _ = std::fs::remove_file(pid_path);
    }

    // Join the maintenance threads woken when shutdown began. Each holds the
    // chainstate, so one still running keeps its database open; `main`
    // reports that at exit rather than waiting on a forced compaction.
    let still_running = tokio::task::spawn_blocking(move || {
        node::shutdown::join_within(maintenance_threads, MAINTENANCE_THREADS_SHUTDOWN)
    })
    .await
    .unwrap_or_default();
    if !still_running.is_empty() {
        let names: Vec<_> = still_running.iter().map(|(name, _)| *name).collect();
        tracing::warn!(threads = ?names, "Maintenance threads still running at exit");
    }

    // Drop local references. Tasks hold more: the API runtime's go when `run`
    // returns and drops its guard, the core runtime's when `main` shuts it
    // down, and the chainstate database closes with the last of them.
    drop(peer_manager);
    drop(mempool);
    drop(fee_estimator);
    drop(chain_state);
    tracing::info!("Shutdown complete — local references released");

    tracing::info!("satd stopped");
    Some(chainstate_db)
}

/// The metrics listener's binds, resolved once at startup, and the startup
/// status server holding them until the running node's listener takes them
/// over (#841).
struct MetricsStartup {
    plain_bind: SocketAddr,
    tls: Option<(SocketAddr, Arc<node::metrics::MetricsTls>)>,
    stop: tokio::sync::watch::Sender<bool>,
    plain_task: Option<tokio::task::JoinHandle<tokio::net::TcpListener>>,
    tls_task: Option<tokio::task::JoinHandle<tokio::net::TcpListener>>,
}

/// What the startup status server hands the running node's listener. A
/// `None` listener is one the startup server could not bind (plain only) or
/// lost to a panicked accept loop; the running node's listener binds it
/// itself, with its own failure semantics.
struct MetricsListeners {
    plain_bind: SocketAddr,
    plain: Option<tokio::net::TcpListener>,
    tls: Option<MetricsTlsListener>,
}

struct MetricsTlsListener {
    bind: SocketAddr,
    acceptor: Arc<node::metrics::MetricsTls>,
    listener: Option<tokio::net::TcpListener>,
}

impl MetricsStartup {
    /// Stop the startup status server, and wait until both accept loops have
    /// returned their listeners. The listeners stay bound throughout, so a
    /// connection made before the running node's server starts waits in the
    /// backlog instead of being refused.
    async fn stop(self) -> MetricsListeners {
        let _ = self.stop.send(true);
        let plain = match self.plain_task {
            Some(task) => task.await.ok(),
            None => None,
        };
        let tls_listener = match self.tls_task {
            Some(task) => task.await.ok(),
            None => None,
        };
        MetricsListeners {
            plain_bind: self.plain_bind,
            plain,
            tls: self.tls.map(|(bind, acceptor)| MetricsTlsListener {
                bind,
                acceptor,
                listener: tls_listener,
            }),
        }
    }
}

/// Resolve the metrics listener's binds and start the startup status server
/// on them. `None` without `-metricsport`.
///
/// A malformed bind, an unusable TLS certificate and a TLS bind failure are
/// fatal here, as they always were for the metrics listener, only now before
/// the node spends hours loading rather than after. A plain bind failure is
/// a warning, as it always was: the running node's listener tries the bind
/// again when it starts, and logs its own failure.
async fn start_metrics_startup(
    config: &Config,
    auth: &RpcAuth,
    api: &tokio::runtime::Handle,
    progress: &Arc<node::startup_progress::StartupProgress>,
) -> Option<MetricsStartup> {
    let metricsport = config.metricsport?;
    let plain_bind: SocketAddr =
        match crate::config::parse_p2p_bind(&config.metricsbind, metricsport) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("Error: -metricsbind/-metricsport: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        };
    // Config::load already refused partial TLS settings; these checks are
    // the listener's own, kept where the certificate is loaded.
    let tls = match config.metrics_tls_bind.as_ref() {
        None => None,
        Some(addr_str) => {
            let (Some(cert), Some(key)) = (
                config.metrics_tls_cert.as_ref(),
                config.metrics_tls_key.as_ref(),
            ) else {
                eprintln!("Error: --metricstlsbind requires --metricstlscert AND --metricstlskey");
                auth.cleanup();
                node::shutdown::exit_now(1);
            };
            let tls_bind: SocketAddr = match addr_str.parse() {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error: invalid --metricstlsbind {addr_str:?}: {e}");
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            };
            let client_ca = if config.metrics_mtls {
                config.metrics_mtls_client_ca.as_deref()
            } else {
                None
            };
            let acceptor = match node::metrics::MetricsTls::new(
                cert,
                key,
                client_ca,
                config.metrics_mtls_client_allow.iter().cloned(),
            ) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: metrics TLS config: {e}");
                    auth.cleanup();
                    node::shutdown::exit_now(1);
                }
            };
            Some((tls_bind, Arc::new(acceptor)))
        }
    };

    let status = Arc::new(node::metrics::StartupStatus {
        progress: progress.clone(),
        version: node::VERSION,
        chain: config.chain,
        status_page: config.statuspage,
    });
    let (stop, stop_rx) = tokio::sync::watch::channel(false);
    let plain_task = match tokio::net::TcpListener::bind(plain_bind).await {
        Ok(listener) => Some(api.spawn(node::metrics::serve_startup_http(
            status.clone(),
            listener,
            stop_rx.clone(),
        ))),
        Err(e) => {
            tracing::warn!(
                %plain_bind,
                error = %e,
                "Metrics listener could not bind while starting; it binds again once the node is running"
            );
            None
        }
    };
    // The TLS listener's bind stays fatal, as it always was: an operator who
    // asked for a LAN-facing encrypted endpoint must not get a node that
    // spends hours rebuilding and then comes up without one.
    let tls_task = match &tls {
        None => None,
        Some((tls_bind, acceptor)) => match tokio::net::TcpListener::bind(tls_bind).await {
            Ok(listener) => Some(api.spawn(node::metrics::serve_startup_https(
                status.clone(),
                listener,
                acceptor.clone(),
                stop_rx.clone(),
            ))),
            Err(e) => {
                eprintln!("Error: metrics TLS listener could not bind to {tls_bind}: {e}");
                auth.cleanup();
                node::shutdown::exit_now(1);
            }
        },
    };
    Some(MetricsStartup {
        plain_bind,
        tls,
        stop,
        plain_task,
        tls_task,
    })
}

/// Composite handle returned by `start_startup_rpc` — one listener per
/// `--rpcbind` value, each handed to the full server when the node is up.
pub struct StartupRpcHandle {
    surfaces: Vec<node::rpc::server::PlainSurface>,
}

impl StartupRpcHandle {
    /// Stop every startup listener and return its bind with the socket still
    /// bound, for the full server to accept on.
    pub async fn hand_off(self) -> Vec<node::rpc::server::RpcBind> {
        let mut binds = Vec::with_capacity(self.surfaces.len());
        for surface in self.surfaces {
            binds.push(surface.hand_off().await);
        }
        binds
    }
}

/// Start a minimal RPC server that only serves `getstartupinfo`. One
/// listener per `bind_addrs` entry, all sharing the same Methods +
/// auth. Runs on the RPC port(s) before the full node is initialized,
/// so the TUI can show startup progress instead of "Connecting...".
/// Feeds the startup listener's live progress line into the `-28 RPC in warmup`
/// replies, so a polling client sees what the node is actually doing
/// ("Verifying blocks...") rather than a bare retry code.
struct StartupWarmupStatus(Arc<node::startup_progress::StartupProgress>);

impl node::rpc::warmup::WarmupStatus for StartupWarmupStatus {
    fn message(&self) -> String {
        self.0.snapshot().message
    }
}

async fn start_startup_rpc(
    bind_addrs: Vec<SocketAddr>,
    allowip: Vec<node::rpc::allowip::IpAllowEntry>,
    auth: Arc<RpcAuth>,
    progress: Arc<node::startup_progress::StartupProgress>,
    rpc_threads: usize,
    rpc_workqueue: usize,
) -> StartupRpcHandle {
    use jsonrpsee::server::{Methods, RpcModule, ServerConfig};
    use jsonrpsee::types::ErrorObjectOwned;

    // The warmup layer needs the same progress handle the module serves from,
    // so both report the identical phase.
    let warmup_status = Arc::new(StartupWarmupStatus(progress.clone()));
    let mut module = RpcModule::new(progress);

    module
        .register_method("getstartupinfo", |_params, ctx, _extensions| {
            Ok::<_, ErrorObjectOwned>(ctx.snapshot().startup_info())
        })
        .unwrap();

    let methods: Methods = module.into();
    // Enforce `-rpcallowip` on the startup RPC too: it binds the same
    // addresses as the full server, so an allowlisted operator expects
    // the source ACL to cover this surface as well. Reuses the full
    // server's manual accept loop (403 for non-allowlisted IPs). No
    // shutdown bridge — these handles are stopped directly on the
    // IBD→full-RPC transition.
    let allowip = Arc::new(allowip);
    let server_cfg = ServerConfig::builder()
        .max_connections(node::rpc::server::RPC_MAX_CONNECTIONS)
        .build();
    // The startup RPC honors the same admission budget as the full server,
    // so an operator's `-rpcthreads` / `-rpcworkqueue` applies during IBD too.
    let admission = node::rpc::admission::AdmissionState::new(rpc_threads, rpc_workqueue);
    let mut surfaces = Vec::with_capacity(bind_addrs.len());
    for bind_addr in &bind_addrs {
        let surface = node::rpc::server::spawn_plain_surface(
            node::rpc::server::RpcBind::from(*bind_addr),
            server_cfg.clone(),
            auth.clone(),
            allowip.clone(),
            methods.clone(),
            None,
            node::rpc::server::RPC_MAX_CONNECTIONS as usize,
            admission.clone(),
            // The IBD-phase startup RPC is operator-only (no bearer tokens) and
            // a full read/write listener (no read-only method filter).
            None,
            None,
            // Answer anything but `getstartupinfo` with Core's `-28 RPC in
            // warmup` and the live progress line, rather than jsonrpsee's
            // `-32601 Method not found` -- `-28` is what a Core-compatible
            // client polls on while a node comes up.
            Some(node::rpc::warmup::WarmupLayer::new(warmup_status.clone())),
            // The startup RPC uses the same header-read timeout as the full
            // server.  Core's default (30s) applies.
            Some(std::time::Duration::from_secs(30)),
        )
        .await
        .unwrap_or_else(|e| {
            eprintln!("Failed to start startup RPC server on {bind_addr}: {e}");
            node::shutdown::exit_now(1);
        });
        surfaces.push(surface);
    }
    StartupRpcHandle { surfaces }
}

/// Reload all TLS surfaces' leaf certificates from their configured paths, in
/// response to SIGUSR1. Each surface reloads independently; a failure keeps
/// that surface's previous (still-valid) cert and is logged, never fatal. New
/// handshakes use the new cert; in-flight connections keep theirs.
fn reload_tls_certificates() {
    if tls_config::registered_cert_count() == 0 {
        tracing::info!("SIGUSR1 received — no TLS surfaces configured, nothing to reload");
        return;
    }
    tracing::info!("SIGUSR1 received — reloading TLS certificates from configured paths");
    let mut reloaded = 0usize;
    let mut failed = 0usize;
    for outcome in tls_config::reload_all_certs() {
        match outcome.result {
            Ok(()) => {
                reloaded += 1;
                tracing::info!(cert = %outcome.cert_path.display(), "TLS certificate reloaded");
            }
            Err(e) => {
                failed += 1;
                tracing::error!(
                    cert = %outcome.cert_path.display(),
                    error = %e,
                    "TLS certificate reload failed — keeping the previous certificate"
                );
            }
        }
    }
    tracing::info!(reloaded, failed, "TLS certificate reload complete");
}

/// Address-index backfill supervisor. Owns serialization (one runner
/// at a time) and crash recovery (auto-respawns on startup if the
/// persisted cursor state is Running and the index is enabled).
///
/// The runner itself is synchronous (RocksDB calls are blocking), so
/// it executes inside `spawn_blocking`. The supervisor stays in tokio
/// to react to shutdown and incoming commands.
async fn backfill_supervisor(
    handle: std::sync::Arc<node::index::address::BackfillHandle>,
    chain: std::sync::Arc<node::chain::state::ChainState>,
    cfg: node::index::address::AddressIndexConfig,
    mut cmd_rx: tokio::sync::mpsc::Receiver<node::index::address::BackfillCommand>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    resume_on_start: bool,
) {
    if resume_on_start {
        tracing::info!("addr-index backfill: auto-resuming from persisted cursor");
        spawn_runner(handle.clone(), chain.clone(), cfg.clone(), shutdown.clone()).await;
    }

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    tracing::info!("addr-index backfill supervisor: shutdown");
                    return;
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    // All senders dropped; nothing else can request a backfill.
                    return;
                };
                match cmd {
                    node::index::address::BackfillCommand::Start => {
                        spawn_runner(
                            handle.clone(),
                            chain.clone(),
                            cfg.clone(),
                            shutdown.clone(),
                        )
                        .await;
                    }
                }
            }
        }
    }
}

/// Spawn a runner on the blocking pool and log its result. On a
/// non-shutdown error, persist `Failed` with the error message so
/// `getindexinfo` surfaces it to the operator and `cancelindex` can
/// clear stale active state without requiring a live runner. The
/// supervisor awaits the join handle so subsequent commands queue up
/// behind it (channel size 1; further sends backpressure or fail).
async fn spawn_runner(
    handle: std::sync::Arc<node::index::address::BackfillHandle>,
    chain: std::sync::Arc<node::chain::state::ChainState>,
    cfg: node::index::address::AddressIndexConfig,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let handle_for_failure = handle.clone();
    let chain_for_failure = chain.clone();
    let join = tokio::task::spawn_blocking(move || {
        let runner = node::index::address::BackfillRunner {
            handle,
            chain,
            cfg,
            shutdown,
        };
        runner.run()
    });
    let result = join.await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(node::index::address::BackfillError::Shutdown)) => {
            tracing::info!("addr-index backfill: stopped for shutdown (resume on next start)");
        }
        Ok(Err(node::index::address::BackfillError::Cancelled)) => {
            tracing::info!("addr-index backfill: cancelled by operator");
        }
        Ok(Err(e)) => {
            tracing::error!(error = %e, "addr-index backfill runner exited with error");
            persist_failed_with_cleanup(&handle_for_failure, &chain_for_failure, &e).await;
        }
        Err(e) => {
            tracing::error!(error = %e, "addr-index backfill runner task panicked");
            let msg = format!("runner panicked: {}", e);
            if let Err(p) =
                handle_for_failure.mark_failed(chain_for_failure.store_ref().as_ref(), &msg)
            {
                tracing::warn!(error = %p, "failed to persist Failed state after runner panic");
            }
            // Best-effort: drop temp CF on panic so a fresh start
            // doesn't reuse partial pass-1 state.
            let _ = chain_for_failure.store_ref().drop_backfill_temp_cf();
        }
    }
}

/// Persist Failed and clean up. For ReorgInvalidated specifically,
/// run the OLD-snapshot stale-row cleanup before transitioning so a
/// subsequent fresh backfill doesn't see stale rows from the
/// abandoned chain. Other errors don't need the cleanup walk because
/// they don't imply chain divergence (insufficient disk, missing
/// block, temp CF miss, etc.).
async fn persist_failed_with_cleanup(
    handle: &std::sync::Arc<node::index::address::BackfillHandle>,
    chain: &std::sync::Arc<node::chain::state::ChainState>,
    err: &node::index::address::BackfillError,
) {
    use node::index::address::BackfillError;
    let cleanup_needed = matches!(err, BackfillError::ReorgInvalidated { .. });
    if cleanup_needed {
        let chain_clone = chain.clone();
        let handle_clone = handle.clone();
        let cleanup_join = tokio::task::spawn_blocking(move || {
            node::index::address::BackfillRunner::cleanup_stale_rows_after_reorg(
                chain_clone.as_ref(),
                handle_clone.as_ref(),
            )
        })
        .await;
        match cleanup_join {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "addr-index reorg cleanup failed; proceeding to mark Failed");
            }
            Err(e) => {
                tracing::warn!(error = %e, "addr-index reorg cleanup task panicked");
            }
        }
    }
    let msg = format!("{}", err);
    if let Err(p) = handle.mark_failed(chain.store_ref().as_ref(), &msg) {
        tracing::warn!(error = %p, "failed to persist Failed state");
    }
    // Drop temp CF so a fresh backfill starts from a clean slate
    // rather than reusing pass-1 mappings from the failed run.
    if let Err(e) = chain.store_ref().drop_backfill_temp_cf() {
        tracing::warn!(error = %e, "failed to drop temp CF after Failed");
    }
}

// ============================================================================
// Filter-index backfill supervisor (mirrors the address-index pattern above
// for BIP 158 filter rows). Single-pass walk, no temp CF.
// ============================================================================

/// Filter-index backfill supervisor. Same lifecycle as
/// `backfill_supervisor` for the address index but for the filter
/// backfill — single-pass, no temp CF cleanup.
async fn filter_backfill_supervisor(
    handle: std::sync::Arc<node::index::filter::BackfillHandle>,
    chain: std::sync::Arc<node::chain::state::ChainState>,
    cfg: node::index::filter::FilterIndexConfig,
    mut cmd_rx: tokio::sync::mpsc::Receiver<node::index::filter::BackfillCommand>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    resume_on_start: bool,
) {
    // One-time repair of a filter header chain a pre-0.6.1 backfill left
    // broken. Runs before any resumed or newly requested backfill, so the
    // two never walk at once; a no-op once the datadir has been checked.
    {
        let chain = chain.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        let checked = tokio::task::spawn_blocking(move || {
            node::index::filter::check_filter_header_chain(&chain, &cfg, &shutdown)
        })
        .await;
        match checked {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::error!(error = %e, "filter index: header chain check failed");
            }
            Err(e) => {
                tracing::error!(error = %e, "filter index: header chain check task panicked");
            }
        }
    }

    if resume_on_start {
        tracing::info!("filter-index backfill: auto-resuming from persisted cursor");
        spawn_filter_runner(handle.clone(), chain.clone(), cfg.clone(), shutdown.clone()).await;
    }

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    tracing::info!("filter-index backfill supervisor: shutdown");
                    return;
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    return;
                };
                match cmd {
                    node::index::filter::BackfillCommand::Start => {
                        spawn_filter_runner(
                            handle.clone(),
                            chain.clone(),
                            cfg.clone(),
                            shutdown.clone(),
                        )
                        .await;
                    }
                }
            }
        }
    }
}

async fn spawn_filter_runner(
    handle: std::sync::Arc<node::index::filter::BackfillHandle>,
    chain: std::sync::Arc<node::chain::state::ChainState>,
    cfg: node::index::filter::FilterIndexConfig,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let handle_for_failure = handle.clone();
    let chain_for_failure = chain.clone();
    let join = tokio::task::spawn_blocking(move || {
        let runner = node::index::filter::BackfillRunner {
            handle,
            chain,
            cfg,
            shutdown,
        };
        runner.run()
    });
    let result = join.await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(node::index::filter::BackfillError::Shutdown)) => {
            tracing::info!("filter-index backfill: stopped for shutdown (resume on next start)");
        }
        Ok(Err(node::index::filter::BackfillError::Cancelled)) => {
            tracing::info!("filter-index backfill: cancelled by operator");
        }
        Ok(Err(e)) => {
            tracing::error!(error = %e, "filter-index backfill runner exited with error");
            persist_filter_failed_with_cleanup(&handle_for_failure, &chain_for_failure, &e).await;
        }
        Err(e) => {
            tracing::error!(error = %e, "filter-index backfill runner task panicked");
            let msg = format!("runner panicked: {}", e);
            if let Err(p) =
                handle_for_failure.mark_failed(chain_for_failure.store_ref().as_ref(), &msg)
            {
                tracing::warn!(error = %p, "failed to persist Failed state after filter runner panic");
            }
        }
    }
}

async fn persist_filter_failed_with_cleanup(
    handle: &std::sync::Arc<node::index::filter::BackfillHandle>,
    chain: &std::sync::Arc<node::chain::state::ChainState>,
    err: &node::index::filter::BackfillError,
) {
    use node::index::filter::BackfillError;
    let cleanup_needed = matches!(err, BackfillError::ReorgInvalidated { .. });
    if cleanup_needed {
        let chain_clone = chain.clone();
        let handle_clone = handle.clone();
        let cleanup_join = tokio::task::spawn_blocking(move || {
            node::index::filter::BackfillRunner::cleanup_stale_rows_after_reorg(
                chain_clone.as_ref(),
                handle_clone.as_ref(),
            )
        })
        .await;
        match cleanup_join {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(
                    error = %e,
                    "filter-index reorg cleanup failed; proceeding to mark Failed"
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "filter-index reorg cleanup task panicked");
            }
        }
    }
    let msg = format!("{}", err);
    if let Err(p) = handle.mark_failed(chain.store_ref().as_ref(), &msg) {
        tracing::warn!(error = %p, "failed to persist filter-index Failed state");
    }
}

// ============================================================================
// SP-index backfill supervisor (mirrors the filter-index pattern above for
// BIP 352 tweak rows). Single-pass walk from taproot activation, no temp CF,
// no tail-catch-up.
// ============================================================================

/// SP-index backfill supervisor. Same lifecycle as
/// `filter_backfill_supervisor` but for the silent-payment tweak
/// backfill.
async fn sp_backfill_supervisor(
    handle: std::sync::Arc<node::index::silent_payments::BackfillHandle>,
    chain: std::sync::Arc<node::chain::state::ChainState>,
    cfg: node::index::silent_payments::SpIndexConfig,
    mut cmd_rx: tokio::sync::mpsc::Receiver<node::index::silent_payments::BackfillCommand>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    resume_on_start: bool,
) {
    if resume_on_start {
        tracing::info!("sp-index backfill: auto-resuming from persisted cursor");
        spawn_sp_runner(handle.clone(), chain.clone(), cfg.clone(), shutdown.clone()).await;
    }

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    tracing::info!("sp-index backfill supervisor: shutdown");
                    return;
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    return;
                };
                match cmd {
                    node::index::silent_payments::BackfillCommand::Start => {
                        spawn_sp_runner(
                            handle.clone(),
                            chain.clone(),
                            cfg.clone(),
                            shutdown.clone(),
                        )
                        .await;
                    }
                }
            }
        }
    }
}

async fn spawn_sp_runner(
    handle: std::sync::Arc<node::index::silent_payments::BackfillHandle>,
    chain: std::sync::Arc<node::chain::state::ChainState>,
    cfg: node::index::silent_payments::SpIndexConfig,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let handle_for_failure = handle.clone();
    let chain_for_failure = chain.clone();
    let join = tokio::task::spawn_blocking(move || {
        let runner = node::index::silent_payments::BackfillRunner {
            handle,
            chain,
            cfg,
            shutdown,
        };
        runner.run()
    });
    let result = join.await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(node::index::silent_payments::BackfillError::Shutdown)) => {
            tracing::info!("sp-index backfill: stopped for shutdown (resume on next start)");
        }
        Ok(Err(node::index::silent_payments::BackfillError::Cancelled)) => {
            tracing::info!("sp-index backfill: cancelled by operator");
        }
        Ok(Err(e)) => {
            tracing::error!(error = %e, "sp-index backfill runner exited with error");
            persist_sp_failed_with_cleanup(&handle_for_failure, &chain_for_failure, &e).await;
        }
        Err(e) => {
            tracing::error!(error = %e, "sp-index backfill runner task panicked");
            let msg = format!("runner panicked: {}", e);
            if let Err(p) =
                handle_for_failure.mark_failed(chain_for_failure.store_ref().as_ref(), &msg)
            {
                tracing::warn!(error = %p, "failed to persist Failed state after sp runner panic");
            }
        }
    }
}

async fn persist_sp_failed_with_cleanup(
    handle: &std::sync::Arc<node::index::silent_payments::BackfillHandle>,
    chain: &std::sync::Arc<node::chain::state::ChainState>,
    err: &node::index::silent_payments::BackfillError,
) {
    use node::index::silent_payments::BackfillError;
    let cleanup_needed = matches!(err, BackfillError::ReorgInvalidated { .. });
    if cleanup_needed {
        let chain_clone = chain.clone();
        let handle_clone = handle.clone();
        let cleanup_join = tokio::task::spawn_blocking(move || {
            node::index::silent_payments::BackfillRunner::cleanup_stale_rows_after_reorg(
                chain_clone.as_ref(),
                handle_clone.as_ref(),
            )
        })
        .await;
        match cleanup_join {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(
                    error = %e,
                    "sp-index reorg cleanup failed; proceeding to mark Failed"
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "sp-index reorg cleanup task panicked");
            }
        }
    }
    let msg = format!("{}", err);
    if let Err(p) = handle.mark_failed(chain.store_ref().as_ref(), &msg) {
        tracing::warn!(error = %p, "failed to persist sp-index Failed state");
    }
}

/// The Esplora SSE stream semaphore: `-esplorasseconns`, clamped to
/// [`node::http_serve::CAP_CEILING`] since tokio's `Semaphore::new` panics
/// above `usize::MAX >> 3`. `0` means no cap: a semaphore with
/// `usize::MAX >> 8` permits, so `try_acquire` never fails.
fn esplora_sse_semaphore(max: usize) -> std::sync::Arc<tokio::sync::Semaphore> {
    if max == 0 {
        let s = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        s.add_permits(usize::MAX >> 8);
        s
    } else {
        std::sync::Arc::new(tokio::sync::Semaphore::new(node::http_serve::clamp_cap(
            max,
        )))
    }
}

#[cfg(test)]
mod esplora_sse_semaphore_tests {
    /// Every cap option accepts any `usize`; the largest is clamped, not
    /// handed to tokio.
    #[test]
    fn an_oversized_sse_cap_is_clamped_not_panicking() {
        let sem = super::esplora_sse_semaphore(usize::MAX);
        assert_eq!(sem.available_permits(), node::http_serve::CAP_CEILING);
        assert_eq!(super::esplora_sse_semaphore(5).available_permits(), 5);
        assert!(
            super::esplora_sse_semaphore(0).available_permits() > node::http_serve::CAP_CEILING
        );
    }
}

#[cfg(test)]
mod startup_tests {
    use super::index_refuses_incomplete_chain_tx;

    /// The guard is one boolean expression, and getting it backwards in
    /// either direction is silent: too strict and a validating-only node
    /// refuses to start over a cosmetic gap, too lax and an indexing node
    /// writes rows keyed on a numbering with holes in it.
    #[test]
    fn incomplete_chain_tx_refuses_only_when_an_index_will_write_rows() {
        // Complete series: every configuration starts.
        for (txindex, addressindex) in [(false, false), (true, false), (false, true), (true, true)]
        {
            assert!(
                !index_refuses_incomplete_chain_tx(true, txindex, addressindex),
                "a complete series must never refuse (txindex={txindex} addressindex={addressindex})"
            );
        }

        // Incomplete series: a validating-only node still starts.
        assert!(
            !index_refuses_incomplete_chain_tx(false, false, false),
            "a validating-only node keeps warn-and-continue: a gap costs it \
             one wrong getchaintxstats field, not a mis-keyed index"
        );
        // Either index is enough to refuse — both write the ordinal rows.
        assert!(index_refuses_incomplete_chain_tx(false, true, false));
        assert!(index_refuses_incomplete_chain_tx(false, false, true));
        assert!(index_refuses_incomplete_chain_tx(false, true, true));
    }

    /// A 1-CPU host still gets two core workers, so one blocked worker
    /// cannot stop RPC and P2P together (#1144); larger hosts keep tokio's
    /// one-per-CPU default.
    #[test]
    fn core_runtime_has_at_least_two_workers() {
        use super::core_runtime_workers_for;
        assert_eq!(core_runtime_workers_for(1), 2);
        assert_eq!(core_runtime_workers_for(2), 2);
        assert_eq!(core_runtime_workers_for(16), 16);
    }
}

#[cfg(test)]
mod interrupted_rebuild_tests {
    use super::{InterruptedRebuild, describe_ago, interrupted_rebuild_action};
    use node::rebuild_marker::{Found, RebuildKind, RebuildMarker};

    const NOW: u64 = 1_790_000_000;

    fn marker(kind: RebuildKind) -> Found {
        Found::Marker(RebuildMarker {
            kind,
            started_unix: NOW - 3 * 3_600,
            satd_version: "0.6.0".into(),
            schema: node::storage::rocksdb_store::CURRENT_SCHEMA_VERSION,
            prev_tip_height: Some(967_870),
            resumable: false,
        })
    }

    fn resumable(found: Found, schema: u32) -> Found {
        match found {
            Found::Marker(m) => Found::Marker(RebuildMarker {
                resumable: true,
                schema,
                ..m
            }),
            other => other,
        }
    }

    fn act(found: &Found, reindex: bool, chainstate: bool, upgrade: bool) -> InterruptedRebuild {
        interrupted_rebuild_action(found, reindex, chainstate, upgrade, NOW)
    }

    /// The matrix in the manual's "Reindexing" section, row by row.
    #[test]
    fn an_interrupted_chainstate_rebuild_refuses_a_plain_start_only() {
        let m = marker(RebuildKind::Chainstate);
        match act(&m, false, false, false) {
            InterruptedRebuild::Refuse(msg) => {
                assert!(msg.contains("did not finish"), "{msg}");
                assert!(msg.contains("--reindex-chainstate"), "{msg}");
                assert!(msg.contains("upgradechainstate=1"), "{msg}");
                assert!(msg.contains("satd 0.6.0 3 hours ago"), "{msg}");
                assert!(msg.contains("height 967870"), "{msg}");
            }
            other => panic!("a plain start must refuse, got {other:?}"),
        }
        assert_eq!(
            act(&m, false, false, true),
            InterruptedRebuild::RestartChainstateRebuild
        );
        assert_eq!(act(&m, false, true, false), InterruptedRebuild::Proceed);
        assert_eq!(act(&m, false, true, true), InterruptedRebuild::Proceed);
        assert_eq!(act(&m, true, false, false), InterruptedRebuild::Proceed);
    }

    /// #906: an interrupted full `-reindex` is finished on any start,
    /// whatever the flags. It continues when its marker says the wipe had
    /// finished at this schema, and runs again from genesis otherwise: a
    /// marker satd 0.6.0 wrote, a wipe that may not have finished, or a
    /// chainstate another schema wrote.
    ///
    /// Perturbation: drop the schema comparison and the last assertion
    /// fails.
    #[test]
    fn an_interrupted_full_reindex_is_finished_on_any_start() {
        let current = node::storage::rocksdb_store::CURRENT_SCHEMA_VERSION;
        let flags = [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (true, true, true),
        ];
        let not_resumable = marker(RebuildKind::Full);
        let continuable = resumable(marker(RebuildKind::Full), current);
        let other_schema = resumable(marker(RebuildKind::Full), current - 1);
        for (reindex, chainstate, upgrade) in flags {
            assert_eq!(
                act(&continuable, reindex, chainstate, upgrade),
                InterruptedRebuild::ContinueFullReindex,
            );
            assert_eq!(
                act(&not_resumable, reindex, chainstate, upgrade),
                InterruptedRebuild::RestartFullReindex,
            );
            assert_eq!(
                act(&other_schema, reindex, chainstate, upgrade),
                InterruptedRebuild::RestartFullReindex,
            );
        }
    }

    /// An unreadable marker does not say which rebuild it was, so the flag
    /// that restarts rebuilds unprompted must not guess.
    #[test]
    fn an_unreadable_marker_needs_an_explicit_flag() {
        let m = Found::Unreadable("expected value".into());
        assert!(matches!(
            act(&m, false, false, false),
            InterruptedRebuild::Refuse(_)
        ));
        assert!(matches!(
            act(&m, false, false, true),
            InterruptedRebuild::Refuse(_)
        ));
        assert_eq!(act(&m, false, true, false), InterruptedRebuild::Proceed);
        assert_eq!(act(&m, true, false, false), InterruptedRebuild::Proceed);
    }

    /// Issue #504. The floor is the highest height any source knows the node
    /// reached, so a retry after an interrupted `-reindex` (whose database
    /// holds only the partial tip) and a start whose chain database was
    /// deleted by hand are both held to the real one.
    ///
    /// Perturbation: drop any one source from `reindex_coverage_floor` and
    /// the matching assertion fails.
    #[test]
    fn the_reindex_floor_is_the_highest_known_tip() {
        let unfinished = marker(RebuildKind::Full);
        let floor = |tip, unfinished, shutdown| {
            super::reindex_coverage_floor(tip, unfinished, shutdown, false)
        };
        assert_eq!(floor(None, None, None), None, "a new datadir has no floor");
        assert_eq!(floor(Some(800_000), None, None), Some(800_000));
        assert_eq!(
            floor(Some(12), Some(&unfinished), None),
            Some(967_870),
            "an interrupted run's partial tip must not lower the floor"
        );
        assert_eq!(
            floor(None, None, Some(900_000)),
            Some(900_000),
            "the shutdown marker outlives a deleted chain database"
        );
        assert_eq!(
            floor(Some(970_000), Some(&unfinished), Some(969_000)),
            Some(970_000)
        );
        let unreadable = Found::Unreadable("expected value".into());
        assert_eq!(floor(Some(5), Some(&unreadable), None), Some(5));
    }

    /// A pruned node's reindex ends low on purpose: pruning deleted the
    /// oldest block files, and the node downloads the chain again.
    ///
    /// Perturbation: drop the `pruning` early return and this fails.
    #[test]
    fn a_pruned_node_has_no_reindex_floor() {
        let unfinished = marker(RebuildKind::Full);
        assert_eq!(
            super::reindex_coverage_floor(Some(970_000), Some(&unfinished), Some(970_000), true),
            None
        );
    }

    #[test]
    fn describe_ago_rounds_to_a_readable_unit() {
        assert_eq!(describe_ago(5), "moments ago");
        assert_eq!(describe_ago(600), "10 minutes ago");
        assert_eq!(describe_ago(3 * 3_600 + 59), "3 hours ago");
        assert_eq!(describe_ago(5 * 86_400), "5 days ago");
    }
}

#[cfg(test)]
mod exit_path_tests {
    use std::path::{Path, PathBuf};

    fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_sources(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    /// `src` with its comments removed and its string and character
    /// literals emptied, keeping every newline, so that what is left is code
    /// and still falls on its own lines.
    fn code_only(src: &str) -> String {
        let chars: Vec<char> = src.chars().collect();
        let at = |i: usize| chars.get(i).copied().unwrap_or('\0');
        let ident = |c: char| c == '_' || c.is_alphanumeric();
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c == '/' && at(i + 1) == '/' {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            } else if c == '/' && at(i + 1) == '*' {
                // Block comments nest.
                let mut depth = 0;
                while i < chars.len() {
                    if chars[i] == '/' && at(i + 1) == '*' {
                        depth += 1;
                        i += 2;
                    } else if chars[i] == '*' && at(i + 1) == '/' {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        if chars[i] == '\n' {
                            out.push('\n');
                        }
                        i += 1;
                    }
                }
            } else if c == 'r'
                && (i == 0
                    || !ident(chars[i - 1])
                    || (matches!(chars[i - 1], 'b' | 'c') && (i < 2 || !ident(chars[i - 2]))))
                && {
                    let mut j = i + 1;
                    while at(j) == '#' {
                        j += 1;
                    }
                    at(j) == '"'
                }
            {
                // A raw string: r"…", r#"…"#, br"…", cr"…".
                let mut j = i + 1;
                while at(j) == '#' {
                    j += 1;
                }
                let hashes = j - i - 1;
                i = j + 1;
                while i < chars.len()
                    && !(chars[i] == '"' && (1..=hashes).all(|k| at(i + k) == '#'))
                {
                    if chars[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                i += 1 + hashes;
                out.push_str("\"\"");
            } else if c == '"' {
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' {
                        i += 1;
                    }
                    if at(i) == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                i += 1;
                out.push_str("\"\"");
            } else if c == '\'' && (at(i + 1) == '\\' || at(i + 2) == '\'') {
                // A character literal; a lifetime or label has no closing
                // quote after one character.
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    if chars[i] == '\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
                out.push_str("' '");
            } else {
                out.push(c);
                i += 1;
            }
        }
        out
    }

    /// The lines of `src` that end the process through libc's `exit()`: that
    /// name `std::process::exit` or `libc::exit` as a call, a function value
    /// or an import, or import everything from either module. Comments and
    /// literals do not count, and whitespace is ignored, so a path or a `use`
    /// list may be split across lines; a hit is reported on the line where
    /// it starts. Importing `exit` is enough, which covers a bare `exit(`
    /// after the import.
    fn libc_exit_lines(src: &str) -> Vec<usize> {
        let (mut code, mut line_of, mut line) = (String::new(), Vec::new(), 1);
        for c in code_only(src).chars() {
            if c == '\n' {
                line += 1;
            }
            if !c.is_whitespace() {
                code.push(c);
                line_of.resize(code.len(), line);
            }
        }
        let mut lines = Vec::new();
        for module in ["process::", "libc::"] {
            for path in [format!("{module}exit"), format!("{module}*")] {
                lines.extend(code.match_indices(&path).map(|(at, _)| line_of[at]));
            }
            for (at, open) in code.match_indices(&format!("{module}{{")) {
                let list = &code[at + open.len()..];
                let list = &list[..list.find('}').unwrap_or(list.len())];
                if list
                    .split(',')
                    .any(|item| item == "exit" || item.starts_with("exitas"))
                {
                    lines.push(line_of[at]);
                }
            }
        }
        lines.sort_unstable();
        lines.dedup();
        lines
    }

    /// The scan, on the spellings that evaded its earlier versions and on
    /// the source it must let through.
    #[test]
    fn the_exit_scan_sees_every_spelling() {
        let exits = [
            "std::process::exit(1);",
            "    process::exit (1);",
            "std::process::\n    exit(1);",
            "use std::process::exit;",
            "use std::process::{self, exit};",
            "use std::process::{\n    self,\n    exit,\n};\nfn f() { exit(1) }",
            "use std::process::{exit as quit};",
            "use std::{io, process::{self, exit}};",
            "use std::process::*;\nfn f() { exit(1) }",
            "unsafe { libc::exit(1) }",
            "unsafe { libc :: exit(1) }",
            "use libc::{c_int, exit};",
            "use libc::*;",
            "let end: fn(i32) -> ! = std::process::exit;",
            "tokio::select! { _ = x => std::process::exit(1) }",
            "let url = \"http://x\"; std::process::exit(1);",
            "let q = '\"'; std::process::exit(1);",
            "fn f<'a>(x: &'a str) -> &'a str { std::process::exit(1) }",
            "let dir = r\"C:\\\"; std::process::exit(1);",
        ];
        for src in exits {
            assert!(!libc_exit_lines(src).is_empty(), "missed {src:?}");
        }
        let allowed = [
            "node::shutdown::exit_now(1);",
            "unsafe { libc::_exit(code) }",
            "std::process::abort();",
            "return std::process::ExitCode::from(1);",
            "// std::process::exit(1)",
            "/// ends in `std::process::exit`",
            "/* std::process::exit(1) */",
            "/* outer /* inner */ std::process::exit(1) */",
            "let code = 1; // not std::process::exit(1)",
            "tracing::error!(\"would have called std::process::exit(1)\");",
            "let s = r#\"std::process::exit(1) \"quoted\"\"#;",
            "let s = \"escaped \\\" std::process::exit(1)\";",
        ];
        for src in allowed {
            assert!(libc_exit_lines(src).is_empty(), "flagged {src:?}");
        }
        assert_eq!(
            libc_exit_lines(
                "/* one\ntwo */\nlet s = \"a\nb\";\nuse std::process::{\n    exit,\n};"
            ),
            vec![5],
            "a hit is reported on its first line"
        );
    }

    /// `std::process::exit` ends in libc's `exit()`, which destroys RocksDB's
    /// C++ statics under any thread still inside RocksDB: a fatal error in a
    /// running node would crash it on the way out (#868). Every exit in satd
    /// and the node library goes through `node::shutdown::exit_now`. The
    /// crash depends on timing, so this is pinned on the source. The one
    /// exception is the control in the node's `exit_now` tests, which must
    /// call `exit()` to show what `exit_now` skips; its line carries the
    /// marker.
    #[test]
    fn the_node_never_exits_through_libc_exit() {
        let marker = "exit-guard: allowed";
        // CARGO_MANIFEST_DIR is <repo>/satd for this crate.
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for dir in [root.join("src"), root.join("../node/src")] {
            rust_sources(&dir, &mut files);
        }
        assert!(files.len() > 100, "found only {} source files", files.len());
        let (mut calls, mut marked) = (Vec::new(), Vec::new());
        for file in &files {
            let src = std::fs::read_to_string(file).unwrap();
            let lines: Vec<&str> = src.lines().collect();
            for n in libc_exit_lines(&src) {
                let at = format!("{}:{n}", file.display());
                if lines[n - 1].contains(marker) {
                    marked.push(at);
                } else {
                    calls.push(at);
                }
            }
        }
        assert!(
            calls.is_empty(),
            "exit through node::shutdown::exit_now instead: {calls:?}"
        );
        assert_eq!(
            marked.len(),
            1,
            "only the exit_now tests' control may exit(): {marked:?}"
        );
    }

    /// A panic that unwound out of `main` would end the process through
    /// libc's `exit()` as well. `main` cannot run under a test, so this is
    /// pinned on its source.
    #[test]
    fn main_exits_now_on_a_panic_in_the_node() {
        let src = include_str!("main.rs");
        let body = &src[src.find("\nfn main() {").expect("fn main")..];
        let body = &body[..body.find("\n}\n").expect("end of fn main")];
        assert!(
            body.contains("node::shutdown::exit_now_on_panic(|| runtime.block_on(run()))"),
            "main must run the node under exit_now_on_panic"
        );
    }
}

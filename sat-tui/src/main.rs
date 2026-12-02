mod behavior;
mod crawl;
mod nap;
mod rpc;
mod state;
mod survey;
mod ui;

use clap::Parser;
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use parking_lot::Mutex;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::time::{Duration, interval};

use rpc::{RpcClient, RpcError};
use state::{AppState, RpcFailure, ViewMode};

#[derive(Parser, Debug)]
#[command(name = "sat-tui", version = env!("SATD_VERSION"), about = "Terminal dashboard for satd")]
struct CliArgs {
    #[arg(long, help = "Use regtest network")]
    regtest: bool,

    #[arg(long, help = "Use testnet network")]
    testnet: bool,

    #[arg(long, help = "Use testnet4 network")]
    testnet4: bool,

    #[arg(long, help = "Use testnet5 network")]
    testnet5: bool,

    #[arg(long, help = "Use signet network")]
    signet: bool,

    /// Bitcoin Core's `-signetchallenge=<hex>`: a custom signet keeps its
    /// data, and so its cookie, in `signet_<message start>`.
    #[arg(
        long,
        value_name = "HEX",
        help = "Custom signet challenge (locates its cookie)"
    )]
    signetchallenge: Option<String>,

    #[arg(long, default_value = "127.0.0.1", help = "RPC host")]
    rpcconnect: String,

    #[arg(long, help = "RPC port")]
    rpcport: Option<u16>,

    #[arg(long, help = "RPC username")]
    rpcuser: Option<String>,

    #[arg(long, help = "RPC password")]
    rpcpassword: Option<String>,

    #[arg(long, help = "Path to cookie file")]
    rpccookiefile: Option<PathBuf>,

    /// Connect over HTTPS. satd serves TLS-RPC on `-rpctlsbind`, a
    /// different listener (usually a different port) from plain `-rpcbind`
    /// — pass `-rpcport` to match.
    #[arg(long, help = "Connect to the RPC server over TLS")]
    rpctls: bool,

    /// Trust only this CA; the public roots no longer apply. A
    /// self-signed server certificate works here too, as its own anchor.
    #[arg(
        long,
        value_name = "FILE",
        help = "PEM CA certificate to trust for -rpctls"
    )]
    rpccacert: Option<PathBuf>,

    #[arg(long, value_name = "FILE", help = "PEM client certificate for mTLS")]
    rpcclientcert: Option<PathBuf>,

    #[arg(long, value_name = "FILE", help = "PEM private key for -rpcclientcert")]
    rpcclientkey: Option<PathBuf>,

    #[arg(long, help = "Data directory")]
    datadir: Option<PathBuf>,
}

/// Convert single-dash flags to double-dash for clap compatibility.
fn normalize_args(args: Vec<String>) -> Vec<String> {
    let known_flags = [
        "regtest",
        "testnet",
        "testnet4",
        "testnet5",
        "signet",
        "signetchallenge",
        "rpcconnect",
        "rpcport",
        "rpcuser",
        "rpcpassword",
        "rpccookiefile",
        "datadir",
        "rpctls",
        "rpccacert",
        "rpcclientcert",
        "rpcclientkey",
    ];
    args.into_iter()
        .map(|arg| {
            if !arg.starts_with('-') || arg.starts_with("--") {
                return arg;
            }
            let rest = &arg[1..];
            let flag_name = rest.split('=').next().unwrap_or(rest);
            if known_flags.contains(&flag_name) {
                format!("-{}", arg)
            } else {
                arg
            }
        })
        .collect()
}

/// The chain's data subdirectory under `-datadir`, where the cookie is: none
/// on mainnet, and for a signet the name Bitcoin Core's `GetSignetDataDir`
/// gives it (#1271).
fn net_subdir(cli: &CliArgs) -> Option<String> {
    if cli.regtest {
        Some("regtest".into())
    } else if cli.testnet {
        Some("testnet3".into())
    } else if cli.testnet4 {
        Some("testnet4".into())
    } else if cli.testnet5 {
        Some("testnet5".into())
    } else if cli.signet {
        Some(signet_data_dir(cli.signetchallenge.as_deref()))
    } else {
        None
    }
}

/// The default signet's challenge (Core's `CChainParams::SigNet`).
const DEFAULT_SIGNET_CHALLENGE: &str = "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae";

/// Bitcoin Core's `GetSignetDataDir`: `signet` without a challenge, for one
/// that is not hex, and for the default one; otherwise `signet_` and the
/// signet's message start in lowercase hex. Same as sat-cli's
/// `conf::signet_data_dir` and the daemon's
/// `node::validation::signet::signet_data_dir`.
fn signet_data_dir(challenge_hex: Option<&str>) -> String {
    use bitcoin::hashes::hex::FromHex;
    use bitcoin::hashes::{Hash, sha256d};
    let Some(bytes) = challenge_hex.and_then(|h| Vec::<u8>::from_hex(h.trim()).ok()) else {
        return "signet".to_string();
    };
    if Vec::<u8>::from_hex(DEFAULT_SIGNET_CHALLENGE)
        .ok()
        .as_deref()
        == Some(bytes.as_slice())
    {
        return "signet".to_string();
    }
    let digest = sha256d::Hash::hash(&bitcoin::consensus::serialize(&bytes)).to_byte_array();
    format!(
        "signet_{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw_args: Vec<String> = std::env::args().collect();
    let normalized = normalize_args(raw_args);
    let cli = CliArgs::parse_from(normalized);

    let rpcport = cli.rpcport.unwrap_or(if cli.regtest {
        18443
    } else if cli.testnet {
        18332
    } else if cli.testnet4 {
        48332
    } else if cli.testnet5 {
        18352
    } else if cli.signet {
        38332
    } else {
        8332
    });

    let tls = tls_config::client::ClientTlsOptions {
        enabled: cli.rpctls,
        ca_cert: cli.rpccacert.clone(),
        client_cert: cli.rpcclientcert.clone(),
        client_key: cli.rpcclientkey.clone(),
    };

    // Resolve auth — use cookie path for automatic re-auth on satd restart
    let rpc_client = if let (Some(u), Some(p)) = (&cli.rpcuser, &cli.rpcpassword) {
        Arc::new(RpcClient::new(&cli.rpcconnect, rpcport, u, p, &tls)?)
    } else {
        let cookie_path = cli.rpccookiefile.clone().unwrap_or_else(|| {
            let base = cli.datadir.clone().unwrap_or_else(rpc::default_datadir);
            match net_subdir(&cli) {
                Some(sub) => base.join(sub).join(".cookie"),
                None => base.join(".cookie"),
            }
        });
        Arc::new(RpcClient::with_cookie(
            &cli.rpcconnect,
            rpcport,
            cookie_path,
            &tls,
        )?)
    };
    let state = Arc::new(Mutex::new(AppState::new()));

    // Setup terminal
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Run the app
    let result = run_app(&mut terminal, rpc_client, state);

    // Restore terminal
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    if let Err(e) = result {
        eprintln!("Error: {}", e);
    }

    Ok(())
}

fn run_app(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    rpc: Arc<RpcClient>,
    state: Arc<Mutex<AppState>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Runtime::new()?;

    // Spawn poller task
    let poll_state = Arc::clone(&state);
    let poll_rpc = Arc::clone(&rpc);
    rt.spawn(async move {
        poller(poll_rpc, poll_state).await;
    });

    // Render loop
    let tick_rate = Duration::from_millis(250);

    loop {
        // Draw
        {
            let st = state.lock();
            terminal.draw(|f| {
                if st.show_help {
                    ui::help::draw(f, &st);
                } else if st.show_reorgs {
                    ui::reorgs::draw(f, &st);
                } else if !st.connected {
                    if st.startup_status.is_some() {
                        ui::startup::draw(f, &st);
                    } else {
                        let area = f.area();
                        f.render_widget(ui::connecting_paragraph(st.stale), area);
                    }
                } else {
                    match st.active_mode() {
                        ViewMode::Ibd => ui::ibd::draw(f, &st),
                        ViewMode::Steady => ui::steady::draw(f, &st),
                        ViewMode::Mempool => ui::mempool::draw(f, &st),
                        ViewMode::Chain => ui::chain::draw(f, &st),
                        ViewMode::Nap => ui::nap::draw(f, &st),
                    }
                    ui::peer_detail::draw(f, &st);
                }
                // Draw warnings modal LAST so it overlays every other view.
                // Respects per-id dismissal so acknowledged warnings don't
                // block the view until they re-trigger.
                ui::warnings::draw(f, &st);
                // Failure modal sits on top of warnings — if we can't
                // reach satd at all, surface that before anything from
                // the (now-stale) node state.
                ui::failure::draw(f, &st);
            })?;
        }

        // Handle input (50ms timeout)
        if event::poll(Duration::from_millis(50))?
            && let Event::Key(key) = event::read()?
        {
            let mut st = state.lock();
            match key.code {
                KeyCode::Char('q') => {
                    if st.show_help {
                        st.show_help = false;
                    } else if st.show_reorgs {
                        st.show_reorgs = false;
                    } else if st.shown_peer_detail().is_some() {
                        st.peer_detail = None;
                    } else {
                        return Ok(());
                    }
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Ok(());
                }
                KeyCode::Char('h') | KeyCode::Char('?') => {
                    st.show_reorgs = false;
                    st.show_help = !st.show_help;
                }
                KeyCode::Char('r') => {
                    st.show_help = false;
                    st.show_reorgs = !st.show_reorgs;
                }
                KeyCode::Char('a') => {
                    // Acknowledge & dismiss currently-visible warnings
                    // for this session. They'll reappear if the
                    // node clears and re-records them, or a new
                    // id surfaces.
                    st.dismiss_visible_warnings();
                }
                KeyCode::Char('w') => {
                    // Re-show dismissed warnings (operator wants to
                    // look at them again).
                    st.dismissed_warnings.clear();
                }
                KeyCode::Esc => {
                    if st.show_help {
                        st.show_help = false;
                    } else if st.show_reorgs {
                        st.show_reorgs = false;
                    } else {
                        st.peer_detail = None;
                    }
                }
                KeyCode::Enter => st.open_peer_detail(),
                KeyCode::Char('f') => st.toggle_flag_filter(),
                KeyCode::Char('1') => st.toggle_mode(ViewMode::Ibd),
                KeyCode::Char('2') => st.toggle_mode(ViewMode::Steady),
                KeyCode::Char('3') => st.toggle_mode(ViewMode::Mempool),
                KeyCode::Char('4') => st.toggle_mode(ViewMode::Chain),
                KeyCode::Char('5') => st.press_nap_key(),
                KeyCode::Up => match st.active_mode() {
                    ViewMode::Mempool => {
                        if st.selected_mempool_row > 0 {
                            st.selected_mempool_row -= 1;
                        }
                    }
                    ViewMode::Nap => st.move_nap_selection(-1),
                    _ => st.move_peer_selection(-1),
                },
                KeyCode::Down => match st.active_mode() {
                    ViewMode::Mempool => {
                        if st.selected_mempool_row + 1 < st.mempool_top.len() {
                            st.selected_mempool_row += 1;
                        }
                    }
                    ViewMode::Nap => st.move_nap_selection(1),
                    _ => st.move_peer_selection(1),
                },
                _ => {}
            }
        }

        // Check stale
        {
            let mut st = state.lock();
            st.check_stale();
        }

        // Sleep remainder of tick
        std::thread::sleep(tick_rate.saturating_sub(Duration::from_millis(50)));
    }
}

async fn poller(rpc: Arc<RpcClient>, state: Arc<Mutex<AppState>>) {
    /// Apply one polled RPC result to state, recording success or failure
    /// against the method name.
    ///
    /// This replaced a row of `if let Ok(v) = res { st.update(&v); }`, which
    /// dropped every error on the floor. `getrawmempool verbose` had been
    /// failing on every poll for weeks against a mainnet-sized mempool while
    /// the panel went on showing whatever it last managed to fetch.
    macro_rules! apply_poll {
        ($st:expr, $method:literal, $res:expr, $update:ident) => {
            $st.record_rpc_result($method, &$res);
            if let Ok(v) = $res {
                $st.$update(&v);
            }
        };
    }

    let mut fast_interval = interval(Duration::from_millis(1500));
    let mut slow_counter: u32 = 0;
    let mut ibd_counter: u32 = 0;

    loop {
        fast_interval.tick().await;
        slow_counter += 1;
        ibd_counter += 1;

        // Fast polls (every 1.5s) — lightweight RPCs only
        let (chain_res, peers_res, mempool_res, conn_res, sysinfo_res, warnings_res) = tokio::join!(
            rpc.get_blockchain_info(),
            rpc.get_peer_info(),
            rpc.get_mempool_info(),
            rpc.get_connection_count(),
            rpc.get_system_info(),
            rpc.get_warnings(),
        );

        // IBD progress poll (every 3s = every 2nd fast tick) — heavier bitmap RPC
        let ibd_res = if ibd_counter >= 2 {
            ibd_counter = 0;
            Some(rpc.get_ibd_progress().await)
        } else {
            None
        };

        // The cookie-read state is the root cause of a 401, so snapshot it
        // before locking state and let it refine an `AuthFailed` into the
        // specific cookie error below (it does not override connect/timeout
        // failures — see `resolve_failure`).
        let cookie_error = rpc.cookie_error();

        let need_startup_check = {
            let mut st = state.lock();

            let any_ok = chain_res.is_ok();

            // Classify the failure mode BEFORE the per-result Ok-moves
            // below — once we move the inner Values out, the original
            // Results can't be borrowed again. Only used when `any_ok`
            // is false, but computing unconditionally is cheap.
            let batch_failure = resolve_failure(
                cookie_error,
                classify_batch_error(&[
                    chain_res.as_ref().err(),
                    peers_res.as_ref().err(),
                    mempool_res.as_ref().err(),
                    conn_res.as_ref().err(),
                    sysinfo_res.as_ref().err(),
                    warnings_res.as_ref().err(),
                ]),
            );

            if let Ok(v) = chain_res {
                st.update_chain_info(&v);
            }
            if let Ok(v) = peers_res {
                st.update_peers(&v);
            }
            if let Ok(v) = mempool_res {
                st.update_mempool_info(&v);
            }
            if let Ok(v) = conn_res {
                st.update_connections(&v);
            }
            if let Some(Ok(v)) = ibd_res {
                st.update_ibd_progress(&v);
            }
            if let Ok(v) = sysinfo_res {
                st.update_system_info(&v);
            }
            if let Ok(v) = warnings_res {
                st.update_warnings(&v);
            }

            if any_ok {
                st.mark_poll();
                st.clear_startup();
                st.clear_failure();
                false
            } else {
                st.connected = false;
                if let Some((kind, msg)) = batch_failure {
                    st.record_failure(kind, msg);
                }
                true
            }
        }; // st dropped here, before any .await

        // Try getstartupinfo when main RPCs fail — satd may be loading
        if need_startup_check && let Ok(v) = rpc.get_startup_info().await {
            let status = state::StartupStatus::from_json(&v);
            let mut st = state.lock();
            st.update_startup(status);
            // getstartupinfo succeeding IS "an RPC succeeded": satd is
            // reachable and starting, so dismiss any stale failure modal
            // (e.g. a connect blip just before satd bound its RPC).
            st.clear_failure();
        }

        // Slow polls (every ~5s = 3-4 fast ticks).
        let is_steady = {
            let st = state.lock();
            !st.is_ibd
        };

        if slow_counter >= 3 {
            slow_counter = 0;

            // Index + server-status polls always run, regardless of IBD
            // state — they drive the always-visible services row, which
            // operators may force-display via key 2 even during IBD.
            // `getpeerbehavior` goes here too: the node judges its peers
            // every 5 s, and the peers tables show in both IBD and steady
            // state. So does `getpeersurvey`, whose aggregate the node keeps
            // ready, for the Chain view, which either state can show, and
            // `getcrawlinfo` for the same view, each with its unknown
            // addresses' user agents.
            let (
                index_res,
                srv_res,
                netinfo_res,
                behavior_res,
                survey_res,
                crawl_res,
                agents_res,
                survey_agents_res,
            ) = tokio::join!(
                rpc.get_index_info(),
                rpc.get_server_status(),
                rpc.get_network_info(),
                rpc.get_peer_behavior(),
                rpc.get_peer_survey(),
                rpc.get_crawl_info(),
                rpc.get_crawl_user_agents(crawl::TOP_UNKNOWN_AGENTS),
                rpc.get_peer_survey_user_agents(crawl::TOP_UNKNOWN_AGENTS)
            );
            {
                let mut st = state.lock();
                apply_poll!(st, "getsatdindexinfo", index_res, update_index_info);
                apply_poll!(st, "getserverstatus", srv_res, update_server_status);
                apply_poll!(st, "getnetworkinfo", netinfo_res, update_server_version);
                st.update_peer_behavior(behavior::classify(behavior_res));
                st.update_peer_survey(survey::classify_with_agents(survey_res, survey_agents_res));
                st.update_crawl(crawl::classify_with_agents(crawl_res, agents_res));
            }

            // Heavy steady-state batch — only meaningful at chain tip.
            // Skipped during IBD because most fields would be nullish.
            if is_steady {
                let (
                    fees_res,
                    mining_res,
                    txstats_res,
                    uptime_res,
                    blockstats_res,
                    mempool_summary_res,
                    utxo_res,
                    reorgs_res,
                    mhist_res,
                    policy_res,
                ) = tokio::join!(
                    rpc.estimate_fees(),
                    rpc.get_mining_info(),
                    rpc.get_chain_tx_stats(),
                    rpc.get_uptime(),
                    async {
                        let height = state.lock().blocks;
                        if height > 0 {
                            rpc.get_block_stats(height).await
                        } else {
                            Err(rpc::RpcError::Rpc {
                                code: 0,
                                message: "no blocks".into(),
                            })
                        }
                    },
                    rpc.get_mempool_summary(),
                    rpc.get_tx_out_set_info(),
                    rpc.get_reorg_history(),
                    rpc.get_mempool_history(),
                    rpc.get_policy_info(),
                );

                {
                    let mut st = state.lock();
                    apply_poll!(st, "estimatefees", fees_res, update_fee_estimates);
                    apply_poll!(st, "getmininginfo", mining_res, update_mining_info);
                    apply_poll!(st, "getchaintxstats", txstats_res, update_chain_tx_stats);
                    apply_poll!(st, "uptime", uptime_res, update_uptime);
                    apply_poll!(st, "getblockstats", blockstats_res, update_block_stats);
                    apply_poll!(
                        st,
                        "getmempoolsummary",
                        mempool_summary_res,
                        update_mempool_dist
                    );
                    apply_poll!(st, "gettxoutsetinfo", utxo_res, update_utxo_info);
                    apply_poll!(st, "getreorghistory", reorgs_res, update_reorg_history);
                    apply_poll!(st, "getmempoolhistory", mhist_res, update_mempool_history);
                    apply_poll!(st, "getpolicyinfo", policy_res, update_policy_info);
                }

                // NAP: each half answers, or says it is off. The report is
                // computed once per tip and set node-side, so asking every
                // slow tick costs a cached reply.
                let (nap_pub_res, nap_report_res) =
                    tokio::join!(rpc.list_nap_attestations(), rpc.get_nap_report());
                {
                    let mut st = state.lock();
                    st.update_nap_publisher(nap::classify(
                        nap_pub_res,
                        nap::PUBLISHER_DISABLED,
                        nap::parse_published,
                    ));
                    st.update_nap_report(nap::classify(
                        nap_report_res,
                        nap::AGGREGATOR_DISABLED,
                        nap::parse_report,
                    ));
                }

                // The quarantine rollup costs a mempool walk, so it is asked
                // for only once `getpolicyinfo` says a ruleset is loaded.
                let policy_loaded = state.lock().quarantine.is_some();
                if policy_loaded {
                    let quarantine_res = rpc.get_quarantine_info().await;
                    let mut st = state.lock();
                    apply_poll!(
                        st,
                        "getquarantineinfo",
                        quarantine_res,
                        update_quarantine_info
                    );
                } else {
                    // A ruleset removed while the rollup was failing must not
                    // leave that failure in the title bar for good.
                    state.lock().rpc_failures.remove("getquarantineinfo");
                }

                // Refresh the difficulty-epoch anchor when the floor advances —
                // ≈ once per fortnight in steady state. Two cheap RPCs.
                let anchor_target = {
                    let st = state.lock();
                    let cur = st.blocks - (st.blocks % 2016);
                    if st.blocks > 0 && st.epoch_start_height != Some(cur) {
                        Some(cur)
                    } else {
                        None
                    }
                };
                if let Some(epoch_h) = anchor_target
                    && let Ok(hash_v) = rpc.get_block_hash(epoch_h).await
                    && let Some(hash_str) = hash_v.as_str()
                    && let Ok(hdr_v) = rpc.get_block_header(hash_str).await
                {
                    state.lock().update_epoch_anchor(epoch_h, &hdr_v);
                }
            }
        }
    }
}

/// Fold the cookie-read state into the batch classification. An unreadable
/// cookie is the root cause of an *auth* failure — we reached satd and it
/// returned 401 because the credentials we sent were empty/stale — so in
/// that case we surface the specific, actionable cookie error (e.g.
/// "Permission denied", with cookie-side remediation) and its exact OS
/// message instead of the generic 401. It clears automatically:
/// `RpcClient::refresh_auth` re-reads the cookie on each auth failure, so
/// once satd relaxes it to `0640` at READY the next good poll dismisses the
/// modal.
///
/// Crucially this only overrides `AuthFailed`. A `ConnectionFailed` /
/// `Timeout` means we couldn't even talk to satd, and the cookie being
/// missing there is a *symptom* of satd being down (it hasn't created the
/// file yet), not the cause — so the "is satd running?" diagnosis must win.
fn resolve_failure(
    cookie_error: Option<String>,
    batch: Option<(RpcFailure, String)>,
) -> Option<(RpcFailure, String)> {
    match (cookie_error, &batch) {
        (Some(msg), Some((RpcFailure::AuthFailed, _))) => Some((RpcFailure::CookieUnreadable, msg)),
        _ => batch,
    }
}

/// Pick the most informative error from a fast-poll batch. Auth/connect
/// failures take priority — they're the actionable ones that should
/// trigger the modal immediately. Timeouts and Rpc errors come behind.
/// Returns `None` if no errors were passed in.
fn classify_batch_error(errs: &[Option<&RpcError>]) -> Option<(RpcFailure, String)> {
    let mut best: Option<(u8, RpcFailure, String)> = None;
    for e in errs.iter().copied().flatten() {
        let (prio, kind) = match e {
            RpcError::AuthFailed => (3, RpcFailure::AuthFailed),
            RpcError::ConnectionFailed => (2, RpcFailure::ConnectionFailed),
            RpcError::Timeout => (1, RpcFailure::Timeout),
            // A "method not found" is not a connectivity failure: satd is
            // reachable and answering, the method just isn't registered yet
            // (pre-READY during reindex/startup, or a version-skewed daemon).
            // Skip it so it never raises the modal over the startup panel.
            RpcError::Rpc { code, .. } if *code == rpc::JSONRPC_METHOD_NOT_FOUND => continue,
            RpcError::Request(_) | RpcError::Rpc { .. } => (0, RpcFailure::Other),
        };
        if best.as_ref().is_none_or(|(p, _, _)| prio > *p) {
            best = Some((prio, kind, e.to_string()));
        }
    }
    best.map(|(_, k, m)| (k, m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_prefers_auth_over_connection_over_timeout() {
        let conn = RpcError::ConnectionFailed;
        let auth = RpcError::AuthFailed;
        let timeout = RpcError::Timeout;
        let other = RpcError::Rpc {
            code: -1,
            message: "boom".into(),
        };

        // AuthFailed always wins.
        let (k, _) =
            classify_batch_error(&[Some(&conn), Some(&timeout), Some(&auth), Some(&other)])
                .unwrap();
        assert_eq!(k, RpcFailure::AuthFailed);

        // Without auth, ConnectionFailed wins over Timeout / Other.
        let (k, _) = classify_batch_error(&[Some(&timeout), Some(&conn), Some(&other)]).unwrap();
        assert_eq!(k, RpcFailure::ConnectionFailed);

        // Without auth/connect, Timeout wins over Other.
        let (k, _) = classify_batch_error(&[Some(&other), Some(&timeout)]).unwrap();
        assert_eq!(k, RpcFailure::Timeout);

        // All-None batch yields None.
        assert!(classify_batch_error(&[None, None]).is_none());
    }

    #[test]
    fn method_not_found_never_raises_the_modal() {
        // Mid-reindex satd answers every steady-state method with -32601. That
        // is not a connectivity failure (the daemon is reachable), so a batch
        // of only method-not-found errors must classify as None — no modal.
        let mnf = RpcError::Rpc {
            code: rpc::JSONRPC_METHOD_NOT_FOUND,
            message: "Method not found".into(),
        };
        assert!(classify_batch_error(&[Some(&mnf), Some(&mnf)]).is_none());

        // But a real failure mixed in still wins — method-not-found is skipped,
        // not allowed to mask an actionable connect/auth error.
        let conn = RpcError::ConnectionFailed;
        let (k, _) = classify_batch_error(&[Some(&mnf), Some(&conn)]).unwrap();
        assert_eq!(k, RpcFailure::ConnectionFailed);

        // A non-(-32601) Rpc error is still surfaced as Other.
        let internal = RpcError::Rpc {
            code: -32603,
            message: "internal".into(),
        };
        let (k, _) = classify_batch_error(&[Some(&internal)]).unwrap();
        assert_eq!(k, RpcFailure::Other);
    }

    #[test]
    fn cookie_error_refines_auth_failure() {
        // Reached satd, got 401, cookie unreadable: surface the real cookie
        // error (with its OS message) instead of the generic 401.
        let (k, msg) = resolve_failure(
            Some("Cannot read cookie file: Permission denied (os error 13)".into()),
            Some((RpcFailure::AuthFailed, "Authentication failed".into())),
        )
        .unwrap();
        assert_eq!(k, RpcFailure::CookieUnreadable);
        assert!(msg.contains("Permission denied"));
    }

    #[test]
    fn cookie_error_does_not_mask_connection_failure() {
        // satd is down: the missing cookie is a symptom, not the cause. The
        // "is satd running?" diagnosis must win over a misleading cookie modal.
        let r = resolve_failure(
            Some("Cannot read cookie file: No such file or directory".into()),
            Some((RpcFailure::ConnectionFailed, "refused".into())),
        );
        assert_eq!(r.unwrap().0, RpcFailure::ConnectionFailed);

        // Same for a timeout.
        let r = resolve_failure(
            Some("Cannot read cookie file: Permission denied".into()),
            Some((RpcFailure::Timeout, "30s".into())),
        );
        assert_eq!(r.unwrap().0, RpcFailure::Timeout);
    }

    #[test]
    fn no_cookie_error_passes_batch_through() {
        // Readable cookie (or user/pass auth): keep the batch classification.
        let r = resolve_failure(None, Some((RpcFailure::ConnectionFailed, "refused".into())));
        assert_eq!(r.unwrap().0, RpcFailure::ConnectionFailed);
        // A readable cookie with a genuine 401 stays AuthFailed (credentials
        // really are wrong — e.g. mismatched --rpcuser/--rpcpassword).
        let r = resolve_failure(None, Some((RpcFailure::AuthFailed, "401".into())));
        assert_eq!(r.unwrap().0, RpcFailure::AuthFailed);
        // No failure at all stays None.
        assert!(resolve_failure(None, None).is_none());
    }
}

#[cfg(test)]
mod cookie_dir_tests {
    use super::*;

    fn args(argv: &[&str]) -> CliArgs {
        let mut v = vec!["sat-tui"];
        v.extend_from_slice(argv);
        CliArgs::parse_from(normalize_args(v.into_iter().map(String::from).collect()))
    }

    /// #1271: the cookie's directory per chain, a custom signet's named as
    /// Core's `GetSignetDataDir` names it (vectors from the `message_start`
    /// helper of Core's `test/functional/test_framework/signet.py`).
    #[test]
    fn the_cookie_directory_follows_the_chain() {
        assert_eq!(net_subdir(&args(&[])), None);
        assert_eq!(net_subdir(&args(&["-regtest"])).as_deref(), Some("regtest"));
        assert_eq!(
            net_subdir(&args(&["-testnet"])).as_deref(),
            Some("testnet3")
        );
        assert_eq!(
            net_subdir(&args(&["-testnet4"])).as_deref(),
            Some("testnet4")
        );
        assert_eq!(
            net_subdir(&args(&["-testnet5"])).as_deref(),
            Some("testnet5")
        );
        assert_eq!(net_subdir(&args(&["-signet"])).as_deref(), Some("signet"));
        assert_eq!(
            net_subdir(&args(&[
                "-signet",
                &format!("-signetchallenge={DEFAULT_SIGNET_CHALLENGE}")
            ]))
            .as_deref(),
            Some("signet")
        );
        assert_eq!(
            net_subdir(&args(&["-signet", "-signetchallenge=51"])).as_deref(),
            Some("signet_54d26fbd")
        );
        assert_eq!(
            net_subdir(&args(&["-signet", "-signetchallenge="])).as_deref(),
            Some("signet_1406e058")
        );
    }
}

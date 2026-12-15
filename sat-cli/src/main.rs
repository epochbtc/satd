//! sat-cli — Bitcoin-Core-compatible RPC client with structured subcommands.
//!
//! Two invocation styles are supported simultaneously:
//!
//! 1. **Structured subcommands** (new, default-pretty):
//!    ```sh
//!    sat-cli chain info
//!    sat-cli mempool top
//!    sat-cli peer list
//!    sat-cli fee estimate --target 6
//!    sat-cli node status
//!    ```
//!
//! 2. **Legacy raw-RPC passthrough** (Bitcoin Core compat, unchanged):
//!    ```sh
//!    sat-cli getblockchaininfo
//!    sat-cli getblockhash 100
//!    ```
//!
//! The legacy form is captured by `clap`'s `external_subcommand` so existing
//! scripts and the `test_sat_cli_integration` regtest continue to work.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod conf;
mod convert;
mod mux;
mod policylint;
mod remote;
mod sign;
mod sign_v2;
mod signer;

#[derive(Parser, Debug)]
#[command(
    name = "sat-cli",
    version = env!("SATD_VERSION"),
    about = "Bitcoin-Core-compatible RPC client"
)]
struct Cli {
    #[arg(long, help = "Use regtest network", global = true)]
    regtest: bool,

    #[arg(long, help = "Use testnet network", global = true)]
    testnet: bool,

    #[arg(long, help = "Use testnet4 network", global = true)]
    testnet4: bool,

    #[arg(long, help = "Use testnet5 network", global = true)]
    testnet5: bool,

    #[arg(long, help = "Use signet network", global = true)]
    signet: bool,

    /// Bitcoin Core's `-signetchallenge=<hex>`: a custom signet keeps its
    /// data, and so its cookie, in `signet_<message start>`.
    #[arg(
        long,
        value_name = "HEX",
        help = "Custom signet challenge (locates its cookie)",
        global = true
    )]
    signetchallenge: Option<String>,

    /// Bitcoin Core's `-chain=<name>`: main, test, testnet4, testnet5, signet,
    /// regtest.
    #[arg(long, value_name = "NAME", help = "Chain to use", global = true)]
    chain: Option<String>,

    /// Configuration file to read chain, port and credentials from. Relative
    /// paths are under the data directory. Default `<datadir>/bitcoin.conf`.
    #[arg(long, value_name = "FILE", help = "Configuration file", global = true)]
    conf: Option<PathBuf>,

    #[arg(long, help = "RPC host (default: 127.0.0.1)", global = true)]
    rpcconnect: Option<String>,

    #[arg(long, help = "RPC port", global = true)]
    rpcport: Option<u16>,

    /// The full JSON-RPC endpoint, for a server that is not a node's own
    /// listener: `https://node.example/rpc`. Sets the scheme, host, port
    /// (default 80 / 443) and path, so it cannot be combined with
    /// `-rpcconnect`, `-rpcport` or `-rpctls`; config-file `rpcconnect` and
    /// `rpcport` are ignored.
    #[arg(
        long,
        value_name = "URL",
        help = "Full RPC endpoint URL (http:// or https://, with a path); replaces -rpcconnect/-rpcport/-rpctls",
        global = true
    )]
    rpcurl: Option<String>,

    /// Send `Authorization: Bearer <token>` instead of the cookie or
    /// user/password, for satd's `-rpcauthbearer` layer or a gateway that
    /// speaks it. The file holds the token alone (a trailing newline is
    /// fine). Without this option the token may come from the
    /// `SATD_RPCBEARER` environment variable; never from a command-line
    /// value, which `ps` would show.
    #[arg(
        long,
        value_name = "FILE",
        help = "Authenticate with the bearer token in FILE (else $SATD_RPCBEARER)",
        global = true
    )]
    rpcbearerfile: Option<PathBuf>,

    #[arg(long, help = "RPC username", global = true)]
    rpcuser: Option<String>,

    #[arg(long, help = "RPC password", global = true)]
    rpcpassword: Option<String>,

    #[arg(long, help = "Path to cookie file", global = true)]
    rpccookiefile: Option<PathBuf>,

    /// Connect over HTTPS. satd serves TLS-RPC on `-rpctlsbind`, which is
    /// a different listener (and usually a different port) from the plain
    /// `-rpcbind` one — pass `-rpcport` to match.
    #[arg(long, help = "Connect to the RPC server over TLS", global = true)]
    rpctls: bool,

    /// Trust only this CA; the public roots no longer apply. Point it at
    /// the CA that issued the node's certificate — `contrib/stack/tls/mkca.sh`
    /// writes one per install — or at a self-signed server certificate,
    /// which is accepted as its own trust anchor.
    #[arg(
        long,
        value_name = "FILE",
        help = "PEM CA certificate to trust for -rpctls",
        global = true
    )]
    rpccacert: Option<PathBuf>,

    /// Client certificate, for a listener started with `-rpcmtls`.
    #[arg(
        long,
        value_name = "FILE",
        help = "PEM client certificate for mTLS",
        global = true
    )]
    rpcclientcert: Option<PathBuf>,

    #[arg(
        long,
        value_name = "FILE",
        help = "PEM private key for -rpcclientcert",
        global = true
    )]
    rpcclientkey: Option<PathBuf>,

    #[arg(
        long,
        help = "Data directory (for locating cookie file)",
        global = true
    )]
    datadir: Option<PathBuf>,

    /// Bitcoin Core's `-rpcwait`: retry until the server answers, while it
    /// cannot be reached and while it answers -28 (warming up).
    #[arg(long, help = "Wait for server to start", global = true)]
    rpcwait: bool,

    /// Bitcoin Core's `-rpcwaittimeout=<n>`: under `-rpcwait`, give up after
    /// n seconds; 0 (the default) or less waits forever.
    #[arg(
        long,
        value_name = "SECONDS",
        help = "Timeout in seconds to wait for the RPC server to start, or 0 for no timeout (default: 0)",
        global = true,
        allow_hyphen_values = true
    )]
    rpcwaittimeout: Option<i64>,

    /// Bitcoin Core's `-generate` mines to a wallet address. satd has no
    /// wallet, so this is refused with a pointer to the keyless RPCs.
    #[arg(long, global = true, hide = true)]
    generate: bool,

    #[arg(
        long,
        value_name = "FORMAT",
        help = "Output format: pretty (default), json, raw",
        global = true
    )]
    output: Option<String>,

    /// Bitcoin Core compat: send arguments as named JSON-RPC params.
    /// `key=value` pairs on the command line become `{"key": value}`, the
    /// value converted by the same table as a positional argument; arguments
    /// without `=` go, in order, into `args`.
    #[arg(long, global = true)]
    named: bool,

    /// Bitcoin Core compat: cancel a preceding `-named`. Harmless no-op
    /// when `-named` is not set; exists so `-nonamed -named` toggles work
    /// the way Core's test framework expects.
    #[arg(long, global = true)]
    nonamed: bool,

    /// Bitcoin Core compat: read extra RPC arguments from stdin, one per
    /// line until EOF. With -stdinrpcpass, the first line is the password.
    /// Handled pre-parse; this flag is consumed before clap sees it.
    #[arg(long, global = true)]
    stdin: bool,

    /// Bitcoin Core compat: read the RPC password from the first line of
    /// stdin (prompted for without echo on a terminal). Handled pre-parse.
    #[arg(long, global = true)]
    stdinrpcpass: bool,

    /// Bitcoin Core's `-rpcclienttimeout=<n>`: the timeout of each HTTP
    /// request in seconds; 0 or less means none.
    #[arg(
        long,
        value_name = "SECONDS",
        help = "Timeout in seconds during HTTP requests, or 0 for no timeout (default: 900)",
        global = true,
        allow_hyphen_values = true
    )]
    rpcclienttimeout: Option<i64>,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Chain / blockchain queries.
    Chain {
        #[command(subcommand)]
        sub: ChainCmd,
    },
    /// Mempool queries.
    Mempool {
        #[command(subcommand)]
        sub: MempoolCmd,
    },
    /// Peer management.
    Peer {
        #[command(subcommand)]
        sub: PeerCmd,
    },
    /// Fee estimation.
    Fee {
        #[command(subcommand)]
        sub: FeeCmd,
    },
    /// Node status and control.
    Node {
        #[command(subcommand)]
        sub: NodeCmd,
    },
    /// Diagnostics for operators. Read-only; outputs are humans-first
    /// tables, with `--output json` available for scripting.
    Debug {
        #[command(subcommand)]
        sub: DebugCmd,
    },
    /// Sign a base64 PSBT locally with key(s) read from STDIN. The key is
    /// never sent over RPC — signing happens entirely in the client. Emits
    /// the signed PSBT (base64) on stdout; feed it to `finalizepsbt`.
    #[command(name = "signpsbtwithkey")]
    SignPsbtWithKey {
        /// PSBT to sign (base64). Omit to read from --psbt-file.
        psbt: Option<String>,
        /// Read the PSBT (base64) from this file instead of the argument.
        #[arg(long)]
        psbt_file: Option<PathBuf>,
        /// For an xpriv: how many addresses per chain to scan on the standard
        /// BIP 44/49/84/86 derivation paths when the PSBT carries no
        /// derivation metadata.
        #[arg(long, default_value_t = 100)]
        gap: u32,
    },
    /// Sign a base64 PSBT with an external signer (HWI / Bitcoin-Core
    /// compatible). Spawns the `--signer` command locally; the key stays in
    /// that process and is never sent over RPC. Emits the signed PSBT (base64)
    /// on stdout; feed it to `finalizepsbt`.
    #[command(name = "signpsbtwithsigner")]
    SignPsbtWithSigner {
        /// PSBT to sign (base64). Omit to read from --psbt-file.
        psbt: Option<String>,
        /// Read the PSBT (base64) from this file instead of the argument.
        #[arg(long)]
        psbt_file: Option<PathBuf>,
        /// External signer command, e.g. "hwi" or "python3 -m hwilib".
        #[arg(long)]
        signer: String,
        /// Device fingerprint (8 hex). If omitted, the signer is enumerated and
        /// the sole device is used; ambiguous if more than one is present.
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Validate a transaction-policy file offline: parse, typecheck, and report
    /// per-rule cost against the static budget. Never contacts a node, so a
    /// ruleset can be checked before any node loads it. Exit code: 0 loads, 1
    /// load error (with a caret diagnostic), 2 file unreadable, 3 a rule
    /// withholds relay for Lightning enforcement traffic (see
    /// --allow-dangerous-filters).
    Policylint {
        /// Path to the policy file.
        file: PathBuf,
        /// Render each rule as a plain-English sentence (self-review for
        /// authors; an audit aid for third-party rulesets).
        #[arg(long)]
        explain: bool,
        /// Silence the L2-shape advisory (for CI; the advisory never affects the
        /// exit code regardless).
        #[arg(long)]
        no_advisories: bool,
        /// Accept rules that would withhold relay for Lightning enforcement
        /// transactions. Without this, such a rule makes `policylint` exit 3 (the
        /// same strict-by-default gate the node applies at load).
        #[arg(long)]
        allow_dangerous_filters: bool,
    },
    /// CHECKSIGMUX prototype tooling (regtest only, offline): CHECKSIGMUX
    /// keys, P2MR outputs with leaf version 0xc2 leaves, and leaf spends.
    Mux {
        #[command(subcommand)]
        sub: MuxCmd,
    },
    /// Bitcoin-Core-compatible raw RPC passthrough. Captures unknown
    /// subcommands so `sat-cli getblockchaininfo` still works. Arguments are
    /// converted as `bitcoin-cli` converts them: only those Core's table (or
    /// satd's, for its own RPCs) lists as JSON are parsed; every other one is
    /// sent as the string typed. For a method neither table knows, each
    /// argument is parsed as JSON if it can be, else sent as a string.
    #[command(external_subcommand)]
    Raw(Vec<String>),
}

#[derive(Subcommand, Debug)]
enum MuxCmd {
    /// Print the CHECKSIGMUX public key (flag, then the scheme's key) of
    /// each secret. A secret is SCHEME:HEX with SCHEME one of bip340, bk383,
    /// bk511, finney512, p521, shrincs.
    Key {
        #[arg(required = true)]
        secrets: Vec<String>,
    },
    /// Build a P2MR output with one leaf version 0xc2 leaf per LEAF, each
    /// pk(KEY) or multi_a(K,KEY,...) with KEY a CHECKSIGMUX key in hex. Prints
    /// the address, scriptPubKey and each leaf's script and control block.
    Tree {
        #[arg(required = true)]
        leaves: Vec<String>,
    },
    /// Sign one input's leaf spend with the secrets given; each key of the
    /// leaf without a secret gets an empty signature. Prints the
    /// transaction with that input's witness filled in.
    Sign {
        /// The transaction, hex.
        tx: String,
        /// Every input's spent output, SCRIPTPUBKEY_HEX:SATS, in input order.
        #[arg(long = "prevout", required = true)]
        prevouts: Vec<String>,
        /// The input to sign.
        #[arg(long, default_value_t = 0)]
        input: usize,
        /// The leaf script, hex (from `mux tree`).
        #[arg(long)]
        script: String,
        /// The leaf's control block, hex (from `mux tree`).
        #[arg(long)]
        control: String,
        /// A signer, SCHEME:HEX (repeatable).
        #[arg(long = "secret", required = true)]
        secrets: Vec<String>,
        /// The hash type byte appended to each signature (0x00 is invalid
        /// under CHECKSIGMUX).
        #[arg(long, default_value_t = 1)]
        hash_type: u8,
        /// A SHRINCS stateful signature at this index (never reuse one);
        /// without it SHRINCS signs statelessly.
        #[arg(long)]
        shrincs_state: Option<u64>,
    },
}

#[derive(Subcommand, Debug)]
enum ChainCmd {
    /// Summary of chain tip, headers, difficulty, and IBD state.
    Info,
    /// Current best block height.
    Height,
    /// Current best block hash.
    Tip,
    /// All known chain tips (includes orphans).
    Tips,
}

#[derive(Subcommand, Debug)]
enum MempoolCmd {
    /// Mempool size/bytes/min-fee summary.
    Info,
    /// Top-N mempool txs by feerate (default 20).
    Top {
        #[arg(long, default_value = "20")]
        limit: usize,
    },
    /// All mempool tx ids.
    List,
}

#[derive(Subcommand, Debug)]
enum PeerCmd {
    /// List connected peers.
    List,
    /// Connection count.
    Count,
    /// List banned peers.
    Banned,
}

#[derive(Subcommand, Debug)]
enum FeeCmd {
    /// Fee estimate for a confirmation target in blocks (default 6).
    Estimate {
        #[arg(long, default_value = "6")]
        target: u32,
    },
}

#[derive(Subcommand, Debug)]
enum DebugCmd {
    /// Audit `blk*.dat` slack — compares every `block_index` reference
    /// against the on-disk file sizes and reports per-file referenced vs
    /// total bytes. Read-only; safe on a live node. Cost on mainnet is
    /// ~one minute.
    BlockfileAudit,
    /// Per-column-family chainstate disk accounting: SST bytes, live key
    /// estimate, bytes per key, and bytes still owed to compaction.
    /// Reads RocksDB properties only — cheap, safe under IBD.
    StorageFootprint,
}

#[derive(Subcommand, Debug)]
enum NodeCmd {
    /// Process status: uptime, RSS, threads, cache state.
    Status,
    /// Network info.
    Network,
    /// Version string.
    Version,
    /// Effective configuration (post-merge of CLI + conf file + profile).
    Config,
    /// Recent reorg history from the persistent reorg log.
    Reorgs {
        /// Window in seconds (default: 86400 = 24h).
        #[arg(long, default_value = "86400")]
        since: u64,
    },
    /// Shutdown the satd daemon.
    Stop,
}

/// Legacy single-dash → double-dash normalization for Bitcoin-Core-compat flags.
fn normalize_args(args: Vec<String>) -> Vec<String> {
    let known_flags = [
        "regtest",
        "testnet",
        "testnet4",
        "testnet5",
        "signet",
        "signetchallenge",
        "chain",
        "conf",
        "generate",
        "rpcconnect",
        "rpcport",
        "rpcurl",
        "rpcbearerfile",
        "rpcuser",
        "rpcpassword",
        "rpccookiefile",
        "rpctls",
        "rpccacert",
        "rpcclientcert",
        "rpcclientkey",
        "datadir",
        "rpcwait",
        "rpcwaittimeout",
        "output",
        "named",
        "nonamed",
        "stdin",
        "stdinrpcpass",
        "rpcclienttimeout",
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

/// Stands in for the RPC method while clap parses a command line whose method
/// comes from `-stdin`. Not a valid RPC name, so it can never be a real one.
const STDIN_METHOD_PLACEHOLDER: &str = "\u{0}stdin-method";

/// Remove every `--<name>` from the (normalized) arguments; true if any was
/// there.
fn take_flag(args: &mut Vec<String>, name: &str) -> bool {
    let flag = format!("--{name}");
    let before = args.len();
    args.retain(|a| *a != flag);
    args.len() != before
}

/// Read what `-stdinrpcpass` and `-stdin` take from standard input: the
/// password (first line) and the extra arguments (every other line).
fn read_stdin_args(rpcpass: bool, args: bool) -> Result<(Option<String>, Vec<String>), String> {
    use std::io::{BufRead, IsTerminal};
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let pass = if !rpcpass {
        None
    } else if stdin.is_terminal() {
        Some(
            rpassword::prompt_password("RPC password> ")
                .map_err(|_| "-stdinrpcpass specified but failed to read from standard input")?,
        )
    } else {
        match lines.next() {
            Some(Ok(line)) => Some(line),
            _ => {
                return Err(
                    "-stdinrpcpass specified but failed to read from standard input".into(),
                );
            }
        }
    };
    let mut extra = Vec::new();
    if args {
        for line in lines {
            extra.push(line.map_err(|e| format!("failed to read stdin: {e}"))?);
        }
    }
    Ok((pass, extra))
}

/// Turn a raw passthrough call (`<method> [args...]`) into the method name and
/// its serialized JSON-RPC `params`, converting arguments the way
/// `bitcoin-cli` does: see `convert.rs`.
fn convert_raw(args: &[String], named: bool) -> Result<(String, String), String> {
    let method = args.first().cloned().unwrap_or_default();
    let rest = args.get(1..).unwrap_or_default();
    let params = if named {
        convert::convert_named_values(&method, rest)?
    } else {
        convert::convert_values(&method, rest)?.to_string()
    };
    Ok((method, params))
}

/// Translate a structured `Cmd` into a raw `(method, params)` RPC call.
fn resolve_cmd(cmd: &Cmd) -> (String, Vec<serde_json::Value>) {
    use serde_json::json;
    match cmd {
        Cmd::Chain { sub } => match sub {
            ChainCmd::Info => ("getblockchaininfo".into(), vec![]),
            ChainCmd::Height => ("getblockcount".into(), vec![]),
            ChainCmd::Tip => ("getbestblockhash".into(), vec![]),
            ChainCmd::Tips => ("getchaintips".into(), vec![]),
        },
        Cmd::Mempool { sub } => match sub {
            MempoolCmd::Info => ("getmempoolinfo".into(), vec![]),
            MempoolCmd::Top { .. } => ("getrawmempool".into(), vec![json!(true)]),
            MempoolCmd::List => ("getrawmempool".into(), vec![]),
        },
        Cmd::Peer { sub } => match sub {
            PeerCmd::List => ("getpeerinfo".into(), vec![]),
            PeerCmd::Count => ("getconnectioncount".into(), vec![]),
            PeerCmd::Banned => ("listbanned".into(), vec![]),
        },
        Cmd::Fee { sub } => match sub {
            FeeCmd::Estimate { target } => ("estimatesmartfee".into(), vec![json!(target)]),
        },
        Cmd::Node { sub } => match sub {
            NodeCmd::Status => ("getsysteminfo".into(), vec![]),
            NodeCmd::Network => ("getnetworkinfo".into(), vec![]),
            // `getnetworkinfo` carries the version/subversion/protocolversion
            // triple that operators actually mean when they ask "what version?"
            // — the renderer extracts just those fields in pretty mode below.
            NodeCmd::Version => ("getnetworkinfo".into(), vec![]),
            NodeCmd::Config => ("getconfig".into(), vec![]),
            NodeCmd::Reorgs { since } => ("getreorghistory".into(), vec![json!(since)]),
            NodeCmd::Stop => ("stop".into(), vec![]),
        },
        Cmd::Debug { sub } => match sub {
            DebugCmd::BlockfileAudit => ("getblockfileaudit".into(), vec![]),
            DebugCmd::StorageFootprint => ("getstoragefootprint".into(), vec![]),
        },
        Cmd::SignPsbtWithKey { .. } => {
            unreachable!("signpsbtwithkey is handled locally before RPC dispatch")
        }
        Cmd::SignPsbtWithSigner { .. } => {
            unreachable!("signpsbtwithsigner is handled locally before RPC dispatch")
        }
        Cmd::Policylint { .. } => {
            unreachable!("policylint is handled locally before RPC dispatch")
        }
        Cmd::Mux { .. } => {
            unreachable!("mux is handled locally before RPC dispatch")
        }
        Cmd::Raw(_) => {
            unreachable!("raw RPC arguments are converted by convert_raw")
        }
    }
}

/// Post-process a subcommand result for nicer default display. Unknown shapes
/// fall through to pretty-printed JSON.
fn render_result(cmd: &Cmd, result: &serde_json::Value, output: &OutputFormat) {
    print!("{}", render_to_string(cmd, result, output));
}

/// Pure string-returning sibling of `render_result`. Exists so unit tests
/// can exercise the format logic (especially the sats-vs-btc detection in
/// `mempool top`) without driving stdout.
fn render_to_string(cmd: &Cmd, result: &serde_json::Value, output: &OutputFormat) -> String {
    match output {
        OutputFormat::Raw => {
            if let Some(s) = result.as_str() {
                return format!("{}\n", s);
            }
            return result.to_string();
        }
        OutputFormat::Json => {
            return format!("{}\n", serde_json::to_string_pretty(result).unwrap());
        }
        OutputFormat::Pretty => {}
    }

    // Pretty mode: simple hand-rolled tables for common shapes. Anything we
    // don't specifically handle falls through to pretty-printed JSON so users
    // still see everything.
    if let Cmd::Mempool {
        sub: MempoolCmd::Top { limit },
    } = cmd
        && let Some(obj) = result.as_object()
    {
        return render_mempool_top(obj, *limit);
    }

    // `debug blockfile-audit` — pretty table of per-file slack.
    if let Cmd::Debug {
        sub: DebugCmd::BlockfileAudit,
    } = cmd
    {
        return render_blockfile_audit(result);
    }

    // `debug storage-footprint` — pretty table of per-CF disk use.
    if let Cmd::Debug {
        sub: DebugCmd::StorageFootprint,
    } = cmd
    {
        return render_storage_footprint(result);
    }

    // `node version` — extract just the version fields from getnetworkinfo.
    if let Cmd::Node {
        sub: NodeCmd::Version,
    } = cmd
    {
        let version = result["version"].as_i64();
        let subversion = result["subversion"].as_str();
        let protocol = result["protocolversion"].as_i64();
        if let (Some(v), Some(s), Some(p)) = (version, subversion, protocol) {
            return format!(
                "version:         {}\nsubversion:      {}\nprotocolversion: {}\n",
                v, s, p
            );
        }
        // Fall through to JSON if the response shape isn't what we expect.
    }

    if let Some(s) = result.as_str() {
        format!("{}\n", s)
    } else {
        format!("{}\n", serde_json::to_string_pretty(result).unwrap())
    }
}

/// Render the `mempool top` response as a pretty table. Auto-detects the
/// server's amount unit (integer satoshis vs BTC float) from the first
/// entry's `fees.base` type and labels the column accordingly, so the
/// table always reflects the wire values exactly — never the off-by-1e8
/// confusion that would happen if the CLI always assumed BTC.
fn render_mempool_top(obj: &serde_json::Map<String, serde_json::Value>, limit: usize) -> String {
    let sats_mode = obj
        .values()
        .next()
        .and_then(|v| v.get("fees")?.get("base"))
        .is_some_and(|v| v.is_u64() || v.is_i64());

    let mut entries: Vec<(&String, &serde_json::Value)> = obj.iter().collect();
    entries.sort_by(|a, b| {
        let fee_a = a.1["fees"]["base"].as_f64().unwrap_or(0.0);
        let fee_b = b.1["fees"]["base"].as_f64().unwrap_or(0.0);
        fee_b
            .partial_cmp(&fee_a)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let fee_header = if sats_mode { "fee_sats" } else { "fee_btc" };
    let mut out = format!("{:<64}  {:>8}  {:>14}\n", "txid", "vsize", fee_header);
    for (txid, entry) in entries.iter().take(limit) {
        let vsize = entry["vsize"].as_u64().unwrap_or(0);
        if sats_mode {
            let fee = entry["fees"]["base"].as_u64().unwrap_or(0);
            out.push_str(&format!("{:<64}  {:>8}  {:>14}\n", txid, vsize, fee));
        } else {
            let fee = entry["fees"]["base"].as_f64().unwrap_or(0.0);
            out.push_str(&format!("{:<64}  {:>8}  {:>14.8}\n", txid, vsize, fee));
        }
    }
    out
}

/// Render the `getstoragefootprint` response as a per-column-family table,
/// largest family first. Falls through to JSON when the shape is not what
/// we expect, so a newer daemon's extra fields still display.
fn render_storage_footprint(result: &serde_json::Value) -> String {
    let Some(cfs) = result.get("column_families").and_then(|v| v.as_array()) else {
        return format!("{}\n", serde_json::to_string_pretty(result).unwrap());
    };
    let mut rows: Vec<(&str, u64, u64, u64)> = cfs
        .iter()
        .map(|c| {
            (
                c.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
                c.get("sst_bytes").and_then(|v| v.as_u64()).unwrap_or(0),
                c.get("estimated_keys")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                c.get("pending_compaction_bytes")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            )
        })
        .collect();
    // Largest first: the point of the command is "where did my disk go",
    // and the answer is almost always in the first two rows.
    rows.sort_by(|a, b| b.1.cmp(&a.1));

    let mut out = String::new();
    out.push_str(&format!(
        "{:<38}  {:>12}  {:>14}  {:>10}  {:>12}\n",
        "column_family", "size_MB", "est_keys", "B/key", "pending_MB"
    ));
    for (name, bytes, keys, pending) in &rows {
        let per_key = if *keys > 0 {
            format!("{:.1}", *bytes as f64 / *keys as f64)
        } else {
            "-".to_string()
        };
        out.push_str(&format!(
            "{:<38}  {:>12.1}  {:>14}  {:>10}  {:>12.1}\n",
            name,
            *bytes as f64 / 1_048_576.0,
            keys,
            per_key,
            *pending as f64 / 1_048_576.0,
        ));
    }
    let total = result
        .get("total_sst_bytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let total_pending = result
        .get("total_pending_compaction_bytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    out.push_str(&format!(
        "\ntotal: {:.2} GB SST, {:.2} GB pending compaction\n",
        total as f64 / 1_073_741_824.0,
        total_pending as f64 / 1_073_741_824.0,
    ));
    out
}

/// Render the `getblockfileaudit` response as a per-file slack table.
/// Falls through to JSON if the response shape isn't what we expect, so
/// older daemons or unfamiliar fields still display useful output.
fn render_blockfile_audit(result: &serde_json::Value) -> String {
    let Some(files) = result.get("files").and_then(|v| v.as_array()) else {
        return format!("{}\n", serde_json::to_string_pretty(result).unwrap());
    };
    let totals = result
        .get("totals")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let blocks_dir = result
        .get("blocks_dir")
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    let duration_ms = result
        .get("duration_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let unresolved = result
        .get("unresolved_entries")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let bad_keys = result
        .get("block_index_skipped_bad_key")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let bad_values = result
        .get("block_index_skipped_bad_value")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let mut out = String::new();
    out.push_str(&format!(
        "blocks_dir: {}\nduration:   {:.2}s\nunresolved: {}\n",
        blocks_dir,
        duration_ms as f64 / 1000.0,
        unresolved
    ));
    if bad_keys != 0 || bad_values != 0 {
        // Loud surface — non-zero counts here mean block_index itself
        // failed to decode for some rows, which is consensus-critical
        // local state. Don't bury it as "info".
        out.push_str(&format!(
            "WARNING: block_index decode skips — bad_keys={} bad_values={}\n",
            bad_keys, bad_values,
        ));
    }
    out.push('\n');
    out.push_str(&format!(
        "{:>8}  {:>12}  {:>12}  {:>12}  {:>6}  {:>10}\n",
        "file_no", "size_MB", "referenced_MB", "slack_MB", "slack%", "blocks"
    ));
    for f in files {
        let file_no = f.get("file_no").and_then(|v| v.as_u64()).unwrap_or(0);
        let size = f.get("file_size").and_then(|v| v.as_u64()).unwrap_or(0);
        let referenced = f
            .get("referenced_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let slack = f.get("slack_bytes").and_then(|v| v.as_i64()).unwrap_or(0);
        let blocks = f
            .get("indexed_block_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let pct = if size > 0 {
            (slack as f64 / size as f64) * 100.0
        } else {
            0.0
        };
        out.push_str(&format!(
            "{:>8}  {:>12.1}  {:>12.1}  {:>12.1}  {:>5.1}%  {:>10}\n",
            file_no,
            size as f64 / 1_048_576.0,
            referenced as f64 / 1_048_576.0,
            slack as f64 / 1_048_576.0,
            pct,
            blocks
        ));
    }

    if let Some(t) = totals.as_object() {
        let size = t
            .get("file_bytes_total")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let referenced = t
            .get("referenced_bytes_total")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let slack = t
            .get("slack_bytes_total")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let file_count = t.get("file_count").and_then(|v| v.as_u64()).unwrap_or(0);
        let pct = if size > 0 {
            (slack as f64 / size as f64) * 100.0
        } else {
            0.0
        };
        out.push_str(&format!(
            "\nTOTAL ({} files): size={:.2} GB, referenced={:.2} GB, slack={:.2} GB ({:.1}%)\n",
            file_count,
            size as f64 / 1_073_741_824.0,
            referenced as f64 / 1_073_741_824.0,
            slack as f64 / 1_073_741_824.0,
            pct
        ));
        let trailing = t
            .get("trailing_slack_total")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let gap = t
            .get("gap_slack_total")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        out.push_str(&format!(
            "  trailing slack: {:.2} GB  |  gap slack: {:.2} GB\n",
            trailing as f64 / 1_073_741_824.0,
            gap as f64 / 1_073_741_824.0
        ));
    }
    out
}

enum OutputFormat {
    Pretty,
    Json,
    Raw,
}

impl OutputFormat {
    fn parse(s: Option<&str>) -> Self {
        match s.map(str::to_ascii_lowercase).as_deref() {
            Some("json") => Self::Json,
            Some("raw") => Self::Raw,
            _ => Self::Pretty,
        }
    }
}

/// `sat-cli mux`: print the result as JSON, or the error; exit 0 or 1.
fn run_mux(regtest: bool, sub: &MuxCmd) -> i32 {
    if !regtest {
        eprintln!("error: sat-cli mux is a regtest-only prototype; pass -regtest");
        return 1;
    }
    let result = match sub {
        MuxCmd::Key { secrets } => mux::key(secrets),
        MuxCmd::Tree { leaves } => mux::tree(leaves),
        MuxCmd::Sign {
            tx,
            prevouts,
            input,
            script,
            control,
            secrets,
            hash_type,
            shrincs_state,
        } => mux::sign(&mux::SignArgs {
            tx,
            input: *input,
            prevouts,
            script,
            control,
            secrets,
            hash_type: *hash_type,
            shrincs_state: *shrincs_state,
        }),
    };
    match result {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).expect("json"));
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

#[tokio::main]
async fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let mut normalized = normalize_args(raw_args);

    // `-stdinrpcpass` and `-stdin`, as Core's `CommandLineRPC`
    // (src/bitcoin-cli.cpp) reads them: the RPC password is the first line of
    // standard input (prompted for without echo on a terminal), and `-stdin`
    // then appends every remaining line as one argument, empty lines
    // included. Read before clap parses, so the method itself may come from
    // stdin.
    let stdin_rpcpass = take_flag(&mut normalized, "stdinrpcpass");
    let stdin_args = take_flag(&mut normalized, "stdin");
    // Refused later in any case (`remote::resolve_bearer`); refused here too,
    // so the password is not prompted for or read off a pipe first.
    if stdin_rpcpass
        && normalized
            .iter()
            .any(|a| a == "--rpcbearerfile" || a.starts_with("--rpcbearerfile="))
    {
        eprintln!(
            "error: -rpcbearerfile cannot be combined with -stdinrpcpass: choose one credential"
        );
        std::process::exit(1);
    }
    let (rpcpass_from_stdin, stdin_lines) = if stdin_rpcpass || stdin_args {
        match read_stdin_args(stdin_rpcpass, stdin_args) {
            Ok(read) => read,
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    } else {
        (None, Vec::new())
    };

    // Stdin lines are RPC arguments, never options: they are added to the
    // raw call after clap has parsed the command line, so a line such as
    // `--named` or `--rpcuser=x` is sent as typed, as in Core.
    let parsed = Cli::try_parse_from(&normalized).or_else(|e| {
        use clap::error::ErrorKind;
        // The method itself comes from stdin: parse the command line with a
        // placeholder raw method, replaced below.
        if !stdin_lines.is_empty()
            && matches!(
                e.kind(),
                ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            )
        {
            let mut with_method = normalized.clone();
            with_method.push(STDIN_METHOD_PLACEHOLDER.to_string());
            Cli::try_parse_from(with_method)
        } else {
            Err(e)
        }
    });
    let parsed = parsed.map(|mut cli| {
        if !stdin_lines.is_empty() {
            match &mut cli.command {
                Cmd::Raw(args) => {
                    if args.first().map(String::as_str) == Some(STDIN_METHOD_PLACEHOLDER) {
                        args.clear();
                    }
                    args.extend(stdin_lines);
                }
                _ => {
                    eprintln!("error: -stdin supplies arguments to a raw RPC call only");
                    std::process::exit(1);
                }
            }
        }
        cli
    });

    let cli = match parsed {
        Ok(c) => c,
        Err(e) => {
            // `--version` and `--help` come back as `Err` from
            // `try_parse_from`; clap's `print()` writes the
            // requested output to the right stream and we exit 0.
            // Without this branch the help/version output would be
            // emitted as a parse-error and sat-cli would exit 1.
            use clap::error::ErrorKind;
            if matches!(e.kind(), ErrorKind::DisplayVersion | ErrorKind::DisplayHelp) {
                e.print().ok();
                std::process::exit(0);
            }
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };

    if cli.generate {
        eprintln!(
            "error: -generate is not supported: satd is keyless; use generatetoaddress/generatetodescriptor"
        );
        std::process::exit(1);
    }

    // `policylint` is a pure offline consumer of the policy engine — no RPC, no
    // credentials. Dispatch before any connection setup so it works with no node.
    if let Cmd::Policylint {
        file,
        explain,
        no_advisories,
        allow_dangerous_filters,
    } = &cli.command
    {
        std::process::exit(policylint::run(
            file,
            *explain,
            *no_advisories,
            *allow_dangerous_filters,
        ));
    }

    // `mux` (CHECKSIGMUX prototype) is offline and regtest only.
    if let Cmd::Mux { sub } = &cli.command {
        std::process::exit(run_mux(cli.regtest, sub));
    }

    // `signpsbtwithkey` signs locally and makes no RPC call — handle it before
    // any RPC credential/connection setup so a missing cookie can't block it.
    if let Cmd::SignPsbtWithKey {
        psbt,
        psbt_file,
        gap,
    } = &cli.command
    {
        std::process::exit(run_sign(psbt.as_deref(), psbt_file.as_deref(), *gap));
    }

    // Chain, host, port and credentials: the command line, then the config
    // file, then the chain defaults (see `conf.rs` for the rules).
    let base_datadir = cli.datadir.clone().unwrap_or_else(default_datadir);
    let conf_path = conf::conf_path(cli.conf.as_deref(), &base_datadir);
    let conf_file = match conf::ConfFile::read(&conf_path) {
        Ok(Some(f)) => Some(f),
        Ok(None) if cli.conf.is_some() => {
            eprintln!(
                "error: specified config file \"{}\" could not be opened.",
                conf_path.display()
            );
            std::process::exit(1);
        }
        Ok(None) => None,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let cli_conn = conf::CliConn {
        chain: cli.chain.clone(),
        regtest: cli.regtest,
        testnet: cli.testnet,
        testnet4: cli.testnet4,
        testnet5: cli.testnet5,
        signet: cli.signet,
        rpcconnect: cli.rpcconnect.clone(),
        rpcport: cli.rpcport,
        rpcurl: cli.rpcurl.is_some(),
        rpcuser: cli.rpcuser.clone(),
        // Core's `ForceSetArg("-rpcpassword", ...)`: stdin wins.
        rpcpassword: rpcpass_from_stdin.or_else(|| cli.rpcpassword.clone()),
        rpccookiefile: cli.rpccookiefile.clone(),
        signetchallenge: cli.signetchallenge.clone(),
    };
    let conn = match conf::resolve(&cli_conn, conf_file.as_ref(), &base_datadir, conf_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    // `signpsbtwithsigner` also signs locally (via an external signer process)
    // and makes no RPC call — dispatch before any RPC credential setup.
    if let Cmd::SignPsbtWithSigner {
        psbt,
        psbt_file,
        signer,
        fingerprint,
    } = &cli.command
    {
        std::process::exit(run_sign_with_signer(
            psbt.as_deref(),
            psbt_file.as_deref(),
            signer,
            fingerprint.as_deref(),
            conn.chain.signer_name(),
        ));
    }

    // `-rpcurl` replaces `-rpcconnect` / `-rpcport` / `-rpctls`; a bearer
    // token (`-rpcbearerfile`, else `SATD_RPCBEARER`) replaces the cookie
    // and user/password. Neither changes anything when unused.
    let rpc_url = match cli.rpcurl.as_deref().map(remote::parse_rpc_url).transpose() {
        Ok(u) => u,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    if let Some(u) = &rpc_url {
        let flags = remote::EndpointFlags {
            rpcconnect: cli.rpcconnect.is_some(),
            rpcport: cli.rpcport.is_some(),
            rpctls: cli.rpctls,
        };
        let tls_material = cli.rpccacert.is_some() || cli.rpcclientcert.is_some();
        if let Err(e) = remote::check_url_conflicts(u, flags, tls_material) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
    let bearer = match remote::resolve_bearer(
        cli.rpcbearerfile.as_deref(),
        std::env::var_os(remote::BEARER_ENV),
        remote::CredentialFlags {
            rpcuser: cli.rpcuser.is_some(),
            rpcpassword: cli.rpcpassword.is_some(),
            rpccookiefile: cli.rpccookiefile.is_some(),
            stdinrpcpass: stdin_rpcpass,
        },
    ) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let remote_mode = rpc_url.is_some() || bearer.is_some();

    // A missing cookie is fatal now unless `-rpcwait` is set, in which case
    // it is read again on every attempt: the node writes it as it starts.
    // The value is the whole `Authorization` header.
    let credentials = |fatal: bool| -> Option<zeroize::Zeroizing<String>> {
        if let Some((token, _)) = &bearer {
            return Some(zeroize::Zeroizing::new(format!(
                "Bearer {}",
                token.as_str()
            )));
        }
        let basic = |user: &str, pass: &str| {
            zeroize::Zeroizing::new(format!(
                "Basic {}",
                BASE64.encode(format!("{}:{}", user, pass))
            ))
        };
        match &conn.creds {
            conf::Creds::UserPass(u, p) => Some(basic(u, p)),
            conf::Creds::Cookie(path) => match read_cookie_file(path) {
                Ok((u, p)) => Some(basic(&u, &p)),
                Err(e) if fatal => {
                    eprintln!(
                        "error: Could not locate RPC credentials. No authentication cookie could be found, and RPC password is not set.\n\
                             Cookie file: {}\n\
                             Configuration file: {}\n\
                             {}",
                        path.display(),
                        conn.conf_path.display(),
                        e
                    );
                    std::process::exit(1);
                }
                Err(_) => None,
            },
        }
    };
    let mut auth = credentials(!cli.rpcwait);

    let tls = tls_config::client::ClientTlsOptions {
        enabled: rpc_url.as_ref().map_or(cli.rpctls, |u| u.https),
        ca_cert: cli.rpccacert.clone(),
        client_cert: cli.rpcclientcert.clone(),
        client_key: cli.rpcclientkey.clone(),
    };
    let url = match &rpc_url {
        Some(u) => u.url.clone(),
        None => tls.endpoint(&conn.host, conn.port),
    };
    let (server_host, server_port) = match &rpc_url {
        Some(u) => (u.host.clone(), u.port),
        None => (conn.host.clone(), conn.port),
    };
    let output = OutputFormat::parse(cli.output.as_deref());

    let (method, params) = match &cli.command {
        Cmd::Raw(args) => match convert_raw(args, cli.named) {
            Ok(call) => call,
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        },
        cmd => {
            let (method, params) = resolve_cmd(cmd);
            (method, serde_json::Value::Array(params).to_string())
        }
    };

    // Assembled as text: `params` may carry a key twice (see
    // `convert::convert_named_values`), which a JSON map cannot hold.
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":"sat-cli","method":{},"params":{}}}"#,
        serde_json::Value::String(method),
        params
    );

    // A bad flag combination or unreadable PEM is fatal here rather than
    // per-request: every retry would fail identically, and `-rpcwait` would
    // spin forever on a typo in a path.
    let mut builder = reqwest::Client::builder();
    let client_timeout = cli
        .rpcclienttimeout
        .unwrap_or(DEFAULT_HTTP_CLIENT_TIMEOUT_SECS);
    if client_timeout > 0 {
        builder = builder.timeout(std::time::Duration::from_secs(client_timeout as u64));
    }
    let client = match tls.build(builder) {
        Ok(client) => client,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    // Core's `ConnectAndCallRPC` (src/bitcoin-cli.cpp): under `-rpcwait`, a
    // server that cannot be reached or answers -28 (RPC_IN_WARMUP) is retried
    // once a second until `-rpcwaittimeout` runs out (never, at 0 or less);
    // then, or at once without `-rpcwait`, the last transient error is
    // reported as Core reports it.
    let wait_timeout = cli.rpcwaittimeout.unwrap_or(0);
    // A timeout too large to represent waits forever rather than panicking.
    let deadline = (wait_timeout > 0)
        .then(|| {
            std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(wait_timeout as u64))
        })
        .flatten();
    let transient = |what: String| {
        if cli.rpcwait && deadline.is_none_or(|d| std::time::Instant::now() < d) {
            return;
        }
        eprintln!("error: timeout on transient error: {what}");
        std::process::exit(1);
    };
    let cannot_connect = |e: &reqwest::Error| {
        // Core puts libevent's reason in parentheses; the innermost source
        // is the useful one here (`Connection refused`, a TLS failure).
        let mut cause: &dyn std::error::Error = e;
        while let Some(next) = cause.source() {
            cause = next;
        }
        format!(
            "Could not connect to the server {}:{} ({cause})\n\n\
             Make sure the satd server is running and that you are connecting to the correct RPC port.\n\
             Use \"sat-cli -help\" for more info.",
            server_host, server_port
        )
    };

    loop {
        if auth.is_none() {
            auth = credentials(false);
        }
        // Only `-rpcwait` gets here without credentials: no cookie yet.
        let Some(auth_header) = auth.clone() else {
            transient(format!(
                "Could not locate RPC credentials. No authentication cookie could be found, \
                 and RPC password is not set.\nConfiguration file: {}",
                conn.conf_path.display()
            ));
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        };
        let result = client
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Authorization", auth_header.as_str())
            .body(body.clone())
            .send()
            .await;

        match result {
            Ok(response) => {
                if response.status() == 401 {
                    if bearer.is_some() {
                        eprintln!("error: Authorization failed (bearer token refused)");
                    } else {
                        eprintln!("error: Authorization failed (incorrect rpcuser or rpcpassword)");
                    }
                    std::process::exit(1);
                }
                let status = response.status();

                // The body is read, then parsed, in two steps: a connection
                // that fails while the body is read (reset, `-rpcclienttimeout`)
                // is Core's `CConnectionFailed`, which `-rpcwait` retries; a
                // body that is not JSON is not.
                let bytes = match response.bytes().await {
                    Ok(b) => b,
                    Err(e) => {
                        transient(cannot_connect(&e));
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        continue;
                    }
                };
                let response_body: serde_json::Value = match serde_json::from_slice(&bytes) {
                    Ok(v) => v,
                    // A gateway answers a wrong path, a refused capability
                    // or a rate limit with an HTTP status and a body that
                    // is not JSON-RPC: name the status, as bitcoin-cli
                    // does, rather than the parse error.
                    Err(_) if remote_mode && !status.is_success() => {
                        eprintln!("error: server returned HTTP error {}", status.as_u16());
                        std::process::exit(1);
                    }
                    Err(e) => {
                        eprintln!("error: Failed to parse response: {}", e);
                        std::process::exit(1);
                    }
                };

                if let Some(error) = response_body.get("error")
                    && !error.is_null()
                {
                    let msg = error
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("Unknown error");
                    let code = error.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
                    if cli.rpcwait && code == RPC_IN_WARMUP {
                        transient("server in warmup".to_string());
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        continue;
                    }
                    eprintln!("error code: {}\nerror message:\n{}", code, msg);
                    std::process::exit(1);
                }

                if let Some(result) = response_body.get("result") {
                    render_result(&cli.command, result, &output);
                }
                break;
            }
            Err(e) => {
                if is_connection_error(&e) {
                    transient(cannot_connect(&e));
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
                eprintln!("error: Could not connect to server: {}", e);
                std::process::exit(1);
            }
        }
    }
}

/// Core's `RPC_IN_WARMUP`: the server is up but still loading.
const RPC_IN_WARMUP: i64 = -28;

/// Core's `DEFAULT_HTTP_CLIENT_TIMEOUT` (src/bitcoin-cli.cpp), seconds.
const DEFAULT_HTTP_CLIENT_TIMEOUT_SECS: i64 = 900;

fn is_connection_error(e: &reqwest::Error) -> bool {
    e.is_connect() || e.is_request() || e.is_timeout()
}

/// Read one or more private keys. When stdin is a terminal, prompt without echo
/// (single key). When piped, read newline-separated keys. Key text is held in
/// `Zeroizing` so it is wiped from memory on drop.
fn read_keys() -> Result<zeroize::Zeroizing<Vec<String>>, String> {
    use std::io::{IsTerminal, Read};
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        let key = rpassword::prompt_password("Private key (WIF or xpriv): ")
            .map_err(|e| format!("failed to read key: {e}"))?;
        Ok(zeroize::Zeroizing::new(vec![key]))
    } else {
        let mut buf = zeroize::Zeroizing::new(String::new());
        stdin
            .lock()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        let keys = buf
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        Ok(zeroize::Zeroizing::new(keys))
    }
}

/// Handle `signpsbtwithkey`. Returns the process exit code:
/// `0` all inputs signed, `2` partial (PSBT still emitted), `1` hard error.
fn run_sign(psbt_arg: Option<&str>, psbt_file: Option<&std::path::Path>, gap: u32) -> i32 {
    let psbt_b64 = match resolve_psbt_b64(psbt_arg, psbt_file) {
        Ok(s) => s,
        Err(code) => return code,
    };
    if sign::psbt_version(&psbt_b64) == satd_psbt::PsbtVersion::V2 {
        return run_sign_v2(&psbt_b64, gap);
    }

    let mut psbt = match sign::psbt_from_base64(&psbt_b64) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let (mut wif_keys, mut xprivs) = match read_signing_keys() {
        Ok(keys) => keys,
        Err(code) => return code,
    };

    let summary = sign::sign_psbt(&mut psbt, &wif_keys, &xprivs, gap);
    erase_keys(&mut wif_keys, &mut xprivs);
    emit_result(&psbt, &summary)
}

/// `signpsbtwithkey` for a version 2 PSBT, where signing means taking on BIP
/// 375's Signer duties first: the ECDH shares, their proofs, and the output
/// scripts that follow.
///
/// A partial run is a normal outcome, not an error. A signer holding some of
/// the inputs writes what it can, says which inputs still owe a share, and
/// emits the PSBT for the next one — exit code 2, the same as a partially
/// signed version 0 PSBT.
fn run_sign_v2(psbt_b64: &str, gap: u32) -> i32 {
    // Parse before asking for a key, so a PSBT that was never going to work
    // does not cost the user a key on a terminal first.
    let mut raw = match sign::raw_psbt_from_base64(psbt_b64) {
        Ok(raw) => raw,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let (mut wif_keys, mut xprivs) = match read_signing_keys() {
        Ok(keys) => keys,
        Err(code) => return code,
    };

    let outcome = sign_v2::sign_psbt_v2(&mut raw, &wif_keys, &xprivs, gap);
    erase_keys(&mut wif_keys, &mut xprivs);

    let summary = match outcome {
        Ok(summary) => summary,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    println!("{}", sign::raw_psbt_to_base64(&raw));
    for line in sign_v2::describe(&summary) {
        eprintln!("{line}");
    }
    if summary.complete() {
        0
    } else {
        eprintln!(
            "warning: the PSBT is not finished; it is emitted so the next signer can continue"
        );
        2
    }
}

/// Read the signing keys from stdin and sort them into WIF keys and xprivs.
/// On failure prints the error and returns the exit code to use.
fn read_signing_keys() -> Result<(Vec<bitcoin::PrivateKey>, Vec<bitcoin::bip32::Xpriv>), i32> {
    use std::str::FromStr;

    let key_lines = match read_keys() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return Err(1);
        }
    };
    if key_lines.is_empty() {
        eprintln!("error: no private key provided on stdin");
        return Err(1);
    }

    let mut wif_keys = Vec::new();
    let mut xprivs = Vec::new();
    for line in key_lines.iter() {
        if let Ok(pk) = bitcoin::PrivateKey::from_wif(line) {
            wif_keys.push(pk);
        } else if let Ok(xp) = bitcoin::bip32::Xpriv::from_str(line) {
            xprivs.push(xp);
        } else {
            eprintln!("error: input is neither a valid WIF private key nor an xpriv");
            return Err(1);
        }
    }
    Ok((wif_keys, xprivs))
}

/// Best-effort wipe of the parsed key material before it leaves scope.
///
/// `secp256k1` has no `Zeroize` impl; `non_secure_erase` is its volatile
/// overwrite (same technique as the zeroize crate). Residual copies the
/// compiler or secp's C path may have made are unreachable.
fn erase_keys(wif_keys: &mut [bitcoin::PrivateKey], xprivs: &mut [bitcoin::bip32::Xpriv]) {
    for pk in wif_keys.iter_mut() {
        pk.inner.non_secure_erase();
    }
    for xp in xprivs.iter_mut() {
        xp.private_key.non_secure_erase();
    }
}

/// Handle `signpsbtwithsigner`. Resolves the PSBT, dispatches it to the external
/// signer, and reports on the returned PSBT. Same exit codes as `run_sign`.
fn run_sign_with_signer(
    psbt_arg: Option<&str>,
    psbt_file: Option<&std::path::Path>,
    signer: &str,
    fingerprint: Option<&str>,
    chain: &str,
) -> i32 {
    let psbt_b64 = match resolve_psbt_b64(psbt_arg, psbt_file) {
        Ok(s) => s,
        Err(code) => return code,
    };
    if sign::psbt_version(&psbt_b64) == satd_psbt::PsbtVersion::V2 {
        return run_sign_with_signer_v2(&psbt_b64, signer, fingerprint, chain);
    }
    // Parse the PSBT locally before handing it to the signer; keep it so we can
    // verify the signer didn't alter the transaction.
    let original = match sign::psbt_from_base64(&psbt_b64) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let argv = match signer::parse_signer_argv(signer) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let fp = match signer::resolve_fingerprint(&argv, fingerprint) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let signed_b64 = match signer::signtx(&argv, &fp, chain, &psbt_b64) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let psbt = match sign::psbt_from_base64(&signed_b64) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: signer returned an unparseable PSBT: {e}");
            return 1;
        }
    };

    // A signer must only add signature data — never alter the transaction being
    // signed. Reject a returned PSBT whose unsigned tx differs from what we sent,
    // so a buggy or hostile signer can't substitute a different transaction.
    if psbt.unsigned_tx != original.unsigned_tx {
        eprintln!(
            "error: signer returned a PSBT with a different unsigned transaction; refusing to emit it"
        );
        return 1;
    }

    let summary = sign::summarize(&psbt);
    emit_result(&psbt, &summary)
}

/// `signpsbtwithsigner` for a version 2 PSBT.
///
/// The PSBT goes to the external signer untouched. Refusing it here would be
/// the wrong call: for a silent payment the only party that can compute an
/// ECDH share is the one holding the input's private key, so a device is
/// exactly who should be asked — and `sat-cli` cannot know which devices have
/// learned BIP 375. What it can do is check what comes back.
fn run_sign_with_signer_v2(
    psbt_b64: &str,
    signer: &str,
    fingerprint: Option<&str>,
    chain: &str,
) -> i32 {
    let original = match sign::raw_psbt_from_base64(psbt_b64) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let has_silent_payments = original
        .outputs
        .iter()
        .any(|o| o.contains_type(satd_psbt::keys::output::SP_V0_INFO));
    let original_id = match satd_psbt::V2View::new(&original).and_then(|v| v.unique_id()) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let argv = match signer::parse_signer_argv(signer) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let fp = match signer::resolve_fingerprint(&argv, fingerprint) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let signed_b64 = match signer::signtx(&argv, &fp, chain, psbt_b64) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            if has_silent_payments {
                eprintln!(
                    "note: this PSBT pays a silent payment address, so the signer must                      support BIP 375 to sign it"
                );
            }
            return 1;
        }
    };
    let psbt = match sign::raw_psbt_from_base64(&signed_b64) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: signer returned an unparseable PSBT: {e}");
            return 1;
        }
    };

    // A signer adds signature data; it does not choose the transaction. BIP
    // 370's unique identifier is what to compare, because it ignores the
    // sequence numbers an Updater may legitimately have changed, and BIP 375
    // extends it to cover a silent payment output whose script does not exist
    // yet.
    match satd_psbt::V2View::new(&psbt).and_then(|v| v.unique_id()) {
        Ok(id) if id == original_id => {}
        Ok(_) => {
            eprintln!(
                "error: signer returned a PSBT with a different unsigned transaction; \
                 refusing to emit it"
            );
            return 1;
        }
        Err(e) => {
            eprintln!("error: signer returned a PSBT with no determinable transaction: {e}");
            return 1;
        }
    }

    // A signer may add signature data and, if it speaks BIP 375, ECDH shares
    // and the output scripts that follow. What it may not do is hand back a
    // silent payment output whose script is not what its own shares derive
    // to, or a signature over a transaction whose outputs are still
    // undetermined. Both are checked here, with the same code the node runs,
    // because the device is exactly the party a host cannot take on trust.
    if has_silent_payments && let Err(why) = verify_signer_reply(&original, &psbt) {
        eprintln!("error: {why}");
        return 1;
    }

    let summary = match sign::summarize_v2(&psbt) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    println!("{}", sign::raw_psbt_to_base64(&psbt));
    report_summary(&summary)
}

/// Check what an external signer returned for a silent payment PSBT.
///
/// The DLEQ proofs exist so a host can check a device's share without
/// trusting it, and this is that check. Refusing here rather than emitting is
/// the point: a silent payment paid to the wrong script cannot be recovered,
/// and the next thing that happens to an emitted PSBT is `finalizepsbt`.
///
/// It takes both documents because a proof is only as good as what it is
/// proved against. The shares are proved against each input's public key, and
/// which key an input has comes from the previous output the PSBT claims it
/// spends — evidence the device hands back along with everything else, and
/// which BIP 370's unique identifier does not cover. A device free to restate
/// the prevouts is free to hand back a reply that verifies perfectly against
/// inputs the transaction does not have. So the verifier's view of the inputs
/// has to be the same on both sides.
fn verify_signer_reply(
    original: &satd_psbt::RawPsbt,
    psbt: &satd_psbt::RawPsbt,
) -> Result<(), String> {
    use satd_psbt::sp::{OutputStatus, ScriptState};

    satd_psbt::validate_structure(psbt).map_err(|e| e.to_string())?;
    let view = satd_psbt::V2View::new(psbt).map_err(|e| e.to_string())?;
    let report = satd_psbt::sp::verify(&view, None).map_err(|e| e.to_string())?;

    let sent = satd_psbt::V2View::new(original)
        .and_then(|v| satd_psbt::sp::verify(&v, None))
        .map_err(|e| format!("the PSBT handed to the signer does not verify: {e}"))?;
    if sent.inputs.len() != report.inputs.len() {
        return Err(format!(
            "the signer returned {} inputs against the {} it was given; refusing to emit it",
            report.inputs.len(),
            sent.inputs.len()
        ));
    }
    for (before, after) in sent.inputs.iter().zip(&report.inputs) {
        if before.prevout != after.prevout || before.outpoint != after.outpoint {
            return Err(format!(
                "the signer changed what input {} spends; the ECDH shares are proved \
                 against it, so refusing to emit it",
                after.index
            ));
        }
        // Only a *change* counts. A PSBT the node built names no public key
        // for any input — `createpsbt` has no wallet, and only the party
        // holding the key can say what it is — so a signer that declares the
        // inputs it holds turns a `None` into a `Some`, and that is the
        // signer doing its job. Non-taproot inputs are the common case;
        // refusing this would leave the signer path unable to complete one.
        //
        // It is safe because of the check above: the previous output is
        // pinned to what was sent, and a key is only accepted when it hashes
        // to that output's script, so the key that appears is the only key
        // that could. A previous output that appears is pinned by nothing,
        // which is why that check stays strict in both directions.
        if before.public_key.is_some() && before.public_key != after.public_key {
            return Err(format!(
                "the signer changed the public key bound to input {}; the ECDH shares are \
                 proved against it, so refusing to emit it",
                after.index
            ));
        }
    }

    let signed = view.inputs().any(|i| {
        i.map().contains_type(satd_psbt::keys::input::PARTIAL_SIG)
            || i.map().contains_type(satd_psbt::keys::input::TAP_KEY_SIG)
            || i.map()
                .contains_type(satd_psbt::keys::input::FINAL_SCRIPTWITNESS)
            || i.map()
                .contains_type(satd_psbt::keys::input::FINAL_SCRIPTSIG)
    });

    for output in &report.outputs {
        if output.script_state == ScriptState::Mismatch {
            return Err(format!(
                "the signer set a script for silent payment output {} that is not what its \
                 ECDH shares derive to; refusing to emit it",
                output.index
            ));
        }
        if matches!(
            output.status,
            OutputStatus::InvalidProof | OutputStatus::InvalidInputs | OutputStatus::Unverifiable
        ) {
            return Err(format!(
                "silent payment output {} came back {}{}; refusing to emit it",
                output.index,
                output.status.as_str(),
                output
                    .reason
                    .as_ref()
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default()
            ));
        }
        // A signature commits to the outputs. One added while an output has
        // no script commits to a transaction that is still going to change.
        if signed && output.script_state == ScriptState::Absent {
            return Err(format!(
                "the signer added a signature while silent payment output {} still has no \
                 script; refusing to emit it",
                output.index
            ));
        }
    }
    Ok(())
}

/// Resolve the PSBT base64 from a positional argument or `--psbt-file`. On
/// failure prints the error and returns the exit code to use.
fn resolve_psbt_b64(
    psbt_arg: Option<&str>,
    psbt_file: Option<&std::path::Path>,
) -> Result<String, i32> {
    match (psbt_arg, psbt_file) {
        (Some(s), _) => Ok(s.to_string()),
        (None, Some(p)) => std::fs::read_to_string(p).map_err(|e| {
            eprintln!("error: cannot read PSBT file {}: {e}", p.display());
            1
        }),
        (None, None) => {
            eprintln!("error: provide a PSBT as an argument or via --psbt-file");
            Err(1)
        }
    }
}

/// Print the signed PSBT to stdout and a per-input report to stderr; return the
/// exit code (0 fully signed, 2 partial — PSBT still emitted).
fn emit_result(psbt: &bitcoin::psbt::Psbt, summary: &sign::SignSummary) -> i32 {
    println!("{}", sign::psbt_to_base64(psbt));
    report_summary(summary)
}

/// Print the per-input report to stderr and return the exit code. Shared by
/// the version 0 and version 2 paths so they report identically.
fn report_summary(summary: &sign::SignSummary) -> i32 {
    for (i, outcome) in summary.per_input.iter().enumerate() {
        eprintln!("input {i}: {}", outcome.as_str());
    }
    if summary.complete() {
        0
    } else {
        let unsigned = summary
            .per_input
            .iter()
            .filter(|o| {
                !matches!(
                    o,
                    sign::InputOutcome::Signed | sign::InputOutcome::AlreadyFinal
                )
            })
            .count();
        eprintln!("warning: {unsigned} input(s) not signed; emitted partial PSBT");
        2
    }
}

fn read_cookie_file(path: &std::path::Path) -> Result<(String, String), String> {
    let content =
        std::fs::read_to_string(path).map_err(|e| format!("Cannot read cookie file: {}", e))?;
    let (user, pass) = content
        .trim()
        .split_once(':')
        .ok_or_else(|| "Invalid cookie file format".to_string())?;
    Ok((user.to_string(), pass.to_string()))
}

fn default_datadir() -> PathBuf {
    std::env::var("HOME")
        .map(|h| PathBuf::from(h).join(".bitcoin"))
        .unwrap_or_else(|_| PathBuf::from("/tmp/.bitcoin"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mempool_top_cmd(limit: usize) -> Cmd {
        Cmd::Mempool {
            sub: MempoolCmd::Top { limit },
        }
    }

    #[test]
    fn mempool_top_btc_mode_uses_float_column() {
        // When fees.base is a float (server in default btc mode), the CLI
        // labels the column `fee_btc` and formats with 8 decimal places.
        let body = json!({
            "abc": {
                "vsize": 250u64,
                "weight": 1000u64,
                "time": 0u64,
                "fees": { "base": 0.00012345 },
            },
            "def": {
                "vsize": 100u64,
                "weight": 400u64,
                "time": 0u64,
                "fees": { "base": 0.00100000 },
            },
        });
        let rendered = render_to_string(&mempool_top_cmd(10), &body, &OutputFormat::Pretty);
        assert!(
            rendered.contains("fee_btc"),
            "btc-mode header must say fee_btc, got:\n{}",
            rendered
        );
        // Higher-fee tx sorts first.
        let def_pos = rendered.find("def").expect("def row missing");
        let abc_pos = rendered.find("abc").expect("abc row missing");
        assert!(
            def_pos < abc_pos,
            "higher-feerate (def) row should sort above lower (abc):\n{}",
            rendered
        );
        // Float formatting applied.
        assert!(rendered.contains("0.00100000"));
        // And crucially, no integer sats leaked out.
        assert!(!rendered.contains("fee_sats"));
    }

    #[test]
    fn mempool_top_sats_mode_uses_integer_column() {
        // When fees.base is an integer (server in --rpcdefaultunits=sats
        // mode), the CLI must switch to `fee_sats` and print the raw
        // integer satoshis — NOT format them as a BTC float, which would
        // silently multiply the displayed number by 1e8.
        let body = json!({
            "abc": {
                "vsize": 250u64,
                "weight": 1000u64,
                "time": 0u64,
                "fees": { "base": 12345u64 },
            },
            "def": {
                "vsize": 100u64,
                "weight": 400u64,
                "time": 0u64,
                "fees": { "base": 100000u64 },
            },
        });
        let rendered = render_to_string(&mempool_top_cmd(10), &body, &OutputFormat::Pretty);
        assert!(
            rendered.contains("fee_sats"),
            "sats-mode header must say fee_sats, got:\n{}",
            rendered
        );
        assert!(
            !rendered.contains("fee_btc"),
            "sats-mode must not label the column fee_btc, got:\n{}",
            rendered
        );
        // Raw integer sats appear verbatim.
        assert!(
            rendered.contains("100000") && rendered.contains("12345"),
            "integer sats should be rendered verbatim, got:\n{}",
            rendered
        );
        // Float formatting must NOT appear (the 1e8-shift bug the review caught).
        assert!(
            !rendered.contains("0.00012345"),
            "sats-mode must not format as BTC float (would be 1e8× wrong): {}",
            rendered
        );
    }

    #[test]
    fn mempool_top_limit_truncates() {
        let body = json!({
            "a": {"vsize": 100, "weight": 400, "time": 0, "fees": {"base": 1.0}},
            "b": {"vsize": 100, "weight": 400, "time": 0, "fees": {"base": 2.0}},
            "c": {"vsize": 100, "weight": 400, "time": 0, "fees": {"base": 3.0}},
        });
        let rendered = render_to_string(&mempool_top_cmd(1), &body, &OutputFormat::Pretty);
        // Only the highest-fee row makes it under limit=1.
        assert!(rendered.contains("c"));
        assert!(!rendered.contains("\na  "));
        assert!(!rendered.contains("\nb  "));
    }

    #[test]
    fn node_version_extracts_version_fields() {
        let body = json!({
            "version": 270000,
            "subversion": "/satd:0.1.0/",
            "protocolversion": 70016,
            "localservices": "0000000000000409",
        });
        let cmd = Cmd::Node {
            sub: NodeCmd::Version,
        };
        let rendered = render_to_string(&cmd, &body, &OutputFormat::Pretty);
        assert!(rendered.contains("version:         270000"));
        assert!(rendered.contains("subversion:      /satd:0.1.0/"));
        assert!(rendered.contains("protocolversion: 70016"));
        // Regression against the original bug where this mapped to `uptime`:
        // that would have produced a bare integer. Make sure we're not doing that.
        assert!(
            rendered.trim().parse::<u64>().is_err(),
            "node version must not render as a bare integer; got: {:?}",
            rendered
        );
    }
}

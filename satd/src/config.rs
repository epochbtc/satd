use clap::CommandFactory;
use clap::Parser;
use node::chain::Chain;
use node::events::core_zmq::{CoreZmqNotifier, CoreZmqTopic, DEFAULT_ZMQ_SNDHWM};
use node::mempool::pool::PrevoutMetaLevel;
use node::rpc::allowip::IpAllowEntry;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// The rewritten spelling of `-noconnect`, kept distinct from the *string*
/// `"0"`.
///
/// Core stores a negation as a boolean `false` settings value
/// (`InterpretValue`, `src/common/args.cpp`), and `SettingsSpan` skips back to
/// the last of those. A literal `-connect=0` is stored as the string `"0"`,
/// for which `isFalse()` is false, so `SettingsSpan` skips nothing and Core
/// applies a different rule entirely (`src/init.cpp`: "if `connect.size() != 1
/// || connect[0] != "0"` then these are the outgoing peers"). The two
/// spellings are different values in Core and have to stay different here;
/// folding them together made `-connect=<addr> -connect=0` drain the named
/// peer and silently isolate the node.
///
/// A NUL cannot appear in a `-connect` value an operator could write: the
/// command line is NUL-delimited and the config-file reader stops at the line
/// end, so no path reaches `connect` carrying one.
pub(crate) const CONNECT_NEGATED: &str = "\u{0}noconnect";

/// Sentinel for `-noincludeconf`. Core represents a negated setting in its
/// own settings model; satd's normaliser rewrites to clap flags, so the
/// negation rides as a value no path can name.
pub(crate) const INCLUDECONF_NEGATED: &str = "\u{0}noincludeconf";

/// Sentinel for `-norpcauth`, which discards every `-rpcauth` before it,
/// including the config file's (`SettingsSpan`, as for `-noconnect`).
pub(crate) const RPCAUTH_NEGATED: &str = "\u{0}norpcauth";

/// Sentinel for `-norpccookiefile`: generate no cookie file at all.
pub(crate) const RPCCOOKIEFILE_NEGATED: &str = "\u{0}norpccookiefile";

/// Core's startup error for any `-rpcauth` it cannot use (`InitRPCAuthentication`
/// fails and `StartHTTPServer` reports it this way). The detail goes to the log.
const RPCAUTH_INIT_ERROR: &str = "Unable to start HTTP server. See debug log for details.";

/// DB cache sizing mode. `Fixed(n)` is the Core-compatible static N-MB budget;
/// `Auto { max_mb }` lets the adaptive controller grow/shrink the cache based
/// on system memory pressure, capped at max_mb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbCacheSize {
    Fixed(usize),
    Auto { max_mb: usize },
}

impl DbCacheSize {
    /// Effective budget to start with, in MB. For Auto, this is the max cap —
    /// the controller will shrink from here based on runtime MemAvailable.
    pub fn initial_mb(&self) -> usize {
        match self {
            Self::Fixed(n) => *n,
            Self::Auto { max_mb } => *max_mb,
        }
    }

    pub fn is_auto(&self) -> bool {
        matches!(self, Self::Auto { .. })
    }

    /// Parse Bitcoin-Core-compatible string: either a number (MB) or "auto".
    /// When "auto" is given without an explicit max, the cap is chosen based
    /// on total memory: 50% of MemTotal, or of the process's memory cgroup
    /// limit when that is lower, min 450 MB, max 8192 MB.
    fn parse(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            let default_max_mb = default_auto_max_mb();
            Some(Self::Auto {
                max_mb: default_max_mb,
            })
        } else {
            trimmed.parse::<usize>().ok().map(Self::Fixed)
        }
    }
}

fn default_auto_max_mb() -> usize {
    // Read MemTotal once at config-load time, clamped to the memory cgroup
    // limit (systemd MemoryMax=, a container's --memory) so a confined node
    // does not size its cache for the whole host. When unavailable (non-Linux:
    // /proc/meminfo doesn't exist), fall back to Core's default static
    // budget — NOT a larger value. The adaptive controller will separately
    // detect the missing meminfo and stay inactive. Together this keeps
    // `--dbcache=auto` on non-Linux equivalent to the default `--dbcache=450`,
    // matching the documented "no-op on platforms without /proc/meminfo".
    if let Some(info) = node::memstat::meminfo() {
        let half_gb = (info.total_bytes / 2 / 1_000_000) as usize;
        half_gb.clamp(450, 8192)
    } else {
        450
    }
}

/// Consensus engine selection.
///
/// Controls which script verification engine is used. The default,
/// `cpp-shadow`, runs two independent engines and cross-checks every script;
/// the single-engine modes forgo that cross-check.
/// - `cpp-shadow` *(default)*: both engines, rust authoritative, cpp shadow
/// - `rust-shadow`: both engines, cpp authoritative, rust shadow
/// - `cpp`: Bitcoin Core's C++ interpreter (libbitcoinkernel FFI) only (single engine)
/// - `rust`: pure Rust consensus engine only (single engine)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsensusEngine {
    /// Bitcoin Core's C++ interpreter through libbitcoinkernel, single engine
    /// (no shadow cross-check).
    Cpp,
    /// Pure Rust consensus engine, single engine (no shadow cross-check).
    /// The Rust engine passes Core's script test suite and is shadow-validated
    /// against Bitcoin Core's C++ interpreter across mainnet history; the caution here is
    /// only that single-engine mode forgoes the dual-engine cross-check.
    Rust,
    /// Both engines: cpp is authoritative, rust runs in shadow, mismatches logged.
    RustShadow,
    /// Both engines: rust is authoritative, cpp runs in shadow, mismatches logged (default).
    CppShadow,
}

impl ConsensusEngine {
    fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "cpp" => Some(Self::Cpp),
            "rust" => Some(Self::Rust),
            "rust-shadow" => Some(Self::RustShadow),
            "cpp-shadow" => Some(Self::CppShadow),
            _ => None,
        }
    }
}

impl std::fmt::Display for ConsensusEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cpp => write!(f, "cpp"),
            Self::Rust => write!(f, "rust"),
            Self::RustShadow => write!(f, "rust-shadow"),
            Self::CppShadow => write!(f, "cpp-shadow"),
        }
    }
}

/// Log output format selected at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    /// Human-readable text (default) — matches pre-flag behavior.
    #[default]
    Text,
    /// One JSON object per event. Fields: `timestamp`, `level`,
    /// `target`, `fields.message`, plus any structured fields attached
    /// by the emitting span/event. Stable field names; safe for
    /// log-shipping pipelines.
    Json,
}

impl LogFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" | "plain" | "human" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => Err(format!("unknown log format: {}", other)),
        }
    }
}

/// Named preset that populates several knobs at once. Applied between
/// config-file merging and CLI overrides, so a user-supplied CLI flag
/// always wins over a profile value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Full archival node: `txindex=true`, no pruning, large dbcache.
    Archival,
    /// Home-node pruned build: modest prune target, small dbcache,
    /// lower peer count. Target: Pi / Umbrel / entry-level VPS.
    PrunedHome,
    /// Mining-pool-oriented: higher peer limits, nudged relay policy.
    Mining,
    /// Local regtest development: permissive relay, tight peer limits.
    RegtestDev,
    /// Signet watchtower: low resource, relay-friendly, signet network.
    SignetWatchtower,
}

impl Profile {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "archival" | "archive" => Ok(Self::Archival),
            "pruned-home" | "pruned_home" | "home" => Ok(Self::PrunedHome),
            "mining" | "miner" => Ok(Self::Mining),
            "regtest-dev" | "regtest_dev" | "dev" => Ok(Self::RegtestDev),
            "signet-watchtower" | "signet_watchtower" | "watchtower" => Ok(Self::SignetWatchtower),
            other => Err(format!("unknown profile: {}", other)),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Archival => "archival",
            Self::PrunedHome => "pruned-home",
            Self::Mining => "mining",
            Self::RegtestDev => "regtest-dev",
            Self::SignetWatchtower => "signet-watchtower",
        }
    }

    /// Default field values this profile suggests. Each returned value
    /// has `None` for fields the profile does not care about, so the
    /// normal precedence chain (`cli → file → profile → hardcoded`)
    /// falls through to the next source.
    pub fn defaults(&self) -> ProfileDefaults {
        match self {
            Self::Archival => ProfileDefaults {
                txindex: Some(true),
                prune: Some(0),
                dbcache: Some(8192),
                maxconnections: None,
                minrelaytxfee: None,
                network_regtest: false,
                network_signet: false,
            },
            Self::PrunedHome => ProfileDefaults {
                txindex: None,
                prune: Some(10_000),
                dbcache: Some(450),
                maxconnections: Some(20),
                minrelaytxfee: None,
                network_regtest: false,
                network_signet: false,
            },
            Self::Mining => ProfileDefaults {
                txindex: None,
                prune: Some(0),
                dbcache: Some(2048),
                maxconnections: Some(node::net::manager::DEFAULT_MAX_PEER_CONNECTIONS),
                minrelaytxfee: None,
                network_regtest: false,
                network_signet: false,
            },
            Self::RegtestDev => ProfileDefaults {
                txindex: None,
                prune: Some(0),
                dbcache: Some(450),
                maxconnections: Some(8),
                minrelaytxfee: Some(0),
                network_regtest: true,
                network_signet: false,
            },
            Self::SignetWatchtower => ProfileDefaults {
                txindex: None,
                prune: Some(2_000),
                dbcache: Some(450),
                maxconnections: Some(50),
                minrelaytxfee: None,
                network_regtest: false,
                network_signet: true,
            },
        }
    }
}

/// Esplora authentication scheme. Mirrors `esplora_handlers::EsploraAuth`'s
/// shape but lives here so resolution from CLI/config doesn't require a
/// build-time dependency on the handlers crate (the daemon constructs
/// the runtime `EsploraAuth` from this enum at startup).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum EsploraAuthMode {
    #[default]
    None,
    Cookie,
    UserPass,
}

impl std::str::FromStr for EsploraAuthMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "cookie" => Ok(Self::Cookie),
            "userpass" => Ok(Self::UserPass),
            other => Err(format!(
                "esplora_auth: expected one of none/cookie/userpass, got {other:?}"
            )),
        }
    }
}

/// A single Bitcoin-Core-format rpcauth credential: the line
/// `user:salt$hash` where `hash = hex(HMAC-SHA256(key=salt, msg=password))`.
/// Parsing splits on the first `:` and the first `$`; we deliberately
/// don't allow `:` in the username because Core's rpcauth.py forbids it
/// too (Basic-auth header is `user:pass`, so a `:` in the user breaks
/// the decode).
#[derive(Clone)]
pub struct RpcAuthEntry {
    pub username: String,
    /// The salt EXACTLY as written in the config line. Core's
    /// `share/rpcauth/rpcauth.py` emits a printable hex string and then
    /// uses `salt.encode('utf-8')` as the HMAC key — i.e. the ASCII bytes
    /// of the string, NOT the hex-decoded bytes. We must store and key on
    /// the string verbatim or real Core-generated lines won't verify.
    pub salt: String,
    /// The expected HMAC-SHA256 tag, hex-decoded to 32 raw bytes.
    pub hash: Vec<u8>,
}

/// The salt and the tag together let anyone holding them test password
/// guesses offline, so `Debug` shows the user only.
impl std::fmt::Debug for RpcAuthEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcAuthEntry")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

impl RpcAuthEntry {
    pub fn parse(s: &str) -> Result<Self, String> {
        let raw = s.trim();
        let (user, rest) = raw.split_once(':').ok_or_else(|| {
            format!("invalid --rpcauth entry: expected `user:salt$hash`, got {raw:?}")
        })?;
        if user.is_empty() {
            return Err("invalid --rpcauth entry: empty username".to_string());
        }
        let (salt, hash_hex) = rest.split_once('$').ok_or_else(|| {
            format!(
                "invalid --rpcauth entry for user {user:?}: expected `user:salt$hash`, no `$` separator found"
            )
        })?;
        let salt = salt.trim();
        if salt.is_empty() {
            return Err(format!(
                "invalid --rpcauth entry for user {user:?}: empty salt"
            ));
        }
        let hash = hex::decode(hash_hex.trim()).map_err(|e| {
            format!("invalid --rpcauth entry for user {user:?}: hash is not hex: {e}")
        })?;
        // Sanity: Core's rpcauth.py always produces 32-byte HMAC-SHA256
        // tags. A short tag is almost certainly a typo and would let
        // through trivial collisions.
        if hash.len() != 32 {
            return Err(format!(
                "invalid --rpcauth entry for user {user:?}: hash is {} bytes (hex {} chars); expected 32 bytes (hex 64 chars) for HMAC-SHA256",
                hash.len(),
                hash_hex.trim().len(),
            ));
        }
        Ok(Self {
            username: user.to_string(),
            salt: salt.to_string(),
            hash,
        })
    }
}

/// Filesystem permissions applied to the auto-generated cookie file.
/// Mirrors Bitcoin Core's `-rpccookieperms=<owner|group|all>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CookiePerms {
    /// 0600 — readable by the satd UID only. Core's default.
    #[default]
    Owner,
    /// 0640 — readable by the `satd` group. Lets group members
    /// (operators in the systemd `satd` group) authenticate without
    /// sudo. Matches the `ExecStartPost=chmod 0640` shim that
    /// `satd.service` currently runs after every startup, with the
    /// difference that this mode writes the file with the right perms
    /// in the first place (no brief 0600 window).
    Group,
    /// 0644 — readable by every local user. Only ever sensible on
    /// dedicated boxes where local-process separation isn't a concern.
    All,
}

impl CookiePerms {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "owner" => Ok(Self::Owner),
            "group" => Ok(Self::Group),
            "all" => Ok(Self::All),
            other => Err(format!(
                "invalid --rpccookieperms value {other:?}: expected one of owner/group/all"
            )),
        }
    }

    pub fn as_mode(self) -> u32 {
        match self {
            Self::Owner => 0o600,
            Self::Group => 0o640,
            Self::All => 0o644,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Group => "group",
            Self::All => "all",
        }
    }
}

/// Per-field defaults contributed by a named `Profile`. None means the
/// profile does not opine on this field.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProfileDefaults {
    pub txindex: Option<bool>,
    pub prune: Option<u64>,
    pub dbcache: Option<usize>,
    pub maxconnections: Option<usize>,
    pub minrelaytxfee: Option<u64>,
    pub network_regtest: bool,
    pub network_signet: bool,
}

/// Resolved node configuration after merging CLI args, config file, and defaults.
///
/// `Debug` is written by hand (see the impl below): the struct holds RPC, Tor,
/// Esplora and webhook secrets.
#[derive(Clone)]
pub struct Config {
    pub chain: Chain,
    pub datadir: PathBuf,
    /// Alternative location for `blocks/`. `None` means use the
    /// default `<datadir>/blocks` (or network-suffixed equivalent
    /// like `<datadir>/regtest/blocks`). Mirrors Bitcoin Core's
    /// `-blocksdir=<dir>`.
    pub blocksdir: Option<PathBuf>,
    /// Additional signet seed nodes. Empty = built-in seeds only.
    /// Only consulted on signet.
    pub signet_seed_nodes: Vec<String>,
    /// Custom signet challenge script (BIP 325), parsed from the
    /// `-signetchallenge` hex. `Some` only on signet; when set, the node
    /// validates each block's signet solution against it and derives the
    /// P2P magic from it. `None` = default signet, whose blocks are
    /// validated against the default challenge (or non-signet).
    pub signet_challenge: Option<Vec<u8>>,
    pub rpcport: u16,
    /// Concrete socket addresses the JSON-RPC HTTP listener binds to.
    /// Mirrors Bitcoin Core's `-rpcbind=<addr>[:port]` — repeatable, so
    /// one node can listen on multiple interfaces (e.g. both `127.0.0.1`
    /// and `[::1]`, which is Core's no-flag default). When no operator
    /// value is supplied, defaults to `127.0.0.1:rpcport` only — same
    /// posture as Core when no `-rpcallowip` is configured.
    pub rpcbind: Vec<SocketAddr>,
    /// `rpcbind` holds the defaults (no `-rpcbind` given): 127.0.0.1 and ::1.
    /// A default that cannot be bound is skipped rather than fatal.
    pub rpcbind_is_default: bool,
    /// Per-request source-IP allowlist for the JSON-RPC HTTP listener.
    /// Mirrors Bitcoin Core's `-rpcallowip=<ip|cidr>` — repeatable.
    /// Empty list means loopback only (Core's default). If any
    /// `rpcbind` entry is non-loopback while this list is empty,
    /// `Config::load` refuses to start: that's the misconfiguration
    /// Core specifically guards against.
    pub rpcallowip: Vec<IpAllowEntry>,
    pub rpcuser: Option<String>,
    pub rpcpassword: Option<String>,
    /// Max concurrent in-flight RPC method calls (Bitcoin Core
    /// `-rpcthreads`). Bounds how many requests are serviced at once; the
    /// rest queue up to [`Config::rpc_workqueue`]. Default: 16.
    pub rpc_threads: usize,
    /// Max RPC requests allowed to wait beyond [`Config::rpc_threads`]
    /// before the server sheds load (HTTP 429). Bitcoin Core
    /// `-rpcworkqueue`. Default: 64.
    pub rpc_workqueue: usize,
    /// Per-connection request timeout for the RPC server, in seconds.
    /// Bitcoin Core `-rpcservertimeout`.  A client gets this long to deliver
    /// a complete request — head *and* body — and this long to sit idle
    /// between requests on a keep-alive connection; otherwise the connection
    /// is closed.  Default: 30 (Core's default).  `None` disables the timeout
    /// entirely, which matches the behaviour before this knob was wired.
    pub rpc_server_timeout: Option<std::time::Duration>,
    /// Worker-thread count for the **separate, bounded tokio runtime** that
    /// serves the remotely-consumed *read* surfaces (Esplora, Electrum,
    /// events gRPC, metrics). Isolating these from the consensus/P2P core
    /// runtime means their load can never starve block connection or mempool
    /// acceptance. JSON-RPC and MCP stay on the core runtime (control plane /
    /// block-connecting methods). Default: `max(2, available_parallelism()/4)`.
    pub api_threads: usize,
    /// Opt-in read-only JSON-RPC listener bind addresses
    /// (`-rpcreadonlybind=<addr>[:port]`, repeatable). Non-empty enables a
    /// second listener serving the same methods as `rpcbind` but behind a
    /// read-only filter (reads + mempool submit only) on the bounded API
    /// runtime, so high-volume consumer read traffic can never starve block
    /// connection. Empty (default) = no read-only listener, i.e.
    /// Core-compatible single-listener behavior. Block-connecting and
    /// node-control methods are never served here — they stay on `rpcbind`.
    pub rpc_readonly_bind: Vec<SocketAddr>,
    /// Default TCP port for `rpc_readonly_bind` entries that omit one
    /// (`-rpcreadonlyport`). Default: 8330.
    pub rpc_readonly_port: u16,
    /// Source-IP allowlist for the read-only listener
    /// (`-rpcreadonlyallowip`, repeatable), independent of `rpcallowip`.
    /// Same loopback-only default and non-loopback-requires-allowlist guard.
    pub rpc_readonly_allowip: Vec<IpAllowEntry>,
    /// Max concurrent in-flight calls on the read-only listener
    /// (`-rpcreadonlythreads`). Independent admission budget. Default: same
    /// as `rpc_threads`.
    pub rpc_readonly_threads: usize,
    /// Read-only listener work-queue depth before shedding with HTTP 429
    /// (`-rpcreadonlyworkqueue`). Default: same as `rpc_workqueue`.
    pub rpc_readonly_workqueue: usize,
    /// Optional TLS bind for the read-only listener (`-rpcreadonlytlsbind`).
    /// When set, `rpc_readonly_tls_cert` and `rpc_readonly_tls_key` are
    /// required. Independent of the main listener's `rpctls*`, mirroring the
    /// per-surface TLS shape Esplora/Electrum use. The TLS surface serves the
    /// same read-only-filtered methods on the API runtime.
    pub rpc_readonly_tls_bind: Option<String>,
    pub rpc_readonly_tls_cert: Option<std::path::PathBuf>,
    pub rpc_readonly_tls_key: Option<std::path::PathBuf>,
    /// Require + verify a client certificate on the read-only TLS surface
    /// (`-rpcreadonlymtls`). Requires `rpc_readonly_tls_bind` and
    /// `rpc_readonly_mtls_client_ca`.
    pub rpc_readonly_mtls: bool,
    /// CA bundle that client certs must chain to on the read-only TLS
    /// surface (`-rpcreadonlymtlsclientca`). Required when
    /// `rpc_readonly_mtls = true`.
    pub rpc_readonly_mtls_client_ca: Option<std::path::PathBuf>,
    /// Optional allowlist of client-cert subjects accepted on the read-only
    /// TLS surface (`-rpcreadonlymtlsclientallow`); only meaningful with
    /// mTLS enabled.
    pub rpc_readonly_mtls_client_allow: Vec<String>,
    /// Bitcoin-Core-compatible HMAC-SHA256 RPC credentials. Each entry
    /// is `user:salt$hash` where `hash = hex(HMAC-SHA256(salt, password))`.
    /// Generated by Core's `share/rpcauth/rpcauth.py` — satd consumes
    /// the same format verbatim so a Core operator's existing rpcauth
    /// lines work unchanged. Repeatable so multiple users can be
    /// configured. Coexists with `--rpcuser`/`--rpcpassword` and cookie
    /// auth; any valid credential opens the door.
    pub rpcauth: Vec<RpcAuthEntry>,
    /// Per-user JSON-RPC method allowlists (`-rpcwhitelist`) and the policy
    /// for users without one (`-rpcwhitelistdefault`), with Bitcoin Core's
    /// semantics. Inert (restricts nobody) unless one of the two is set.
    pub rpc_whitelist: node::rpc::whitelist::RpcWhitelist,
    /// Path to the unified-auth bearer-token file (TOML), Core-shaped switch
    /// `authfile=<path>`. `None` (default) keeps today's behavior exactly:
    /// only the Core-compatible cookie/userpass/rpcauth operator path is live.
    /// When set, the TOML token table is loaded at startup (and re-read on
    /// SIGHUP for live revocation) and per-surface participation flags decide
    /// where bearer tokens are honored. Absolute paths only — relative paths
    /// would be ambiguous against the network-suffixed datadir. The file itself
    /// is loaded/validated at startup (see `satd_auth::TokenStore::load`).
    pub authfile: Option<PathBuf>,
    /// Per-surface participation flag: when true, the full read/write JSON-RPC
    /// listeners additionally honor `Authorization: Bearer <token>` (resolving
    /// to a capability-scoped token principal) on top of the Core-compatible
    /// cookie/userpass/rpcauth operator credential. Requires `authfile`. Default
    /// false (operator-only, today's behavior).
    pub rpc_auth_bearer: bool,
    /// Operator-overridable path for the auto-generated cookie file
    /// (Core's `-rpccookiefile`). `None` (default) keeps Core's
    /// `$DATADIR/.cookie` behaviour. Absolute paths only — relative
    /// paths would be ambiguous against the network-suffixed datadir.
    pub rpc_cookie_file: Option<PathBuf>,
    /// `-norpccookiefile`: write no cookie file.
    pub rpc_cookie_disabled: bool,
    /// Filesystem permissions applied to the cookie file when it's
    /// written, matching Core's `-rpccookieperms=<owner|group|all>`.
    /// `Owner` (0600, default) restricts to the satd UID; `Group`
    /// (0640) lets the `satd` group read it (this is what
    /// `satd.service`'s `ExecStartPost=chmod 0640` already does post-
    /// write); `All` (0644) lets every local user read — only ever
    /// sensible on dedicated boxes where local separation isn't a
    /// concern.
    pub rpc_cookie_perms: CookiePerms,
    /// Optional TLS bind. When set, `rpc_tls_cert` and `rpc_tls_key`
    /// MUST also be set. Bitcoin Core's RPC is HTTP-only; this is a
    /// satd-specific addition for operators who want native TLS
    /// without a reverse proxy. Mirrors the Electrum / Esplora TLS
    /// surfaces.
    pub rpc_tls_bind: Option<String>,
    pub rpc_tls_cert: Option<std::path::PathBuf>,
    pub rpc_tls_key: Option<std::path::PathBuf>,
    /// Require mutual TLS on the JSON-RPC TLS listener. Off by
    /// default. When `true`, the listener refuses any client without
    /// a cert validly signed by `rpc_mtls_client_ca`. Strictly
    /// additive — cookie / userpass auth keeps running on top unless
    /// the operator also passes `--rpcdisableauth=1`.
    pub rpc_mtls: bool,
    /// PEM CA bundle used to verify client certificates on the
    /// JSON-RPC TLS surface. Required when `rpc_mtls = true`.
    pub rpc_mtls_client_ca: Option<std::path::PathBuf>,
    /// Optional allowlist of accepted client-cert subject identities
    /// (CN / DNS-SAN, case-insensitive). Empty = any CA-signed cert.
    pub rpc_mtls_client_allow: Vec<String>,
    /// Disable HTTP Basic auth on the JSON-RPC TLS surface. Only
    /// accepted when `rpc_mtls = true` (the mTLS handshake becomes
    /// the only gate on that surface). The plain-HTTP surface is
    /// UNAFFECTED — it always keeps cookie / userpass enforcement so
    /// loopback access stays gated against other local processes.
    pub rpc_disable_auth: bool,
    /// Per-handshake wall-clock timeout on the JSON-RPC TLS surface
    /// (review H2). Defaults to 10 seconds — shorter than the
    /// Electrum / Esplora handshake timeouts (30s) because JSON-RPC
    /// clients are typically local or short-haul; a slow TLS
    /// handshake is more likely a probe than a real client.
    /// Operators behind high-latency links can raise this via
    /// `--rpctlshandshaketimeout`.
    pub rpc_tls_handshake_timeout: u64,
    pub listen: bool,
    /// Bitcoin Core's `-blocksonly`: suppress P2P transaction relay
    /// (advertise relay=false, ignore inbound tx, don't request txs).
    /// Locally submitted (RPC) transactions are still relayed.
    pub blocksonly: bool,
    /// Bitcoin Core's `-v2transport`: offer/accept the BIP 324 v2 encrypted
    /// transport. Defaults to true, matching Bitcoin Core (since v26).
    pub v2transport: bool,
    /// satd-specific `-v2only`: refuse peers that do not speak BIP 324 v2
    /// (drop inbound v1, do not downgrade outbound). Implies `v2transport`.
    /// Defaults to false. Privacy lever — see CORE_DIFFERENCES.md.
    pub v2only: bool,
    pub port: u16,
    pub connect: Vec<String>,
    /// Bitcoin Core's `m_use_addrman_outgoing`: whether the node may open
    /// outbound connections to peers it discovered itself. Any `-connect`
    /// turns it off -- including Core's `-connect=0`, which means "connect to
    /// nothing", not "connect to the address 0".
    pub automatic_outbound: bool,
    /// Operator-declared external addresses (Bitcoin Core's
    /// `-externalip`), resolved to socket addresses. Advertised to peers.
    pub externalip: Vec<SocketAddr>,
    /// `-externalip=<host>.onion[:port]`: a hidden service the operator runs
    /// themselves (configured in `torrc`), advertised as the node's own, as in
    /// Core's documented manual setup.
    pub externalip_onion: Vec<(String, u16)>,
    /// `-whitelist` permission entries by source subnet (NetPermissions).
    pub whitelist: Vec<node::net::permissions::WhitelistEntry>,
    /// Bitcoin Core `-whitelistrelay` (default true): grant the `relay`
    /// permission to whitelisted peers that took the implicit permission
    /// set, so their transactions are relayed even under `-blocksonly`.
    pub whitelist_relay: bool,
    /// Bitcoin Core `-whitelistforcerelay` (default false): grant the
    /// `forcerelay` permission (relay even non-standard / fee-failing
    /// txes) to whitelisted peers with the implicit permission set.
    pub whitelist_force_relay: bool,
    /// `-whitebind` listeners: an extra bind address plus the permissions
    /// granted to peers that connect to it.
    pub whitebind: Vec<(SocketAddr, node::net::permissions::NetPermissions)>,
    /// Path to a Bitcoin Core `-asmap` file. When set, the addrman
    /// buckets by ASN instead of `/16` for eclipse resistance.
    pub asmap: Option<PathBuf>,
    /// `-countryfile`: a MaxMind DB (`.mmdb`) country file for the crawl's
    /// per-country totals; resolved against the datadir like `-asmap`.
    /// `None` (the default) gives no country anywhere. satd-only.
    pub countryfile: Option<PathBuf>,
    pub assumevalid: Option<String>,
    pub assumevalidage: u64,
    /// Stop running once the active-chain tip reaches this height
    /// (matches Bitcoin Core's `-stopatheight`). The node accepts the
    /// block at the target height, then broadcasts graceful shutdown
    /// so RocksDB flushes cleanly. Primary use case is deterministic
    /// testing — e.g. dumping a UTXO snapshot at exactly an AssumeUTXO
    /// anchor height for cross-validation against Core's published
    /// `hash_serialized_3` values. `None` (default, or `0` as in Core) =
    /// run indefinitely.
    pub stopatheight: Option<u32>,
    /// Regtest-only buried-deployment overrides from Core's
    /// `-testactivationheight=name@height` (#548). Parsed and validated
    /// here; `main` installs them into the validation layer before any
    /// block is validated. `None` on every other network (the option is
    /// rejected there, as Core rejects it).
    pub test_activation_overrides: Option<node::validation::script::TestActivationOverrides>,
    /// Regtest-only BIP 9 deployment override from Core's
    /// `-vbparams=deployment:start:end[:min_activation_height]`. Only
    /// `testdummy` is accepted — see the parse site for why `taproot` is
    /// refused rather than accepted and ignored. `None` off regtest (the
    /// option is warned about and dropped there, as Core never reads it).
    pub vbparams_testdummy: Option<node::validation::versionbits::Bip9Deployment>,
    /// Core's `-test=bip94` (regtest only): enforce BIP 94's timewarp guard
    /// on regtest, as testnet4 does. `main` installs it into the validation
    /// layer before any block is validated.
    pub regtest_bip94: bool,
    /// satd's `-test=bip54` (regtest only): enforce BIP 54, the consensus
    /// cleanup, on regtest, as testnet5 does. Core #35793 makes it always
    /// active on regtest; satd keeps it behind this switch until Core
    /// releases it. `main` installs it as it does `regtest_bip94`.
    pub regtest_bip54: bool,
    /// satd's `-test=checksigmux` (regtest only, prototype branch): enforce
    /// P2MR (BIP 360) and CHECKSIGMUX leaves from genesis. Refused unless
    /// `-consensus=rust`, since libbitcoinkernel does not know the rules.
    /// `main` installs it as it does `regtest_bip54`.
    pub regtest_checksigmux: bool,
    /// `-checksigmuxrelay` (prototype): the CHECKSIGMUX schemes, by flag,
    /// this node relays and mines; `None` for every defined scheme. Needs
    /// `-test=checksigmux`. `main` installs it with the switch.
    pub checksigmux_relay: Option<Vec<u8>>,
    /// Core's `-test=addrman` (regtest only): a deterministic address book,
    /// with a fixed slot key and seeded randomness. `main` sets it on the
    /// peer manager before `peers.dat` is read.
    pub test_addrman: bool,
    /// `-mocktime=N`: set the mock clock at startup (regtest only).
    pub mocktime: Option<u64>,
    // Mempool policy
    pub mempoolfullrbf: bool,
    pub maxmempool: usize,
    pub minrelaytxfee: u64,
    pub incrementalrelayfee: u64,
    pub dustrelayfee: u64,
    pub datacarriersize: usize,
    pub datacarrier: bool,
    pub limitancestorcount: usize,
    pub limitdescendantcount: usize,
    /// Core v31's `-limitclustercount`: the acceptance limit over a
    /// transaction's whole connected component. This is what actually gates
    /// admission; `-limitancestorcount` / `-limitdescendantcount` are the
    /// deprecated pre-cluster settings Core now uses only for wallet coin
    /// selection. Default and maximum are both 64 (`txgraph.h`
    /// `MAX_CLUSTER_COUNT_LIMIT`), so the option can only lower it.
    pub limitclustercount: usize,
    /// Core v31's `-limitclustersize`, kvB: the most sigop-adjusted virtual
    /// size one mempool cluster may hold. Default 101.
    pub limitclustersize: u64,
    pub mempoolexpiry: u64,
    /// Core's `-maxtipage`, seconds: a tip older than this keeps the node in
    /// initial block download. Default 24 hours.
    pub maxtipage: i64,
    /// Core's `-minimumchainwork`, big-endian: the work a chain must reach
    /// before the node trusts it as the best header for `-assumevalid` and
    /// header announcements. `None` keeps the network's default.
    pub minimumchainwork: Option<[u8; 32]>,
    /// Core's `-bytespersigop` (default 20): the vbytes each unit of sigop
    /// cost counts as when the mempool prices a transaction
    /// (`GetSigOpsAdjustedWeight`). Startup only, as in Core.
    pub bytespersigop: u32,
    /// Core's `-peertimeout`, seconds: how long a new connection has to
    /// finish its handshake before the inactivity check drops it. Default 60.
    pub peertimeout: i64,
    /// Bitcoin Core's `-persistmempool`: save the mempool to
    /// `<datadir>/<chain>/mempool.dat` on clean shutdown and re-admit
    /// it (re-validated) on startup. Default true, matching Core.
    pub persistmempool: bool,
    pub permitbaremultisig: bool,
    /// Bitcoin Core's `-acceptnonstdtxn`: relay/accept non-standard
    /// transactions (skip the standardness relay checks; consensus rules are
    /// never relaxed). Default false, matching Core.
    pub acceptnonstdtxn: bool,
    /// Path to the transaction-filtering policy file (the DSL ruleset, §8). When
    /// set, the ruleset is compiled and loaded at startup — **fail-loud**: a
    /// parse/typecheck/cost error aborts startup with a file-anchored diagnostic.
    /// Absolute paths only (network-suffixed-datadir ambiguity, like `authfile`).
    /// `None` (default) keeps the engine compiled-out: behavior byte-identical to
    /// today (I8). satd-only; no Bitcoin Core equivalent.
    pub policyfile: Option<PathBuf>,
    /// Byte budget (in MB) for the **quarantine class** (`quarantinemempool`):
    /// held transactions are fee-rate-evicted against this, separately from
    /// `maxmempool`. Inert until a policy quarantines something. satd-only.
    pub quarantinemempool: usize,
    /// Opt out of the strict-by-default Lightning-enforcement danger gate
    /// (§2.5). When false (default), a `policyfile` containing a rule that would
    /// **withhold relay** for an L2 enforcement shape is refused at load
    /// (fatal at startup; last-good kept on SIGHUP). When true, such rules load
    /// with a loud warning. `on template` matches always warn-only. satd-only.
    pub allowdangerousfilters: bool,
    /// `-nap`: publish Node Attestation Protocol attestations. Stores the
    /// attestations submitted over RPC in `<datadir>/nap/attestations.dat`
    /// and enables the NAP RPCs. Default false. satd-only.
    pub nap: bool,
    /// `-napstorerecover`: with `-nap`, a store that does not read back at
    /// startup is moved aside (`attestations.dat` and `attestations.journal`,
    /// each with a `.bad-<unix seconds>` suffix) with a warning and the
    /// publisher starts empty, instead of startup failing.
    /// Default false. satd-only.
    pub napstorerecover: bool,
    /// `-napmaxattestations`: with `-nap`, the most attestations the store
    /// takes; a submission that would add one more is refused. Replacing a
    /// stored one is always allowed. 0 (default) is no limit. satd-only.
    pub napmaxattestations: usize,
    /// `-napaggregator`: collect NAP attestations from publishers over P2P
    /// into `<datadir>/nap/aggregate/aggregate.dat`, and enable
    /// `listnapaggregate`, `getnapreport` and `exportnapsnapshot`.
    /// Independent of `-nap`. Default false. satd-only.
    pub napaggregator: bool,
    /// `-napaggregatormax`: with `-napaggregator`, the most attestations the
    /// collected set holds; past it new `(outpoint, key)` pairs are refused
    /// and counted. Default 1,000,000. satd-only.
    pub napaggregatormax: usize,
    /// `-peersurvey`: open one short survey connection at a time, every
    /// `-peersurveyinterval`, to an address drawn uniformly from the address
    /// book, and keep what each peer showed in `peersurvey.dat`. Default
    /// false. satd-only.
    /// `-altslots` above 0 turns it on unless it was set off (D26).
    pub peersurvey: bool,
    /// The survey is on only because `-altslots` turned it on.
    pub peersurvey_implied: bool,
    /// `-peersurveyinterval`: seconds between survey connections. Default
    /// 60, or 120 when `-altslots` turned the survey on. satd-only.
    pub peersurveyinterval: u64,
    /// `-peersurveyprobes`: with `-peersurvey`, send the vetted probes on
    /// each survey connection before it closes. Default true. satd-only.
    pub peersurveyprobes: bool,
    /// `-crawl`: walk the reachable network with short crawl sessions,
    /// keeping what each address showed in `crawlbook.dat`. Default false.
    /// satd-only. The other `crawl*` fields are its options, checked when
    /// the config was read; [`Config::crawl_config`] hands them over.
    pub crawl: bool,
    /// `-crawlconcurrency`: clearnet crawl sessions open at once.
    pub crawlconcurrency: usize,
    /// `-crawltorconcurrency`: onion crawl sessions open at once.
    pub crawltorconcurrency: usize,
    /// `-crawlrate`: new crawl sessions a second, all networks.
    pub crawlrate: u32,
    /// `-crawlliveness`: seconds between liveness checks of a reachable
    /// address.
    pub crawlliveness: u64,
    /// `-crawlmaxage`: seconds past which an answer's entry is ignored.
    pub crawlmaxage: u64,
    /// `-crawlnet`: the networks the crawl may dial, in canonical names;
    /// empty is every one the node reaches.
    pub crawlnet: Vec<String>,
    /// `-crawlbind`: the crawl's source addresses, at most one per family.
    pub crawlbind: Vec<std::net::IpAddr>,
    /// `-crawlproxy`: the SOCKS5 proxy the crawl's IPv4 and IPv6 dials go
    /// through, an IP address and port.
    pub crawlproxy: Option<std::net::SocketAddr>,
    /// `-crawlseed`: addresses the crawl starts from.
    pub crawlseed: Vec<String>,
    /// `-crawluacomment`: a comment for the crawl's user agent.
    pub crawluacomment: Option<String>,
    /// `-crawlprobes`: send the vetted probes on discovery sessions.
    pub crawlprobes: bool,
    /// `-crawlexportkeyfile`: the keyed export's key, as given; relative
    /// to the network's data directory. `None` is `crawlexport.key` there.
    pub crawlexportkeyfile: Option<std::path::PathBuf>,
    /// `-crawlexportmink`: an ASN with fewer nodes in a keyed export is
    /// `"other"`.
    pub crawlexportmink: u32,
    /// `-peerflagpolicy`: `observe` (default), flags are information only,
    /// or `evict`, inbound peers flagged `C`, `S` or `F` are evicted first
    /// when an inbound slot is needed. satd-only.
    pub peerflagpolicy: String,
    /// `-maxoutboundfullrelay`: the full-relay outbound target out of IBD.
    /// Default 8 (Core's `MAX_OUTBOUND_FULL_RELAY_CONNECTIONS`); above 16
    /// only with `-enable-dangerously-large-outbound-peer-limit`, never
    /// above 64. satd-only.
    pub maxoutboundfullrelay: usize,
    /// `-enable-dangerously-large-outbound-peer-limit`. satd-only.
    pub dangerous_outbound_limit: bool,
    /// `-altslots`: full-relay outbound slots filled by `-altprefer`'s
    /// rules. Default 0. satd-only.
    pub altslots: usize,
    /// `-altprefer`, each rule in its canonical text, in priority order.
    pub altprefer: Vec<String>,
    /// `-altuatrust`: `strict`, `consistent` (default) or `any`.
    pub altuatrust: String,
    /// `-altfillwait`: seconds an alt-slot waits for a match before an
    /// ordinary fallback peer takes it. Default 600.
    pub altfillwait: u64,
    /// `-altrotate`: hours a matched alt-slot peer holds its slot before
    /// another matching candidate replaces it. Default 0 (never).
    pub altrotate: u64,
    /// Bitcoin Core's `-networkactive`: start with P2P networking enabled.
    /// Default true; `-networkactive=0` boots with networking paused (no
    /// inbound accepts, no outbound dials) until `setnetworkactive true`.
    pub networkactive: bool,
    pub txindex: bool,
    /// Address-history index. On by default; disable via
    /// `--addressindex=0` or `-noindex=address`. Backs the native
    /// Electrum and Esplora subsystems.
    pub addressindex: bool,
    /// BIP 352 silent-payment tweak index. **Off by default**; enable
    /// via `--silentpaymentindex=1`. Always compiled (runtime opt-in),
    /// so a node that leaves it off is byte-for-byte unchanged.
    pub silentpaymentindex: bool,
    /// Maximum concurrent per-scripthash status subscriptions. Caps
    /// memory growth from the per-scripthash broadcast registry.
    /// Default [`node_index::config::DEFAULT_MAX_SUBSCRIPTIONS`] (50000):
    /// five Electrum connections at their default cap.
    pub addrindexsubscriptions: usize,
    /// Largest scripthash history the public Electrum and Esplora
    /// surfaces will serve; a busier script is refused. `0` means no
    /// cap. Default 200000 (`node_index::DEFAULT_MAX_HISTORY_ENTRIES`).
    pub addrindexmaxhistory: usize,
    /// Most distinct subscribed scripthashes every connected block
    /// recomputes in full; above it, only those the block touched. `0` is
    /// always the touched ones. Default
    /// [`node_index::config::DEFAULT_MAX_FULL_RECOMPUTE`].
    pub addrindexmaxfullrecompute: usize,
    /// Milliseconds a full recompute spends on the scripthashes the block
    /// did not touch; the rest continue on the next block. `0` is no limit.
    /// Default [`node_index::config::DEFAULT_FULL_RECOMPUTE_BUDGET_MS`].
    pub addrindexfullrecomputebudget: u64,
    /// Native Esplora REST server (see `docs/manual/src/native-protocol-surfaces.md`). On by
    /// default; `--esplora=0` disables. Requires `--addressindex=1`.
    pub esplora: bool,
    /// `host:port` for the Esplora HTTP listener.
    pub esplora_bind: String,
    /// Optional TLS bind. When set, `esplora_tls_cert` and
    /// `esplora_tls_key` MUST also be set. Mirrors the Electrum-server
    /// shape so operators learn one TLS configuration pattern. No
    /// standard Esplora TLS port; `:3001` is a common convention
    /// (one above the plain `:3000`).
    pub esplora_tls_bind: Option<String>,
    /// Path to PEM-encoded TLS certificate for the Esplora server
    /// (operator-supplied; self-signed-on-first-start is deferred,
    /// same stance as Electrum).
    pub esplora_tls_cert: Option<std::path::PathBuf>,
    /// Path to PEM-encoded TLS private key for the Esplora server.
    pub esplora_tls_key: Option<std::path::PathBuf>,
    /// Require mutual TLS on the Esplora TLS listener. Off by default
    /// (backwards-compatible with public-Esplora deployments). When
    /// `true`, both `esplora_tls_bind` and `esplora_mtls_client_ca`
    /// MUST be set; the server refuses any client without a cert
    /// validly signed by the configured CA. Strictly additive — the
    /// existing `esplora_auth` layer still runs on top.
    pub esplora_mtls: bool,
    /// PEM CA bundle used to verify client certificates on the Esplora
    /// TLS surface. Required when `esplora_mtls = true`.
    pub esplora_mtls_client_ca: Option<std::path::PathBuf>,
    /// Optional allowlist of accepted client-cert subject identities
    /// (CN / DNS-SAN, case-insensitive). Empty means "any CA-signed
    /// cert is accepted"; non-empty narrows further.
    pub esplora_mtls_client_allow: Vec<String>,
    /// URL prefix to mount the API under (default `/`; `/api` for
    /// `blockstream.info`-style deployments).
    pub esplora_prefix: String,
    /// Allowed CORS origins. Empty = no CORS.
    pub esplora_cors: Vec<String>,
    /// Per-request handler timeout (seconds).
    pub esplora_request_timeout: u64,
    /// Hard cap on concurrent in-flight Esplora requests.
    pub esplora_max_conns: usize,
    /// Hard cap on open sockets across both Esplora listeners, counted at
    /// accept (idle keep-alive connections included). `max_conns` bounds
    /// requests in flight and never sees a socket that sends nothing;
    /// this one does. `0` disables the cap.
    pub esplora_max_sockets: usize,
    /// `-esploraproxyprotocol`: read a PROXY protocol header at the start
    /// of every Esplora connection and key the per-client limits on it.
    pub esplora_proxy_protocol: bool,
    /// `-esploraratelimit`: requests a second per client key (`0` off;
    /// default 50 with `-esploraproxyprotocol=1`, else 0).
    pub esplora_rate_limit: u32,
    /// `-esploramaxinflightperclient`: requests in flight per client key
    /// (`0` off; default 16 with `-esploraproxyprotocol=1`, else 0).
    pub esplora_max_inflight_per_client: usize,
    /// `-esploramaxsseperclient`: SSE streams per client key (`0` off;
    /// default 8 with `-esploraproxyprotocol=1`, else 0).
    pub esplora_max_sse_per_client: usize,
    /// `-esploraproxybind` (repeatable): extra Esplora listeners that
    /// require a PROXY protocol header, on loopback addresses only. The
    /// other listeners are unchanged by them.
    pub esplora_proxy_binds: Vec<String>,
    /// `-esploraproxyauth`: `inherit` (the default, the server's auth) or
    /// `none`, for the `-esploraproxybind` listeners.
    pub esplora_proxy_auth: esplora_handlers::ProxyBindAuth,
    /// `-esploraratelimit` on the `-esploraproxybind` listeners: the
    /// explicit value, else the PROXY-on default (50).
    pub esplora_proxy_bind_rate_limit: u32,
    /// `-esploramaxinflightperclient` on the `-esploraproxybind` listeners:
    /// the explicit value, else the PROXY-on default (16).
    pub esplora_proxy_bind_max_inflight_per_client: usize,
    /// `-esploramaxsseperclient` on the `-esploraproxybind` listeners: the
    /// explicit value, else the PROXY-on default (8).
    pub esplora_proxy_bind_max_sse_per_client: usize,
    /// `-broadcastratelimit`: transactions a minute one client key may
    /// broadcast through Electrum and Esplora together. Local clients
    /// (loopback, not through a PROXY listener) are exempt. `0` disables.
    pub broadcast_rate_limit: u32,
    /// `-broadcastratelimittotal`: transactions a minute all non-local
    /// clients together may broadcast through Electrum and Esplora. `0`
    /// disables.
    pub broadcast_rate_limit_total: u32,
    /// Hard cap on simultaneously-open SSE streams. Separate from
    /// `esplora_max_conns` because the request concurrency layer
    /// does not bound long-lived streaming bodies (review M2). `0`
    /// disables the cap.
    pub esplora_sse_max_conns: usize,
    /// Authentication scheme: `none` (default), `cookie`, or
    /// `userpass`. `none` matches public-Esplora deployments.
    pub esplora_auth: EsploraAuthMode,
    /// Path to the cookie file used when `esplora_auth = cookie`.
    /// Defaults to the same `.cookie` file as JSON-RPC so a single
    /// credential covers both surfaces.
    pub esplora_cookie_file: Option<std::path::PathBuf>,
    /// `user:pass` for `esplora_auth = userpass`.
    pub esplora_userpass: Option<(String, String)>,
    /// Per-surface participation flag: when true, the Esplora server also honors
    /// `Authorization: Bearer <token>` for tokens holding the `esplora:read`
    /// capability, on top of the legacy `esplora_auth` credential. Requires
    /// `authfile`. Default false.
    pub esplora_auth_bearer: bool,
    /// Native Electrum protocol server (see `docs/manual/src/native-protocol-surfaces.md`).
    /// Off by default; `--electrum=1` enables. Requires
    /// `--addressindex=1` AND a complete `--txindex` for the
    /// confirmed-tx and merkle-proof endpoints. Both invariants
    /// are enforced at startup.
    pub electrum: bool,
    /// `host:port` for the plain-TCP Electrum listener. Defaults to
    /// loopback on port 50001 (Electrum's standard plain-TCP port);
    /// expose via Tor / .onion rather than directly on the LAN per
    /// the operator advice in `docs/manual/src/configuration.md`.
    /// `None` when `-electrumproxybind` is given without `-electrumbind`:
    /// then no plain listener opens.
    pub electrum_bind: Option<String>,
    /// Optional TLS bind. When set, `electrum_tls_cert` and
    /// `electrum_tls_key` MUST also be set. Standard Electrum TLS
    /// port is 50002.
    pub electrum_tls_bind: Option<String>,
    /// Path to PEM-encoded TLS certificate (operator-supplied;
    /// self-signed-on-first-start is deferred).
    pub electrum_tls_cert: Option<std::path::PathBuf>,
    /// Path to PEM-encoded TLS private key.
    pub electrum_tls_key: Option<std::path::PathBuf>,
    /// Require mutual TLS on the Electrum TLS listener. Off by default
    /// (backwards-compatible with electrs). When `true`, both
    /// `electrum_tls_bind` and `electrum_mtls_client_ca` MUST be set;
    /// the server refuses any client without a cert validly signed by
    /// the configured CA. Electrum has no application auth today, so
    /// the mTLS handshake is the only gate.
    pub electrum_mtls: bool,
    /// PEM CA bundle used to verify client certificates on the
    /// Electrum TLS surface. Required when `electrum_mtls = true`.
    pub electrum_mtls_client_ca: Option<std::path::PathBuf>,
    /// Optional allowlist of accepted client-cert subject identities
    /// (CN / DNS-SAN, case-insensitive). Empty means "any CA-signed
    /// cert is accepted"; non-empty narrows further. Repeatable
    /// `--electrummtlsclientallow` or comma-separated.
    pub electrum_mtls_client_allow: Vec<String>,
    /// Hard cap on simultaneously-open connections.
    pub electrum_max_conns: usize,
    /// `-electrummaxconnsperip`: connections one IPv4 address or IPv6 /64
    /// may hold at once (loopback exempt). `0` disables.
    pub electrum_max_conns_per_ip: usize,
    /// `-electrumproxyprotocol`: read a PROXY protocol header at the start
    /// of every Electrum connection and key the per-client limits on it.
    pub electrum_proxy_protocol: bool,
    /// `-electrumratelimit`: requests a second per client key (`0` off;
    /// default 100 with `-electrumproxyprotocol=1`, else 0).
    pub electrum_rate_limit: u32,
    /// `-electrummaxsubsperclient`: scripthash subscriptions per client key
    /// across its connections (`0` off; default 10000 with
    /// `-electrumproxyprotocol=1`, else 0).
    pub electrum_max_subs_per_client: usize,
    /// `-electrumproxybind` (repeatable): extra Electrum listeners that
    /// require a PROXY protocol header, on loopback addresses only.
    pub electrum_proxy_binds: Vec<String>,
    /// `-electrumratelimit` on the `-electrumproxybind` listeners: the
    /// explicit value, else the PROXY-on default (100).
    pub electrum_proxy_bind_rate_limit: u32,
    /// `-electrummaxsubsperclient` on the `-electrumproxybind` listeners:
    /// the explicit value, else the PROXY-on default (10000).
    pub electrum_proxy_bind_max_subs_per_client: usize,
    /// Per-connection scripthash subscription cap.
    pub electrum_max_subs_per_conn: usize,
    /// Per-request timeout (seconds). Wraps the dispatch path
    /// (read → handler → write) and the TLS handshake via
    /// `tokio::time::timeout`; an idle or slow client cannot pin a
    /// connection slot indefinitely. A timed-out dispatch returns
    /// `bad_request("request timed out after Ns")` on the wire.
    pub electrum_request_timeout: u64,
    /// `-electrumidletimeout` (seconds): close a connection that completes
    /// no request line for this long. `0` leaves idle connections open.
    pub electrum_idle_timeout: u64,
    /// Max requests in a single JSON-RPC batch line. Excess batches
    /// are rejected with `bad_request`.
    pub electrum_max_batch_requests: usize,
    /// Most bytes one JSON-RPC batch reply may hold. A batch whose
    /// answers pass it is answered with one `response too large` error.
    pub electrum_max_reply_bytes: usize,
    /// Max txs in a single `blockchain.transaction.broadcast_package`
    /// call. Excess packages are rejected with `bad_request`.
    pub electrum_max_broadcast_package_txs: usize,
    /// TTL (seconds) for the `mempool.get_fee_histogram` cache.
    /// Default 10s — matches `romanz/electrs`. Lower = fresher data
    /// but more CPU per wallet poll cycle.
    pub electrum_fee_histogram_ttl: u64,
    /// Override for `server.banner`. `None` falls back to a default
    /// composed at request time (`format!("powered by satd {}",
    /// version)`).
    pub electrum_banner: Option<String>,
    /// Override for the server name reported by `server.version` and
    /// `server.features.server_version`. `None` reports
    /// `satd-electrs-electrumx-compatible/<version>`.
    ///
    /// The reason the default carries `electrs`: Electrum has no capability
    /// field, so clients feature-detect on this string, and Cake Wallet probes
    /// `blockchain.tweaks.subscribe` only when it contains that substring. The
    /// override exists for operators who would rather not advertise the token
    /// — at the cost of those clients never probing — or who front satd with
    /// tooling that keys off a name of their own.
    ///
    /// An empty value is treated as unset, with a warning: it would otherwise
    /// advertise a nameless server and silently switch every gating client off.
    pub electrum_server_name: Option<String>,
    /// Native Stratum V1 solo-mining server (see `docs/manual/src/stratum.md`).
    /// Off by default; `--stratum=1` enables. Refused on signet, whose blocks
    /// need the network's signing key.
    pub stratum: bool,
    /// `host:port` for the plaintext Stratum listener. Defaults to loopback
    /// on port 3333. A non-loopback address with no TLS listener is refused
    /// unless `stratum_allow_plaintext_remote` is set.
    pub stratum_bind: String,
    /// Optional TLS listener. When set, `stratum_tls_cert` and
    /// `stratum_tls_key` MUST also be set.
    pub stratum_tls_bind: Option<String>,
    /// PEM certificate (or full chain) for the Stratum TLS listener.
    pub stratum_tls_cert: Option<std::path::PathBuf>,
    /// PEM private key for the Stratum TLS listener.
    pub stratum_tls_key: Option<std::path::PathBuf>,
    /// Require a client certificate on the Stratum TLS listener. Requires
    /// `stratum_tls_bind` and `stratum_mtls_client_ca`.
    pub stratum_mtls: bool,
    /// PEM CA bundle for Stratum client certificates.
    pub stratum_mtls_client_ca: Option<std::path::PathBuf>,
    /// Accepted client-certificate CN / DNS-SAN names. Empty accepts any
    /// certificate the CA signed. Repeatable or comma-separated.
    pub stratum_mtls_client_allow: Vec<String>,
    /// Payout address for a miner whose username is not an address on this
    /// network. Validated against the network at load.
    pub stratum_address: Option<String>,
    /// Initial share difficulty. `None` uses the per-network default.
    pub stratum_difficulty: Option<u64>,
    /// Cap on simultaneous Stratum connections across both listeners.
    pub stratum_max_conns: usize,
    /// Accept a non-loopback `stratum_bind` with no TLS listener.
    pub stratum_allow_plaintext_remote: bool,
    /// Stratum V2 listener. Noise-encrypted, so it may bind a non-loopback
    /// address without TLS. Requires `stratum`.
    pub stratum_v2_bind: Option<String>,
    /// Stratum V2 authority key file. `None` means `stratum_v2.key` in the
    /// network datadir.
    pub stratum_v2_key: Option<std::path::PathBuf>,
    /// Channels one Stratum V2 connection may open.
    pub stratum_v2_max_channels: usize,
    /// Serve Stratum V2 Job Declaration on the V2 listener.
    pub stratum_v2_jd: bool,
    /// BIP 158 compact-block-filter index (see
    /// `docs/manual/src/native-protocol-surfaces.md`). Off by default; enable via
    /// `--blockfilterindex=basic` (Bitcoin-Core-compatible spelling)
    /// or `--blockfilterindex=1`. Required for the BIP 157 P2P
    /// service and the `getblockfilter` RPC. Implies an additional
    /// per-block disk write of ~30 KB filter blob + 32-byte header.
    pub blockfilterindex: bool,
    /// Bitcoin Core's `-coinstatsindex`. satd does not implement the
    /// UTXO-set hash index; the flag is accepted for drop-in config
    /// compat and reported as always-synced in `getindexinfo`.
    pub coinstatsindex: bool,
    /// Bitcoin Core's `-txospenderindex` (v31+): `gettxspendingprevout`
    /// looks past the mempool by default. satd answers from the address
    /// index's spend rows, so the flag needs `-addressindex`; like Core,
    /// it is refused with pruning.
    pub txospenderindex: bool,
    /// Whether to advertise `NODE_COMPACT_FILTERS` and answer
    /// `getcfilters` / `getcfheaders` / `getcfcheckpt` over the BIP
    /// 157 P2P service. Off by default. Enabling requires
    /// `--blockfilterindex=basic`; the `Config::load` reconciliation
    /// hard-fails on the conflict.
    pub peerblockfilters: bool,
    pub prune: u64,
    /// Core's `-prune=1`: manual pruning. Nothing is deleted until
    /// `pruneblockchain` asks for it, and `getblockchaininfo` reports the node
    /// as pruned with `automatic_pruning` false.
    pub prune_manual: bool,
    pub reindex: bool,
    pub reindex_chainstate: bool,
    /// satd's `-upgradechainstate`: rebuild the chainstate from the block
    /// files, unprompted, when its schema is older than this binary's or a
    /// previous rebuild did not finish; otherwise nothing. Never downgrades,
    /// and refuses a pruned node. See `node::rebuild_marker`.
    pub upgradechainstate: bool,
    /// Core's `-fastprune`: a 64 KiB block-file size, so pruning a short
    /// test chain actually deletes something.
    pub fastprune: bool,
    /// satd's hidden `-allowteststrip`: register the test-only
    /// `stripopreturns` RPC. Regtest only; refused on any other chain.
    pub allow_test_strip: bool,
    /// satd extension `-pruneopreturn`: strip the payloads of large OP_RETURN
    /// outputs from stored blocks more than this many blocks deep. 0 is off;
    /// otherwise at least 288.
    pub opreturn_prune_depth: u32,
    /// satd extension `-pruneopreturnsize`: the scriptPubKey length, in bytes,
    /// at or above which an OP_RETURN output is stripped.
    pub opreturn_prune_size: u64,
    /// satd extension `-pruneopreturnpeers`: what a node with stripped
    /// blocks serves to peers.
    pub opreturn_prune_peers: node::storage::opreturn_strip::PrunePeers,
    /// satd extension `-restoreopreturns`: download the stripped blocks again
    /// until none is left (plan §11). Refused with any OP_RETURN pruning
    /// option.
    pub restore_opreturns: bool,
    pub check_block_index: bool,
    /// Bitcoin Core's `-blocksxor` (v28+): whether blocks-dir `*.dat`
    /// payloads are XOR-obfuscated with the 8-byte key in `blocks/xor.dat`.
    /// `None` (unset, the default) honors whatever key the dir already
    /// carries — an obfuscated Core v28+ `blocks/` directory reads
    /// transparently, and a fresh dir is initialized plaintext (zero key,
    /// satd's native format). `Some(true)` additionally generates a random
    /// key when initializing a brand-new blocks dir (Core's default
    /// behavior); `Some(false)` demands plaintext and refuses to start on
    /// a dir whose stored key is nonzero (Core parity).
    pub blocksxor: Option<bool>,
    // P2P
    pub maxconnections: usize,
    /// Maximum simultaneous inbound peers from the same source IP
    /// (Core-style flood guard; default 3).
    pub maxinboundperip: usize,
    /// Bitcoin Core's `-inboundrelaypercent` (v32): the share of inbound
    /// slots, 0 to 100, that transaction-relaying peers may hold. Default 50.
    pub inboundrelaypercent: usize,
    /// Bitcoin Core's `-blockreconstructionextratxn`: how many recently seen
    /// transactions that are not in the mempool (replaced, or refused by
    /// policy) are kept for compact block reconstruction. 0 keeps none.
    pub blockreconstructionextratxn: usize,
    /// `-cmpctblockprefill`: prefill the transactions this node lacked when
    /// announcing a block as a `cmpctblock` (Core #35558). Off by default.
    pub cmpctblockprefill: bool,
    /// `-cmpctblockprefillbytes`: the transaction bytes a prefill may carry
    /// beyond the coinbase.
    pub cmpctblockprefillbytes: usize,
    /// Bitcoin Core's `-maxuploadtarget`: soft cap in bytes on historical
    /// block upload per rolling 24h. 0 = unlimited.
    pub max_upload_target: u64,
    /// Every `-bind` listener. Defaults to a single `0.0.0.0:<port>` when no
    /// `-bind` is given.
    pub binds: Vec<BindSpec>,
    /// P2P connection timeout in **milliseconds**, matching Bitcoin
    /// Core's `-timeout` semantics. Defaults to 5000 (5s) when unset.
    /// Parsed via [`parse_timeout_value`] which also accepts the
    /// suffix-disambiguated forms `5s` / `5000ms`.
    #[allow(dead_code)]
    pub timeout: u64,
    pub addnode: Vec<String>,
    /// The BIP 14 user agent this node advertises, already built from
    /// `-uacomment` and validated. Installed process-wide by `main.rs`.
    pub user_agent: String,
    /// One-shot seed peers (Bitcoin Core's `-seednode`, repeatable).
    /// Connected at startup to bootstrap peer discovery, across all
    /// networks (unlike `signet_seed_nodes`, which is signet-only).
    pub seednode: Vec<String>,
    pub dns: bool,
    /// Bitcoin Core's `-dnsseed`: query the DNS seeds for peer
    /// addresses. Default true. satd gates DNS seeding on both `dns`
    /// and `dnsseed`, so either set to false disables it.
    pub dnsseed: bool,
    /// Bitcoin Core's `-discover`: announce to an outbound peer the address
    /// it reports seeing us at. Off by default, where Core's is on.
    pub discover: bool,
    /// Bitcoin Core's `-forcednsseed`: query DNS seeds even when the
    /// address book already has entries. Default false.
    pub forcednsseed: bool,
    /// Bitcoin Core's `-fixedseeds`: allow falling back to the compiled-in
    /// fixed seed list when the address book is empty and DNS seeding is
    /// off. Default true.
    pub fixedseeds: bool,
    pub bantime: u64,
    /// satd extension: seconds between rebroadcasts of unconfirmed local
    /// transactions to peers (0 = auto: randomized 10-15 min, matching
    /// Bitcoin Core). Default 0.
    pub rebroadcastinterval: u64,
    /// satd extension: number of distinct peers that must announce a
    /// locally-broadcast transaction back to this node before it is
    /// considered propagated and rebroadcast stops. Default 1.
    pub broadcastconfirmpeers: u64,
    /// satd extension: announce transactions on Core's random per-peer
    /// timers (true, the default), or to every peer as soon as each is
    /// queued (false), as Core announces to a `noban` peer.
    pub txannouncedelay: bool,
    // Proxy / Tor
    pub proxy: Option<String>,
    /// Bitcoin Core's `-proxyrandomize`: use fresh random SOCKS5 credentials
    /// per outbound connection so Tor isolates each peer on its own circuit.
    /// Default true; only has effect when `-proxy`/`-onion` is set.
    pub proxyrandomize: bool,
    /// Bitcoin Core's `-privatebroadcast`: a locally submitted transaction
    /// is checked, kept out of the mempool and sent only over short-lived
    /// connections through Tor, each to one random peer. Default false.
    pub privatebroadcast: bool,
    pub onion: Option<String>,
    pub torcontrol: Option<String>,
    pub torpassword: Option<String>,
    /// Bitcoin Core's `-listenonion`: create a Tor v3 hidden service
    /// via the control port and accept inbound P2P over it. Resolved
    /// to a single bool at load time — see [`Config::load`] for the
    /// default rule (off, unless `-torcontrol` is set). The control
    /// port address is `torcontrol`, defaulting to `127.0.0.1:9051`.
    pub listenonion: bool,
    /// `-onlynet` as given, for `getconfig`-style dumps and the reload diff.
    pub onlynet: Vec<String>,
    /// `-deprecatedrpc`: deprecated RPC behaviours to bring back. satd knows
    /// `warnings` (#956); other names are warned about and ignored.
    pub deprecatedrpc: Vec<String>,
    /// The networks automatic outbound connections may use, resolved from
    /// `-onlynet` (Core's `g_reachable_nets`).
    pub reachable: node::net::reachable::ReachableNets,
    /// `-onion=0` (`-noonion`): never connect to `.onion`, not even a
    /// manual peer through `-proxy`, as in Core (no `NET_ONION` proxy).
    pub noonion: bool,
    // Mining
    /// `-blockmaxweight`: the cap on a block template's weight, the coinbase
    /// reserve included. Never above `MAX_BLOCK_WEIGHT` (refused at load).
    pub blockmaxweight: usize,
    #[allow(dead_code)]
    pub blockmintxfee: u64,
    /// Core's regtest-only `-blockversion=<n>`: the version stamped on a
    /// template header, for testing forking scenarios.
    pub blockversion: Option<i64>,
    // Misc
    pub pid: Option<String>,
    // Cache — raw budget for the static partition; see `dbcache_mode` for
    // whether the adaptive controller should further adjust it at runtime.
    pub dbcache: usize,
    pub dbcache_mode: DbCacheSize,
    /// Number of IBD prefetch worker threads (default: CPU core count)
    pub prefetch_workers: usize,
    /// Maximum blocks downloaded ahead of the connect cursor during IBD.
    /// "all" = unlimited (u32::MAX), "N%" = percentage of remaining (encoded as 1_000_000_000 + pct),
    /// N = fixed count.
    pub max_ahead: u32,
    /// RocksDB `max_open_files` cap. Bounds the table-reader cache so a
    /// large compaction backlog doesn't pin tens of thousands of SST file
    /// descriptors and their per-SST metadata in memory. `-1` = unlimited
    /// (legacy behavior). Default: 2048.
    pub max_open_files: i32,
    /// Underlying storage class for the chainstate. Selects a set of
    /// RocksDB tunables sized for the media: `Ssd` (default) maxes
    /// background parallelism and uses a large WAL trigger; `Hdd`
    /// reduces concurrency to avoid seek thrash and shortens the WAL
    /// to bound crash-recovery time on slow writes.
    pub storage_profile: node::storage::profile::StorageProfile,
    /// Optional override for `Options::set_max_background_jobs`. When
    /// `None`, the value from `storage_profile` applies. Advanced
    /// users only — the three rocksdb-* overrides interact, and
    /// setting one in isolation can make compaction worse.
    pub rocksdb_background_jobs: Option<i32>,
    /// Optional override for `Options::set_max_subcompactions`. See
    /// `rocksdb_background_jobs` for the cross-knob caveat.
    pub rocksdb_subcompactions: Option<u32>,
    /// Optional override for `Options::set_max_total_wal_size`,
    /// expressed in megabytes for CLI ergonomics. Must be comfortably
    /// larger than the sum of per-CF write buffers (~680 MB on the
    /// stock schema), otherwise flushes are driven by WAL pressure
    /// rather than memtable pressure (the failure mode that caused
    /// the 2026-05-13 disk-fill incident).
    pub rocksdb_wal_mb: Option<u64>,
    /// Interval at which the per-CF pending-compaction diagnostic
    /// logger emits a snapshot. Default: 60s. `0` disables.
    pub compaction_diag_interval_secs: u64,
    /// IBD connector backpressure: pause each loop iteration when the
    /// chainstate's L0 SST count is at or above this value, so RocksDB
    /// compaction has a chance to drain. `0` disables. Default: 64.
    pub ibd_l0_pause_at: u32,
    /// Periodic forced-compaction interval, in seconds. The dedicated
    /// compactor thread wakes this often, checks the chainstate's L0 file
    /// count, and forces a synchronous compaction if it's at or above
    /// `compaction_l0_at`. `0` disables the thread. Default: 1800 (30 min).
    pub compaction_interval_secs: u64,
    /// L0 SST count at or above which the periodic compactor forces a
    /// chainstate compaction. Distinct from `ibd_l0_pause_at` because the
    /// connector reacts every block (so a high threshold avoids constant
    /// micro-pauses) while the compactor runs on a long interval (so a
    /// lower threshold cleans up moderate backlogs that the connector is
    /// tolerating). Default: 16.
    pub compaction_l0_at: u64,
    /// Seconds without chain-tip advancement before the stall watchdog
    /// dumps thread states from `/proc/self/task/*` for post-mortem.
    /// `0` disables the watchdog entirely. Default: 300 (5 min).
    pub stall_watchdog_secs: u64,
    /// Additional seconds after a forensics dump before the watchdog
    /// calls `std::process::abort()` so systemd restarts the unit.
    /// Default: 300 (so total = `stall_watchdog_secs + stall_abort_secs`
    /// = 10 min by default).
    pub stall_abort_secs: u64,
    /// Consensus engine selection.
    pub consensus: ConsensusEngine,
    /// Shadow verification queue capacity (default: 4_194_304).
    pub shadow_queue_size: usize,
    /// Shadow verification queue byte budget in MiB (default: 128; `0` for
    /// no byte bound).
    pub shadow_queue_mb: usize,
    /// Shadow verification worker threads (default: 4).
    pub shadow_workers: usize,
    // MCP server
    pub mcp: bool,
    pub mcp_port: Option<u16>,
    pub mcp_bind: String,
    /// Path to PEM-encoded TLS certificate for the MCP HTTP server. When set
    /// (with `mcp_tls_key`), the MCP listener serves HTTPS. Required for any
    /// non-loopback bind so bearer tokens never cross the wire in cleartext.
    pub mcp_tls_cert: Option<std::path::PathBuf>,
    /// Path to PEM-encoded TLS private key for the MCP HTTP server.
    pub mcp_tls_key: Option<std::path::PathBuf>,
    /// Require mutual TLS on the MCP listener. When `true`, `mcp_tls_cert` /
    /// `mcp_tls_key` and `mcp_mtls_client_ca` MUST be set; clients without a
    /// cert validly signed by the CA are refused. Strictly additive — the
    /// `mcp_auth` bearer layer still runs on top.
    pub mcp_mtls: bool,
    /// PEM CA bundle used to verify client certificates when `mcp_mtls = true`.
    pub mcp_mtls_client_ca: Option<std::path::PathBuf>,
    /// Optional allowlist of accepted client-cert subject identities (CN /
    /// DNS-SAN, case-insensitive). Empty means "any CA-signed cert"; non-empty
    /// narrows further.
    pub mcp_mtls_client_allow: Vec<String>,
    /// Require bearer tokens (`mcp:*` or `mcp:read`) on the MCP HTTP server. Requires
    /// `authfile`. Default false (loopback-trust). Also the precondition for a
    /// non-loopback MCP bind.
    pub mcp_auth: bool,
    /// Permit a non-loopback MCP HTTP bind. Requires `mcp_auth` (and thus
    /// `authfile`). Default false — a non-loopback `mcpbind` without this is
    /// refused at startup, so MCP can never be exposed remotely unauthenticated.
    pub mcp_allow_remote: bool,
    /// Additional `Host` header authorities the MCP listener accepts, on top of
    /// the loopback names (`localhost`, `127.0.0.1`, `::1`) it always allows.
    ///
    /// The MCP transport validates `Host` to blunt DNS rebinding: a browser on
    /// the operator's network can be induced to resolve an attacker-controlled
    /// name to the listener's address, and `Host` is what distinguishes that
    /// request from a legitimate one — TLS does not, because the browser
    /// completes a valid handshake either way. The default list is loopback
    /// only, so a listener reached by hostname answers 403 to every request
    /// until the operator names the hostname here.
    ///
    /// An entry may be a bare host (`node.example`), which matches that host on
    /// any port, or a `host:port` authority (`node.example:8339`), which
    /// matches only that port. Matching is case-insensitive.
    pub mcp_allowed_hosts: Vec<String>,
    // Metrics / health HTTP server (unauthenticated — bind to loopback or firewall)
    pub metricsport: Option<u16>,
    pub metricsbind: String,
    /// Optional TLS listener for the metrics / health / status endpoints,
    /// alongside the plain one. Requires `metricsport` (the plain listener
    /// stays: container healthchecks and local scrapers speak plain HTTP)
    /// and both `metrics_tls_cert` and `metrics_tls_key`. TLS encrypts the
    /// scrape; it does not authenticate it — `metrics_mtls` does that.
    pub metrics_tls_bind: Option<String>,
    /// PEM certificate for the metrics TLS listener.
    pub metrics_tls_cert: Option<std::path::PathBuf>,
    /// PEM private key for the metrics TLS listener.
    pub metrics_tls_key: Option<std::path::PathBuf>,
    /// Require a client certificate signed by `metrics_mtls_client_ca` on
    /// the metrics TLS listener. The only authentication this surface has.
    pub metrics_mtls: bool,
    /// PEM CA bundle for client certificates. Required when `metrics_mtls`.
    pub metrics_mtls_client_ca: Option<std::path::PathBuf>,
    /// Accepted client-cert CN / DNS-SAN values; empty accepts any cert the
    /// CA signed.
    pub metrics_mtls_client_allow: Vec<String>,
    /// Serve the status page (`/status`, `/status.json`, `/status.js`) on the
    /// metrics listener. Requires `metricsport`.
    pub statuspage: bool,
    /// Connection strings the status page shows, one per surface. The page
    /// never derives them from the request, so these are the only ones it has.
    pub statusadvertise: Vec<node::status::Advertised>,
    /// Emit structured `data` payloads (category, suggestion, debug) on
    /// RPC errors. Default off to preserve Bitcoin-Core wire format.
    pub rpc_extended_errors: bool,
    /// Maximum seconds the graceful shutdown flush may take before we
    /// exit anyway. Bounds worst-case hangs on large dbcache flushes.
    pub max_shutdown_secs: u64,
    /// Server-wide default unit for amount serialization in RPC responses.
    /// `Btc` (default) matches Bitcoin Core byte-for-byte; `Sats` emits
    /// integer satoshis (no floating-point precision loss).
    pub rpc_default_units: node::rpc::amounts::AmountUnit,
    /// Log output format. `Text` is human-readable (default); `Json`
    /// emits one JSON object per event for log-shipping pipelines.
    pub log_format: LogFormat,
    /// Prepend a timestamp to each log line (Core `-logtimestamps`,
    /// default true). Disable when journald / the container runtime
    /// already stamps lines, to avoid a redundant timestamp column.
    pub log_timestamps: bool,
    /// Prepend the originating thread name (Core `-logthreadnames`,
    /// default false).
    pub log_thread_names: bool,
    /// Prepend source `file:line` to each log line (Core
    /// `-logsourcelocations`, default false).
    pub log_source_locations: bool,
    /// Bitcoin Core `-debug=<category>` (repeatable). Enables
    /// debug-level tracing for the matching satd subsystem(s). The
    /// special values `1` / `all` enable debug everywhere. See
    /// [`debug_directives`] for the category → tracing-target map.
    pub debug: Vec<String>,
    /// Bitcoin Core `-debugexclude=<category>` (repeatable). Suppresses
    /// debug logging for a category that `debug` would otherwise enable.
    pub debugexclude: Vec<String>,
    /// Bitcoin Core `-loglevel=<level>` / `-loglevel=<category>:<level>`
    /// (**repeatable**, matching Core's `GetArgs("-loglevel")`). A bare
    /// level sets the global tracing verbosity; each `category:level` pair
    /// raises/lowers a single satd subsystem; multiple per-category entries
    /// accumulate. Empty keeps the default (`info`, or `-debug`-derived).
    /// See [`build_env_filter`].
    pub log_level: Vec<String>,
    /// Enforce the hardcoded block-checkpoint set (Core `-checkpoints`,
    /// default true). `-checkpoints=0` disables checkpoint validation —
    /// useful when replaying a known-good chain or testing reorg logic.
    pub enforce_checkpoints: bool,
    /// Bitcoin Core `-allowignoredconf` (default false). When false, an
    /// `includeconf` that resolves to a file satd cannot use produces a
    /// startup warning; when true, that warning is suppressed (the
    /// operator has acknowledged the ignored include).
    pub allow_ignored_conf: bool,
    /// Named profile the operator selected (if any). Informational —
    /// the profile's effects are already baked into the other fields.
    pub profile: Option<Profile>,
    /// Optional HTTP endpoint receiving reorg-event POSTs. None = the
    /// dispatcher is not started.
    pub reorg_webhook: Option<String>,
    /// Optional HMAC-SHA256 secret for `X-Satd-Signature`. If set, the
    /// dispatcher signs each webhook body. Absent = unsigned POSTs.
    pub reorg_webhook_secret: Option<String>,
    /// Bitcoin Core `-blocknotify=<cmd>`: a shell command run on each new
    /// best block, with `%s` replaced by the block hash. `None` = no
    /// dispatcher. Read once at startup (restart to change), like Core.
    pub block_notify: Option<String>,
    /// Bitcoin Core `-alertnotify=<cmd>`: a shell command run on each new
    /// node warning, with `%s` replaced by the warning text. `None` = no
    /// dispatcher. Read once at startup (restart to change), like Core.
    pub alert_notify: Option<String>,
    /// Path to the TOML alertfile describing outbound webhooks. `None` = no
    /// dispatcher. The path is restart-only; the file's *contents* are re-read
    /// on every SIGHUP (the `authfile` model).
    pub alertfile: Option<PathBuf>,
    /// Health detector: raise `tip_stall` after this many seconds with no
    /// connected block. Deliberately not gated on IBD — see
    /// `node::health::check_tip_stall_values`. `0` disables. SIGHUP-live.
    pub alert_tip_stall_seconds: u64,
    /// Health detector: raise `disk_low` below this many MiB free on the
    /// watched data/blocks directory. `0` disables. SIGHUP-live.
    pub alert_disk_free_mb: u64,
    /// Health detector: raise `mempool_congested` at this percentage of the
    /// mempool byte cap. `0` disables. SIGHUP-live.
    pub alert_mempool_full_pct: u64,
    /// Health detector: raise `peer_floor` below this many connected peers.
    /// `0` disables. SIGHUP-live.
    pub alert_peer_floor: u64,
    /// Health detector: emit `deep_reorg` for a reorg at least this many
    /// blocks deep. `0` disables. SIGHUP-live.
    pub alert_reorg_depth: u64,
    /// Bitcoin Core `-startupnotify=<cmd>`: a shell command run once after
    /// the node finishes starting up (no `%s` substitution). `None` = no
    /// hook. The supported alternative is a systemd `ExecStartPost=`.
    pub startup_notify: Option<String>,
    /// Bitcoin Core `-shutdownnotify=<cmd>`: a shell command run once when
    /// the node begins a graceful shutdown, before the final flush (no `%s`
    /// substitution). `None` = no hook. The supported alternative is a
    /// systemd `ExecStopPost=`.
    pub shutdown_notify: Option<String>,
    /// AssumeUTXO `--fast-start`: a snapshot source to download and load
    /// at startup. Either an `https://` URL or a local filesystem path
    /// (optionally `file://`). `None` = disabled. Validated at config
    /// time: plain `http://` and `-prune > 0` are rejected. The snapshot
    /// content is verified against the hardcoded anchor hash at load.
    pub fast_start: Option<String>,
    /// Optional expected SHA-256 (lowercased 64-hex) of the `--fast-start`
    /// snapshot file, checked immediately after download as a fast-fail
    /// guard. Opt-in (no canonical published file digest exists, so there
    /// is no default); the mandatory anchor-hash check at load is the
    /// authoritative integrity gate regardless. Validated at config time
    /// to be 32 bytes of hex and to require `--fast-start`.
    pub fast_start_sha256: Option<String>,
    /// Operator-pinned per-node identifier for the events bus. 32-char
    /// lowercase hex (UUIDv4). `None` = auto-generate and persist to
    /// `<datadir>/node_id` on first start.
    pub events_node_id: Option<String>,
    /// Optional region tag stamped on every events envelope (≤ 8
    /// printable ASCII bytes). Used for geo-correlation across
    /// multi-watcher deployments.
    pub events_region: Option<String>,
    /// `host:port` to bind the events gRPC streaming server. `None`
    /// (default) leaves the gRPC sink disabled. The server speaks the
    /// `satd.events.v1.NodeEventStream` schema; clients open a single
    /// `Subscribe` RPC and consume the stream. The server is
    /// **unauthenticated and unencrypted**; non-loopback bindings are
    /// rejected unless `events_grpc_allow_remote` is also set.
    pub events_grpc_bind: Option<String>,
    /// `--events-grpc-local-bind` (repeatable): extra events gRPC listeners
    /// beside `events_grpc_bind`, serving the same service with the same
    /// auth and the same server-wide caps, but always plain h2c (never TLS,
    /// even when `events_grpc_tls_cert` is set) and on loopback addresses
    /// only. For a gateway or reverse proxy on the same host. Requires
    /// `events_grpc_bind`.
    pub events_grpc_local_binds: Vec<String>,
    /// Permit `events_grpc_bind` to point at a non-loopback address.
    /// Default `false`. Operators must enable this explicitly *and*
    /// place the server behind a firewall, mTLS terminator, or auth
    /// proxy — the gRPC sink itself has no auth or rate limits.
    pub events_grpc_allow_remote: bool,
    /// Per-surface participation flag: when true, every events gRPC `Subscribe`
    /// must present `authorization: Bearer <token>` for a token holding the
    /// `stream:subscribe` capability. Requires `authfile`. Default false
    /// (unauthenticated, loopback-trust — today's behavior).
    pub events_grpc_auth: bool,
    /// Hard cap on simultaneously-open events gRPC connections. A new TCP
    /// connection beyond the cap is dropped at accept. Default: 64. `0`
    /// disables the cap.
    pub events_grpc_max_conns: usize,
    /// Hard cap on concurrent events gRPC `Subscribe` streams across all
    /// connections. A `Subscribe` beyond the cap is rejected with
    /// `RESOURCE_EXHAUSTED`. Default: 256. `0` disables the cap.
    pub events_grpc_max_subscriptions: usize,
    /// Server leaf certificate (PEM) for the events gRPC listener. When set
    /// together with `events_grpc_tls_key`, the `events_grpc_bind` listener
    /// terminates TLS in-process (no separate plaintext + TLS bind — unlike
    /// RPC, the single events bind is upgraded). Mirrors the RPC / Electrum /
    /// Esplora TLS surfaces; a remote bind still requires
    /// `events_grpc_allow_remote` + `events_grpc_auth`.
    pub events_grpc_tls_cert: Option<std::path::PathBuf>,
    /// Server private key (PEM) for the events gRPC listener. Must be set
    /// whenever `events_grpc_tls_cert` is.
    pub events_grpc_tls_key: Option<std::path::PathBuf>,
    /// Require mutual TLS on the events gRPC listener. Off by default. When
    /// `true`, the listener refuses any client without a cert validly signed by
    /// `events_grpc_mtls_client_ca`. Requires the TLS cert/key to be set.
    pub events_grpc_mtls: bool,
    /// PEM CA bundle used to verify client certificates on the events gRPC TLS
    /// surface. Required when `events_grpc_mtls = true`.
    pub events_grpc_mtls_client_ca: Option<std::path::PathBuf>,
    /// Optional allowlist of accepted client-cert subject identities
    /// (CN / DNS-SAN, case-insensitive). Empty = any CA-signed cert. Only
    /// meaningful with `events_grpc_mtls = true`.
    pub events_grpc_mtls_client_allow: Vec<String>,
    /// Per-handshake wall-clock timeout on the events gRPC TLS surface.
    /// Defaults to 30 seconds, matching the Electrum / Esplora streaming
    /// surfaces (long-lived streaming clients, often non-local).
    pub events_grpc_tls_handshake_timeout: u64,
    /// `host:port` to bind the streaming JSON-over-WebSocket + SSE transport
    /// (`--streamws`). `None` (default) leaves it disabled. Serves `/ws`
    /// (bidi JSON: firehose + watch-set control + matches) and `/sse`
    /// (read-only JSON firehose) on a dedicated port, on the API runtime —
    /// never the consensus core. Non-loopback bindings are rejected unless
    /// `streamws_allow_remote` is also set.
    pub streamws_bind: Option<String>,
    /// Permit `streamws_bind` to point at a non-loopback address. Default
    /// `false`. Requires `streamws_auth` (a remote bind must be
    /// authenticated).
    pub streamws_allow_remote: bool,
    /// When true, every streamws connection must present
    /// `authorization: Bearer <token>` for a token holding `stream:subscribe`
    /// (watch additions additionally need `stream:watch` + quota). Requires
    /// `authfile`. Default false (unauthenticated, loopback-trust).
    pub streamws_auth: bool,
    /// Hard cap on simultaneously-open streamws connections (`/ws` + `/sse`
    /// combined). A new connection beyond the cap is rejected with HTTP 503.
    /// Mirrors `events_grpc_max_conns`. Default: 256.
    pub streamws_max_conns: usize,
    /// Hard cap on open sockets on the streamws listener, counted at accept.
    /// `streamws_max_conns` is taken inside the handlers after the request
    /// is parsed, so it never sees a socket that sends nothing; this one
    /// does. `0` disables the cap. Default: 1024.
    pub streamws_max_sockets: usize,
    /// Hard cap on watch-set entries per streamws connection. An add that would
    /// exceed it is shed (the connection stays up). Mirrors
    /// `events_grpc_max_subscriptions` (which is node-wide; this is per-conn).
    /// Default: 256.
    pub streamws_max_subscriptions: usize,
    /// Cap on a single inbound WebSocket message/frame (bytes). Bounds the
    /// `serde_json` parse an authenticated peer can force. Default: 262144
    /// (256 KiB).
    pub streamws_max_message_bytes: usize,
    /// Upper bound on the number of blocks the decoupled watch matcher will
    /// re-scan in one catch-up after it lags behind the chain event broadcast
    /// (see `events::watch`). On a lag the matcher rescans from its last
    /// scanned height to the current tip so watchers do not silently miss
    /// matches; this caps that span so a far-behind matcher cannot stall on an
    /// unbounded rescan. Older blocks beyond the cap are skipped (logged, never
    /// silent); a client can still backfill them via `Subscribe(from_cursor)`.
    /// Default: 10_000. `0` disables the cap (rescan all the way back).
    pub stream_max_resync_blocks: u32,
    /// Minimum allowed bit-length for a privacy-preserving script-prefix watch
    /// (§7.5). A coarser (smaller-`bits`) prefix is a bigger anonymity bucket
    /// but more delivered traffic; this floor bounds the bandwidth/quota a
    /// single prefix can pull. Default: 8.
    pub stream_prefix_min_bits: u32,
    /// Maximum allowed bit-length for a script-prefix watch (§7.5). The
    /// load-bearing privacy bound: capped well short of a full 256-bit
    /// scripthash so a prefix bucket always spans many scripts and cannot
    /// degrade into an exact (leaking) script watch. Also the reference point
    /// for coarseness pricing (a `bits == max` prefix costs one unit). Range
    /// `[stream_prefix_min_bits, 32]`. Default: 32.
    pub stream_prefix_max_bits: u32,
    /// How much per-input prevout metadata the mempool retains at admission for
    /// the streaming watch matcher's spend-side path (`streamprevoutmeta`): see
    /// [`PrevoutMetaLevel`]. `hash` = scripthash only (cheapest, current
    /// behavior); `amount` = + prevout value (enables mempool-input `min_value`);
    /// `full` = + full prevout script (enables chainstate-less prefix-spend
    /// confirmation). Default: `amount`. Lives in the mempool policy, so it is
    /// SIGHUP-reloadable and governs subsequent admissions.
    pub stream_prevout_meta: PrevoutMetaLevel,
    /// ZMQ endpoint string (e.g. `tcp://0.0.0.0:28332`) for the events
    /// PUB-socket sink. `None` = disabled. Topics emitted: `hashtx`,
    /// `hashblock` (Bitcoin Core wire-format compatible), plus
    /// `mpevict`, `mpreplace`, `mpconfirm`, `nodeevent` (JSON
    /// payloads). Per-topic enable/disable lives in the matching
    /// `events_zmq_*` fields.
    pub events_zmq_bind: Option<String>,
    /// Per-topic ZMQ enable flags. `None` = topic enabled by default
    /// (matching Core's behavior — if you bind ZMQ, you get every
    /// topic). Set explicitly to disable.
    pub events_zmq_hashtx: Option<bool>,
    pub events_zmq_hashblock: Option<bool>,
    pub events_zmq_mpevict: Option<bool>,
    pub events_zmq_mpreplace: Option<bool>,
    pub events_zmq_mpconfirm: Option<bool>,
    pub events_zmq_nodeevent: Option<bool>,
    /// Bitcoin Core's `-zmqpub<topic>=<address>` notifiers, in Core's
    /// notifier order: topics alphabetically, then each topic's addresses
    /// in option order. A `unix:` prefix is already rewritten to `ipc://`.
    /// Empty when ZMQ is not configured.
    pub zmq_pub: Vec<(CoreZmqTopic, String)>,
    /// `-zmqpub<topic>hwm` per topic (indexed by [`CoreZmqTopic::index`]),
    /// as Core applies it: default 1000, 0 for unlimited.
    pub zmq_hwm: [i64; 5],
    // No-op compatibility flags (accepted but ignored)
    #[allow(dead_code)]
    pub server: bool,
    #[allow(dead_code)]
    pub daemon: bool,
    /// Operator-facing notes produced during config reconciliation.
    /// Emitted by `main.rs` AFTER the tracing subscriber is
    /// initialized — `Config::from_cli` runs before `tracing` is set
    /// up, so logging from inside the resolver would silently disappear
    /// (round-3 M2). Consumed once by `take_pending_notes`.
    pub pending_notes: Vec<ConfigNote>,
    /// The connection and file caps the descriptor budget may shrink:
    /// those the operator left at their defaults, by option name
    /// (`crate::fd_budget`). A cap set on the command line or in the file
    /// is not here and is budgeted at its value.
    pub caps_at_default: Vec<&'static str>,
}

/// `Config` holds `rpcpassword`, `rpcauth`, `torpassword`, `esplorauserpass`
/// and `reorgwebhooksecret`, so a derived `Debug` would print them wherever a
/// config reached a `{:?}` or a panic message. This one names the network
/// and the data directory and nothing else.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("network", &self.chain.network())
            .field("datadir", &self.datadir)
            .finish_non_exhaustive()
    }
}

/// A typed setting's value from the config file, through `get` (the
/// `file_get` lookup in [`Config::load`]): `Ok(None)` when the file does not
/// set it, an error naming the key and the value when the value does not
/// parse. Every typed setting reads the file through here; the old
/// `.and_then(|v| v.parse().ok())` turned `maxmempool=300MB` into the
/// default without a word.
fn file_value<T: std::str::FromStr>(
    key: &str,
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<T>, String> {
    match get(key) {
        None => Ok(None),
        Some(v) => v.parse().map(Some).map_err(|_| {
            format!("Error reading configuration file: invalid value {v:?} for {key}")
        }),
    }
}

/// `-maxahead`: a block count, `N%` (stored as the sentinel
/// `1_000_000_000 + N`, N capped at 100, resolved when the scheduler is
/// built) or `all` (`u32::MAX`). Anything else is refused rather than read as
/// the default.
fn parse_maxahead(raw: &str) -> Result<u32, String> {
    let invalid = || {
        format!(
            "invalid value {raw:?} for maxahead: expected a block count, \
             a percentage (`N%`) or `all`"
        )
    };
    if raw == "all" {
        Ok(u32::MAX)
    } else if let Some(pct) = raw.strip_suffix('%') {
        let pct: u32 = pct.parse().map_err(|_| invalid())?;
        Ok(1_000_000_000 + pct.min(100))
    } else {
        raw.parse().map_err(|_| invalid())
    }
}

/// An integer option read the way Core's `GetArg<int>` reads an oversized
/// one: a value past `int`'s range saturates to `i32::MAX` / `i32::MIN`
/// (`LocaleIndependentAtoi`, `src/util/strencodings.h`) instead of failing
/// the parse and silently falling back to the default. A value that is not
/// a number at all is `None`, as before.
fn saturating_int_arg(raw: &str) -> Option<i64> {
    use std::num::IntErrorKind;
    match raw.trim().parse::<i64>() {
        Ok(n) => Some(n.clamp(i64::from(i32::MIN), i64::from(i32::MAX))),
        Err(e) => match e.kind() {
            IntErrorKind::PosOverflow => Some(i64::from(i32::MAX)),
            IntErrorKind::NegOverflow => Some(i64::from(i32::MIN)),
            _ => None,
        },
    }
}

/// `--maxconnections` on the command line, saturated as
/// [`saturating_int_arg`] does for the file, so an oversized value reaches
/// the cap (and its warning) instead of a parse error.
fn parse_maxconnections_arg(raw: &str) -> Result<usize, String> {
    match saturating_int_arg(raw) {
        Some(n) => usize::try_from(n)
            .map_err(|_| "-maxconnections must be greater or equal than zero".to_string()),
        None => Err(format!("invalid value '{raw}' for -maxconnections")),
    }
}

/// `-blockversion` on the command line: Core's `GetIntArg<int>`, so a value
/// past `int`'s range saturates instead of failing the parse.
fn parse_blockversion_arg(raw: &str) -> Result<i64, String> {
    saturating_int_arg(raw).ok_or_else(|| format!("invalid value {raw:?} for blockversion"))
}

/// Core v32.1's `-maxconnections` cap (bitcoin/bitcoin#35919,
/// `AppInitParameterInteraction` in `src/init.cpp`): a value above
/// [`node::net::manager::MAX_PEER_CONNECTIONS`] is lowered to it, with
/// Core's warning text.
fn clamp_maxconnections(maxconnections: &mut usize) -> Option<ConfigNote> {
    let cap = node::net::manager::MAX_PEER_CONNECTIONS;
    if *maxconnections <= cap {
        return None;
    }
    let note = ConfigNote {
        level: NoteLevel::Warn,
        message: format!("Reducing -maxconnections from {maxconnections} to {cap}."),
    };
    *maxconnections = cap;
    Some(note)
}

/// A deferred operator-facing note emitted during config load. Its
/// `level` selects the tracing macro in `main.rs`.
#[derive(Debug, Clone)]
pub struct ConfigNote {
    pub level: NoteLevel,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub enum NoteLevel {
    Info,
    Warn,
}

impl Config {
    /// `-addrindexmaxhistory` as the history cap the index surfaces
    /// enforce: `0` (no cap) is `usize::MAX`.
    pub fn address_history_cap(&self) -> usize {
        if self.addrindexmaxhistory == 0 {
            usize::MAX
        } else {
            self.addrindexmaxhistory
        }
    }

    /// Load configuration by merging CLI args → config file → defaults.
    ///
    /// Retained as the canonical entry point (and for the intra-doc links that
    /// reference it); `main` uses [`Config::load_with_cli`] so it can keep the
    /// parsed CLI for SIGHUP reloads.
    #[allow(dead_code)]
    pub fn load() -> Result<Self, String> {
        Self::load_with_cli().map(|(config, _cli)| config)
    }

    /// Like [`Config::load`], but also returns the parsed [`CliArgs`] so the
    /// caller can retain it for the lifetime of the process. The SIGHUP config
    /// reload (`satd::reload`) re-runs [`Config::from_cli`] with this same
    /// `CliArgs`, so CLI flags stay authoritative across reloads and only the
    /// config file is re-read from disk.
    pub fn load_with_cli() -> Result<(Self, CliArgs), String> {
        let raw_args: Vec<String> = std::env::args().collect();
        let double_negatives = double_negative_warnings(&raw_args);
        let normalized = normalize_args(raw_args);
        // Recognized-but-unsupported Core options are skipped with a warning,
        // exactly as the same key in bitcoin.conf would be (drop-in
        // compatibility). Unrecognized options stay in place so clap still
        // rejects typos.
        let (normalized, mut cli_warnings) = filter_unsupported_core_cli_args(normalized)?;
        cli_warnings.extend(double_negatives);
        // Pre-flight: any single-dashed *multi-character* arg that survived
        // normalize_args (which converts known satd flags to `--long`) and
        // filter_unsupported_core_cli_args (which drops/errors on
        // known-Core-but-unsupported flags) is a genuinely unknown Core-style
        // parameter. Catch it here and report it in Bitcoin Core's format
        // ("Error: Error parsing command line arguments: Invalid parameter <arg>")
        // rather than letting clap decompose `-foobar` into short flags (`-f`)
        // and produce a different error message.
        //
        // Single-character flags like `-h` (clap short flags) are exempt: they
        // are legitimate clap short forms that normalize_args doesn't handle.
        // `-flag=value` args (containing `=`) are also multi-character and are
        // caught; the flag name is in the part before `=`.
        {
            let mut past_separator = false;
            for (i, arg) in normalized.iter().enumerate() {
                if i == 0 {
                    continue;
                } // binary name
                if arg == "--" {
                    past_separator = true;
                    continue;
                }
                if past_separator {
                    continue;
                } // after `--`, everything is positional
                if arg.starts_with("--") || !arg.starts_with('-') {
                    continue;
                }
                // The flag part is everything after the dash, up to `=`.
                let flag = &arg[1..];
                let flag_name = flag.split('=').next().unwrap_or(flag);
                // Single-character flags pass through to clap (e.g. `-h`, `-V`).
                if flag_name.len() <= 1 {
                    continue;
                }
                // Multi-character, single-dashed arg that nothing recognised.
                eprintln!("Error: Error parsing command line arguments: Invalid parameter {arg}");
                node::shutdown::exit_now(1);
            }
        }
        let cli = match parse_cli(normalized) {
            Ok(c) => c,
            Err(e) => {
                // `--version` and `--help` come back as `Err` from
                // `try_parse_from`; clap's `print()` writes the
                // requested output to the right stream and we exit
                // 0. Without this, satd treats `--version` /
                // `--help` as a parse error and exits 1.
                use clap::error::ErrorKind;
                if e.kind() == ErrorKind::DisplayVersion {
                    // Bitcoin Core prints `<Client> version <v>`, and tooling
                    // (including its own functional tests) greps for the word
                    // "version". clap's default is `satd <v>`, which does not
                    // contain it.
                    println!("satd version {}", node::VERSION);
                    node::shutdown::exit_now(0);
                }
                if e.kind() == ErrorKind::DisplayHelp {
                    e.print().ok();
                    node::shutdown::exit_now(0);
                }
                // Bitcoin Core reports a bad command line as
                // "Error: Error parsing command line arguments: <detail>".
                // The `Error: ` prefix is required -- test_node.py embeds stderr
                // verbatim into the FailedToStartError message, and Core's tests
                // match on the "Error: Error parsing" shape.
                eprintln!("Error: Error parsing command line arguments: {e}");
                node::shutdown::exit_now(1);
            }
        };
        let mut config = Self::from_cli(cli.clone())?;
        // Emit these ahead of the config-file notes: they explain the command
        // line the operator just typed. `from_cli` stays free of them so the
        // SIGHUP reload path does not replay startup-only warnings.
        for (i, message) in cli_warnings.into_iter().enumerate() {
            config.pending_notes.insert(
                i,
                ConfigNote {
                    level: NoteLevel::Warn,
                    message,
                },
            );
        }
        Ok((config, cli))
    }

    /// Build a `Config` from already-parsed CLI args by merging in the config
    /// file and profile/hardcoded defaults.
    ///
    /// Reload-safety contract — the SIGHUP reload path (`satd::reload`) calls
    /// this on every `kill -HUP`, so it MUST be safe to re-run repeatedly:
    /// - never writes to disk (cookie/PID files are written in `main`, not here),
    /// - never mutates global/process state,
    /// - never calls `process::exit` (bad input returns `Err`, which the reload
    ///   path logs while keeping the running config — so a typo'd or unknown
    ///   key can never crash the daemon),
    /// - never panics on operator input.
    ///
    /// The only side effects are idempotent `eprintln!` warnings; do not add
    /// others.
    pub fn from_cli(cli: CliArgs) -> Result<Self, String> {
        // Resolve named profile (if any). Fields from the profile flow
        // through as a lower-priority default: CLI flags always override,
        // config-file entries override profile, and profile wins only over
        // the hardcoded defaults.
        let profile = cli
            .profile
            .as_ref()
            .map(|p| Profile::parse(p))
            .transpose()?;
        let profile_defaults: ProfileDefaults = profile.map(|p| p.defaults()).unwrap_or_default();

        // Determine datadir (datadir lookup intentionally precedes
        // network resolution because the config file location depends
        // on datadir, and the config file may carry `chain=`).
        let base_datadir = cli.datadir.clone().unwrap_or_else(default_datadir);

        // Determine config file path and parse it.
        let conf_path = cli
            .conf
            .clone()
            .unwrap_or_else(|| base_datadir.join("bitcoin.conf"));
        let mut config_file = if conf_path.exists() {
            Some(ConfigFile::parse_file(&conf_path)?)
        } else {
            None
        };

        // Network resolution. Precedence (highest first):
        //   1. CLI:  --chain=<name>, or --regtest/--testnet/--testnet4/
        //      --testnet5/--signet
        //   2. config file (global scope): chain=<name>, or the bare
        //      selectors regtest=1 / testnet=1 / testnet4=1 / testnet5=1 /
        //      signet=1
        //   3. profile defaults
        //   4. mainnet
        //
        // All CLI selectors outrank all config-file selectors. Bitcoin
        // Core honours the bare `signet=1` / `testnet=1` / `regtest=1` /
        // `testnet4=1` keys in bitcoin.conf as chain selectors, not just
        // `chain=`; satd reads them here so a Core drop-in config selects
        // the right chain instead of silently falling through to mainnet.
        //
        // Refuse to start if --chain conflicts with the older single-
        // network flags: the operator's intent is ambiguous and
        // silently picking one would be the wrong kind of helpful.
        if cli.chain.is_some()
            && (cli.regtest == Some(true)
                || cli.testnet == Some(true)
                || cli.testnet4 == Some(true)
                || cli.testnet5 == Some(true)
                || cli.signet == Some(true))
        {
            return Err(
                "--chain conflicts with --regtest/--testnet/--testnet4/--testnet5/--signet — \
                 pass only one"
                    .to_string(),
            );
        }
        let chain_from_cli = cli.chain.as_deref();
        // `chain=` in the config-file global scope. The section-keyed
        // lookup is intentionally skipped because sections are themselves
        // chain-keyed — a `chain=` line inside `[main]` would be circular.
        let chain_from_file_net: Option<Chain> = config_file
            .as_ref()
            .and_then(|cf| cf.global.get("chain"))
            .and_then(|v: &Vec<String>| v.last())
            .map(|name| parse_chain_name(name))
            .transpose()?;
        // Bare network selectors in the config-file global scope, matching
        // Bitcoin Core. A true value ([`conf_bool`]: `regtest=`, `regtest=1`,
        // `regtest=2`) selects; a false one (`regtest=0`) does not.
        let file_select = |key: &str| -> bool {
            config_file
                .as_ref()
                .and_then(|cf| cf.global.get(key))
                .and_then(|v| v.last())
                .map(|v| conf_bool(v))
                .unwrap_or(false)
        };
        let mut file_bool_net: Option<Chain> = None;
        for (selected, net) in [
            (file_select("regtest"), Chain::Regtest),
            (file_select("testnet"), Chain::Testnet3),
            (file_select("testnet4"), Chain::Testnet4),
            (file_select("testnet5"), Chain::Testnet5),
            (file_select("signet"), Chain::Signet),
        ] {
            if selected {
                match file_bool_net {
                    Some(prev) if prev != net => {
                        return Err(
                            "config file selects more than one network — set only one of \
                             regtest/testnet/testnet4/testnet5/signet (or use chain=)"
                                .to_string(),
                        );
                    }
                    _ => file_bool_net = Some(net),
                }
            }
        }
        // A file that sets both `chain=` and a conflicting bare selector is
        // ambiguous — reject rather than silently honour one.
        if let (Some(cn), Some(bn)) = (chain_from_file_net, file_bool_net)
            && cn != bn
        {
            return Err(
                "config file sets both chain= and a conflicting network selector — set only one"
                    .to_string(),
            );
        }
        // Precedence: CLI --chain > CLI per-net flags > config-file selectors
        // (chain= or bare) > profile defaults > mainnet. The config-file
        // selectors must sit ABOVE the profile defaults so an explicit
        // `chain=`/`signet=1` in the file overrides a network-setting profile
        // (matching "explicit settings override the profile"); they sit BELOW
        // the CLI flags so the command line still wins over the file.
        let chain = if let Some(name) = chain_from_cli {
            parse_chain_name(name)?
        } else if cli.regtest == Some(true) {
            Chain::Regtest
        } else if cli.testnet == Some(true) {
            Chain::Testnet3
        } else if cli.testnet4 == Some(true) {
            Chain::Testnet4
        } else if cli.testnet5 == Some(true) {
            Chain::Testnet5
        } else if cli.signet == Some(true) {
            Chain::Signet
        } else if let Some(net) = chain_from_file_net.or(file_bool_net) {
            net
        } else if profile_defaults.network_regtest {
            Chain::Regtest
        } else if profile_defaults.network_signet {
            Chain::Signet
        } else {
            Chain::Main
        };

        // Section name for the active network. Matches Bitcoin Core's
        // section naming convention so a Core `bitcoin.conf` with
        // `[regtest]` / `[test]` / `[signet]` / `[main]` blocks is
        // picked up correctly. Before this PR, Signet fell through
        // to `[main]` — that silently merged mainnet operator
        // settings into a signet node, a real misconfiguration risk.
        let section = chain.chain_name();

        // Resolve `includeconf` directives now that the active network
        // section is known. Core processes includes from the global
        // scope plus the running network's section; an included file's
        // settings are merged into `config_file` before any `file_get`
        // lookup below sees them. Notes (ignored nested includes) are
        // carried into `pending_notes` for main.rs to emit. A config
        // chain= inside an included file does NOT change the network —
        // network is resolved from the main file + CLI above, matching
        // Core's need to know the chain before section selection.
        // -allowignoredconf (Core, default false): when set, suppress the
        // startup warnings about `includeconf` files satd had to ignore.
        // Resolved here, before include processing, so it can gate those
        // notes. Read from the CLI first, else the config file's default
        // scope (this meta-key is not section-specific).
        let allow_ignored_conf = cli.allowignoredconf.unwrap_or_else(|| {
            config_file
                .as_ref()
                .and_then(|cf| cf.global.get("allowignoredconf").and_then(|v| v.first()))
                .map(|v| conf_bool(v))
                .unwrap_or(false)
        });
        let mut include_notes: Vec<ConfigNote> = Vec::new();
        let skip_includes = cli.includeconf.iter().any(|v| v == INCLUDECONF_NEGATED);
        if let Some(cf) = config_file.as_mut()
            && !skip_includes
        {
            include_notes = cf.resolve_includes(&base_datadir, section)?;
        }
        if allow_ignored_conf {
            include_notes.clear();
        }
        // `-noincludeconf` (and `-noincludeconf=1`) disables include
        // processing rather than naming a file, so it is not the
        // command-line `-includeconf` the gate below refuses. It was applied
        // above, where the includes would have been resolved; here it is
        // filtered out so it does not read as a file the caller named.
        let cli_includeconf: Vec<&String> = cli
            .includeconf
            .iter()
            .filter(|v| *v != INCLUDECONF_NEGATED)
            .collect();

        // Command-line -includeconf is rejected, the same as Bitcoin Core:
        // includes are a config-file-only feature (a command-line include
        // can't be processed before the config file is read), and Core
        // hard-errors rather than starting up having silently dropped a
        // config the operator asked for. This also upholds this stack's
        // rule: every recognised key is honoured or explicitly rejected,
        // never accepted-and-ignored.
        if !cli_includeconf.is_empty() {
            // Format the value exactly as Bitcoin Core does: boolean-like
            // values (`true`/`false`) are bare, file paths are quoted.
            let val = cli_includeconf[0];
            let display_val =
                if val == "true" || val == "false" || val == "1" || val == "0" || val.is_empty() {
                    format!("-includeconf={val}")
                } else {
                    format!("-includeconf=\"{val}\"")
                };
            return Err(format!(
                "Error parsing command line arguments: \
                 -includeconf cannot be used from commandline; {display_val}",
            ));
        }

        // Helper: look up a single-valued key from the config file. The
        // active network section wins over the global scope (Core merges
        // the network-specific section ahead of the default section).
        // Within a scope we take the FIRST occurrence, matching Bitcoin
        // Core's `reverse_precedence` for config-file settings
        // (common/settings.cpp: "Take first assigned value instead of last
        // ... for backwards compatibility in the config file the precedence
        // is reversed for all settings except chain type settings"). Since
        // `includeconf` appends an included file's values *after* the main
        // file's (see `merge_from`), first-wins means the main file always
        // beats an included file for a key set in both — independent of
        // where the `includeconf=` directive sits. The `chain=` selector
        // above is Core's documented exception and keeps last-wins.
        let file_get = |key: &str| -> Option<String> {
            config_file.as_ref().and_then(|cf| {
                cf.sections
                    .get(section)
                    .and_then(|s| s.get(key))
                    .and_then(|v| v.first().cloned())
                    .or_else(|| cf.global.get(key).and_then(|v| v.first().cloned()))
            })
        };

        let file_get_all = |key: &str| -> Vec<String> {
            config_file
                .as_ref()
                .map(|cf| {
                    let mut vals = cf.global.get(key).cloned().unwrap_or_default();
                    if let Some(s) = cf.sections.get(section)
                        && let Some(sv) = s.get(key)
                    {
                        vals.extend(sv.iter().cloned());
                    }
                    vals
                })
                .unwrap_or_default()
        };

        // Which descriptor-budgeted caps were left at their defaults: set
        // neither on the command line nor by a value in the file that
        // parses, as each one's resolution below reads it.
        let caps_at_default: Vec<&'static str> = {
            let in_file = |key: &str, signed: bool| {
                file_get(key).is_some_and(|v| {
                    if signed {
                        v.parse::<i32>().is_ok()
                    } else {
                        v.parse::<usize>().is_ok()
                    }
                })
            };
            [
                ("maxopenfiles", cli.maxopenfiles.is_some(), true),
                ("esploramaxsockets", cli.esploramaxsockets.is_some(), false),
                ("esploramaxconns", cli.esploramaxconns.is_some(), false),
                ("esplorasseconns", cli.esplorasseconns.is_some(), false),
                ("electrummaxconns", cli.electrummaxconns.is_some(), false),
                (
                    "stratummaxconns",
                    cli.stratum_args.stratummaxconns.is_some(),
                    false,
                ),
                (
                    "eventsgrpcmaxconns",
                    cli.events_grpc_max_conns.is_some(),
                    false,
                ),
                (
                    "streamwsmaxsockets",
                    cli.streamws_max_sockets.is_some(),
                    false,
                ),
                ("streamwsmaxconns", cli.streamws_max_conns.is_some(), false),
            ]
            .into_iter()
            .filter(|(key, on_cli, signed)| !on_cli && !in_file(key, *signed))
            .map(|(key, _, _)| key)
            .collect()
        };

        // Merge: CLI > config file > defaults
        let rpcport = cli
            .rpcport
            .or(file_value("rpcport", &file_get)?)
            .unwrap_or_else(|| default_rpc_port(chain));

        // --rpcbind resolution: command line, then config file
        // (`merge_list`); if neither, single default loopback. Each entry
        // is `addr[:port]` per Bitcoin Core; bare addresses inherit
        // `rpcport`. Resolved to concrete `SocketAddr`s here so the
        // server-side binding code doesn't have to re-parse.
        let rpcbind_raw: Vec<String> =
            merge_list(cli.rpcbind.clone(), file_get_all("rpcbind"), None);
        let mut rpcbind: Vec<SocketAddr> = Vec::new();
        let rpcbind_is_default = rpcbind_raw.is_empty();
        if rpcbind_is_default {
            // Core's default with no -rpcbind: both loopbacks, 127.0.0.1 and
            // ::1 (`HTTPBindAddresses`). Both are loopback-only, so neither
            // opens the server to the network. A host without IPv6 cannot
            // bind ::1; `main` drops it there, as Core carries on when one of
            // its defaults fails to bind.
            rpcbind.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), rpcport));
            rpcbind.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), rpcport));
        } else {
            for entry in &rpcbind_raw {
                if rpcbind_port_is_invalid(entry) {
                    return Err(format!("Invalid port specified in -rpcbind: '{entry}'"));
                }
                let parsed = parse_rpcbind_entry(entry, rpcport)
                    .map_err(|e| format!("invalid --rpcbind value {entry:?}: {e}"))?;
                rpcbind.push(parsed);
            }
        }

        // --rpcallowip resolution: command line, then config file.
        // Defer the "non-loopback bind requires non-empty allowlist"
        // check until both are parsed so the operator gets one clear
        // error message instead of two.
        let rpcallowip_raw: Vec<String> =
            merge_list(cli.rpcallowip.clone(), file_get_all("rpcallowip"), None);
        let mut rpcallowip: Vec<IpAllowEntry> = Vec::new();
        // satd has no CJDNS transport, so `-cjdnsreachable` does one thing
        // here, the thing Core does to the RPC allowlist: with it set, an
        // address in fc00::/8 is a CJDNS address rather than RFC4193, and
        // Core refuses an RFC4193 subnet (L bit clear) in `-rpcallowip`.
        let cjdnsreachable_setting = cli
            .cjdnsreachable
            .or_else(|| file_get("cjdnsreachable").map(|v| conf_bool(&v)));
        // Core's `IsArgSet("-cjdnsreachable")`, for `-onlynet=cjdns` below.
        let cjdnsreachable_set = cjdnsreachable_setting.is_some();
        let cjdnsreachable = cjdnsreachable_setting.unwrap_or(false);
        for entry in &rpcallowip_raw {
            let parsed = IpAllowEntry::parse(entry)?;
            if cjdnsreachable && parsed.is_cjdns_range() {
                return Err(format!(
                    "Invalid -rpcallowip subnet specification: {entry}. Valid values are a single IP \
                     (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0), a network/CIDR \
                     (e.g. 1.2.3.4/24), all ipv4 (0.0.0.0/0), or all ipv6 (::/0). RFC4193 is allowed \
                     only if -cjdnsreachable=0."
                ));
            }
            rpcallowip.push(parsed);
        }

        // Core's gate against accidental exposure: if any rpcbind is
        // non-loopback AND no rpcallowip is set, refuse to start. This
        // is the configuration where a Core operator would also see
        // `Cannot obtain a lock on data directory` style errors —
        // satd is more explicit about the why.
        let any_non_loopback = rpcbind.iter().any(|a| !a.ip().is_loopback());
        if any_non_loopback && rpcallowip.is_empty() {
            let exposed: Vec<String> = rpcbind
                .iter()
                .filter(|a| !a.ip().is_loopback())
                .map(|a| a.to_string())
                .collect();
            return Err(format!(
                "--rpcbind on non-loopback address(es) {exposed:?} requires at least one \
                --rpcallowip entry. Add `--rpcallowip=<ip-or-cidr>` (or the matching \
                `rpcallowip=` line in bitcoin.conf) so the JSON-RPC server isn't open \
                to every IP that can reach the bind interface. This matches Bitcoin \
                Core's behavior."
            ));
        }

        // --rpcauth resolution: command line, then config file (see
        // `merge_list`). A `-norpcauth` discards the entries before it, and
        // the config file's unless an entry follows it.
        let rpcauth_raw: Vec<String> = merge_list(
            cli.rpcauth.clone(),
            file_get_all("rpcauth"),
            Some(RPCAUTH_NEGATED),
        );
        let mut rpcauth: Vec<RpcAuthEntry> = Vec::new();
        for entry in &rpcauth_raw {
            // Core refuses to start on an empty or malformed `-rpcauth`, with
            // a generic message and the reason in the log.
            match RpcAuthEntry::parse(entry) {
                Ok(parsed) => rpcauth.push(parsed),
                Err(detail) => {
                    println!("Invalid -rpcauth argument. {detail}");
                    return Err(RPCAUTH_INIT_ERROR.to_string());
                }
            }
        }

        // Resolved in a helper, to keep this function's debug-build stack
        // frame from growing.
        let rpc_whitelist =
            resolve_rpc_whitelist(cli.rpc_whitelist_args, &file_get, &file_get_all)?;

        let mut rpc_cookie_file = cli
            .rpccookiefile
            .or_else(|| file_get("rpccookiefile").map(PathBuf::from));
        // `-norpccookiefile`: no cookie; the node authenticates with
        // `-rpcauth`/`-rpcuser` alone.
        let rpc_cookie_disabled =
            rpc_cookie_file.as_deref() == Some(std::path::Path::new(RPCCOOKIEFILE_NEGATED));
        if rpc_cookie_disabled {
            rpc_cookie_file = None;
        }
        if let Some(p) = &rpc_cookie_file
            && p.is_relative()
        {
            return Err(format!(
                "--rpccookiefile must be an absolute path, got {p:?}. Relative paths would \
                be ambiguous against satd's network-suffixed datadir (regtest/, signet/, \
                testnet3/)."
            ));
        }

        let rpc_cookie_perms = match cli.rpccookieperms.or_else(|| file_get("rpccookieperms")) {
            Some(s) => CookiePerms::parse(&s)?,
            None => CookiePerms::default(),
        };

        // Unified-auth bearer-token file. CLI > file > unset. Absolute paths
        // only (same rationale as the cookie file). The TOML is loaded and
        // validated at startup (`satd_auth::TokenStore::load`), not here —
        // config parsing stays IO-light and reload-safe.
        let authfile = cli
            .authfile
            .or_else(|| file_get("authfile").map(PathBuf::from));
        if let Some(p) = &authfile
            && p.is_relative()
        {
            return Err(format!(
                "--authfile must be an absolute path, got {p:?}. Relative paths would be \
                ambiguous against satd's network-suffixed datadir (regtest/, signet/, \
                testnet3/)."
            ));
        }

        // Per-surface participation flag for the JSON-RPC listeners. Honoring
        // bearer tokens requires a token table to honor them against.
        let rpc_auth_bearer = cli
            .rpcauthbearer
            .or_else(|| file_get("rpcauthbearer").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        if rpc_auth_bearer && authfile.is_none() {
            return Err(
                "--rpcauthbearer requires --authfile (there is no token table to honor \
                 bearer tokens against)"
                    .to_string(),
            );
        }

        let rpcuser = cli.rpcuser.or_else(|| file_get("rpcuser"));
        let rpcpassword = cli.rpcpassword.or_else(|| file_get("rpcpassword"));

        // RPC admission control (Core-compatible knobs). `-rpcthreads`
        // bounds concurrent in-flight method calls; `-rpcworkqueue` bounds
        // how many more may wait before the server sheds load (HTTP 429).
        // Defaults match Bitcoin Core (16 / 64).
        let rpc_threads = cli
            .rpcthreads
            .or(file_value("rpcthreads", &file_get)?)
            .unwrap_or(16);
        let rpc_workqueue = cli
            .rpcworkqueue
            .or(file_value("rpcworkqueue", &file_get)?)
            .unwrap_or(64);

        // Per-connection request timeout.  Bitcoin Core's libevent surface
        // uses this to drop connections that never finish sending an HTTP
        // request, or that sit idle between them.  Default: 30s (Core's
        // default).  A value of 0 disables the timeout.
        let rpc_server_timeout_secs: u64 = cli
            .rpcservertimeout
            .or(file_value("rpcservertimeout", &file_get)?)
            .unwrap_or(30);
        let rpc_server_timeout = if rpc_server_timeout_secs > 0 {
            Some(std::time::Duration::from_secs(rpc_server_timeout_secs))
        } else {
            None
        };

        // Worker count for the isolated API runtime. Default is a modest
        // fraction of host parallelism (the core runtime keeps the rest),
        // floored at 2 so the API surfaces always have more than one worker.
        // Clamped to a sane ceiling so a fat-fingered value can't make the
        // tokio runtime builder fail to spawn the threads and panic the
        // daemon at boot (the builder is `.expect()`-ed in main); no real
        // host benefits from more than this many API worker threads.
        let api_threads = cli
            .apithreads
            .or(file_value("apithreads", &file_get)?)
            .unwrap_or_else(default_api_threads)
            .clamp(1, 1024);

        // --- Opt-in read-only JSON-RPC listener (satd extension) ---
        // A second listener serving the same methods behind a read-only
        // filter (reads + mempool submit), on the bounded API runtime. Off by
        // default (empty bind list) for Core-compatible single-listener
        // behavior. A satd option, not Core's: the command line's list, if
        // any, replaces the config file's.
        let rpc_readonly_port = cli
            .rpcreadonlyport
            .or(file_value("rpcreadonlyport", &file_get)?)
            .unwrap_or(8330);
        let rpc_readonly_bind_raw: Vec<String> = if !cli.rpcreadonlybind.is_empty() {
            cli.rpcreadonlybind.clone()
        } else {
            file_get_all("rpcreadonlybind")
        };
        let mut rpc_readonly_bind: Vec<SocketAddr> = Vec::new();
        for entry in &rpc_readonly_bind_raw {
            let parsed = parse_rpcbind_entry(entry, rpc_readonly_port)
                .map_err(|e| format!("invalid --rpcreadonlybind value {entry:?}: {e}"))?;
            rpc_readonly_bind.push(parsed);
        }
        let rpc_readonly_allowip_raw: Vec<String> = if !cli.rpcreadonlyallowip.is_empty() {
            cli.rpcreadonlyallowip.clone()
        } else {
            file_get_all("rpcreadonlyallowip")
        };
        let mut rpc_readonly_allowip: Vec<IpAllowEntry> = Vec::new();
        for entry in &rpc_readonly_allowip_raw {
            rpc_readonly_allowip.push(IpAllowEntry::parse(entry)?);
        }
        // Same accidental-exposure guard as the main listener: a non-loopback
        // read-only bind requires an explicit allowlist. (The read-only
        // listener is the surface most likely to be exposed publicly, so this
        // guard matters even more here.)
        if !rpc_readonly_bind.is_empty() {
            let any_non_loopback = rpc_readonly_bind.iter().any(|a| !a.ip().is_loopback());
            if any_non_loopback && rpc_readonly_allowip.is_empty() {
                let exposed: Vec<String> = rpc_readonly_bind
                    .iter()
                    .filter(|a| !a.ip().is_loopback())
                    .map(|a| a.to_string())
                    .collect();
                return Err(format!(
                    "--rpcreadonlybind on non-loopback address(es) {exposed:?} requires at least \
                     one --rpcreadonlyallowip entry (refusing to expose the read-only RPC listener \
                     without a source-IP allowlist)"
                ));
            }
        }
        // Read-only admission budget defaults to the main listener's values.
        let rpc_readonly_threads = cli
            .rpcreadonlythreads
            .or(file_value("rpcreadonlythreads", &file_get)?)
            .unwrap_or(rpc_threads)
            .max(1);
        let rpc_readonly_workqueue = cli
            .rpcreadonlyworkqueue
            .or(file_value("rpcreadonlyworkqueue", &file_get)?)
            .unwrap_or(rpc_workqueue);

        // Read-only listener TLS + optional mTLS. Independent of the main
        // listener's `rpctls*`, mirroring the per-surface TLS shape used by
        // Esplora/Electrum. The handshake timeout is shared with the main RPC
        // TLS surface (`rpc_tls_handshake_timeout`), not a separate knob.
        let rpc_readonly_tls_bind = cli
            .rpcreadonlytlsbind
            .or_else(|| file_get("rpcreadonlytlsbind"));
        let rpc_readonly_tls_cert = cli
            .rpcreadonlytlscert
            .or_else(|| file_get("rpcreadonlytlscert").map(std::path::PathBuf::from));
        let rpc_readonly_tls_key = cli
            .rpcreadonlytlskey
            .or_else(|| file_get("rpcreadonlytlskey").map(std::path::PathBuf::from));
        if rpc_readonly_tls_bind.is_some()
            && (rpc_readonly_tls_cert.is_none() || rpc_readonly_tls_key.is_none())
        {
            return Err(
                "--rpcreadonlytlsbind requires --rpcreadonlytlscert AND --rpcreadonlytlskey"
                    .to_string(),
            );
        }
        let rpc_readonly_mtls = cli
            .rpcreadonlymtls
            .or_else(|| file_get("rpcreadonlymtls").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        let rpc_readonly_mtls_client_ca = cli
            .rpcreadonlymtlsclientca
            .or_else(|| file_get("rpcreadonlymtlsclientca").map(std::path::PathBuf::from));
        let rpc_readonly_mtls_client_allow: Vec<String> = {
            let mut values: Vec<String> = cli.rpcreadonlymtlsclientallow.clone();
            if values.is_empty() {
                values = file_get_all("rpcreadonlymtlsclientallow");
            }
            values
                .into_iter()
                .flat_map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        if rpc_readonly_mtls && rpc_readonly_tls_bind.is_none() {
            return Err("--rpcreadonlymtls=1 requires --rpcreadonlytlsbind".to_string());
        }
        if rpc_readonly_mtls && rpc_readonly_mtls_client_ca.is_none() {
            return Err("--rpcreadonlymtls=1 requires --rpcreadonlymtlsclientca".to_string());
        }
        if !rpc_readonly_mtls && !rpc_readonly_mtls_client_allow.is_empty() {
            return Err("--rpcreadonlymtlsclientallow requires --rpcreadonlymtls=1".to_string());
        }

        // --blocksdir resolution: CLI > config file > None (= use
        // default `<datadir>/<net>/blocks`). The path is kept as-is —
        // the storage layer is what consults it; this layer just
        // surfaces it to operator-visible config echo and asserts it
        // is absolute when present (relative paths would be
        // ambiguous against the network-suffixed datadir).
        let blocksdir = cli
            .blocksdir
            .or_else(|| file_get("blocksdir").map(PathBuf::from));
        if let Some(p) = &blocksdir
            && p.is_relative()
        {
            return Err(format!(
                "--blocksdir must be an absolute path, got {p:?}. Relative paths would \
                be ambiguous against satd's network-suffixed datadir (regtest/, signet/, \
                testnet3/)."
            ));
        }

        // --signetseednode resolution: command line, then config file. Only meaningful on Signet; on other networks the
        // value is parsed and stored but unused. Logging a warning
        // when set off-signet would be noisy for operators with a
        // single config used across networks via `[signet]` sections.
        let signet_seed_nodes: Vec<String> = merge_list(
            cli.signetseednode.clone(),
            file_get_all("signetseednode"),
            None,
        );

        // -signetchallenge selects a custom signet (BIP 325). Parsed
        // from hex; rejected on non-signet networks (it has no meaning
        // there and silently ignoring it would be the accept-and-ignore
        // hazard the strict parser exists to prevent).
        let signet_challenge: Option<Vec<u8>> = {
            // Core reads every value and refuses more than one
            // (`ReadSigNetArgs`), where other scalar options take the last:
            // two challenges name two different signets, and picking one
            // would join the node to a network the operator may not mean.
            let raw = merge_list(
                cli.signetchallenge.clone(),
                file_get_all("signetchallenge"),
                None,
            );
            if raw.len() > 1 {
                return Err("-signetchallenge cannot be multiple values.".to_string());
            }
            match raw.into_iter().next() {
                Some(hex) => {
                    if chain != Chain::Signet {
                        return Err(format!(
                            "signetchallenge is only valid on signet (network is {:?}); \
                             remove it or select signet with --signet / --chain=signet",
                            chain.network()
                        ));
                    }
                    // An empty challenge is a custom signet in Core
                    // (`ReadSigNetArgs` accepts any hex, the empty string
                    // included), with a datadir of its own.
                    let bytes = <Vec<u8> as bitcoin::hashes::hex::FromHex>::from_hex(hex.trim())
                        .map_err(|_| format!("-signetchallenge must be hex, not '{hex}'."))?;
                    Some(bytes)
                }
                None => None,
            }
        };

        // -torcontrol address is needed both for the `torcontrol`
        // Config field and to resolve -listenonion's default below, so
        // hoist it out of the struct literal.
        let torcontrol = cli.torcontrol.clone().or_else(|| file_get("torcontrol"));

        // -listenonion gates Tor hidden-service creation. Bitcoin Core
        // defaults it on (but it's a silent no-op without a reachable
        // control port); satd defaults it OFF to avoid dialing the
        // control port on every boot, with one backward-compat
        // carve-out: an explicitly-set -torcontrol implies opting in
        // (that was satd's original trigger for the hidden service),
        // unless -listenonion=0 overrides. The control-port address
        // defaults to Core's 127.0.0.1:9051 at use time (see main.rs).
        let listenonion_setting = cli
            .listenonion
            .or_else(|| file_get("listenonion").map(|v| conf_bool(&v)));
        // Whether the operator named it, so the `-listen=0` interaction below
        // can soft-set it the way Core's `SoftSetBoolArg` does -- lowering the
        // default, never overriding a stated value.
        let listenonion_explicit = listenonion_setting.is_some();
        let mut listenonion = listenonion_setting.unwrap_or_else(|| torcontrol.is_some());

        // Core reads `-proxy=0` and an empty `-proxy` as no proxy, and
        // `-onion=0` (`-noonion`) as "never reach .onion", which also refuses
        // `-onlynet=onion` (`AppInitMain`, `src/init.cpp`). satd used the
        // value as an address either way.
        let proxy = cli
            .proxy
            .clone()
            .or_else(|| file_get("proxy"))
            .filter(|p| !p.is_empty() && p != "0");
        let onion_raw = cli.onion.clone().or_else(|| file_get("onion"));
        let noonion = onion_raw.as_deref() == Some("0");
        let onion = onion_raw.filter(|o| !o.is_empty() && o != "0");
        let dnsseed_setting = cli
            .dnsseed
            .or_else(|| file_get("dnsseed").map(|v| conf_bool(&v)));

        let rpc_tls_bind = cli.rpctlsbind.or_else(|| file_get("rpctlsbind"));
        let rpc_tls_cert = cli
            .rpctlscert
            .or_else(|| file_get("rpctlscert").map(std::path::PathBuf::from));
        let rpc_tls_key = cli
            .rpctlskey
            .or_else(|| file_get("rpctlskey").map(std::path::PathBuf::from));
        // Partial-config validation: same shape as Electrum/Esplora
        // TLS. Catching here surfaces a friendlier CLI message than
        // the server-side check; both layers stay so a programmatic
        // caller that bypasses `Config::load` still hits the hard
        // error.
        if rpc_tls_bind.is_some() && (rpc_tls_cert.is_none() || rpc_tls_key.is_none()) {
            return Err("--rpctlsbind requires --rpctlscert AND --rpctlskey".to_string());
        }

        let rpc_mtls = cli
            .rpcmtls
            .or_else(|| file_get("rpcmtls").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        let rpc_mtls_client_ca = cli
            .rpcmtlsclientca
            .or_else(|| file_get("rpcmtlsclientca").map(std::path::PathBuf::from));
        let rpc_mtls_client_allow: Vec<String> = {
            let mut values: Vec<String> = cli.rpcmtlsclientallow.clone();
            if values.is_empty() {
                values = file_get_all("rpcmtlsclientallow");
            }
            values
                .into_iter()
                .flat_map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        let rpc_disable_auth = cli
            .rpcdisableauth
            .or_else(|| file_get("rpcdisableauth").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        let rpc_tls_handshake_timeout = cli
            .rpctlshandshaketimeout
            .or(file_value("rpctlshandshaketimeout", &file_get)?)
            .unwrap_or(10);

        // mTLS validation, mirroring the other surfaces.
        if rpc_mtls && rpc_tls_bind.is_none() {
            return Err("--rpcmtls=1 requires --rpctlsbind".to_string());
        }
        if rpc_mtls && rpc_mtls_client_ca.is_none() {
            return Err("--rpcmtls=1 requires --rpcmtlsclientca".to_string());
        }
        // Refuse `--rpcmtlsclientallow` without `--rpcmtls=1` (review
        // C3). Mirrors the electrum/esplora gates: a non-empty
        // allowlist without an mTLS handshake has no peer cert to
        // match and would reject every TLS connection.
        if !rpc_mtls && !rpc_mtls_client_allow.is_empty() {
            return Err("--rpcmtlsclientallow requires --rpcmtls=1".to_string());
        }
        // --rpcdisableauth only makes sense behind mTLS. The plain-
        // HTTP surface ALWAYS retains its cookie / userpass auth, so
        // this flag never opens an unauthenticated HTTP port; the
        // gate here is "you must have an mTLS surface for this to
        // affect anything," which avoids configuration confusion.
        if rpc_disable_auth && !rpc_mtls {
            return Err("--rpcdisableauth=1 requires --rpcmtls=1".to_string());
        }
        // `-rpcwhitelist` restricts RPC users by the name they authenticate
        // as. The auth-disabled TLS surface authenticates nobody, so it has
        // no name to restrict: its clients would call every method while the
        // operator believes the allowlists cover them. Refuse it.
        if rpc_disable_auth && !rpc_whitelist.is_inert() {
            return Err(
                "--rpcdisableauth=1 cannot be combined with --rpcwhitelist or \
                 --rpcwhitelistdefault=1: allowlists restrict RPC users by name, and the \
                 auth-disabled TLS surface authenticates no user"
                    .to_string(),
            );
        }

        // Core's `-listen` is a *soft* default: `InitParameterInteraction`
        // lowers it to 0 for a `-connect`-pinned node, and a `-bind` /
        // `-whitebind` raises it back to 1. `SoftSetBoolArg` only writes when
        // the operator did not, so an explicit setting always wins -- which
        // means the interaction below needs to know whether there was one.
        //
        // "Explicit" means a value that actually resolved. Treating an
        // uninterpretable one (`listen=on`) as explicit would suppress the
        // interaction *and* discard the value, leaving a `-connect`-pinned
        // node reachable on the strength of a setting nothing could read.
        let listen_setting = cli
            .listen
            .or_else(|| file_get("listen").map(|v| conf_bool(&v)));
        let listen_explicit = listen_setting.is_some();
        let mut listen = listen_setting.unwrap_or(true);

        let blocksonly = cli
            .blocksonly
            .or_else(|| file_get("blocksonly").map(|v| conf_bool(&v)))
            .unwrap_or(false);

        // -v2transport defaults on, matching Bitcoin Core since v26.
        let v2transport = cli
            .v2transport
            .or_else(|| file_get("v2transport").map(|v| conf_bool(&v)))
            .unwrap_or(true);
        // -v2only is satd-specific and off by default; it implies v2transport.
        let v2only = cli
            .v2only
            .or_else(|| file_get("v2only").map(|v| conf_bool(&v)))
            .unwrap_or(false);

        // -externalip: command line, then config file. Each entry is
        // `IP` or `IP:port`; a bare IP inherits the network P2P port.
        let externalip_raw: Vec<String> =
            merge_list(cli.externalip.clone(), file_get_all("externalip"), None);
        let mut externalip: Vec<SocketAddr> = Vec::with_capacity(externalip_raw.len());
        let mut externalip_onion: Vec<(String, u16)> = Vec::new();
        for raw in &externalip_raw {
            let s = raw.trim();
            if let Ok(sa) = s.parse::<SocketAddr>() {
                externalip.push(sa);
            } else if let Ok(ip) = s.parse::<std::net::IpAddr>() {
                externalip.push(SocketAddr::new(ip, default_p2p_port(chain)));
            } else if let Some(onion) = parse_onion_externalip(s, default_p2p_port(chain)) {
                // Core's manual hidden-service setup: the service is in
                // `torrc`, and `-externalip` tells the node its address
                // (#973). satd refused it at startup.
                externalip_onion.push(onion);
            } else {
                return Err(format!(
                    "externalip: {s:?} is not an IP, IP:port or v3 .onion address. satd's \
                     externalip does not resolve hostnames."
                ));
            }
        }

        // -whitelist: per-subnet net permissions.
        let whitelist_raw: Vec<String> =
            merge_list(cli.whitelist.clone(), file_get_all("whitelist"), None);
        let mut whitelist: Vec<node::net::permissions::WhitelistEntry> =
            Vec::with_capacity(whitelist_raw.len());
        for raw in &whitelist_raw {
            whitelist.push(
                node::net::permissions::WhitelistEntry::parse(raw)
                    .map_err(|e| format!("whitelist: {e}"))?,
            );
        }
        // -whitelistrelay (default on) / -whitelistforcerelay (default off):
        // global default relay-permission modifiers applied to whitelist
        // entries that took the implicit permission set (no explicit
        // `perms@` prefix), matching Bitcoin Core.
        let whitelist_relay = cli
            .whitelistrelay
            .or_else(|| file_get("whitelistrelay").map(|v| conf_bool(&v)))
            .unwrap_or(true);
        let whitelist_force_relay = cli
            .whitelistforcerelay
            .or_else(|| file_get("whitelistforcerelay").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        for entry in &mut whitelist {
            entry.apply_global_relay_defaults(whitelist_relay, whitelist_force_relay);
        }

        // -whitebind: extra permissioned listeners. `[perms@]addr`, addr
        // is a literal `IP:port` (a bare IP inherits the network port).
        let whitebind_raw: Vec<String> =
            merge_list(cli.whitebind.clone(), file_get_all("whitebind"), None);
        let mut whitebind: Vec<(SocketAddr, node::net::permissions::NetPermissions)> =
            Vec::with_capacity(whitebind_raw.len());
        for raw in &whitebind_raw {
            let (perms, addr_str) = match raw.split_once('@') {
                Some((p, a)) => (
                    // `-whitebind`'s own parse: Core passes a null
                    // `output_connection_direction` here, which is what makes
                    // an `out` token an error rather than a no-op, and a
                    // direction-only entry an error rather than a silent
                    // grant of nothing.
                    node::net::permissions::NetPermissions::parse_list_for_bind(p)
                        .map_err(|e| format!("whitebind: {e}"))?,
                    a.trim(),
                ),
                None => (
                    node::net::permissions::NetPermissions::implicit(),
                    raw.trim(),
                ),
            };
            let sa = if let Ok(sa) = addr_str.parse::<SocketAddr>() {
                sa
            } else if let Ok(ip) = addr_str.parse::<std::net::IpAddr>() {
                SocketAddr::new(ip, default_p2p_port(chain))
            } else {
                return Err(format!("whitebind: {addr_str:?} is not an IP or IP:port"));
            };
            whitebind.push((sa, perms));
        }

        // -asmap: path to the ASN map file, resolved against datadir.
        let asmap: Option<PathBuf> = {
            let raw = cli.asmap.clone().or_else(|| file_get("asmap"));
            match raw {
                Some(p) => {
                    let path = if Path::new(&p).is_absolute() {
                        PathBuf::from(&p)
                    } else {
                        base_datadir.join(&p)
                    };
                    if !path.exists() {
                        return Err(format!("asmap file not found: {}", path.display()));
                    }
                    Some(path)
                }
                None => None,
            }
        };

        // -countryfile: the country file, resolved against datadir as
        // -asmap is; read and parsed at startup.
        let countryfile: Option<PathBuf> = {
            let raw = cli.countryfile.clone().or_else(|| file_get("countryfile"));
            match raw {
                Some(p) if p.trim().is_empty() => {
                    return Err("-countryfile: an empty path".to_string());
                }
                Some(p) => {
                    let path = if Path::new(&p).is_absolute() {
                        PathBuf::from(&p)
                    } else {
                        base_datadir.join(&p)
                    };
                    if !path.exists() {
                        return Err(format!("country file not found: {}", path.display()));
                    }
                    Some(path)
                }
                None => None,
            }
        };

        let port = cli
            .port
            .or(file_value("port", &file_get)?)
            .unwrap_or_else(|| default_p2p_port(chain));

        // -bind: every listener the operator asked for. An explicit -bind
        // replaces the default listener entirely, as in Core -- it does not
        // add to it.
        let bind_raw: Vec<String> = merge_list(cli.bind.clone(), file_get_all("bind"), None);
        let binds: Vec<BindSpec> = {
            let raw = &bind_raw;
            // Core refuses this combination outright ("Cannot set -bind or
            // -whitebind together with -listen=0"). Accepting it would start a
            // node that binds nothing while its config plainly names listeners
            // -- discovered only when no peer ever connects in.
            if !listen && (!raw.is_empty() || !whitebind_raw.is_empty()) {
                return Err("Cannot set -bind or -whitebind together with -listen=0".to_string());
            }
            if raw.is_empty() {
                vec![BindSpec {
                    addr: parse_p2p_bind("0.0.0.0", port)?,
                    onion: false,
                    // The default clearnet listener stands in for an operator
                    // who named no address at all; failing to bind it is still
                    // fatal, because the node would then accept nothing.
                    derived: false,
                }]
            } else {
                raw.iter()
                    .map(|r| parse_bind_spec(r, port))
                    .collect::<Result<Vec<_>, _>>()?
            }
        };

        // Core's `onion_binds` default (`init.cpp`): with `-listenonion` and
        // no explicit `=onion` entry, the hidden service gets its own
        // listener on `127.0.0.1:<port+1>`.
        //
        // This is not decoration. Tor forwards a hidden-service connection to
        // whatever socket it is pointed at, so without a listener of its own
        // the service targets the clearnet port and every inbound onion peer
        // arrives indistinguishable from a genuine local one — inheriting any
        // `-whitelist=127.0.0.1` the operator wrote for a local integration.
        // A dedicated listener is what lets the accept path know which peers
        // came in over Tor and withhold whitelist matching from them.
        let mut binds = binds;
        // Only when the node listens at all: with `-listen=0` there is no
        // accept loop to spawn it on, and a bind nothing serves would just be
        // a phantom entry in `getconfig`.
        if listenonion && listen && !binds.iter().any(|b| b.onion) {
            let onion_port = port.checked_add(1).ok_or_else(|| {
                "Cannot derive the Tor hidden-service port: -port=65535 leaves no port+1. \
                 Set -bind=<addr>:<port>=onion explicitly."
                    .to_string()
            })?;
            let onion_addr = parse_p2p_bind("127.0.0.1", onion_port)?;
            // An operator who already bound that address gets to keep it —
            // adding a second listener on it would turn a working config into
            // a duplicate-binding startup error.
            if !binds.iter().any(|b| b.addr == onion_addr) {
                binds.push(BindSpec {
                    addr: onion_addr,
                    onion: true,
                    derived: true,
                });
            }
        }

        // Refuse a duplicate binding up front, as Core does. Two listeners on
        // one address cannot both succeed; without this the second bind fails
        // later with a bare "address already in use", which reads like a port
        // clash with another program rather than a contradiction in the
        // operator's own config. `-bind=X` and `-bind=X=onion` are the same
        // socket, so they collide too.
        {
            let mut seen: Vec<SocketAddr> = Vec::new();
            for addr in binds
                .iter()
                .map(|b| b.addr)
                .chain(whitebind.iter().map(|(a, _)| *a))
            {
                if seen.contains(&addr) {
                    return Err(format!(
                        "Duplicate binding configuration: {addr} is named more than once \
                         across -bind / -whitebind"
                    ));
                }
                seen.push(addr);
            }
        }

        let connect_file = file_get_all("connect");
        // Core's `-connect` semantics (`init.cpp`, `AppInitMain`): setting it
        // at all disables automatic outbound connections, and the value `0`
        // -- Core's `-noconnect`, i.e. a negation -- is the spelling for "and
        // no peers either". satd used to parse that `0` as an address and dial
        // `0.0.0.0:8333` at every startup, the shape every Core functional
        // test starts a node in.
        //
        // Whether the option was given at all is what turns automatic outbound
        // off, negation included: Core gates on
        // `!GetArgs("-connect").empty() || IsArgNegated("-connect")`. Asked of
        // both sources before they merge, since the merge drops a negation.
        let automatic_outbound = cli.connect.is_empty() && connect_file.is_empty();

        // Which of the named peers survive a *negation* is `SettingsSpan`
        // (`src/common/settings.cpp`): `negated()` finds the last false value
        // and `begin()` skips everything up to and including it, so a negation
        // discards the values before it and leaves the ones after.
        //
        // Recognising `0` only as a lone value was not enough. `-noconnect`
        // rewrites to a `connect` entry and `connect` is an appending list, so
        // `-connect=1.2.3.4 -noconnect` left both, the negation reached the
        // dialler as an address, and `getaddrinfo` resolved it -- reopening
        // the very bug this option's handling was fixed for, in the one
        // configuration that most clearly means "connect to nothing".
        let mut connect = merge_list(cli.connect, connect_file, Some(CONNECT_NEGATED));

        // The literal string `0` is a different value in Core, and takes a
        // different rule (`src/init.cpp`):
        //
        //     if (connect.size() != 1 || connect[0] != "0") { ...outgoing... }
        //
        // Only a *lone* `0` means "and no peers either". Draining on it as
        // well -- treating it as the negation -- meant `-connect=1.2.3.4
        // -connect=0` connected to nothing where Core connects to 1.2.3.4:
        // a silently isolated node, from a config Core starts fine.
        //
        // Repeats of it are treated the same way: Core's `size() != 1` test
        // sends `["0", "0"]` to the resolver, but two spellings of "make no
        // connections" plainly mean it, and reproducing that resolve is not
        // parity worth having.
        if connect.iter().all(|v| v == "0") {
            connect.clear();
        } else if let Some(pos) = connect.iter().position(|v| v == "0") {
            // Core keeps the `0` in the list here and hands it to the
            // resolver, which answers `0.0.0.0`; the node then dials that
            // forever. Reproducing a bug is not parity worth having, and
            // silently dropping the entry would leave the operator believing
            // a peer was named. Refuse, naming the entry.
            return Err(format!(
                "-connect=0 means \"make no connections\" and cannot be combined with a peer \
                 address; it was given at position {} alongside {} other -connect value(s). \
                 Use -connect=0 on its own, or -noconnect, to disable outbound connections.",
                pos + 1,
                connect.len() - 1
            ));
        }

        // The peer-floor default below reads this: a node told to dial N
        // peers should alert below N, and one told to dial none should never
        // alert for having none.
        let named_connect_peers = connect.len();

        // Core's `InitParameterInteraction` (`src/init.cpp`): a node told to
        // dial specific peers -- or told to dial none at all -- does not
        // accept inbound connections by default either. satd implements the
        // sibling `-dnsseed=0` half of the same interaction (via
        // `automatic_outbound`) but defaulted `listen` to true unconditionally,
        // so a `-connect`-pinned satd still took inbound where Core would not.
        // That is the opposite of what an operator pinning a node asks for.
        //
        // The two rules reproduced here, in Core's order:
        //   -bind / -whitebind  -> listen = 1
        //   -connect (set or negated), or maxconnections <= 0 -> listen = 0
        // and an explicit -listen beats both. satd refuses -bind together with
        // an explicit -listen=0 (below), so the -bind half only ever has to
        // hold the default up, never contradict the operator.
        //
        // Core has a third listen-lowering rule in the same function -- a
        // `-proxy` also soft-sets `-listen=0` -- applied just below, and
        // `-listen=0` in turn soft-sets `-listenonion=0` (further down).
        // Hoisted out of the struct literal: the interaction below reads it,
        // and Core's own condition is `-connect OR maxconnections <= 0`.
        // Parsed through `i64` so a negative value lands on Core's `<= 0`
        // branch instead of failing `usize::from_str` and silently falling
        // through to the default -- which left the node listening and
        // accepting peers where Core would have taken none.
        let mut maxconnections: usize = cli
            .maxconnections
            .or(match file_get("maxconnections") {
                Some(v) => Some(
                    saturating_int_arg(&v)
                        .map(|n| usize::try_from(n).unwrap_or(0))
                        .ok_or_else(|| {
                            format!(
                                "Error reading configuration file: invalid value {v:?} \
                                 for maxconnections"
                            )
                        })?,
                ),
                None => None,
            })
            .or(profile_defaults.maxconnections)
            .unwrap_or(node::net::manager::DEFAULT_MAX_PEER_CONNECTIONS);
        let binds_requested = !bind_raw.is_empty() || !whitebind_raw.is_empty();
        if !listen_explicit && !binds_requested && (!automatic_outbound || maxconnections == 0) {
            listen = false;
        }
        // `-proxy` soft-sets `-listen=0`, "to protect privacy, do not listen
        // by default if a default proxy server is specified" (Core's
        // `InitParameterInteraction`). A `-bind` / `-whitebind` soft-set
        // `-listen=1` first, and a soft-set never overrides a value already
        // set, so a bind still wins, as in Core.
        // Logging is not up yet; these join `pending_notes` below.
        let mut net_notes: Vec<ConfigNote> = Vec::new();
        // Core v32.1 caps `-maxconnections` at `MAX_PEER_CONNECTIONS` (2000)
        // in `AppInitParameterInteraction` (`src/init.cpp`, bitcoin/bitcoin
        // #35919), after the listen soft-sets above have read the value and
        // before the descriptor budget sees it. Every limit derived from it
        // (the inbound slots, the transaction-relay inbound share) follows the
        // capped value.
        if let Some(note) = clamp_maxconnections(&mut maxconnections) {
            net_notes.push(note);
        }
        if !listen_explicit && !binds_requested && proxy.is_some() && listen {
            net_notes.push(ConfigNote {
                level: NoteLevel::Info,
                message: "parameter interaction: -proxy set -> setting -listen=0".to_string(),
            });
            listen = false;
        }

        // Core's `-listen=0` in turn soft-sets `-listenonion=0`
        // (`InitParameterInteraction`, `src/init.cpp`), and it has to: a
        // hidden service is an inbound surface like any other. satd resolved
        // `listenonion` independently, so a node that had just been told not
        // to listen still published a service and accepted peers over it.
        //
        // That was reachable without ever writing `-listen=0`: satd defaults
        // `listenonion` on when `-torcontrol` is set, so
        // `-connect=<peer> -torcontrol=<addr>` -- a pinned node -- lowered
        // `listen` by the rule above and kept the onion listener. The
        // operator asked for a pinned node and got an anonymous inbound
        // surface.
        //
        // Soft, as Core's is: an explicit `-listenonion=1` still wins.
        if !listen && !listenonion_explicit {
            listenonion = false;
        }

        // `-onlynet`, as Core's `AppInitMain` resolves it into
        // `g_reachable_nets`, with its startup refusals.
        let onlynet_raw = { merge_list(cli.onlynet.clone(), file_get_all("onlynet"), None) };
        let reachable = resolve_reachable(&ReachableInputs {
            onlynet: &onlynet_raw,
            cjdnsreachable_set,
            cjdnsreachable,
            proxy: proxy.is_some(),
            onion: onion.is_some(),
            noonion,
            listenonion,
        })?;
        let privatebroadcast = cli
            .privatebroadcast
            .or_else(|| file_get("privatebroadcast").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        check_private_broadcast(&PrivateBroadcastInputs {
            privatebroadcast,
            reachable: &reachable,
            proxy: proxy.is_some(),
            onion: onion.is_some(),
            noonion,
            automatic_outbound,
        })?;
        // DNS seeds answer with IPv4/IPv6 only. Core soft-sets `-dnsseed=0`
        // when `-onlynet` excludes both, and refuses an explicit
        // `-dnsseed=1` (`InitParameterInteraction`, `AppInitMain`).
        let dnsseed = match dnsseed_setting {
            Some(true) if !reachable.clearnet() => {
                return Err(
                    "Incompatible options: -dnsseed=1 was explicitly specified, but -onlynet \
                     forbids connections to IPv4/IPv6"
                        .to_string(),
                );
            }
            Some(v) => v,
            None if !reachable.clearnet() => {
                net_notes.push(ConfigNote {
                    level: NoteLevel::Info,
                    message: "parameter interaction: -onlynet excludes IPv4 and IPv6 -> setting -dnsseed=0"
                        .to_string(),
                });
                false
            }
            None => true,
        };

        // Computed here rather than inline in the struct below, because the
        // default reads `connect`, which the struct literal has already moved
        // by the time it reaches the `alert_peer_floor` field.
        let alert_peer_floor = cli
            .alert_peer_floor
            .or(file_value("alertpeerfloor", &file_get)?)
            .unwrap_or_else(|| {
                if automatic_outbound {
                    node::health::defaults::peer_floor_for(chain, 0)
                } else {
                    // A node told to dial N specific peers should alert below
                    // N, and one told to dial none should never alert for
                    // having none.
                    node::health::defaults::peer_floor_for(chain, named_connect_peers)
                        .min(named_connect_peers as u64)
                }
            });

        let assumevalid = cli.assumevalid.or_else(|| file_get("assumevalid"));

        let assumevalidage = cli
            .assumevalidage
            .or(file_value("assumevalidage", &file_get)?)
            .unwrap_or(86400); // default: 24 hours

        // `0`, Core's default, is off (`m_stop_at_height && ...`). Taken as
        // a target, it stopped the node at the first block it connected.
        let stopatheight = cli
            .stopatheight
            .or(file_value("stopatheight", &file_get)?)
            .filter(|&height| height != 0);

        // `-testactivationheight=name@height` (Core-compatible, regtest
        // only). Core reads command-line occurrences first and config-file
        // occurrences after (ArgsManager::GetArgs order) and assigns each
        // into a per-deployment map, so both sources apply and a repeated
        // name takes the last value seen — the config file therefore wins
        // over the command line for the same deployment. Off regtest Core
        // never reads the key at all (ReadRegTestArgs runs only for the
        // regtest branch), so warn and ignore rather than refusing to start.
        let test_activation_overrides = {
            let mut values: Vec<String> = cli.testactivationheight.clone();
            values.extend(file_get_all("testactivationheight"));
            if values.is_empty() {
                None
            } else if chain != Chain::Regtest {
                eprintln!("Warning: ignoring -testactivationheight, which applies only to regtest");
                None
            } else {
                let mut o = node::validation::script::TestActivationOverrides::default();
                for v in &values {
                    let Some((name, height)) = v.split_once('@') else {
                        return Err(format!(
                            "Invalid format ({v}) for -testactivationheight=name@height."
                        ));
                    };
                    // Core parses the height as int32_t and rejects
                    // negatives and anything >= INT_MAX; its from_chars-based
                    // parse also rejects a leading '+'.
                    let height = match height.parse::<i64>() {
                        Ok(h) if (0..i32::MAX as i64).contains(&h) && !height.starts_with('+') => {
                            h as u32
                        }
                        _ => {
                            return Err(format!(
                                "Invalid height value ({v}) for -testactivationheight=name@height."
                            ));
                        }
                    };
                    match name {
                        "bip34" => o.bip34 = Some(height),
                        "dersig" => o.dersig = Some(height),
                        "cltv" => o.cltv = Some(height),
                        "csv" => o.csv = Some(height),
                        "segwit" => o.segwit = Some(height),
                        _ => {
                            return Err(format!(
                                "Invalid name ({name}) for -testactivationheight=name@height."
                            ));
                        }
                    }
                }
                Some(o)
            }
        };

        // `-test=<option>` (Core-compatible, regtest only). Core refuses to
        // start when it is given on another chain, and warns about a name
        // it does not know. satd has `bip94`, `addrman`, and `bip54` of its
        // own (Core #35793 has BIP 54 always on for regtest instead): Core's
        // other option (`reindex_after_failure_noninteractive_yes`) is
        // refused by name, since accepting and ignoring it would run the
        // node differently from what the caller asked for.
        let (regtest_bip94, regtest_bip54, regtest_checksigmux, test_addrman) = {
            let mut values: Vec<String> = cli.test.clone();
            values.extend(file_get_all("test"));
            if !values.is_empty() && chain != Chain::Regtest {
                return Err("-test=<option> can only be used with regtest".to_string());
            }
            let mut bip94 = false;
            let mut bip54 = false;
            let mut checksigmux = false;
            let mut addrman = false;
            for v in &values {
                match v.as_str() {
                    "bip94" => bip94 = true,
                    "bip54" => bip54 = true,
                    "checksigmux" => checksigmux = true,
                    "addrman" => addrman = true,
                    "reindex_after_failure_noninteractive_yes" => {
                        return Err(format!(
                            "satd does not support -test={v}; it supports -test=addrman, -test=bip94, -test=bip54 and -test=checksigmux only."
                        ));
                    }
                    _ => eprintln!(
                        "Warning: Unrecognised option \"{v}\" provided in -test=<option>."
                    ),
                }
            }
            (bip94, bip54, checksigmux, addrman)
        };

        // `-vbparams=deployment:start:end[:min_activation_height]`
        // (Core-compatible, regtest only). Core reads it in
        // `ReadRegTestArgs`, which runs only on the regtest branch, so off
        // regtest the key is never looked at — warn and ignore rather than
        // refusing to start, exactly as `-testactivationheight` above.
        let vbparams_testdummy = {
            let mut values: Vec<String> = cli.vbparams.clone();
            values.extend(file_get_all("vbparams"));
            if values.is_empty() {
                None
            } else if chain != Chain::Regtest {
                eprintln!("Warning: ignoring -vbparams, which applies only to regtest");
                None
            } else {
                let mut out: Option<node::validation::versionbits::Bip9Deployment> = None;
                for v in &values {
                    let parts: Vec<&str> = v.split(':').collect();
                    if parts.len() < 3 || parts.len() > 4 {
                        return Err(format!(
                            "Invalid vbparams (expecting deployment:start:end[:min_activation_height]): {v}"
                        ));
                    }
                    // satd has no version-bits enforcement: every consensus
                    // rule it has is gated on a height. `testdummy` exists
                    // solely so `getdeploymentinfo` can report a `bip9`
                    // deployment the way Core does, and it is the only one an
                    // override can actually change. Core accepts `taproot`
                    // here too; accepting it and then ignoring it would
                    // report parameters the node does not honour, so refuse
                    // it by name instead.
                    if parts[0] != "testdummy" {
                        return Err(format!(
                            "Invalid deployment ({}) in -vbparams: satd only supports 'testdummy'. \
                             satd activates taproot at a fixed height and counts no signalling, so a \
                             -vbparams override for it would have no effect.",
                            parts[0]
                        ));
                    }
                    let start: i64 = parts[1]
                        .parse()
                        .map_err(|_| format!("Invalid nStartTime ({}) for -vbparams", parts[1]))?;
                    let timeout: i64 = parts[2]
                        .parse()
                        .map_err(|_| format!("Invalid nTimeout ({}) for -vbparams", parts[2]))?;
                    let min_activation_height: u32 = match parts.get(3) {
                        None => 0,
                        Some(h) => h.parse().map_err(|_| {
                            format!("Invalid min_activation_height ({h}) for -vbparams")
                        })?,
                    };
                    let base = node::validation::versionbits::testdummy_deployment(chain);
                    out = Some(node::validation::versionbits::Bip9Deployment {
                        start_time: start,
                        timeout,
                        min_activation_height,
                        ..base
                    });
                }
                out
            }
        };

        let mocktime = cli.mocktime.or(file_value("mocktime", &file_get)?);

        // Mempool policy: CLI > config file > defaults
        let mempoolfullrbf = cli
            .mempoolfullrbf
            .or_else(|| file_get("mempoolfullrbf").map(|v| conf_bool(&v)))
            .unwrap_or(true); // full RBF on by default (matches Bitcoin Core v28+)

        let limitclustersize = resolve_limit_cluster_size(&cli.policy_size_args, &file_get)?;

        let maxmempool = cli
            .maxmempool
            .or(file_value("maxmempool", &file_get)?)
            .unwrap_or(300); // MB
        // Core's floor (`CTxMemPool` `Flatten`): room for 40 of the largest
        // cluster (`-limitclustersize`, 101 kvB by default), rounded up to
        // whole MB. A pool smaller than one package would trim away what it
        // just admitted. Zero is Core's too, and allowed.
        let min_maxmempool_bytes = (limitclustersize.saturating_mul(1_000 * 40)) as usize;
        if maxmempool > 0 && maxmempool.saturating_mul(1_000_000) < min_maxmempool_bytes {
            return Err(format!(
                "-maxmempool must be at least {} MB",
                min_maxmempool_bytes.div_ceil(1_000_000)
            ));
        }

        let quarantinemempool = cli
            .quarantinemempool
            .or(file_value("quarantinemempool", &file_get)?)
            .unwrap_or(50); // MB (matches DEFAULT_QUARANTINE_MEMPOOL_SIZE)

        // Transaction-filtering policy file. CLI > file > unset. Absolute paths
        // only (same network-suffixed-datadir rationale as `authfile`). The file
        // is compiled at startup (fail-loud) in main.rs, not here — config parsing
        // stays IO-light.
        let policyfile = cli
            .policyfile
            .clone()
            .or_else(|| file_get("policyfile").map(PathBuf::from));
        if let Some(p) = &policyfile
            && p.is_relative()
        {
            return Err(format!(
                "--policyfile must be an absolute path, got {p:?}. Relative paths would be \
                ambiguous against satd's network-suffixed datadir (regtest/, signet/, \
                testnet3/)."
            ));
        }

        // A recognised fee-rate key that cannot be parsed is an error, not a
        // silent fall-through to the default: `minrelaytxfee=0.00001` in a
        // dropped-in bitcoin.conf used to be discarded without a word, leaving
        // the node relaying at a rate the operator never chose.
        //
        // Only when the command line does not already answer the key, though.
        // Core reads the effective value (command line shadowing file) and
        // parses that one, so a stale typo in a shared bitcoin.conf does not
        // stop a node whose systemd unit passes a good value. Parsing the file
        // eagerly here would turn that into a startup failure on upgrade.
        let file_fee_rate = |key: &str| -> Result<Option<u64>, String> {
            file_get(key)
                .map(|v| parse_fee_rate_value(&v).map_err(|e| format!("{key} in config file: {e}")))
                .transpose()
        };

        // sat/kvB — Core v31 DEFAULT_MIN_RELAY_TX_FEE. Kept as an `Option` so
        // the raise below can tell "the operator asked for this value" from
        // "nobody said", which is the distinction Core's rule turns on.
        const DEFAULT_MIN_RELAY_TX_FEE: u64 = 100;
        let minrelaytxfee_explicit = match cli.minrelaytxfee {
            Some(v) => Some(v),
            None => file_fee_rate("minrelaytxfee")?,
        }
        .or(profile_defaults.minrelaytxfee);

        let incrementalrelayfee = match cli.incrementalrelayfee {
            Some(v) => Some(v),
            None => file_fee_rate("incrementalrelayfee")?,
        }
        .unwrap_or(100); // 100 sat/kvB (Core v31 default: 0.000001 BTC/kvB)

        // Core raises `minrelaytxfee` to match a higher `incrementalrelayfee`
        // only when `-minrelaytxfee` was not supplied — `ApplyArgsManOptions`
        // in `src/node/mempool_args.cpp` spells it as an `else if`, with the
        // comment "Allow only setting incremental fee to control both".
        //
        // Applying it unconditionally would silently overrule an operator who
        // asked for a specific floor: `-minrelaytxfee=0` would come back up to
        // 100 sat/kvB. Core's functional tests rely on exactly that setting.
        let minrelaytxfee = match minrelaytxfee_explicit {
            Some(v) => v,
            None => DEFAULT_MIN_RELAY_TX_FEE.max(incrementalrelayfee),
        };

        let dustrelayfee = match cli.dustrelayfee {
            Some(v) => Some(v),
            None => file_fee_rate("dustrelayfee")?,
        }
        .unwrap_or(3_000); // sat/kvB

        // `-blockmintxfee` is a fee rate like the three above, so it takes
        // Core's BTC/kvB spelling and an unparseable value stops the node.
        // It used to go through `.parse().ok()`, which turned
        // `blockmintxfee=0.00001` into the default without a word.
        let blockmintxfee = match cli.blockmintxfee {
            Some(v) => Some(v),
            None => file_fee_rate("blockmintxfee")?,
        }
        .unwrap_or(node::mining::template::DEFAULT_BLOCK_MIN_TX_FEE);

        // `-blockmaxweight` caps block templates. It used to go through
        // `.parse().ok()`, so `blockmaxweight=abc` became the default without
        // a word; an unparseable value now stops the node, as `-blockmintxfee`
        // does. (Core reads a non-number as 0 and clamps it up to the coinbase
        // reserve, i.e. empty templates; refusing is kinder to a typo.) A value
        // above the consensus maximum is Core's `InitError`, word for word
        // (`src/init.cpp`, `AppInitParameterInteraction`).
        let blockmaxweight = match cli.blockmaxweight {
            Some(v) => v,
            None => match file_get("blockmaxweight") {
                Some(v) => v.trim().parse::<usize>().map_err(|_| {
                    format!(
                        "blockmaxweight in config file: {v:?} is not a block weight \
                         (a whole number of weight units)"
                    )
                })?,
                None => node::mining::template::MAX_BLOCK_WEIGHT,
            },
        };
        if blockmaxweight > node::mining::template::MAX_BLOCK_WEIGHT {
            return Err(format!(
                "Specified -blockmaxweight ({}) exceeds consensus maximum block weight ({})",
                blockmaxweight,
                node::mining::template::MAX_BLOCK_WEIGHT
            ));
        }

        // Core v31 changed the default from 83 (MAX_OP_RETURN_RELAY, the
        // historical value) to MAX_STANDARD_TX_WEIGHT / 4 = 100 000,
        // making the relay cap effectively uncapped.  Match that default
        // so `getmempoolinfo.maxdatacarriersize` reports the same value
        // and the `mempool_datacarrier` functional test passes.
        let datacarriersize = cli
            .datacarriersize
            .or(file_value("datacarriersize", &file_get)?)
            .unwrap_or(100_000);

        let datacarrier = cli
            .datacarrier
            .or_else(|| file_get("datacarrier").map(|v| conf_bool(&v)))
            .unwrap_or(true);

        let limitancestorcount = cli
            .policy_size_args
            .limitancestorcount
            .or(file_value("limitancestorcount", &file_get)?)
            .unwrap_or(25);

        let limitdescendantcount = cli
            .policy_size_args
            .limitdescendantcount
            .or(file_value("limitdescendantcount", &file_get)?)
            .unwrap_or(25);

        // Core clamps rather than defaults: `mempool_args.cpp` errors when the
        // requested count exceeds MAX_CLUSTER_COUNT_LIMIT, so a value above 64
        // is a configuration mistake, not a bigger mempool.
        let limitclustercount = cli
            .policy_size_args
            .limitclustercount
            .or(file_value("limitclustercount", &file_get)?)
            .unwrap_or(node::mempool::policy::MAX_CLUSTER_COUNT);
        if limitclustercount > node::mempool::policy::MAX_CLUSTER_COUNT {
            return Err(format!(
                "limitclustercount must be less than or equal to {}",
                node::mempool::policy::MAX_CLUSTER_COUNT
            ));
        }

        let mempoolexpiry = cli
            .mempoolexpiry
            .or(file_value("mempoolexpiry", &file_get)?)
            .unwrap_or(336); // hours

        let maxtipage = match cli.maxtipage {
            Some(v) => v,
            None => match file_get("maxtipage") {
                Some(v) => v
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| format!("invalid maxtipage {v:?}: expected seconds"))?,
                None => node::chain::state::DEFAULT_MAX_TIP_AGE_SECS,
            },
        };

        let minimumchainwork = match cli
            .chain_work_args
            .minimumchainwork
            .clone()
            .or_else(|| file_get("minimumchainwork").map(|v| v.trim().to_string()))
        {
            Some(v) => Some(parse_minimum_chain_work(&v)?),
            None => None,
        };

        let bytespersigop = resolve_bytes_per_sigop(&cli.policy_size_args, &file_get)?;

        let peertimeout = match cli.peertimeout {
            Some(v) => v,
            None => match file_get("peertimeout") {
                Some(v) => v.trim().parse::<i64>().unwrap_or(0),
                None => node::net::manager::DEFAULT_PEER_CONNECT_TIMEOUT_SECS,
            },
        };
        if peertimeout <= 0 {
            return Err("peertimeout must be a positive integer.".to_string());
        }

        let permitbaremultisig = cli
            .permitbaremultisig
            .or_else(|| file_get("permitbaremultisig").map(|v| conf_bool(&v)))
            .unwrap_or(true);

        let acceptnonstdtxn = cli
            .acceptnonstdtxn
            .or_else(|| file_get("acceptnonstdtxn").map(|v| conf_bool(&v)))
            .unwrap_or(false);

        let allowdangerousfilters = cli
            .allowdangerousfilters
            .or_else(|| file_get("allowdangerousfilters").map(|v| conf_bool(&v)))
            .unwrap_or(false);

        let networkactive = cli
            .networkactive
            .or_else(|| file_get("networkactive").map(|v| conf_bool(&v)))
            .unwrap_or(true);

        // Track whether txindex was explicitly disabled via the
        // config file (CLI can't express that; it's a `bool` flag).
        // The Esplora auto-implication below honors an explicit
        // disable and refuses to silently override the operator.
        //
        // CLI > config-file precedence (round-3 M1): if the operator
        // passes `--txindex` on the command line, that wins even when
        // an old `txindex=0` line is sitting in the config file.
        // Without this, the Esplora hard-fail below would refuse to
        // start despite the operator's clear intent.
        let txindex_file = file_get("txindex").map(|v| conf_bool(&v));
        let txindex_explicitly_disabled = cli.txindex == Some(false)
            || (cli.txindex.is_none() && matches!(txindex_file, Some(false)));
        let mut txindex = cli.txindex.unwrap_or_else(|| {
            matches!(txindex_file, Some(true)) || profile_defaults.txindex.unwrap_or(false)
        });

        // Address-history index: on by default. CLI `--addressindex=0`,
        // config `addressindex=0`, or the Bitcoin-Core-compatible
        // `-noindex=address` alias (translated to `--addressindex=0`
        // pre-clap; see normalize_args) all disable it.
        let addressindex = cli
            .addressindex
            .or_else(|| file_get("addressindex").map(|v| conf_bool(&v)))
            .unwrap_or(true);

        // BIP 352 silent-payment tweak index. Off by default (runtime
        // opt-in); enabling it on an existing datadir triggers a backfill
        // (PR-3). Defaults byte-identical to a node that never sets it.
        let silentpaymentindex = cli
            .silentpaymentindex
            .or_else(|| file_get("silentpaymentindex").map(|v| conf_bool(&v)))
            .unwrap_or(false);

        // Per-scripthash subscription cap, server-wide. The default (50000)
        // fits five Electrum connections at their own default cap;
        // operators serving public Electrum/Esplora endpoints may want to
        // raise this.
        // Resolved in a helper, to keep `from_cli`'s debug-build stack frame
        // from growing.
        let AddrIndexLimits {
            subscriptions: addrindexsubscriptions,
            max_history: addrindexmaxhistory,
            max_full_recompute: addrindexmaxfullrecompute,
            full_recompute_budget: addrindexfullrecomputebudget,
        } = resolve_addrindex_limits(cli.addrindex_args, &file_get)?;

        // BIP 158 compact-block-filter index + peerblockfilters: see
        // the resolution block below near line 833 (it includes the
        // `-noindex=blockfilter` alias handling and `peerblockfilters`
        // reconciliation that PR-5 layers on top of PR-3's CLI knob).

        // Esplora REST server: on by default. Disabling requires
        // turning off --addressindex too (Esplora reads through it),
        // but we don't enforce that here — the daemon refuses to
        // start the listener when addressindex=0 and logs the reason.
        let esplora = cli
            .esplora
            .or_else(|| file_get("esplora").map(|v| conf_bool(&v)))
            .unwrap_or(true);
        let esplora_bind = cli
            .esplorabind
            .or_else(|| file_get("esplorabind"))
            .unwrap_or_else(|| "127.0.0.1:3000".to_string());
        let esplora_prefix = cli
            .esploraprefix
            .or_else(|| file_get("esploraprefix"))
            .unwrap_or_else(|| "/".to_string());
        let esplora_cors = {
            let mut origins = cli.esploracors.clone();
            if origins.is_empty() {
                origins = file_get_all("esploracors");
            }
            origins
        };
        let esplora_request_timeout = cli
            .esplorarequesttimeout
            .or(file_value("esplorarequesttimeout", &file_get)?)
            .unwrap_or(30);
        let esplora_max_conns = cli
            .esploramaxconns
            .or(file_value("esploramaxconns", &file_get)?)
            .unwrap_or(256);
        let esplora_max_sockets = cli
            .esploramaxsockets
            .or(file_value("esploramaxsockets", &file_get)?)
            .unwrap_or(1024);
        let esplora_sse_max_conns = cli
            .esplorasseconns
            .or(file_value("esplorasseconns", &file_get)?)
            .unwrap_or(esplora_max_conns);
        // The per-client limits default on behind a PROXY listener, where
        // every client arrives from the proxy, and off otherwise, so a
        // listener without one serves as before.
        let esplora_proxy_protocol = cli
            .esploraproxyprotocol
            .or_else(|| file_get("esploraproxyprotocol").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        // A `-esploraproxybind` listener is always a PROXY listener, so
        // its limits take the PROXY-on defaults whatever
        // `-esploraproxyprotocol` says; the other listeners keep theirs.
        let esplora_rate_limit_set = cli
            .esploraratelimit
            .or(file_value("esploraratelimit", &file_get)?);
        let esplora_rate_limit = esplora_rate_limit_set.unwrap_or(if esplora_proxy_protocol {
            esplora_handlers::config::DEFAULT_PROXY_RATE_LIMIT
        } else {
            0
        });
        let esplora_proxy_bind_rate_limit =
            esplora_rate_limit_set.unwrap_or(esplora_handlers::config::DEFAULT_PROXY_RATE_LIMIT);
        let esplora_max_inflight_per_client_set = cli
            .esploramaxinflightperclient
            .or(file_value("esploramaxinflightperclient", &file_get)?);
        let esplora_max_inflight_per_client =
            esplora_max_inflight_per_client_set.unwrap_or(if esplora_proxy_protocol {
                esplora_handlers::config::DEFAULT_PROXY_MAX_INFLIGHT_PER_CLIENT
            } else {
                0
            });
        let esplora_proxy_bind_max_inflight_per_client = esplora_max_inflight_per_client_set
            .unwrap_or(esplora_handlers::config::DEFAULT_PROXY_MAX_INFLIGHT_PER_CLIENT);
        let esplora_max_sse_per_client_set = cli
            .esploramaxsseperclient
            .or(file_value("esploramaxsseperclient", &file_get)?);
        let esplora_max_sse_per_client =
            esplora_max_sse_per_client_set.unwrap_or(if esplora_proxy_protocol {
                esplora_handlers::config::DEFAULT_PROXY_MAX_SSE_PER_CLIENT
            } else {
                0
            });
        let esplora_proxy_bind_max_sse_per_client = esplora_max_sse_per_client_set
            .unwrap_or(esplora_handlers::config::DEFAULT_PROXY_MAX_SSE_PER_CLIENT);
        // CLI and `bitcoin.conf` values add up, as for `-rpcbind` and
        // `-whitebind`; an address given twice is refused below.
        let esplora_proxy_binds = merge_list(
            cli.esploraproxybind.clone(),
            file_get_all("esploraproxybind"),
            None,
        );
        validate_proxy_binds(
            "esploraproxybind",
            &esplora_proxy_binds,
            &[("esplorabind", Some(&esplora_bind))],
        )?;
        let esplora_proxy_auth = cli
            .esploraproxyauth
            .clone()
            .or_else(|| file_get("esploraproxyauth"))
            .map(|s| {
                s.parse::<esplora_handlers::ProxyBindAuth>()
                    .map_err(|e| format!("--esploraproxyauth: {e}"))
            })
            .transpose()?
            .unwrap_or_default();
        if esplora_proxy_auth == esplora_handlers::ProxyBindAuth::None
            && esplora_proxy_binds.is_empty()
        {
            return Err(
                "--esploraproxyauth=none requires --esploraproxybind (it sets the auth of \
                 those listeners only)"
                    .to_string(),
            );
        }
        let broadcast_rate_limit = cli
            .broadcastratelimit
            .or(file_value("broadcastratelimit", &file_get)?)
            .unwrap_or(node::client_limits::DEFAULT_BROADCAST_PER_CLIENT_PER_MIN);
        let broadcast_rate_limit_total = cli
            .broadcastratelimittotal
            .or(file_value("broadcastratelimittotal", &file_get)?)
            .unwrap_or(node::client_limits::DEFAULT_BROADCAST_TOTAL_PER_MIN);
        let esplora_auth = cli
            .esploraauth
            .or_else(|| file_get("esploraauth"))
            .map(|s| s.parse::<EsploraAuthMode>())
            .transpose()?
            .unwrap_or_default();
        let esplora_cookie_file = cli
            .esploracookiefile
            .or_else(|| file_get("esploracookiefile").map(std::path::PathBuf::from));
        let esplora_userpass = cli
            .esplorauserpass
            .or_else(|| file_get("esplorauserpass"))
            .map(|s| {
                s.split_once(':')
                    .map(|(u, p)| (u.to_string(), p.to_string()))
                    .ok_or_else(|| "esplorauserpass: expected user:pass form".to_string())
            })
            .transpose()?;
        if matches!(esplora_auth, EsploraAuthMode::UserPass) && esplora_userpass.is_none() {
            return Err("--esploraauth=userpass requires --esplorauserpass=user:pass".to_string());
        }
        let esplora_auth_bearer = cli
            .esploraauthbearer
            .or_else(|| file_get("esploraauthbearer").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        if esplora_auth_bearer && authfile.is_none() {
            return Err(
                "--esploraauthbearer requires --authfile (there is no token table to honor \
                 bearer tokens against)"
                    .to_string(),
            );
        }
        let events_grpc_auth = cli
            .events_grpc_auth
            .or_else(|| file_get("eventsgrpcauth").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        if events_grpc_auth && authfile.is_none() {
            return Err(
                "--events-grpc-auth requires --authfile (there is no token table to honor \
                 bearer tokens against)"
                    .to_string(),
            );
        }
        // Events gRPC TLS / mTLS, mirroring the RPC / Electrum / Esplora
        // surfaces (same `tls-config` plumbing). Unlike RPC there is no separate
        // TLS bind: setting cert+key upgrades the single `events_grpc_bind`
        // listener to TLS in-process.
        let events_grpc_tls_cert = cli
            .events_grpc_tls_cert
            .clone()
            .or_else(|| file_get("eventsgrpctlscert").map(std::path::PathBuf::from));
        let events_grpc_tls_key = cli
            .events_grpc_tls_key
            .clone()
            .or_else(|| file_get("eventsgrpctlskey").map(std::path::PathBuf::from));
        if events_grpc_tls_cert.is_some() != events_grpc_tls_key.is_some() {
            return Err(
                "--events-grpc-tls-cert and --events-grpc-tls-key must be set together".to_string(),
            );
        }
        let events_grpc_mtls = cli
            .events_grpc_mtls
            .or_else(|| file_get("eventsgrpcmtls").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        let events_grpc_mtls_client_ca = cli
            .events_grpc_mtls_client_ca
            .clone()
            .or_else(|| file_get("eventsgrpcmtlsclientca").map(std::path::PathBuf::from));
        let events_grpc_mtls_client_allow: Vec<String> = {
            let mut values: Vec<String> = cli.events_grpc_mtls_client_allow.clone();
            if values.is_empty() {
                values = file_get_all("eventsgrpcmtlsclientallow");
            }
            values
                .into_iter()
                .flat_map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        let events_grpc_tls_handshake_timeout = cli
            .events_grpc_tls_handshake_timeout
            .or(file_value("eventsgrpctlshandshaketimeout", &file_get)?)
            .unwrap_or(30);
        // mTLS requires the TLS cert/key and a client CA bundle; a non-empty
        // allowlist is meaningless without an mTLS handshake (no peer cert to
        // match) and would reject every connection — same gates as the other
        // surfaces.
        if events_grpc_mtls && events_grpc_tls_cert.is_none() {
            return Err(
                "--events-grpc-mtls=1 requires --events-grpc-tls-cert AND --events-grpc-tls-key"
                    .to_string(),
            );
        }
        if events_grpc_mtls && events_grpc_mtls_client_ca.is_none() {
            return Err("--events-grpc-mtls=1 requires --events-grpc-mtls-client-ca".to_string());
        }
        if !events_grpc_mtls && !events_grpc_mtls_client_allow.is_empty() {
            return Err(
                "--events-grpc-mtls-client-allow requires --events-grpc-mtls=1".to_string(),
            );
        }
        let events_grpc_allow_remote = cli.events_grpc_allow_remote.unwrap_or_else(|| {
            file_get("eventsgrpcallowremote")
                .map(|v| conf_bool(&v))
                .unwrap_or(false)
        });
        // A routable events-gRPC bind must be authenticated — without bearer
        // auth or mTLS a public bind is an unauthenticated firehose of
        // mempool/chain activity. mTLS satisfies the requirement (the client
        // must present a CA-signed cert); otherwise --events-grpc-auth is
        // required (which in turn requires --authfile). This mirrors the MCP
        // rule. A proxy/TLS-terminated deployment keeps the loopback bind and
        // does NOT set allow-remote.
        if events_grpc_allow_remote && !events_grpc_auth && !events_grpc_mtls {
            return Err(
                "--events-grpc-allow-remote requires --events-grpc-auth or --events-grpc-mtls=1 \
                 (a remote events-gRPC bind must be authenticated). For a proxy/TLS-terminated \
                 setup, bind loopback and omit --events-grpc-allow-remote."
                    .to_string(),
            );
        }
        // Authentication alone is not enough once the listener is reachable
        // off-host: a bearer token crosses the wire on every RPC, and so does
        // everything the stream carries — including the BIP 352 scan keys a
        // Tier 2 watch registers, which disclose which outputs belong to a
        // receiver. Same rule, and the same reasoning, as `--mcpallowremote`
        // below. mTLS satisfies it implicitly: it requires the TLS cert/key.
        //
        // This is the server half of #521; the first-party SDKs refuse to send
        // a token over an unencrypted connection, but that only binds clients
        // that use them.
        if events_grpc_allow_remote && events_grpc_auth && events_grpc_tls_cert.is_none() {
            return Err(
                "--events-grpc-allow-remote with --events-grpc-auth requires \
                 --events-grpc-tls-cert and --events-grpc-tls-key (a remote events-gRPC listener \
                 must use TLS so the bearer token is never sent in cleartext). For a \
                 proxy/TLS-terminated setup, bind loopback and omit --events-grpc-allow-remote."
                    .to_string(),
            );
        }
        // CLI and `bitcoin.conf` values add up, as for `-rpcbind`; an address
        // given twice is refused below.
        let events_grpc_local_binds = merge_list(
            cli.events_grpc_local_bind.clone(),
            file_get_all("eventsgrpclocalbind"),
            None,
        );
        let events_grpc_bind = cli
            .events_grpc_bind
            .clone()
            .or_else(|| file_get("eventsgrpcbind"));
        validate_events_grpc_local_binds(&events_grpc_local_binds, events_grpc_bind.as_ref())?;
        let streamws_auth = cli
            .streamws_auth
            .or_else(|| file_get("streamwsauth").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        if streamws_auth && authfile.is_none() {
            return Err(
                "--streamws-auth requires --authfile (there is no token table to honor \
                 bearer tokens against)"
                    .to_string(),
            );
        }
        let streamws_allow_remote = cli.streamws_allow_remote.unwrap_or_else(|| {
            file_get("streamwsallowremote")
                .map(|v| conf_bool(&v))
                .unwrap_or(false)
        });
        // A routable streamws bind must be authenticated — same rule as the
        // events-gRPC sink. The transport has no TLS of its own, so a public
        // bind without bearer auth would be an unauthenticated firehose.
        if streamws_allow_remote && !streamws_auth {
            return Err(
                "--streamws-allow-remote requires --streamws-auth (a remote streamws bind \
                 must be authenticated; --streamws-auth in turn requires --authfile). For a \
                 proxy/mTLS-terminated setup, bind loopback and omit --streamws-allow-remote."
                    .to_string(),
            );
        }
        let mcp_auth = cli
            .mcpauth
            .or_else(|| file_get("mcpauth").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        if mcp_auth && authfile.is_none() {
            return Err(
                "--mcpauth requires --authfile (there is no token table to honor bearer \
                 tokens against)"
                    .to_string(),
            );
        }
        let mcp_allow_remote = cli
            .mcpallowremote
            .or_else(|| file_get("mcpallowremote").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        if mcp_allow_remote && !mcp_auth {
            return Err(
                "--mcpallowremote requires --mcpauth (a remote MCP bind must be \
                 authenticated; --mcpauth in turn requires --authfile)"
                    .to_string(),
            );
        }
        // MCP native TLS. The MCP listener serves HTTPS when both cert and key
        // are set; mTLS layers client-cert verification on top. Same partial-
        // config / allowlist validation shape as the Esplora / Electrum / RPC
        // surfaces.
        let mcp_tls_cert = cli
            .mcpcert
            .or_else(|| file_get("mcpcert").map(std::path::PathBuf::from));
        let mcp_tls_key = cli
            .mcpkey
            .or_else(|| file_get("mcpkey").map(std::path::PathBuf::from));
        let mcp_mtls = cli
            .mcpmtls
            .or_else(|| file_get("mcpmtls").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        let mcp_mtls_client_ca = cli
            .mcpmtlsclientca
            .or_else(|| file_get("mcpmtlsclientca").map(std::path::PathBuf::from));
        let mcp_mtls_client_allow: Vec<String> = {
            let mut values: Vec<String> = cli.mcpmtlsclientallow.clone();
            if values.is_empty() {
                values = file_get_all("mcpmtlsclientallow");
            }
            values
                .into_iter()
                .flat_map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        if mcp_tls_cert.is_some() != mcp_tls_key.is_some() {
            return Err("--mcpcert and --mcpkey must be set together".to_string());
        }
        if mcp_mtls && mcp_tls_cert.is_none() {
            return Err("--mcpmtls=1 requires --mcpcert and --mcpkey".to_string());
        }
        if mcp_mtls && mcp_mtls_client_ca.is_none() {
            return Err("--mcpmtls=1 requires --mcpmtlsclientca".to_string());
        }
        if !mcp_mtls && !mcp_mtls_client_allow.is_empty() {
            return Err("--mcpmtlsclientallow requires --mcpmtls=1".to_string());
        }
        // Host-header allowlist for the MCP transport. Additive: the loopback
        // names stay allowed whatever is set here, so naming a hostname widens
        // the allowlist without ever disabling the rebinding check.
        let mcp_allowed_hosts: Vec<String> = {
            let mut values: Vec<String> = cli.mcpallowedhost.clone();
            if values.is_empty() {
                values = file_get_all("mcpallowedhost");
            }
            values
                .into_iter()
                .flat_map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        // A `Host` header carries an authority and nothing else. Operators
        // reach for a URL here, and a value with a scheme or a path would
        // silently match nothing — a 403 with no hint as to why.
        for host in &mcp_allowed_hosts {
            if host.contains("://") || host.contains('/') {
                return Err(format!(
                    "--mcpallowedhost={host} is not a Host value: give a bare `host` or \
                     `host:port` authority, with no scheme and no path"
                ));
            }
        }
        // A remote MCP bind must be encrypted: bearer tokens cross the wire, so
        // TLS is mandatory whenever the listener is reachable off-host. This is
        // enforced here (`mcpallowremote`) and again in main.rs against the
        // resolved bind IP, so a non-loopback `mcpbind` without TLS is refused
        // even if `mcpallowremote` is unset.
        if mcp_allow_remote && mcp_tls_cert.is_none() {
            return Err(
                "--mcpallowremote requires --mcpcert and --mcpkey (a remote MCP listener must \
                 use TLS so the bearer token is never sent in cleartext)"
                    .to_string(),
            );
        }
        let esplora_tls_bind = cli.esploratlsbind.or_else(|| file_get("esploratlsbind"));
        let esplora_tls_cert = cli
            .esploratlscert
            .or_else(|| file_get("esploratlscert").map(std::path::PathBuf::from));
        let esplora_tls_key = cli
            .esploratlskey
            .or_else(|| file_get("esploratlskey").map(std::path::PathBuf::from));
        let esplora_mtls = cli
            .esploramtls
            .or_else(|| file_get("esploramtls").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        let esplora_mtls_client_ca = cli
            .esploramtlsclientca
            .or_else(|| file_get("esploramtlsclientca").map(std::path::PathBuf::from));
        let esplora_mtls_client_allow: Vec<String> = {
            let mut values: Vec<String> = cli.esploramtlsclientallow.clone();
            if values.is_empty() {
                values = file_get_all("esploramtlsclientallow");
            }
            values
                .into_iter()
                .flat_map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        // TLS partial-config validation: same shape as Electrum below.
        // Catching here surfaces a friendlier CLI message than the
        // server-side check; both layers stay so a programmatic caller
        // that bypasses `Config::load` still hits the hard error.
        // Esplora mTLS validation, mirroring the Electrum / RPC shape.
        if esplora_mtls && esplora_tls_bind.is_none() {
            return Err("--esploramtls=1 requires --esploratlsbind".to_string());
        }
        if esplora_mtls && esplora_mtls_client_ca.is_none() {
            return Err("--esploramtls=1 requires --esploramtlsclientca".to_string());
        }
        // Refuse `--esploramtlsclientallow` without `--esploramtls=1`
        // (review C3). See the electrum equivalent: a non-empty
        // allowlist without an mTLS handshake has no peer cert to
        // match and would reject every connection.
        if !esplora_mtls && !esplora_mtls_client_allow.is_empty() {
            return Err("--esploramtlsclientallow requires --esploramtls=1".to_string());
        }
        if esplora_tls_bind.is_some() && (esplora_tls_cert.is_none() || esplora_tls_key.is_none()) {
            return Err(
                "--esploratlsbind requires --esploratlscert AND --esploratlskey".to_string(),
            );
        }
        validate_proxy_binds(
            "esploraproxybind",
            &esplora_proxy_binds,
            &[("esploratlsbind", esplora_tls_bind.as_ref())],
        )?;

        // ── Metrics TLS ──────────────────────────────────────────
        // Same shape and the same partial-config refusals as the Esplora
        // TLS surface above.
        let metrics_tls_bind = cli.metricstlsbind.or_else(|| file_get("metricstlsbind"));
        let metrics_tls_cert = cli
            .metricstlscert
            .or_else(|| file_get("metricstlscert").map(std::path::PathBuf::from));
        let metrics_tls_key = cli
            .metricstlskey
            .or_else(|| file_get("metricstlskey").map(std::path::PathBuf::from));
        let metrics_mtls = cli
            .metricsmtls
            .or_else(|| file_get("metricsmtls").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        let metrics_mtls_client_ca = cli
            .metricsmtlsclientca
            .or_else(|| file_get("metricsmtlsclientca").map(std::path::PathBuf::from));
        let metrics_mtls_client_allow: Vec<String> = {
            let mut values: Vec<String> = cli.metricsmtlsclientallow.clone();
            if values.is_empty() {
                values = file_get_all("metricsmtlsclientallow");
            }
            values
                .into_iter()
                .flat_map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        let metrics_port_set =
            cli.metricsport.is_some() || file_value::<u16>("metricsport", &file_get)?.is_some();
        if metrics_tls_bind.is_some() && !metrics_port_set {
            // The TLS listener is an addition to the plain one, never a
            // replacement: without the plain listener the image's
            // healthcheck and any local scraper would lose the endpoint.
            return Err("--metricstlsbind requires --metricsport".to_string());
        }
        if metrics_mtls && metrics_tls_bind.is_none() {
            return Err("--metricsmtls=1 requires --metricstlsbind".to_string());
        }
        if metrics_mtls && metrics_mtls_client_ca.is_none() {
            return Err("--metricsmtls=1 requires --metricsmtlsclientca".to_string());
        }
        if !metrics_mtls && !metrics_mtls_client_allow.is_empty() {
            return Err("--metricsmtlsclientallow requires --metricsmtls=1".to_string());
        }
        if metrics_tls_bind.is_some() && (metrics_tls_cert.is_none() || metrics_tls_key.is_none()) {
            return Err(
                "--metricstlsbind requires --metricstlscert AND --metricstlskey".to_string(),
            );
        }
        if let Some(bind) = &metrics_tls_bind
            && let Err(e) = bind.parse::<std::net::SocketAddr>()
        {
            return Err(format!("invalid --metricstlsbind {bind:?}: {e}"));
        }

        // ── Electrum ─────────────────────────────────────────────
        let electrum = cli
            .electrum
            .or_else(|| file_get("electrum").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        // CLI and `bitcoin.conf` values add up, as for `-rpcbind` and
        // `-whitebind`; an address given twice is refused below.
        let electrum_proxy_binds = merge_list(
            cli.electrumproxybind.clone(),
            file_get_all("electrumproxybind"),
            None,
        );
        // With `-electrumproxybind` and no `-electrumbind`, no plain
        // listener opens: an Electrum server reachable only through its
        // PROXY listeners (and a TLS one, if set). Otherwise the plain
        // listener is as before, on its default address unless set.
        let electrum_bind = cli
            .electrumbind
            .or_else(|| file_get("electrumbind"))
            .or_else(|| {
                electrum_proxy_binds
                    .is_empty()
                    .then(|| "127.0.0.1:50001".to_string())
            });
        let electrum_tls_bind = cli.electrumtlsbind.or_else(|| file_get("electrumtlsbind"));
        let electrum_tls_cert = cli
            .electrumtlscert
            .or_else(|| file_get("electrumtlscert").map(std::path::PathBuf::from));
        let electrum_tls_key = cli
            .electrumtlskey
            .or_else(|| file_get("electrumtlskey").map(std::path::PathBuf::from));
        let electrum_mtls = cli
            .electrummtls
            .or_else(|| file_get("electrummtls").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        let electrum_mtls_client_ca = cli
            .electrummtlsclientca
            .or_else(|| file_get("electrummtlsclientca").map(std::path::PathBuf::from));
        let electrum_mtls_client_allow: Vec<String> = {
            // Match the `esploracors` pattern: CLI takes precedence; if
            // no CLI values were given, fall back to all matching keys
            // in bitcoin.conf (so `electrummtlsclientallow=alice` lines
            // accumulate). Comma-separated values inside a single flag
            // are split here so operators can pick whichever style.
            let mut values: Vec<String> = cli.electrummtlsclientallow.clone();
            if values.is_empty() {
                values = file_get_all("electrummtlsclientallow");
            }
            values
                .into_iter()
                .flat_map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        // Defaults are single-sourced from electrum_proto::config so the
        // daemon-resolved values can never drift from the server's own
        // ElectrumConfig::default().
        let electrum_max_conns = cli
            .electrummaxconns
            .or(file_value("electrummaxconns", &file_get)?)
            .unwrap_or(electrum_proto::config::DEFAULT_MAX_CONNS);
        let electrum_max_conns_per_ip = cli
            .electrummaxconnsperip
            .or(file_value("electrummaxconnsperip", &file_get)?)
            .unwrap_or(electrum_proto::config::DEFAULT_MAX_CONNS_PER_IP);
        let electrum_max_subs_per_conn = cli
            .electrummaxsubsperconn
            .or(file_value("electrummaxsubsperconn", &file_get)?)
            .unwrap_or(electrum_proto::config::DEFAULT_MAX_SUBS_PER_CONN);
        let electrum_proxy_protocol = cli
            .electrumproxyprotocol
            .or_else(|| file_get("electrumproxyprotocol").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        // As for Esplora: a `-electrumproxybind` listener's limits take
        // their PROXY-on defaults; the other listeners keep theirs.
        let electrum_rate_limit_set = cli
            .electrumratelimit
            .or(file_value("electrumratelimit", &file_get)?);
        let electrum_rate_limit = electrum_rate_limit_set.unwrap_or(if electrum_proxy_protocol {
            electrum_proto::config::DEFAULT_PROXY_RATE_LIMIT
        } else {
            0
        });
        let electrum_proxy_bind_rate_limit =
            electrum_rate_limit_set.unwrap_or(electrum_proto::config::DEFAULT_PROXY_RATE_LIMIT);
        let electrum_max_subs_per_client_set = cli
            .electrummaxsubsperclient
            .or(file_value("electrummaxsubsperclient", &file_get)?);
        let electrum_max_subs_per_client =
            electrum_max_subs_per_client_set.unwrap_or(if electrum_proxy_protocol {
                electrum_proto::config::DEFAULT_PROXY_MAX_SUBS_PER_CLIENT
            } else {
                0
            });
        let electrum_proxy_bind_max_subs_per_client = electrum_max_subs_per_client_set
            .unwrap_or(electrum_proto::config::DEFAULT_PROXY_MAX_SUBS_PER_CLIENT);
        validate_proxy_binds(
            "electrumproxybind",
            &electrum_proxy_binds,
            &[
                ("electrumbind", electrum_bind.as_ref()),
                ("electrumtlsbind", electrum_tls_bind.as_ref()),
            ],
        )?;
        let electrum_request_timeout = cli
            .electrumrequesttimeout
            .or(file_value("electrumrequesttimeout", &file_get)?)
            .unwrap_or(electrum_proto::config::DEFAULT_REQUEST_TIMEOUT_SECS);
        let electrum_idle_timeout = cli
            .electrumidletimeout
            .or(file_value("electrumidletimeout", &file_get)?)
            .unwrap_or(electrum_proto::config::DEFAULT_IDLE_TIMEOUT_SECS);
        let electrum_max_batch_requests = cli
            .electrummaxbatchrequests
            .or(file_value("electrummaxbatchrequests", &file_get)?)
            .unwrap_or(electrum_proto::config::DEFAULT_MAX_BATCH_REQUESTS);
        let electrum_max_reply_bytes = cli
            .electrummaxreplybytes
            .or(file_value("electrummaxreplybytes", &file_get)?)
            .unwrap_or(electrum_proto::config::DEFAULT_MAX_REPLY_BYTES);
        let electrum_max_broadcast_package_txs = cli
            .electrummaxbroadcastpackagetxs
            .or(file_value("electrummaxbroadcastpackagetxs", &file_get)?)
            .unwrap_or(25);
        let electrum_fee_histogram_ttl = cli
            .electrumfeehistogramttl
            .or(file_value("electrumfeehistogramttl", &file_get)?)
            .unwrap_or(10);
        let electrum_banner = cli.electrumbanner.or_else(|| file_get("electrumbanner"));
        // A blank override (`electrumservername=` with nothing after it, the
        // natural spelling for "leave this alone") would otherwise parse as a
        // genuine `Some("")` and advertise a nameless server — switching off
        // every client that feature-detects on the name, with nothing logged.
        // Fall back to the default and say so.
        let electrum_server_name = cli
            .electrumservername
            .or_else(|| file_get("electrumservername"))
            .and_then(|name| {
                if name.trim().is_empty() {
                    eprintln!(
                        "Warning: ignoring empty electrumservername; \
                         reporting the default server name"
                    );
                    None
                } else {
                    Some(name)
                }
            });

        // Resolved in a helper, like the Stratum keys below, to keep this
        // function's debug-build stack frame from growing.
        let (cmpctblockprefill, cmpctblockprefillbytes) =
            resolve_cmpctblock_prefill(cli.compact_prefill_args, &file_get)?;

        // ── Stratum ──────────────────────────────────────────────
        // Resolved in a helper, to keep `from_cli`'s debug-build stack frame from
        // growing further.
        let StratumFields {
            stratum,
            stratum_bind,
            stratum_tls_bind,
            stratum_tls_cert,
            stratum_tls_key,
            stratum_mtls,
            stratum_mtls_client_ca,
            stratum_mtls_client_allow,
            stratum_address,
            stratum_difficulty,
            stratum_max_conns,
            stratum_allow_plaintext_remote,
            stratum_v2_bind,
            stratum_v2_key,
            stratum_v2_max_channels,
            stratum_v2_jd,
        } = resolve_stratum(cli.stratum_args, chain, &file_get, &file_get_all)?;

        // BIP 158 filter index. CLI `--blockfilterindex=<0|1|basic>`,
        // config `blockfilterindex=<0|1|basic>`, or
        // `-noindex=blockfilter` (translated to `--blockfilterindex=0`
        // by the alias normalizer, mirroring `-noindex=address`).
        // Off by default per Bitcoin Core's documented stance: the
        // operator pays the disk overhead only when wallets need it.
        let blockfilterindex = cli
            .blockfilterindex
            .or(match file_get("blockfilterindex") {
                // Core hard-errors on a value it cannot name
                // ("Unknown -blockfilterindex value %s."). Dropping it here
                // instead would start the node with filters off and say
                // nothing, discovered only when a light client gets no
                // NODE_COMPACT_FILTERS.
                Some(v) => Some(
                    parse_blockfilterindex_value(v.clone())
                        .ok_or_else(|| format!("Unknown -blockfilterindex value {v}."))?,
                ),
                None => None,
            })
            .unwrap_or(false);

        // `coinstatsindex` is a Core-compat stub, accepted for drop-in
        // config compat. `txospenderindex` is served by the address index.
        let coinstatsindex = cli
            .coinstatsindex
            .or_else(|| file_get("coinstatsindex").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        let txospenderindex = cli
            .txospenderindex
            .or_else(|| file_get("txospenderindex").map(|v| conf_bool(&v)))
            .unwrap_or(false);

        // BIP 157 P2P advertisement and serving.
        let peerblockfilters = cli
            .peerblockfilters
            .or_else(|| file_get("peerblockfilters").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        // TLS partial-config validation. The server-side `bind` also
        // catches this, but checking here lets us surface a friendlier
        // CLI message and refuse to start up.
        if electrum_tls_bind.is_some()
            && (electrum_tls_cert.is_none() || electrum_tls_key.is_none())
        {
            return Err(
                "--electrumtlsbind requires --electrumtlscert AND --electrumtlskey".to_string(),
            );
        }
        // mTLS validation. Strictly additive: enabling mTLS requires
        // an existing TLS surface (cert + key + bind) plus the
        // operator-supplied CA bundle. We catch all three here so the
        // CLI surfaces a single friendly message; the server-side
        // `bind` also checks the CA-without-mTLS combination.
        if electrum_mtls && electrum_tls_bind.is_none() {
            return Err("--electrummtls=1 requires --electrumtlsbind".to_string());
        }
        if electrum_mtls && electrum_mtls_client_ca.is_none() {
            return Err("--electrummtls=1 requires --electrummtlsclientca".to_string());
        }
        // Refuse `--electrummtlsclientallow` without `--electrummtls=1`
        // (review C3): the allowlist runs after a successful handshake
        // and matches the leaf cert's CN/SAN; without mTLS there is no
        // peer cert, and a non-empty allowlist would reject every
        // connection. Surface the misconfiguration at startup rather
        // than as silent connection drops at runtime.
        if !electrum_mtls && !electrum_mtls_client_allow.is_empty() {
            return Err("--electrummtlsclientallow requires --electrummtls=1".to_string());
        }

        let (opreturn_prune_depth, opreturn_prune_size, opreturn_prune_peers) =
            resolve_opreturn_prune(&cli.opreturn_prune_args, &file_get)?;
        let restore_opreturns = resolve_opreturn_restore(&cli.opreturn_prune_args, &file_get)?;

        let prune = cli
            .prune
            .or(file_value("prune", &file_get)?)
            .or(profile_defaults.prune)
            .unwrap_or(0); // 0 = no pruning
        // Core reserves `-prune=1` for *manual* pruning (`blockmanager_args.cpp`
        // maps it to `PRUNE_TARGET_MANUAL`, not a 1 MiB budget): nothing is
        // deleted until `pruneblockchain` asks. Taken as a budget it would land
        // on the 288-block floor and delete block data automatically, the
        // opposite of what was asked, so it sets the manual mode instead.
        let prune_manual = prune == 1;
        let prune = if prune_manual { 0 } else { prune };
        // Core's `fPruneMode`: both spellings are prune mode, and every rule
        // that turns on prune mode -- the txindex conflict, `loadtxoutset`,
        // the surfaces that need txindex -- applies to both. The budget is 0
        // in manual mode, so `prune > 0` is not that question; this is.
        let pruning = prune > 0 || prune_manual;
        let prune_display = if prune_manual {
            "1".to_string()
        } else {
            prune.to_string()
        };

        // AssumeUTXO --fast-start source resolution + validation.
        //   - Remote sources MUST be https:// (TLS, validated certs).
        //     Plain http:// is rejected, not silently downgraded, so a
        //     MITM cannot feed a snapshot URL; the file is still verified
        //     against the hardcoded anchor hash at load, but transport
        //     authentication is defense-in-depth and protects operator
        //     opsec (the URL/content is never sent in cleartext).
        //   - A bare path or file:// is the operator's own disk and is
        //     allowed (no transport to secure).
        //   - Incompatible with pruning (same as the loadtxoutset RPC).
        let fast_start = cli.fast_start.or_else(|| file_get("faststart"));
        if let Some(ref src) = fast_start {
            if src.contains("://") {
                let scheme = src.split("://").next().unwrap_or("");
                if scheme.eq_ignore_ascii_case("http") {
                    return Err(
                        "--fast-start requires https:// (plain http:// is refused). Use an \
                         https URL or a local file path."
                            .into(),
                    );
                }
                if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("file") {
                    return Err(format!(
                        "--fast-start scheme '{scheme}://' is unsupported; use https:// or a \
                         local file path"
                    ));
                }
            }
            // `prune > 0`, not `pruning`: manual mode has deleted nothing
            // until `pruneblockchain` is called, and Core loads a snapshot on
            // a pruned node happily. Only the automatic pruner, which starts
            // deleting behind the load, is refused.
            if prune > 0 {
                return Err(format!(
                    "--fast-start is incompatible with --prune={prune} (loadtxoutset cannot run \
                     under pruning). Remove one of them."
                ));
            }
        }
        let fast_start_sha256 = cli
            .fast_start_sha256
            .or_else(|| file_get("faststartsha256"))
            .map(|s| s.to_ascii_lowercase());
        if let Some(ref digest) = fast_start_sha256 {
            if fast_start.is_none() {
                return Err("--fast-start-sha256 requires --fast-start".into());
            }
            match hex::decode(digest) {
                Ok(bytes) if bytes.len() == 32 => {}
                _ => {
                    return Err(
                        "--fast-start-sha256 must be exactly 64 hex characters (a 32-byte SHA-256)"
                            .into(),
                    );
                }
            }
        }

        // Esplora ↔ txindex coupling (review-2 H3, round-3 M2).
        //
        // Esplora's tx + outspend endpoints depend on txindex. Rather
        // than failing default startup (which the round-1 H3 hard-fail
        // did), reconcile the two flags here:
        //
        //   - prune > 0 + esplora: txindex can't run alongside prune,
        //     so auto-disable Esplora with a warning.
        //   - esplora && !txindex && config didn't explicitly disable
        //     txindex: auto-enable txindex.
        //   - esplora && txindex_explicitly_disabled: hard-fail; the
        //     two flags conflict and the operator made the call.
        //
        // Notes collected here are emitted by `main.rs` after the
        // tracing subscriber is initialized — Config::from_cli runs
        // before `tracing_subscriber::fmt()...init()` (because
        // --log-format selects the formatter), so direct
        // `tracing::warn!` calls would silently drop on the floor.
        let mut pending_notes: Vec<ConfigNote> = std::mem::take(&mut include_notes);
        pending_notes.append(&mut net_notes);
        // Resolved in a helper, to keep this function's debug-build stack
        // frame from growing.
        let zmq = resolve_zmq_pub(cli.zmq_pub_args, config_file.as_ref(), section, &file_get)?;
        pending_notes.extend(zmq.notes.into_iter().map(|message| ConfigNote {
            level: NoteLevel::Warn,
            message,
        }));
        // `-deprecatedrpc`. Core takes any name without checking it; satd
        // warns about a name it has no deprecated form for, so a migrated
        // `deprecatedrpc=` line is not silently a no-op.
        let deprecatedrpc = merge_list(
            cli.deprecatedrpc.clone(),
            file_get_all("deprecatedrpc"),
            None,
        );
        for name in &deprecatedrpc {
            if !node::rpc::deprecated::KNOWN.contains(&name.as_str()) {
                pending_notes.push(ConfigNote {
                    level: NoteLevel::Warn,
                    message: format!(
                        "-deprecatedrpc={name}: satd has no deprecated form of that; ignored (known: {})",
                        node::rpc::deprecated::KNOWN.join(", ")
                    ),
                });
            }
        }
        // Surface warnings for recognized-but-unsupported Core keys that were
        // skipped (drop-in bitcoin.conf compatibility) so the operator knows
        // each ignored line, even though the node started.
        if let Some(cf) = config_file.as_ref() {
            for msg in &cf.ignored {
                pending_notes.push(ConfigNote {
                    level: NoteLevel::Warn,
                    message: msg.clone(),
                });
            }
        }
        let mut esplora_resolved = esplora;
        if esplora_resolved && pruning {
            pending_notes.push(ConfigNote {
                level: NoteLevel::Warn,
                message: format!(
                    "esplora requires --txindex, which is incompatible with --prune={prune_display}; \
                     disabling esplora. Set --esplora=0 explicitly to silence this warning."
                ),
            });
            esplora_resolved = false;
        } else if esplora_resolved && !txindex && !txindex_explicitly_disabled {
            pending_notes.push(ConfigNote {
                level: NoteLevel::Info,
                message: "esplora is enabled; auto-enabling --txindex (required for tx endpoints)"
                    .to_string(),
            });
            txindex = true;
        } else if esplora_resolved && txindex_explicitly_disabled {
            return Err("esplora=1 with txindex=0 in config: refusing to start. \
                 Either remove the txindex=0 line or set esplora=0, \
                 or pass --txindex on the CLI to override the config."
                .into());
        }
        let esplora = esplora_resolved;

        // Electrum ↔ txindex / addressindex coupling. Same shape as
        // the esplora block above. Electrum's transaction.* and
        // get_merkle endpoints need txindex; scripthash.* needs
        // addressindex.
        let mut electrum_resolved = electrum;
        if electrum_resolved && pruning {
            pending_notes.push(ConfigNote {
                level: NoteLevel::Warn,
                message: format!(
                    "electrum requires --txindex, which is incompatible with --prune={prune_display}; \
                     disabling electrum. Set --electrum=0 explicitly to silence this warning."
                ),
            });
            electrum_resolved = false;
        } else if electrum_resolved && !txindex && !txindex_explicitly_disabled {
            pending_notes.push(ConfigNote {
                level: NoteLevel::Info,
                message:
                    "electrum is enabled; auto-enabling --txindex (required for tx + merkle endpoints)"
                        .to_string(),
            });
            txindex = true;
        } else if electrum_resolved && txindex_explicitly_disabled {
            return Err("electrum=1 with txindex=0 in config: refusing to start. \
                 Either remove the txindex=0 line or set electrum=0, \
                 or pass --txindex on the CLI to override the config."
                .into());
        }
        if electrum_resolved && !addressindex {
            return Err(
                "electrum=1 with addressindex=0 in config: refusing to start. \
                 Electrum reads through the address index — enable it with \
                 --addressindex=1, or set --electrum=0."
                    .into(),
            );
        }
        let electrum = electrum_resolved;

        // BIP 157/158 reconciliation. `--peerblockfilters=1` requires
        // `--blockfilterindex=basic` because the P2P arms read through
        // the index. Mirror the Esplora ↔ addressindex coupling: if
        // the operator only sets `peerblockfilters`, auto-enable the
        // index with a config-load note. If they explicitly disabled
        // the index, refuse to start.
        let mut blockfilterindex_resolved = blockfilterindex;
        let blockfilterindex_explicitly_disabled = cli.blockfilterindex == Some(false)
            || file_get("blockfilterindex")
                .and_then(parse_blockfilterindex_value)
                .map(|v| !v)
                .unwrap_or(false);
        if peerblockfilters && !blockfilterindex_resolved && !blockfilterindex_explicitly_disabled {
            pending_notes.push(ConfigNote {
                level: NoteLevel::Info,
                message: "peerblockfilters is enabled; auto-enabling --blockfilterindex=basic \
                          (required for the BIP 157 P2P service to read filter rows)"
                    .to_string(),
            });
            blockfilterindex_resolved = true;
        } else if peerblockfilters && blockfilterindex_explicitly_disabled {
            return Err(
                "peerblockfilters=1 with blockfilterindex=0 in config: refusing to start. \
                 The BIP 157 P2P service reads through the filter index — enable it with \
                 --blockfilterindex=basic, or set --peerblockfilters=0."
                    .into(),
            );
        }
        let blockfilterindex = blockfilterindex_resolved;

        // Validate prune + txindex conflict (now redundant with the
        // esplora reconciliation above for the esplora=1 path, but
        // still catches the operator who explicitly enables both).
        if pruning && txindex {
            return Err("prune mode is incompatible with -txindex".to_string());
        }
        // Core refuses `-txospenderindex` with pruning: a spender in a pruned
        // block could not be returned. satd's spender index is the address
        // index's spend rows, so it needs that index as well.
        if pruning && txospenderindex {
            return Err("Prune mode is incompatible with -txospenderindex.".to_string());
        }
        if txospenderindex && !addressindex {
            return Err("txospenderindex=1 with addressindex=0: refusing to start. \
                 satd's spender index is kept by the address index — enable it with \
                 --addressindex=1, or set --txospenderindex=0."
                .into());
        }

        // Validate auth consistency
        if rpcuser.is_some() != rpcpassword.is_some() {
            return Err("rpcuser and rpcpassword must both be set or both be unset".to_string());
        }

        // Parsed here rather than inline below: `statuspage` is validated
        // against it.
        let metricsport: Option<u16> = cli.metricsport.or(file_value("metricsport", &file_get)?);
        let statuspage = cli
            .statuspage
            .or_else(|| file_get("statuspage").map(|v| conf_bool(&v)))
            .unwrap_or(false);
        if statuspage && metricsport.is_none() {
            return Err(
                "--statuspage=1 requires --metricsport: the status page is served on the \
                 metrics listener"
                    .to_string(),
            );
        }
        let statusadvertise = {
            let mut values: Vec<String> = cli.statusadvertise.clone();
            if values.is_empty() {
                values = file_get_all("statusadvertise");
            }
            let mut parsed: Vec<node::status::Advertised> = Vec::new();
            for v in values {
                let a = node::status::Advertised::parse(&v)
                    .map_err(|e| format!("--statusadvertise={v}: {e}"))?;
                if parsed.iter().any(|p| p.surface == a.surface) {
                    return Err(format!(
                        "--statusadvertise: {} is given more than once",
                        a.surface.name()
                    ));
                }
                parsed.push(a);
            }
            parsed
        };

        let alt_slots =
            resolve_alt_slots(&cli.alt_slot_args, &file_get, &file_get_all, maxconnections)?;
        let crawl = resolve_crawl(&cli.crawl_args, &file_get, &file_get_all, chain)?;
        let survey = resolve_survey(&cli.peer_survey_args, &file_get, alt_slots.altslots)?;
        // Literal addresses only here: this runs on every SIGHUP reload
        // too, where a name lookup could stall. Names are compared once, at
        // startup (`Config::check_crawlproxy_tor_names`).
        check_crawlproxy_not_tor(crawl.proxy, proxy.as_deref(), onion.as_deref(), false)?;

        // `-dbcache`: MiB or `auto`. Resolved ahead of the struct below so an
        // unparsable value, on the command line or in the file, is refused
        // instead of read as the 450 MiB default.
        // `-dbcache` (MiB or `auto`) and `-maxahead` (blocks, `N%` or `all`):
        // resolved ahead of the struct below so an unparsable value is refused
        // instead of read as the default. The file's value is checked even when
        // the command line sets the key, as for every other typed setting
        // ([`file_value`]).
        // `-storageprofile` and `-consensus` (#1500): a value that names no
        // profile or engine is refused, on the command line or in the file,
        // rather than warned about and read as the default.
        // `-blockversion`: Core reads it as an `int` (`GetIntArg`), so a value
        // past its range saturates rather than wrapping. The file's value is
        // checked even when the command line sets the key.
        let blockversion = {
            let from_file = file_get("blockversion")
                .map(|v| {
                    saturating_int_arg(&v).ok_or_else(|| {
                        format!(
                            "Error reading configuration file: invalid value {v:?} \
                             for blockversion"
                        )
                    })
                })
                .transpose()?;
            cli.blockversion.or(from_file)
        };
        let storage_profile = {
            let parse = |raw: &str| {
                raw.parse::<node::storage::profile::StorageProfile>()
                    .map_err(|_| {
                        format!(
                            "invalid value {raw:?} for storageprofile: expected `ssd` \
                             (or `nvme`, `fast`) or `hdd` (or `rotational`, `slow`)"
                        )
                    })
            };
            let from_file = file_get("storageprofile")
                .map(|v| parse(&v).map_err(|e| format!("Error reading configuration file: {e}")))
                .transpose()?;
            match cli.storageprofile.as_deref() {
                Some(v) => parse(v)?,
                None => from_file.unwrap_or_default(),
            }
        };
        let consensus = {
            let parse = |raw: &str| {
                ConsensusEngine::from_str(raw).ok_or_else(|| {
                    format!(
                        "invalid value {raw:?} for consensus: expected `cpp-shadow`, \
                         `rust-shadow`, `cpp` or `rust`"
                    )
                })
            };
            let from_file = file_get("consensus")
                .map(|v| parse(&v).map_err(|e| format!("Error reading configuration file: {e}")))
                .transpose()?;
            match cli.consensus.as_deref() {
                Some(v) => parse(v)?,
                None => from_file.unwrap_or(ConsensusEngine::CppShadow),
            }
        };
        // The CHECKSIGMUX prototype's rules exist only in the Rust engine.
        // libbitcoinkernel refuses their flags, and a shadow engine would
        // treat every P2MR spend as an unknown witness version, valid
        // unchecked, and so disagree on every invalid one.
        let checksigmux_relay = {
            let mut values = cli.checksigmuxrelay.clone();
            values.extend(file_get_all("checksigmuxrelay"));
            if values.is_empty() {
                None
            } else if !regtest_checksigmux {
                return Err("-checksigmuxrelay requires -test=checksigmux".to_string());
            } else {
                Some(node::validation::checksigmux::parse_relay(&values)?)
            }
        };
        if regtest_checksigmux && consensus != ConsensusEngine::Rust {
            return Err(
                "-test=checksigmux requires -consensus=rust: the prototype's rules exist only \
                 in the Rust engine"
                    .to_string(),
            );
        }

        let dbcache_size = {
            let parse = |raw: &str| {
                DbCacheSize::parse(raw).ok_or_else(|| {
                    format!("invalid value {raw:?} for dbcache: expected a size in MiB or `auto`")
                })
            };
            let from_file = file_get("dbcache").map(|v| parse(&v)).transpose()?;
            match cli.dbcache.as_deref() {
                Some(v) => parse(v)?,
                None => match from_file {
                    Some(size) => size,
                    None => parse(
                        &profile_defaults
                            .dbcache
                            .map_or_else(|| "450".to_string(), |v| v.to_string()),
                    )?,
                },
            }
        };
        let max_ahead = {
            let from_file = file_get("maxahead")
                .map(|v| parse_maxahead(&v))
                .transpose()?;
            match cli.maxahead.as_deref() {
                Some(v) => parse_maxahead(v)?,
                None => from_file.unwrap_or(50_000),
            }
        };

        Ok(Config {
            chain,
            datadir: base_datadir,
            blocksdir,
            signet_seed_nodes,
            signet_challenge,
            rpcport,
            rpcbind,
            rpcbind_is_default,
            rpcallowip,
            rpcuser,
            rpcpassword,
            rpc_threads,
            rpc_workqueue,
            rpc_server_timeout,
            api_threads,
            rpc_readonly_bind,
            rpc_readonly_port,
            rpc_readonly_allowip,
            rpc_readonly_threads,
            rpc_readonly_workqueue,
            rpc_readonly_tls_bind,
            rpc_readonly_tls_cert,
            rpc_readonly_tls_key,
            rpc_readonly_mtls,
            rpc_readonly_mtls_client_ca,
            rpc_readonly_mtls_client_allow,
            rpcauth,
            rpc_whitelist,
            authfile,
            rpc_auth_bearer,
            rpc_cookie_file,
            rpc_cookie_disabled,
            rpc_cookie_perms,
            rpc_tls_bind,
            rpc_mtls,
            rpc_mtls_client_ca,
            rpc_mtls_client_allow,
            rpc_disable_auth,
            rpc_tls_handshake_timeout,
            rpc_tls_cert,
            rpc_tls_key,
            listen,
            blocksonly,
            v2transport,
            v2only,
            externalip,
            externalip_onion,
            whitelist,
            whitelist_relay,
            whitelist_force_relay,
            whitebind,
            asmap,
            countryfile,
            port,
            connect,
            automatic_outbound,
            assumevalid,
            assumevalidage,
            stopatheight,
            test_activation_overrides,
            vbparams_testdummy,
            regtest_bip94,
            test_addrman,
            regtest_bip54,
            regtest_checksigmux,
            checksigmux_relay,
            mocktime,
            mempoolfullrbf,
            maxmempool,
            quarantinemempool,
            policyfile,
            minrelaytxfee,
            incrementalrelayfee,
            dustrelayfee,
            datacarriersize,
            datacarrier,
            limitancestorcount,
            limitdescendantcount,
            limitclustercount,
            limitclustersize,
            mempoolexpiry,
            maxtipage,
            minimumchainwork,
            bytespersigop,
            peertimeout,
            persistmempool: cli
                .persistmempool
                .or_else(|| file_get("persistmempool").map(|v| conf_bool(&v)))
                .unwrap_or(true),
            permitbaremultisig,
            acceptnonstdtxn,
            allowdangerousfilters,
            nap: resolve_nap(&cli.nap_args.nap, "nap", &file_get),
            napstorerecover: resolve_nap(
                &cli.nap_args.napstorerecover,
                "napstorerecover",
                &file_get,
            ),
            napmaxattestations: resolve_nap_count(
                &cli.nap_args.napmaxattestations,
                "napmaxattestations",
                0,
                &file_get,
            )?,
            napaggregator: resolve_nap(&cli.nap_args.napaggregator, "napaggregator", &file_get),
            napaggregatormax: resolve_nap_count(
                &cli.nap_args.napaggregatormax,
                "napaggregatormax",
                node::nap::aggregate::DEFAULT_MAX_ATTESTATIONS,
                &file_get,
            )?,
            peersurvey: survey.on,
            peersurvey_implied: survey.implied,
            peersurveyinterval: survey.interval,
            peersurveyprobes: cli
                .peer_survey_args
                .peersurveyprobes
                .or_else(|| file_get("peersurveyprobes").map(|v| conf_bool(&v)))
                .unwrap_or(true),
            peerflagpolicy: resolve_flag_policy(&cli.peer_survey_args.peerflagpolicy, &file_get)?,
            crawl: crawl.crawl,
            crawlconcurrency: crawl.concurrency,
            crawltorconcurrency: crawl.tor_concurrency,
            crawlrate: crawl.rate,
            crawlliveness: crawl.liveness,
            crawlmaxage: crawl.max_age,
            crawlnet: crawl.nets,
            crawlbind: crawl.binds,
            crawlproxy: crawl.proxy,
            crawlseed: crawl.seeds,
            crawluacomment: crawl.ua_comment,
            crawlprobes: crawl.probes,
            crawlexportkeyfile: crawl.export_key_file,
            crawlexportmink: crawl.export_min_k,
            maxoutboundfullrelay: alt_slots.maxoutboundfullrelay,
            dangerous_outbound_limit: alt_slots.dangerous_outbound_limit,
            altslots: alt_slots.altslots,
            altprefer: alt_slots.altprefer,
            altuatrust: alt_slots.altuatrust,
            altfillwait: alt_slots.altfillwait,
            altrotate: alt_slots.altrotate,
            networkactive,
            txindex,
            addressindex,
            silentpaymentindex,
            addrindexsubscriptions,
            addrindexmaxhistory,
            addrindexmaxfullrecompute,
            addrindexfullrecomputebudget,
            esplora,
            esplora_bind,
            esplora_tls_bind,
            esplora_tls_cert,
            esplora_tls_key,
            esplora_mtls,
            esplora_mtls_client_ca,
            esplora_mtls_client_allow,
            esplora_prefix,
            esplora_cors,
            esplora_request_timeout,
            esplora_max_conns,
            esplora_max_sockets,
            esplora_proxy_protocol,
            esplora_rate_limit,
            esplora_max_inflight_per_client,
            esplora_max_sse_per_client,
            esplora_proxy_binds,
            esplora_proxy_auth,
            esplora_proxy_bind_rate_limit,
            esplora_proxy_bind_max_inflight_per_client,
            esplora_proxy_bind_max_sse_per_client,
            broadcast_rate_limit,
            broadcast_rate_limit_total,
            esplora_sse_max_conns,
            esplora_auth,
            esplora_cookie_file,
            esplora_userpass,
            esplora_auth_bearer,
            electrum,
            electrum_bind,
            electrum_tls_bind,
            electrum_tls_cert,
            electrum_tls_key,
            electrum_mtls,
            electrum_mtls_client_ca,
            electrum_mtls_client_allow,
            electrum_max_conns,
            electrum_max_conns_per_ip,
            electrum_proxy_protocol,
            electrum_rate_limit,
            electrum_max_subs_per_client,
            electrum_proxy_binds,
            electrum_proxy_bind_rate_limit,
            electrum_proxy_bind_max_subs_per_client,
            electrum_max_subs_per_conn,
            electrum_request_timeout,
            electrum_idle_timeout,
            electrum_max_batch_requests,
            electrum_max_reply_bytes,
            electrum_max_broadcast_package_txs,
            electrum_fee_histogram_ttl,
            electrum_banner,
            electrum_server_name,
            stratum,
            stratum_bind,
            stratum_tls_bind,
            stratum_tls_cert,
            stratum_tls_key,
            stratum_mtls,
            stratum_mtls_client_ca,
            stratum_mtls_client_allow,
            stratum_address,
            stratum_difficulty,
            stratum_max_conns,
            stratum_allow_plaintext_remote,
            stratum_v2_bind,
            stratum_v2_key,
            stratum_v2_max_channels,
            stratum_v2_jd,
            blockfilterindex,
            coinstatsindex,
            txospenderindex,
            peerblockfilters,
            prune,
            prune_manual,
            // Read from the config file as well as the command line, as Core
            // does. Both keys were accepted in the file and then ignored
            // (#840), so an operator who asked for a rebuild there got a
            // normal start instead. As in Core, a file value applies on
            // every start until it is removed.
            // An empty value is true ([`conf_bool`], Core's `InterpretBool`):
            // `reindex=` asks for a rebuild there too.
            reindex: cli
                .reindex
                .or_else(|| file_get("reindex").map(|v| conf_bool(&v)))
                .unwrap_or(false),
            reindex_chainstate: cli
                .reindex_chainstate
                .or_else(|| file_get("reindexchainstate").map(|v| conf_bool(&v)))
                .unwrap_or(false),
            // Read from the config file as well as the command line: the
            // app-store packages turn it on in the `bitcoin.conf` they
            // generate.
            upgradechainstate: cli
                .upgradechainstate
                .or_else(|| file_get("upgradechainstate").map(|v| conf_bool(&v)))
                .unwrap_or(false),
            // Three-state on purpose: unset ≠ 0. Unset honors an existing
            // xor.dat (the Core v28+ blocks-dir reuse path needs no config);
            // an explicit 0 is Core's "demand plaintext" and hard-fails on
            // a keyed dir rather than being accepted-and-ignored.
            blocksxor: cli
                .blocksxor
                .or_else(|| file_get("blocksxor").map(|v| conf_bool(&v))),
            fastprune: cli
                .fastprune
                .or_else(|| file_get("fastprune").map(|v| conf_bool(&v)))
                .unwrap_or(false),
            // Command line only: a test tool has no business in a config file.
            allow_test_strip: cli.opreturn_prune_args.allowteststrip.unwrap_or(false),
            opreturn_prune_depth,
            opreturn_prune_size,
            opreturn_prune_peers,
            restore_opreturns,
            // Default on for regtest (matches Core's -checkblockindex), off
            // elsewhere — on a mainnet index the walk is ~1M point lookups.
            check_block_index: cli
                .checkblockindex
                .or_else(|| file_get("checkblockindex").map(|v| conf_bool(&v)))
                .unwrap_or(chain == Chain::Regtest),
            maxconnections,
            maxinboundperip: cli
                .maxinboundperip
                .or(file_value("maxinboundperip", &file_get)?)
                .unwrap_or(3),
            // Core: `std::clamp(GetIntArg("-inboundrelaypercent", 50), 0, 100)`
            // (v32.1 `init.cpp`).
            inboundrelaypercent: cli
                .inboundrelaypercent
                .or(file_value::<i64>("inboundrelaypercent", &file_get)?)
                .map_or(node::net::manager::DEFAULT_INBOUND_RELAY_PERCENT, |n| {
                    n.clamp(0, 100) as usize
                }),
            blockreconstructionextratxn: match cli
                .blockreconstructionextratxn
                .map(|n| n.to_string())
                .or_else(|| file_get("blockreconstructionextratxn"))
            {
                None => node::net::compact::DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN,
                Some(v) => v
                    .trim()
                    .parse::<i64>()
                    .map(|n| n.max(0) as usize)
                    .map_err(|_| format!("blockreconstructionextratxn: invalid number {v:?}"))?,
            },
            cmpctblockprefill,
            cmpctblockprefillbytes,
            max_upload_target: {
                let raw = cli
                    .maxuploadtarget
                    .clone()
                    .or_else(|| file_get("maxuploadtarget"));
                match raw {
                    Some(s) => parse_maxuploadtarget(&s)?,
                    None => 0,
                }
            },
            binds,
            timeout: {
                // Resolve in CLI > config > default(5000ms) order.
                // `parse_timeout_value` returns milliseconds and
                // emits a one-time stderr warning if a bare integer
                // looks like seconds-style legacy (≤300 — anything
                // below that is way too short for a real ms timeout
                // and almost certainly came from an old satd config
                // where the field was seconds).
                let raw = cli.timeout.clone().or_else(|| file_get("timeout"));
                match raw {
                    Some(s) => parse_timeout_value(&s)?,
                    None => 5000,
                }
            },
            addnode: { merge_list(cli.addnode, file_get_all("addnode"), None) },
            user_agent: {
                // Repeatable, and both sources accumulate: Core's
                // `GetSettingsList` walks command line then config file and
                // stops early only for a negated or forced setting, so
                // `-uacomment=a` alongside `uacomment=b` in bitcoin.conf
                // yields `(a; b)`. Command line first, as Core orders it.
                //
                let mut comments = cli.uacomment;
                comments.extend(file_get_all("uacomment"));
                // Rejected here so a bad comment is a startup error with
                // Core's own wording, not a silently-dropped option.
                node::format_user_agent(&comments)?
            },
            seednode: { merge_list(cli.seednode, file_get_all("seednode"), None) },
            dns: cli
                .dns
                .or_else(|| file_get("dns").map(|v| conf_bool(&v)))
                .unwrap_or(true),
            dnsseed,
            discover: cli
                .discover
                .or_else(|| file_get("discover").map(|v| conf_bool(&v)))
                .unwrap_or(false),
            forcednsseed: cli
                .forcednsseed
                .or_else(|| file_get("forcednsseed").map(|v| conf_bool(&v)))
                .unwrap_or(false),
            fixedseeds: cli
                .fixedseeds
                .or_else(|| file_get("fixedseeds").map(|v| conf_bool(&v)))
                .unwrap_or(true),
            bantime: cli
                .bantime
                .or(file_value("bantime", &file_get)?)
                .unwrap_or(86400),
            rebroadcastinterval: cli
                .rebroadcastinterval
                .or(file_value("rebroadcastinterval", &file_get)?)
                .unwrap_or(0),
            broadcastconfirmpeers: cli
                .broadcastconfirmpeers
                .or(file_value("broadcastconfirmpeers", &file_get)?)
                .unwrap_or(1),
            txannouncedelay: resolve_tx_announce_delay(&cli.tx_announce_args, &file_get),
            proxy,
            proxyrandomize: cli
                .proxyrandomize
                .or_else(|| file_get("proxyrandomize").map(|v| conf_bool(&v)))
                .unwrap_or(true),
            privatebroadcast,
            onion,
            torcontrol,
            torpassword: cli.torpassword.or_else(|| file_get("torpassword")),
            listenonion,
            onlynet: onlynet_raw,
            deprecatedrpc,
            reachable,
            noonion,
            blockmaxweight,
            blockmintxfee,
            blockversion,
            pid: cli.pid.or_else(|| file_get("pid")),
            mcp: cli
                .mcp
                .unwrap_or_else(|| file_get("mcp").map(|v| conf_bool(&v)).unwrap_or(false)),
            mcp_port: cli.mcpport.or(file_value("mcpport", &file_get)?),
            mcp_bind: cli
                .mcpbind
                .or_else(|| file_get("mcpbind"))
                .unwrap_or_else(|| "127.0.0.1".to_string()),
            mcp_auth,
            mcp_allow_remote,
            mcp_tls_cert,
            mcp_tls_key,
            mcp_mtls,
            mcp_mtls_client_ca,
            mcp_mtls_client_allow,
            mcp_allowed_hosts,
            dbcache: dbcache_size.initial_mb(),
            dbcache_mode: dbcache_size,
            prefetch_workers: cli
                .prefetchworkers
                .or(file_value("prefetchworkers", &file_get)?)
                .unwrap_or_else(|| {
                    std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(4)
                }),
            max_ahead,
            max_open_files: cli
                .maxopenfiles
                .or(file_value("maxopenfiles", &file_get)?)
                .unwrap_or(2048),
            storage_profile,
            rocksdb_background_jobs: cli
                .rocksdbbackgroundjobs
                .or(file_value("rocksdbbackgroundjobs", &file_get)?),
            rocksdb_subcompactions: cli
                .rocksdbsubcompactions
                .or(file_value("rocksdbsubcompactions", &file_get)?),
            rocksdb_wal_mb: cli.rocksdbwalmb.or(file_value("rocksdbwalmb", &file_get)?),
            compaction_diag_interval_secs: cli
                .compactiondiagintervalsecs
                .or(file_value("compactiondiagintervalsecs", &file_get)?)
                .unwrap_or(60),
            ibd_l0_pause_at: cli
                .ibdl0pauseat
                .or(file_value("ibdl0pauseat", &file_get)?)
                .unwrap_or(64),
            compaction_interval_secs: cli
                .compactionintervalsecs
                .or(file_value("compactionintervalsecs", &file_get)?)
                .unwrap_or(1800),
            compaction_l0_at: cli
                .compactionl0at
                .or(file_value("compactionl0at", &file_get)?)
                .unwrap_or(16),
            stall_watchdog_secs: cli
                .stallwatchdogsecs
                .or(file_value("stallwatchdogsecs", &file_get)?)
                .unwrap_or(300),
            stall_abort_secs: cli
                .stallabortsecs
                .or(file_value("stallabortsecs", &file_get)?)
                .unwrap_or(300),
            consensus,
            shadow_queue_size: cli
                .shadowqueuesize
                .or(file_value("shadowqueuesize", &file_get)?)
                .unwrap_or(4_194_304),
            shadow_queue_mb: cli
                .shadowqueuemb
                .or(file_value("shadowqueuemb", &file_get)?)
                .unwrap_or(node::validation::script::DEFAULT_SHADOW_QUEUE_MB),
            shadow_workers: cli
                .shadowworkers
                .or(file_value("shadowworkers", &file_get)?)
                // --par as fallback for shadow workers (was previously a no-op)
                .or(cli.par.or(file_value("par", &file_get)?).filter(|&n| n > 0))
                .unwrap_or(4),
            server: cli
                .server
                .unwrap_or_else(|| file_get("server").map(|v| conf_bool(&v)).unwrap_or(false)),
            daemon: cli
                .daemon
                .unwrap_or_else(|| file_get("daemon").map(|v| conf_bool(&v)).unwrap_or(false)),
            metricsport,
            statuspage,
            statusadvertise,
            metricsbind: cli
                .metricsbind
                .or_else(|| file_get("metricsbind"))
                .unwrap_or_else(|| "127.0.0.1".to_string()),
            metrics_tls_bind,
            metrics_tls_cert,
            metrics_tls_key,
            metrics_mtls,
            metrics_mtls_client_ca,
            metrics_mtls_client_allow,
            rpc_extended_errors: cli.rpcextendederrors.unwrap_or_else(|| {
                file_get("rpcextendederrors")
                    .map(|v| conf_bool(&v))
                    .unwrap_or(false)
            }),
            max_shutdown_secs: cli
                .maxshutdownsecs
                .or(file_value("maxshutdownsecs", &file_get)?)
                .unwrap_or(30),
            rpc_default_units: {
                let raw = cli
                    .rpcdefaultunits
                    .or_else(|| file_get("rpcdefaultunits"))
                    .unwrap_or_else(|| "btc".to_string());
                node::rpc::amounts::AmountUnit::parse(&raw)
                    .unwrap_or(node::rpc::amounts::AmountUnit::Btc)
            },
            log_format: {
                let raw = cli
                    .log_format
                    .or_else(|| file_get("logformat"))
                    .unwrap_or_else(|| "text".to_string());
                LogFormat::parse(&raw).unwrap_or_default()
            },
            log_timestamps: cli
                .logtimestamps
                .or_else(|| file_get("logtimestamps").map(|v| conf_bool(&v)))
                .unwrap_or(true),
            log_thread_names: cli
                .logthreadnames
                .or_else(|| file_get("logthreadnames").map(|v| conf_bool(&v)))
                .unwrap_or(false),
            log_source_locations: cli
                .logsourcelocations
                .or_else(|| file_get("logsourcelocations").map(|v| conf_bool(&v)))
                .unwrap_or(false),
            debug: { merge_list(cli.debug, file_get_all("debug"), None) },
            debugexclude: { merge_list(cli.debugexclude, file_get_all("debugexclude"), None) },
            log_level: { merge_list(cli.loglevel.clone(), file_get_all("loglevel"), None) },
            enforce_checkpoints: cli
                .checkpoints
                .or_else(|| file_get("checkpoints").map(|v| conf_bool(&v)))
                .unwrap_or(true),
            allow_ignored_conf,
            profile,
            reorg_webhook: cli.reorg_webhook.or_else(|| file_get("reorgwebhook")),
            reorg_webhook_secret: cli
                .reorg_webhook_secret
                .or_else(|| file_get("reorgwebhooksecret")),
            block_notify: cli.blocknotify.clone().or_else(|| file_get("blocknotify")),
            alert_notify: cli.alertnotify.clone().or_else(|| file_get("alertnotify")),
            alertfile: cli
                .alertfile
                .clone()
                .or_else(|| file_get("alertfile").map(PathBuf::from)),
            alert_tip_stall_seconds: cli
                .alert_tip_stall_seconds
                .or(file_value("alerttipstallseconds", &file_get)?)
                .unwrap_or_else(|| node::health::defaults::tip_stall_for(chain)),
            alert_disk_free_mb: cli
                .alert_disk_free_mb
                .or(file_value("alertdiskfreemb", &file_get)?)
                .unwrap_or(node::health::defaults::DISK_FREE_MB),
            alert_mempool_full_pct: cli
                .alert_mempool_full_pct
                .or(file_value("alertmempoolfullpct", &file_get)?)
                .unwrap_or(node::health::defaults::MEMPOOL_FULL_PCT),
            alert_peer_floor,
            alert_reorg_depth: cli
                .alert_reorg_depth
                .or(file_value("alertreorgdepth", &file_get)?)
                .unwrap_or(node::health::defaults::reorg_depth_for(chain)),
            startup_notify: cli
                .startupnotify
                .clone()
                .or_else(|| file_get("startupnotify")),
            shutdown_notify: cli
                .shutdownnotify
                .clone()
                .or_else(|| file_get("shutdownnotify")),
            fast_start,
            fast_start_sha256,
            events_node_id: cli.events_node_id.or_else(|| file_get("eventsnodeid")),
            events_region: cli.events_region.or_else(|| file_get("eventsregion")),
            events_grpc_bind,
            events_grpc_local_binds,
            events_grpc_allow_remote,
            events_grpc_max_conns: cli
                .events_grpc_max_conns
                .or(file_value("eventsgrpcmaxconns", &file_get)?)
                .unwrap_or(64),
            events_grpc_auth,
            events_grpc_max_subscriptions: cli
                .events_grpc_max_subscriptions
                .or(file_value("eventsgrpcmaxsubscriptions", &file_get)?)
                .unwrap_or(256),
            events_grpc_tls_cert,
            events_grpc_tls_key,
            events_grpc_mtls,
            events_grpc_mtls_client_ca,
            events_grpc_mtls_client_allow,
            events_grpc_tls_handshake_timeout,
            streamws_bind: cli.streamws_bind.or_else(|| file_get("streamws")),
            streamws_allow_remote,
            streamws_auth,
            streamws_max_conns: cli
                .streamws_max_conns
                .or(file_value("streamwsmaxconns", &file_get)?)
                .unwrap_or(256),
            streamws_max_sockets: cli
                .streamws_max_sockets
                .or(file_value("streamwsmaxsockets", &file_get)?)
                .unwrap_or(1024),
            streamws_max_subscriptions: cli
                .streamws_max_subscriptions
                .or(file_value("streamwsmaxsubscriptions", &file_get)?)
                .unwrap_or(256),
            streamws_max_message_bytes: cli
                .streamws_max_message_bytes
                .or(file_value("streamwsmaxmessagebytes", &file_get)?)
                .unwrap_or(262_144),
            stream_max_resync_blocks: cli
                .stream_max_resync_blocks
                .or(file_value("streammaxresyncblocks", &file_get)?)
                .unwrap_or(10_000),
            stream_prefix_min_bits: cli
                .stream_prefix_min_bits
                .or(file_value("streamprefixminbits", &file_get)?)
                .unwrap_or(8),
            stream_prefix_max_bits: cli
                .stream_prefix_max_bits
                .or(file_value("streamprefixmaxbits", &file_get)?)
                .unwrap_or(32),
            stream_prevout_meta: {
                let raw = cli
                    .stream_prevout_meta
                    .clone()
                    .or_else(|| file_get("streamprevoutmeta"));
                match raw {
                    Some(s) => PrevoutMetaLevel::parse(&s).unwrap_or_else(|| {
                        eprintln!(
                            "warning: invalid streamprevoutmeta '{}' (expected hash|amount|full), falling back to 'amount'",
                            s
                        );
                        PrevoutMetaLevel::default()
                    }),
                    None => PrevoutMetaLevel::default(),
                }
            },
            events_zmq_bind: cli.events_zmq_bind.or_else(|| file_get("eventszmqbind")),
            events_zmq_hashtx: cli
                .events_zmq_hashtx
                .or_else(|| file_get("eventszmqhashtx").map(|v| conf_bool(&v))),
            events_zmq_hashblock: cli
                .events_zmq_hashblock
                .or_else(|| file_get("eventszmqhashblock").map(|v| conf_bool(&v))),
            events_zmq_mpevict: cli
                .events_zmq_mpevict
                .or_else(|| file_get("eventszmqmpevict").map(|v| conf_bool(&v))),
            events_zmq_mpreplace: cli
                .events_zmq_mpreplace
                .or_else(|| file_get("eventszmqmpreplace").map(|v| conf_bool(&v))),
            events_zmq_mpconfirm: cli
                .events_zmq_mpconfirm
                .or_else(|| file_get("eventszmqmpconfirm").map(|v| conf_bool(&v))),
            events_zmq_nodeevent: cli
                .events_zmq_nodeevent
                .or_else(|| file_get("eventszmqnodeevent").map(|v| conf_bool(&v))),
            zmq_pub: zmq.zmq_pub,
            zmq_hwm: zmq.zmq_hwm,
            pending_notes,
            caps_at_default,
        })
    }

    /// The `-zmqpub*` notifiers, in Core's notifier order, each with its
    /// topic's high-water mark.
    pub fn zmq_notifiers(&self) -> Vec<CoreZmqNotifier> {
        self.zmq_pub
            .iter()
            .map(|(topic, address)| CoreZmqNotifier {
                topic: *topic,
                address: address.clone(),
                hwm: self.zmq_hwm[topic.index()],
            })
            .collect()
    }

    /// Drain operator-facing notes that the resolver collected before
    /// tracing was initialized. Called by `main.rs` immediately after
    /// the subscriber starts so the messages reach the same log stream
    /// as the rest of the daemon. Idempotent — second call returns an
    /// empty vec.
    pub fn take_pending_notes(&mut self) -> Vec<ConfigNote> {
        std::mem::take(&mut self.pending_notes)
    }

    /// Serialize a privacy-safe view of the current config for `getconfig`.
    /// Secret fields (rpcpassword, tor password) are replaced with a
    /// placeholder so the output can be safely logged or shared.
    pub fn effective_view(&self) -> serde_json::Value {
        // Built apart: one more field in the object below exceeds `json!`'s
        // macro recursion limit.
        let stratum = serde_json::json!({
            "enabled": self.stratum,
            "bind": if self.stratum { Some(self.stratum_bind.clone()) } else { None },
            "tls_bind": if self.stratum { self.stratum_tls_bind.clone() } else { None },
            "mtls": if self.stratum { Some(self.stratum_mtls) } else { None },
            "mtls_client_allow_count": if self.stratum {
                Some(self.stratum_mtls_client_allow.len())
            } else {
                None
            },
            "address": if self.stratum { self.stratum_address.clone() } else { None },
            "difficulty": if self.stratum { self.stratum_difficulty } else { None },
            "max_conns": if self.stratum { Some(self.stratum_max_conns) } else { None },
            "allow_plaintext_remote": if self.stratum {
                Some(self.stratum_allow_plaintext_remote)
            } else {
                None
            },
            "v2_bind": if self.stratum { self.stratum_v2_bind.clone() } else { None },
            "v2_key": if self.stratum {
                self.stratum_v2_key.as_ref().map(|p| p.display().to_string())
            } else {
                None
            },
            "v2_max_channels": if self.stratum { Some(self.stratum_v2_max_channels) } else { None },
            "v2_jd": if self.stratum { Some(self.stratum_v2_jd) } else { None },
        });
        let mut out = serde_json::json!({
            "network": self.chain.network().to_string(),
            "datadir": self.datadir.display().to_string(),
            "prune": self.prune,
            "prune_manual": self.prune_manual,
            "pruneopreturn": self.opreturn_prune_depth,
            "pruneopreturnsize": self.opreturn_prune_size,
            "pruneopreturnpeers": self.opreturn_prune_peers.as_str(),
            "restoreopreturns": self.restore_opreturns,
            "dbcache": self.dbcache,
            "blocksdir": self.blocksdir.as_ref().map(|p| p.display().to_string()),
            "signet_seed_nodes": self.signet_seed_nodes,
            "signet_challenge": self.signet_challenge.as_ref().map(|c| {
                use bitcoin::hashes::hex::DisplayHex;
                c.as_hex().to_string()
            }),
            "profile": self.profile.map(|p| p.as_str()).unwrap_or("(none)"),
            "rpc": {
                "port": self.rpcport,
                "bind": self.rpcbind.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                "allowip": self.rpcallowip.iter().map(|e| e.raw.clone()).collect::<Vec<_>>(),
                "user": self.rpcuser.as_deref().unwrap_or("(cookie)"),
                "password": if self.rpcpassword.is_some() { "(set)" } else { "(none)" },
                "rpcauth_users": self.rpcauth.iter().map(|e| e.username.clone()).collect::<Vec<_>>(),
                "whitelist_users": self.rpc_whitelist.users().map(|(u, _)| u.to_string()).collect::<Vec<_>>(),
                "whitelist_default": self.rpc_whitelist.default_deny(),
                "cookie_file": self.rpc_cookie_file.as_ref().map(|p| p.display().to_string()),
                "cookie_perms": self.rpc_cookie_perms.as_str(),
                "extended_errors": self.rpc_extended_errors,
                "default_units": self.rpc_default_units.as_str(),
                "tls_bind": self.rpc_tls_bind.clone(),
                "mtls": self.rpc_mtls,
                "mtls_client_allow_count": self.rpc_mtls_client_allow.len(),
                // The plain-HTTP surface always keeps auth; this flag
                // only affects the TLS-with-mTLS surface. Surfacing
                // the bool here lets `getconfig` show the operator
                // exactly which knob is on.
                "disable_auth_on_tls": self.rpc_disable_auth,
                "tls_handshake_timeout_secs": self.rpc_tls_handshake_timeout,
            },
            "p2p": {
                "listen": self.listen,
                "port": self.port,
                "max_connections": self.maxconnections,
                "max_inbound_per_ip": self.maxinboundperip,
                "inbound_relay_percent": self.inboundrelaypercent,
                "block_reconstruction_extra_txn": self.blockreconstructionextratxn,
                "cmpct_block_prefill": self.cmpctblockprefill,
                "cmpct_block_prefill_bytes": self.cmpctblockprefillbytes,
                "bind": self.binds.iter().map(|b| b.to_string()).collect::<Vec<_>>(),
                "dns": self.dns,
                "dnsseed": self.dnsseed,
                "discover": self.discover,
                "forcednsseed": self.forcednsseed,
                "fixedseeds": self.fixedseeds,
                "connect": self.connect,
                // `-connect=0` clears the list, so without this an operator
                // inspecting a deliberately isolated node sees a block
                // identical to a default node's.
                "automatic_outbound": self.automatic_outbound,
                "addnode": self.addnode,
                "seednode": self.seednode,
                "blocksonly": self.blocksonly,
                "v2transport": self.v2transport,
                "v2only": self.v2only,
                "externalip": self.externalip.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                "whitelist": self.whitelist.iter().map(|e| e.raw.clone()).collect::<Vec<_>>(),
                "whitebind": self.whitebind.iter().map(|(a, _)| a.to_string()).collect::<Vec<_>>(),
                "max_upload_target_bytes": self.max_upload_target,
                "asmap": self.asmap.as_ref().map(|p| p.display().to_string()),
            },
            "mempool": {
                "max_bytes_mb": self.maxmempool,
                "min_relay_tx_fee_sat_per_kvb": self.minrelaytxfee,
                "full_rbf": self.mempoolfullrbf,
                "expiry_hours": self.mempoolexpiry,
                "persist": self.persistmempool,
                "quarantine_max_bytes_mb": self.quarantinemempool,
                "policyfile": self.policyfile.as_ref().map(|p| p.display().to_string()),
                "allow_dangerous_filters": self.allowdangerousfilters,
            },
            "nap": {
                "enabled": self.nap,
                "store_recover": self.napstorerecover,
                "max_attestations": self.napmaxattestations,
                "aggregator": self.napaggregator,
                "aggregator_max": self.napaggregatormax,
            },
            "peer_survey": {
                "enabled": self.peersurvey,
                "implied_by_altslots": self.peersurvey_implied,
                "interval_secs": self.peersurveyinterval,
                "probes": self.peersurveyprobes,
            },
            "storage": {
                "txindex": self.txindex,
                "prune_mb": self.prune,
                "opreturn_prune_depth": self.opreturn_prune_depth,
                "opreturn_prune_size": self.opreturn_prune_size,
                "opreturn_prune_peers": self.opreturn_prune_peers.as_str(),
                "restore_opreturns": self.restore_opreturns,
                "dbcache_mb": self.dbcache,
                "dbcache_mode": format!("{:?}", self.dbcache_mode),
            },
            "consensus": format!("{:?}", self.consensus),
            "metrics": {
                "port": self.metricsport,
                "bind": self.metricsbind,
                "tls_bind": self.metrics_tls_bind,
                "mtls": self.metrics_mtls,
                "mtls_client_allow_count": self.metrics_mtls_client_allow.len(),
                "statuspage": self.statuspage,
                "statusadvertise": self.statusadvertise,
            },
            "log_format": match self.log_format {
                LogFormat::Text => "text",
                LogFormat::Json => "json",
            },
            "log_timestamps": self.log_timestamps,
            "log_thread_names": self.log_thread_names,
            "log_source_locations": self.log_source_locations,
            "log_level": self.log_level,
            "debug": self.debug,
            "debugexclude": self.debugexclude,
            "enforce_checkpoints": self.enforce_checkpoints,
            "allow_ignored_conf": self.allow_ignored_conf,
            "whitelist_relay": self.whitelist_relay,
            "whitelist_force_relay": self.whitelist_force_relay,
            "max_shutdown_secs": self.max_shutdown_secs,
            "tor": {
                "proxy": self.proxy,
                "proxyrandomize": self.proxyrandomize,
                "privatebroadcast": self.privatebroadcast,
                "onion": self.onion,
                "control": self.torcontrol,
                "password": if self.torpassword.is_some() { "(set)" } else { "(none)" },
                "listenonion": self.listenonion,
            },
            "esplora": {
                "enabled": self.esplora,
                "bind": if self.esplora { Some(self.esplora_bind.clone()) } else { None },
                "tls_bind": if self.esplora { self.esplora_tls_bind.clone() } else { None },
                "mtls": if self.esplora { Some(self.esplora_mtls) } else { None },
                "mtls_client_allow_count": if self.esplora {
                    Some(self.esplora_mtls_client_allow.len())
                } else {
                    None
                },
            },
            "electrum": {
                "enabled": self.electrum,
                "bind": if self.electrum { self.electrum_bind.clone() } else { None },
                "tls_bind": if self.electrum { self.electrum_tls_bind.clone() } else { None },
                "mtls": if self.electrum { Some(self.electrum_mtls) } else { None },
                "mtls_client_allow_count": if self.electrum {
                    Some(self.electrum_mtls_client_allow.len())
                } else {
                    None
                },
            },
            "stratum": stratum,
            "block_filter_index": {
                "enabled": self.blockfilterindex,
                "peer_serve": self.peerblockfilters,
            },
        });
        // Set apart: more keys inside the macro above pass its recursion
        // limit.
        if self.esplora {
            out["esplora"]["proxy_binds"] = serde_json::json!(self.esplora_proxy_binds);
        }
        if self.electrum {
            out["electrum"]["proxy_binds"] = serde_json::json!(self.electrum_proxy_binds);
        }
        out["crawl"] = serde_json::json!({
            "enabled": self.crawl,
            "concurrency": self.crawlconcurrency,
            "tor_concurrency": self.crawltorconcurrency,
            "rate": self.crawlrate,
            "liveness_secs": self.crawlliveness,
            "max_age_secs": self.crawlmaxage,
            "networks": self.crawlnet,
            "bind": self.crawlbind.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
            "proxy": self.crawlproxy.map(|p| p.to_string()),
            "seeds": self.crawlseed.len(),
            "uacomment": self.crawluacomment,
            "probes": self.crawlprobes,
            "export_key_file": self.crawlexportkeyfile.is_some(),
            "export_min_k": self.crawlexportmink,
        });
        out["p2p"]["countryfile"] =
            serde_json::json!(self.countryfile.as_ref().map(|p| p.display().to_string()));
        out["p2p"]["max_outbound_full_relay"] = serde_json::json!(self.maxoutboundfullrelay);
        out["p2p"]["peer_flag_policy"] = serde_json::json!(self.peerflagpolicy);
        out["p2p"]["alt_slots"] = serde_json::json!({
            "slots": self.altslots,
            "prefer": self.altprefer,
            "ua_trust": self.altuatrust,
            "fill_wait_secs": self.altfillwait,
            "rotate_hours": self.altrotate,
        });
        out
    }

    /// Returns the network-specific data directory (e.g. ~/.bitcoin/regtest/).
    /// A custom signet has one of its own, `signet_<message start>` (#1271).
    pub fn network_datadir(&self) -> PathBuf {
        match chain_subdir(self.chain, self.signet_challenge.as_deref()) {
            Some(sub) => self.datadir.join(sub),
            None => self.datadir.clone(),
        }
    }

    /// Resolve the directory that holds the block flat-files (`blk*.dat`),
    /// matching Bitcoin Core's `-blocksdir` semantics. See
    /// [`resolve_blocks_dir`] for the path rules.
    pub fn blocks_dir(&self) -> PathBuf {
        resolve_blocks_dir(
            self.blocksdir.as_deref(),
            &self.datadir,
            self.chain,
            self.signet_challenge.as_deref(),
        )
    }
}

/// The chain-specific subdirectory name Bitcoin Core uses under the
/// data/blocks roots: `None` for mainnet (no subdir), else the Core
/// directory name. Centralised so `network_datadir` and `blocks_dir`
/// can't drift apart. A signet's name depends on its challenge, as in
/// Core's `GetSignetDataDir` (#1271).
pub fn chain_subdir(chain: Chain, signet_challenge: Option<&[u8]>) -> Option<String> {
    match chain {
        Chain::Main => None,
        Chain::Regtest => Some("regtest".to_string()),
        Chain::Testnet3 => Some("testnet3".to_string()),
        Chain::Testnet4 => Some("testnet4".to_string()),
        Chain::Testnet5 => Some("testnet5".to_string()),
        Chain::Signet => Some(node::validation::signet::signet_data_dir(signet_challenge)),
    }
}

/// Resolve the block flat-file directory per Bitcoin Core's `-blocksdir`
/// semantics.
///
/// Core treats `-blocksdir` as the ROOT under which the chain-specific
/// `blocks/` subtree lives — NOT as the flat-files directory itself. So
/// `-blocksdir=/data` puts mainnet blocks at `/data/blocks` and regtest
/// blocks at `/data/regtest/blocks`. Reusing one `-blocksdir` across
/// networks therefore keeps each chain's blocks separated instead of
/// dumping every network's `blk*.dat` into the same directory.
///
/// When `blocksdir` is `None`, blocks live under the network datadir
/// (`<datadir>/<chain>/blocks`) — the same path satd produced before
/// this helper existed.
pub fn resolve_blocks_dir(
    blocksdir: Option<&std::path::Path>,
    datadir: &std::path::Path,
    chain: Chain,
    signet_challenge: Option<&[u8]>,
) -> PathBuf {
    let mut p = match blocksdir {
        Some(root) => root.to_path_buf(),
        None => datadir.to_path_buf(),
    };
    if let Some(sub) = chain_subdir(chain, signet_challenge) {
        p.push(sub);
    }
    p.push("blocks");
    p
}

/// CLI arguments compatible with bitcoind flags.
///
/// `Clone` is required so the parsed CLI can be captured once at startup and
/// reused on every SIGHUP config reload (see [`Config::load_with_cli`] and
/// `satd::reload`): the CLI stays authoritative while only the config file is
/// re-read.
#[derive(Parser, Debug, Clone)]
// `args_override_self`: Bitcoin Core resolves a repeated command-line option
// by taking the last value ("later settings take precedence over early
// settings" -- GetSetting in Core's settings.cpp; note the config file
// deliberately reverses this). clap rejects the duplicate instead, which broke
// any wrapper that appends an override onto a base command line, and Core's own
// tests do exactly that. Repeatable options (`Vec` fields) still accumulate.
#[command(
    name = "satd",
    version,
    about = "Bitcoin Core-compatible node in Rust",
    args_override_self = true
)]
pub struct CliArgs {
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Use regtest network"
    )]
    pub regtest: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Use testnet network"
    )]
    pub testnet: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Use signet network"
    )]
    pub signet: Option<bool>,

    /// Use the testnet4 network (Bitcoin Core's `-testnet4`).
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Use testnet4 network"
    )]
    pub testnet4: Option<bool>,

    /// Use the testnet5 network (BIP 95; Bitcoin Core's `-testnet5`).
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Use testnet5 network"
    )]
    pub testnet5: Option<bool>,

    /// Bitcoin Core's unified network selector. Accepted values:
    /// `main`, `test`, `testnet4`, `testnet5`, `signet`, `regtest`.
    /// Conflicts with the single-network flags (`--regtest`, `--testnet`,
    /// `--testnet4`, `--testnet5`, `--signet`); the operator must pick one
    /// form.
    #[arg(
        long,
        value_name = "NAME",
        help = "Network selector: main|test|testnet4|testnet5|signet|regtest. Alternative to --regtest/--testnet/--testnet4/--testnet5/--signet."
    )]
    pub chain: Option<String>,

    #[arg(long, value_name = "DIR", help = "Data directory")]
    pub datadir: Option<PathBuf>,

    /// Alternative location for `blocks/` and the flat-file undo
    /// data. Mirrors Bitcoin Core's `-blocksdir=<dir>`: blocks live
    /// here, chainstate and everything else live under `--datadir`.
    /// Lets operators put a large block archive on a slow disk while
    /// keeping the UTXO set on SSD.
    #[arg(
        long,
        value_name = "DIR",
        help = "Directory holding blocks/ (default: <datadir>/blocks)"
    )]
    pub blocksdir: Option<PathBuf>,

    #[arg(long, value_name = "FILE", help = "Config file path")]
    pub conf: Option<PathBuf>,

    /// Additional config files to splice in, resolved relative to
    /// `--datadir`. Mirrors Bitcoin Core's `-includeconf=<file>`.
    /// Repeatable. Recognised on the command line for compatibility
    /// but, like Core, only honoured inside a config file — a
    /// command-line value is ignored with a warning.
    #[arg(
        long,
        value_name = "FILE",
        help = "Additional config file (config-file only)"
    )]
    pub includeconf: Vec<String>,

    /// Additional signet seed nodes. Mirrors Bitcoin Core's
    /// `-signetseednode=<host[:port]>`. Repeatable. Useful when
    /// running a private signet that isn't in the built-in seed
    /// list. Has no effect on non-signet networks.
    #[arg(
        long,
        value_name = "HOST[:PORT]",
        help = "Additional signet seed node (repeatable). Signet only."
    )]
    pub signetseednode: Vec<String>,

    /// Custom signet challenge script, hex-encoded. Mirrors Bitcoin
    /// Core's `-signetchallenge=<hex>`. Selects a private/custom signet:
    /// the node validates block solutions against this script (BIP 325)
    /// and derives the P2P network magic from it. Signet only.
    #[arg(
        long,
        value_name = "HEX",
        help = "Custom signet challenge script, hex (BIP 325). Signet only. Without it satd \
                runs the default signet and verifies every block against its challenge."
    )]
    pub signetchallenge: Vec<String>,

    #[arg(long, value_name = "PORT", help = "RPC server port")]
    pub rpcport: Option<u16>,

    #[arg(long, value_name = "USER", help = "RPC username")]
    pub rpcuser: Option<String>,

    #[arg(long, value_name = "PASS", help = "RPC password")]
    pub rpcpassword: Option<String>,

    /// Max concurrent in-flight RPC method calls (Bitcoin Core
    /// `-rpcthreads`). Requests beyond this queue up to `-rpcworkqueue`
    /// before being shed. Default: 16 (Core's default).
    #[arg(
        long,
        value_name = "N",
        help = "Max concurrent in-flight RPC method calls (Core -rpcthreads; default 16)"
    )]
    pub rpcthreads: Option<usize>,

    /// Max RPC requests allowed to wait for a worker beyond `-rpcthreads`
    /// before the server sheds load with HTTP 429. Bitcoin Core
    /// `-rpcworkqueue`. Default: 64 (Core's default). Note: Core returns
    /// 503 on a full queue; satd returns 429 (Too Many Requests) with a
    /// `Retry-After` header — an intentional, documented divergence.
    #[arg(
        long,
        value_name = "N",
        help = "Max queued RPC requests beyond -rpcthreads before HTTP 429 (Core -rpcworkqueue; default 64)"
    )]
    pub rpcworkqueue: Option<usize>,

    /// Per-connection request timeout for the RPC server, in seconds. A
    /// client that does not deliver a complete request — head and body —
    /// within this window, or that sits idle this long between keep-alive
    /// requests, is disconnected. Bitcoin Core `-rpcservertimeout`.
    /// Default: 30.
    #[arg(
        long,
        value_name = "SECS",
        help = "Seconds a client may take to deliver a request, or sit idle between them (Core -rpcservertimeout; default 30)"
    )]
    pub rpcservertimeout: Option<u64>,

    /// Worker-thread count for the separate, bounded tokio runtime that
    /// serves the remotely-consumed API surfaces, isolating them from the
    /// consensus/P2P core runtime. Default: `max(2, cores/4)`.
    #[arg(
        long = "api-threads",
        value_name = "N",
        help = "Worker threads for the isolated API runtime serving read surfaces (Esplora, Electrum, events gRPC, metrics). JSON-RPC/MCP stay on the core runtime. Default: max(2, cores/4)"
    )]
    pub apithreads: Option<usize>,

    /// Address (and optional port) for the plain-HTTP JSON-RPC
    /// listener. Repeatable to listen on multiple interfaces; mirrors
    /// Bitcoin Core's `-rpcbind=<addr>[:port]`. Defaults to
    /// `127.0.0.1:rpcport` only when unset (Core's same posture when
    /// `-rpcallowip` is empty). Non-loopback values REQUIRE at least
    /// one `--rpcallowip` entry or satd refuses to start.
    #[arg(
        long,
        value_name = "ADDR[:PORT]",
        help = "Bind plain-HTTP JSON-RPC to this address (repeatable; default 127.0.0.1:<rpcport>)"
    )]
    pub rpcbind: Vec<String>,

    /// Source-IP allowlist for the JSON-RPC HTTP listener. Mirrors
    /// Bitcoin Core's `-rpcallowip=<ip|cidr>`. Repeatable. Empty list
    /// means loopback only (matches Core). The middleware refuses
    /// non-allowlisted source IPs with HTTP 403 before the auth layer
    /// runs.
    #[arg(
        long,
        value_name = "IP|CIDR",
        help = "Allow JSON-RPC connections from this IP / CIDR (repeatable). Empty list = loopback only."
    )]
    pub rpcallowip: Vec<String>,

    /// Bind address(es) for the opt-in read-only JSON-RPC listener. Serves
    /// the same methods as `--rpcbind` but behind a read-only filter (reads
    /// and mempool submit only) on the bounded API runtime. Repeatable.
    /// Unset by default, meaning no read-only listener. Non-loopback values
    /// REQUIRE at least one `--rpcreadonlyallowip` entry.
    #[arg(
        long,
        value_name = "ADDR[:PORT]",
        help = "Bind a read-only JSON-RPC listener (reads + mempool submit) on the API runtime (repeatable; opt-in)"
    )]
    pub rpcreadonlybind: Vec<String>,

    /// Default port for `--rpcreadonlybind` entries that omit one. Default 8330.
    #[arg(
        long,
        value_name = "PORT",
        help = "Default port for --rpcreadonlybind entries without an explicit port (default 8330)"
    )]
    pub rpcreadonlyport: Option<u16>,

    /// Source-IP allowlist for the read-only listener, independent of
    /// `--rpcallowip`. Empty = loopback only.
    #[arg(
        long,
        value_name = "IP|CIDR",
        help = "Allow read-only JSON-RPC connections from this IP / CIDR (repeatable). Empty = loopback only."
    )]
    pub rpcreadonlyallowip: Vec<String>,

    /// Max concurrent in-flight calls on the read-only listener. Default:
    /// same as `--rpcthreads`.
    #[arg(
        long,
        value_name = "N",
        help = "Max concurrent in-flight calls on the read-only RPC listener (default: same as -rpcthreads)"
    )]
    pub rpcreadonlythreads: Option<usize>,

    /// Read-only listener work-queue depth before HTTP 429. Default: same as
    /// `--rpcworkqueue`.
    #[arg(
        long,
        value_name = "N",
        help = "Max queued requests on the read-only RPC listener before HTTP 429 (default: same as -rpcworkqueue)"
    )]
    pub rpcreadonlyworkqueue: Option<usize>,

    /// TLS bind for the read-only listener (requires --rpcreadonlytlscert and
    /// --rpcreadonlytlskey). Serves the same read-only-filtered methods over
    /// TLS on the API runtime.
    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "Bind the read-only JSON-RPC TLS listener (requires --rpcreadonlytlscert and --rpcreadonlytlskey)"
    )]
    pub rpcreadonlytlsbind: Option<String>,

    #[arg(
        long,
        value_name = "PATH",
        help = "PEM certificate (chain) for the read-only TLS listener"
    )]
    pub rpcreadonlytlscert: Option<PathBuf>,

    #[arg(
        long,
        value_name = "PATH",
        help = "PEM private key for the read-only TLS listener"
    )]
    pub rpcreadonlytlskey: Option<PathBuf>,

    /// Require and verify a client certificate on the read-only TLS surface.
    #[arg(
        long,
        value_name = "BOOL",
        help = "Require a client certificate on the read-only TLS listener (mTLS). Requires --rpcreadonlytlsbind and --rpcreadonlymtlsclientca."
    )]
    pub rpcreadonlymtls: Option<bool>,

    #[arg(
        long,
        value_name = "PATH",
        help = "CA bundle client certs must chain to on the read-only TLS listener (required with --rpcreadonlymtls=1)"
    )]
    pub rpcreadonlymtlsclientca: Option<PathBuf>,

    #[arg(
        long,
        value_name = "SUBJECT",
        help = "Allow only these client-cert subjects on the read-only TLS listener (repeatable; requires --rpcreadonlymtls=1)"
    )]
    pub rpcreadonlymtlsclientallow: Vec<String>,

    /// Bitcoin-Core-compatible HMAC-SHA256 RPC credential. Format:
    /// `user:salt$hash`. Generated by Core's `share/rpcauth/rpcauth.py`
    /// — paste those lines unchanged. Repeatable.
    #[arg(
        long,
        value_name = "USER:SALT$HASH",
        help = "RPC credential in Bitcoin Core's rpcauth format (repeatable). Use rpcauth.py to generate."
    )]
    pub rpcauth: Vec<String>,

    /// Path to the unified-auth bearer-token file (TOML).
    #[arg(
        long,
        value_name = "PATH",
        help = "Path to the unified-auth bearer-token file (TOML). Enables the opt-in auth layer; per-surface flags decide where tokens are honored."
    )]
    pub authfile: Option<PathBuf>,

    /// Honor bearer tokens on the JSON-RPC read/write listeners.
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Honor Authorization: Bearer tokens on the JSON-RPC listeners (default: false). Requires --authfile. The operator credential keeps full access."
    )]
    pub rpcauthbearer: Option<bool>,

    /// Override the cookie file path. Default `$DATADIR/.cookie`.
    #[arg(
        long,
        value_name = "PATH",
        help = "Override the auto-generated cookie file path (default: $DATADIR/.cookie)"
    )]
    pub rpccookiefile: Option<PathBuf>,

    /// Cookie file filesystem permissions. owner=0600, group=0640,
    /// all=0644. Default `owner`.
    #[arg(
        long,
        value_name = "MODE",
        help = "Cookie file permissions: owner (0600, default) | group (0640) | all (0644)"
    )]
    pub rpccookieperms: Option<String>,

    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "Bind the JSON-RPC TLS listener (requires --rpctlscert and --rpctlskey)"
    )]
    pub rpctlsbind: Option<String>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM-encoded TLS certificate for the JSON-RPC server"
    )]
    pub rpctlscert: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM-encoded TLS private key for the JSON-RPC server"
    )]
    pub rpctlskey: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Require mutual TLS on the JSON-RPC TLS listener (default: false). Requires --rpctlsbind and --rpcmtlsclientca."
    )]
    pub rpcmtls: Option<bool>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM CA bundle used to verify client certificates when --rpcmtls=1"
    )]
    pub rpcmtlsclientca: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "NAME",
        help = "Allowlist of accepted client-cert CN / DNS-SAN values (repeatable, comma-separated). Empty = any cert validly signed by the CA."
    )]
    pub rpcmtlsclientallow: Vec<String>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Disable HTTP Basic auth on the JSON-RPC TLS surface (default: false). Only accepted with --rpcmtls=1. Plain HTTP keeps full auth."
    )]
    pub rpcdisableauth: Option<bool>,

    #[arg(
        long,
        value_name = "SECS",
        help = "Per-handshake timeout for the JSON-RPC TLS surface (default: 10). Lower than Electrum/Esplora (30s) because JSON-RPC clients are typically local. Raise for high-latency links."
    )]
    pub rpctlshandshaketimeout: Option<u64>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Accept P2P connections"
    )]
    pub listen: Option<bool>,

    /// Bitcoin Core's `-blocksonly`: don't relay transactions over P2P.
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Suppress P2P transaction relay (default: false)"
    )]
    pub blocksonly: Option<bool>,

    /// Bitcoin Core's `-v2transport`: BIP 324 v2 encrypted transport.
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Offer/accept BIP 324 v2 encrypted transport (default: true)"
    )]
    pub v2transport: Option<bool>,

    /// satd-specific `-v2only`: refuse non-v2 peers.
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Refuse peers that do not speak BIP 324 v2 (default: false)"
    )]
    pub v2only: Option<bool>,

    #[arg(long, value_name = "PORT", help = "P2P listen port")]
    pub port: Option<u16>,

    #[arg(long, value_name = "ADDR", help = "Connect to specific peer")]
    pub connect: Vec<String>,

    /// Declare an external address to advertise to peers. Mirrors Bitcoin
    /// Core's `-externalip=<ip[:port]>`. Repeatable. `IP` or `IP:port`
    /// (bare IP inherits the network's default P2P port).
    #[arg(
        long,
        value_name = "IP[:PORT]",
        help = "External address to advertise (repeatable)"
    )]
    pub externalip: Vec<String>,

    /// Grant net permissions to peers from a subnet. Mirrors Bitcoin
    /// Core's `-whitelist=[perms@]IP/subnet`. Repeatable. `perms` is a
    /// comma list (noban,relay,forcerelay,mempool,download,addr,all);
    /// omitted = the implicit default set.
    #[arg(
        long,
        value_name = "[PERMS@]NET",
        help = "Whitelist peers by subnet (repeatable)"
    )]
    pub whitelist: Vec<String>,

    /// Bind an extra P2P listener whose inbound peers get net
    /// permissions. Mirrors Bitcoin Core's `-whitebind=[perms@]addr`.
    /// Repeatable.
    #[arg(
        long,
        value_name = "[PERMS@]ADDR",
        help = "Permissioned bind address (repeatable)"
    )]
    pub whitebind: Vec<String>,

    /// Path to a Bitcoin Core `-asmap` file for ASN-based addrman
    /// bucketing (eclipse resistance). Relative paths resolve against
    /// `--datadir`.
    #[arg(
        long,
        value_name = "FILE",
        help = "asmap file for ASN-based peer bucketing"
    )]
    pub asmap: Option<String>,

    /// A MaxMind DB (`.mmdb`) country file (DB-IP IP to Country Lite or
    /// MaxMind GeoLite2 Country) for the crawl's per-country totals.
    /// Relative paths resolve against `--datadir`.
    #[arg(
        long,
        value_name = "FILE",
        help = "MaxMind DB (.mmdb) country file for the crawl's per-country node totals (getcrawlinfo, dumpcrawlsnapshot); relative paths are under the data directory (default: none, no country totals)"
    )]
    pub countryfile: Option<String>,

    #[arg(
        long,
        value_name = "HASH",
        help = "Skip script verification up to HASH (default: per-network hash, 0=verify all, all=skip old blocks)"
    )]
    pub assumevalid: Option<String>,

    #[arg(
        long,
        value_name = "SECS",
        help = "With --assumevalid=all, verify scripts for blocks newer than SECS (default: 86400)"
    )]
    pub assumevalidage: Option<u64>,

    #[arg(
        long,
        value_name = "HEIGHT",
        help = "Stop running after the active-chain tip reaches HEIGHT (matches Core's -stopatheight; 0 = off)"
    )]
    pub stopatheight: Option<u32>,

    #[arg(
        long,
        value_name = "NAME@HEIGHT",
        help = "Regtest only: override a buried softfork deployment's activation height (repeatable; names: bip34, dersig, cltv, csv, segwit; matches Core's -testactivationheight)"
    )]
    pub testactivationheight: Vec<String>,

    /// Core's `-test=<option>` (regtest only, repeatable).
    #[arg(
        long,
        value_name = "OPTION",
        help = "Regtest only: pass a test-only option (repeatable). satd supports addrman (use deterministic addrman), bip94 (enforce BIP94 consensus rules), bip54 (enforce BIP54 consensus rules) and checksigmux (prototype: enforce P2MR and CHECKSIGMUX leaves; needs -consensus=rust); matches Core's -test"
    )]
    pub test: Vec<String>,

    /// Prototype: the CHECKSIGMUX schemes to relay and mine.
    #[arg(
        long,
        value_name = "SCHEMES",
        help = "Prototype, with -test=checksigmux: relay and mine CHECKSIGMUX checks only under these signature schemes (repeatable or comma-separated: bip340, bk383, bk511, finney512, p521, shrincs; or none). Default: every defined scheme. Policy only: blocks with any scheme stay valid"
    )]
    pub checksigmuxrelay: Vec<String>,

    /// Core's `-vbparams=deployment:start:end[:min_activation_height]`
    /// (regtest only, repeatable).
    #[arg(
        long,
        value_name = "deployment:start:end[:min_activation_height]",
        help = "Regtest only: use given start/end times and min_activation_height for specified BIP9 deployment (regtest-only; matches Core's -vbparams)"
    )]
    pub vbparams: Vec<String>,

    /// Regtest only: set the mock clock at startup.
    #[arg(long, value_name = "TIME")]
    pub mocktime: Option<u64>,

    // Mempool policy flags (Bitcoin Core compatible + extensions)
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Enable full replace-by-fee (default: true)"
    )]
    pub mempoolfullrbf: Option<bool>,

    #[arg(
        long,
        value_name = "MB",
        help = "Maximum mempool size in MB (default: 300)"
    )]
    pub maxmempool: Option<usize>,

    #[arg(
        long,
        value_name = "MB",
        help = "Byte budget (MB) for the transaction-filtering quarantine class (default: 50). Inert until a -policyfile quarantines something."
    )]
    pub quarantinemempool: Option<usize>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to a transaction-filtering policy file (DSL ruleset). Compiled at startup; a parse/typecheck/cost error aborts startup. Absolute path only. Unset = engine disabled (behavior unchanged)."
    )]
    pub policyfile: Option<PathBuf>,

    #[arg(
        long,
        value_name = "AMT",
        value_parser = parse_fee_rate_value,
        help = "Minimum relay fee rate, as BTC/kvB (Bitcoin Core's spelling, e.g. 0.00001) or a bare integer of sat/kvB (default: 1000)"
    )]
    pub minrelaytxfee: Option<u64>,

    #[arg(
        long,
        value_name = "AMT",
        value_parser = parse_fee_rate_value,
        help = "Incremental relay fee rate for RBF, as BTC/kvB or sat/kvB (default: 100)"
    )]
    pub incrementalrelayfee: Option<u64>,

    #[arg(
        long,
        value_name = "AMT",
        value_parser = parse_fee_rate_value,
        help = "Dust relay fee rate, as BTC/kvB (Bitcoin Core's spelling, e.g. 0.00003) or a bare integer of sat/kvB (default: 3000)"
    )]
    pub dustrelayfee: Option<u64>,

    #[arg(
        long,
        value_name = "BYTES",
        help = "Maximum total size in bytes of a transaction's OP_RETURN output scripts, all of them together (default: 100000, 0 = reject all)"
    )]
    pub datacarriersize: Option<usize>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Accept OP_RETURN outputs (default: true)"
    )]
    pub datacarrier: Option<bool>,

    #[arg(
        long,
        value_name = "HOURS",
        help = "Mempool expiry in hours (default: 336)"
    )]
    pub mempoolexpiry: Option<u64>,

    #[arg(
        long,
        value_name = "SECS",
        allow_hyphen_values = true,
        help = "Maximum tip age in seconds to consider the node out of initial block download (default: 86400)"
    )]
    pub maxtipage: Option<i64>,

    #[arg(
        long,
        value_name = "SECS",
        allow_hyphen_values = true,
        help = "Seconds a new peer has to complete the handshake before an inactive connection is dropped (default: 60)"
    )]
    pub peertimeout: Option<i64>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Core's -cjdnsreachable. satd has no CJDNS transport; the only effect is Core's refusal of an fc00::/8 (L bit clear) -rpcallowip"
    )]
    pub cjdnsreachable: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Persist the mempool to mempool.dat across restarts (default: true)"
    )]
    pub persistmempool: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Allow bare multisig outputs (default: true)"
    )]
    pub permitbaremultisig: Option<bool>,

    #[arg(
        long = "acceptnonstdtxn",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Relay and accept non-standard transactions (default: false; consensus rules still apply)"
    )]
    pub acceptnonstdtxn: Option<bool>,

    #[arg(
        long = "allowdangerousfilters",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Allow policy rules that withhold relay for Lightning enforcement txns (default: false; refused at load otherwise)"
    )]
    pub allowdangerousfilters: Option<bool>,

    #[arg(
        long = "networkactive",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Start with P2P networking enabled (default: true); =0 pauses networking at startup"
    )]
    pub networkactive: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Maintain a full transaction index"
    )]
    pub txindex: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Maintain an address-history index (default: true). Accepts 0/1/true/false."
    )]
    pub addressindex: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Maintain a BIP 352 silent-payment tweak index (default: false). Accepts 0/1/true/false."
    )]
    pub silentpaymentindex: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Run the native Esplora REST server (default: true). Requires --addressindex=1."
    )]
    pub esplora: Option<bool>,

    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "Bind the Esplora REST listener (default: 127.0.0.1:3000)"
    )]
    pub esplorabind: Option<String>,

    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "Bind the Esplora TLS listener (requires --esploratlscert and --esploratlskey)"
    )]
    pub esploratlsbind: Option<String>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM-encoded TLS certificate for the Esplora server"
    )]
    pub esploratlscert: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM-encoded TLS private key for the Esplora server"
    )]
    pub esploratlskey: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Require mutual TLS on the Esplora TLS listener (default: false). Requires --esploratlsbind and --esploramtlsclientca."
    )]
    pub esploramtls: Option<bool>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM CA bundle used to verify client certificates when --esploramtls=1"
    )]
    pub esploramtlsclientca: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "NAME",
        help = "Allowlist of accepted client-cert CN / DNS-SAN values (repeatable, comma-separated). Empty = any cert validly signed by the CA."
    )]
    pub esploramtlsclientallow: Vec<String>,

    #[arg(
        long,
        value_name = "PATH",
        help = "URL prefix to mount the Esplora API under (default: /)"
    )]
    pub esploraprefix: Option<String>,

    #[arg(
        long,
        value_name = "ORIGIN",
        help = "Allowed CORS origin for the Esplora server (repeat for multiple)"
    )]
    pub esploracors: Vec<String>,

    #[arg(
        long,
        value_name = "SECS",
        help = "Per-request handler timeout for Esplora (default: 30)"
    )]
    pub esplorarequesttimeout: Option<u64>,

    #[arg(
        long,
        value_name = "N",
        help = "Hard cap on concurrent in-flight Esplora requests (default: 256)"
    )]
    pub esploramaxconns: Option<usize>,

    #[arg(
        long,
        value_name = "N",
        help = "Hard cap on simultaneously-open Esplora SSE streams (default: same as --esploramaxconns; 0 disables)"
    )]
    pub esplorasseconns: Option<usize>,

    #[arg(
        long,
        value_name = "N",
        help = "Hard cap on open sockets across the Esplora listeners, idle keep-alive connections included; over the cap a socket is dropped at accept (default: 1024; 0 disables)"
    )]
    pub esploramaxsockets: Option<usize>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Read a PROXY protocol (v1/v2) header at the start of every Esplora connection, from loopback only, and apply the per-client limits to the client it names (default: false). For an onion service or reverse proxy in front of Esplora."
    )]
    pub esploraproxyprotocol: Option<bool>,

    #[arg(
        long,
        value_name = "N",
        help = "Esplora requests a second per client, with 20 seconds' worth at once; past it 429; loopback exempt without PROXY protocol; 0 disables (default: 50 with --esploraproxyprotocol=1, else 0)"
    )]
    pub esploraratelimit: Option<u32>,

    #[arg(
        long,
        value_name = "N",
        help = "Esplora requests in flight per client; past it 429; loopback exempt without PROXY protocol; 0 disables (default: 16 with --esploraproxyprotocol=1, else 0)"
    )]
    pub esploramaxinflightperclient: Option<usize>,

    #[arg(
        long,
        value_name = "N",
        help = "Esplora SSE streams per client; past it 429; loopback exempt without PROXY protocol; 0 disables (default: 8 with --esploraproxyprotocol=1, else 0)"
    )]
    pub esploramaxsseperclient: Option<usize>,

    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "Open an extra Esplora listener that requires a PROXY protocol (v1/v2) header on every connection, on a loopback address only, with the per-client limits at their PROXY-on defaults; the other listeners are unchanged (repeat for several)"
    )]
    pub esploraproxybind: Vec<String>,

    #[arg(
        long,
        value_name = "MODE",
        help = "Auth on the --esploraproxybind listeners: inherit (the server's --esploraauth / --esploraauthbearer) or none (default: inherit)"
    )]
    pub esploraproxyauth: Option<String>,

    #[arg(
        long,
        value_name = "N",
        help = "Transactions a minute one client may broadcast through Electrum and Esplora together (a package counts each); loopback exempt without PROXY protocol; 0 disables (default: 30)"
    )]
    pub broadcastratelimit: Option<u32>,

    #[arg(
        long,
        value_name = "N",
        help = "Transactions a minute all non-loopback clients together may broadcast through Electrum and Esplora; 0 disables (default: 300)"
    )]
    pub broadcastratelimittotal: Option<u32>,

    #[arg(
        long,
        value_name = "MODE",
        help = "Esplora authentication: none|cookie|userpass (default: none)"
    )]
    pub esploraauth: Option<String>,

    /// Honor bearer tokens on the Esplora server.
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Honor Authorization: Bearer tokens (esplora:read) on the Esplora server (default: false). Requires --authfile."
    )]
    pub esploraauthbearer: Option<bool>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to cookie file when --esploraauth=cookie (default: shared with JSON-RPC)"
    )]
    pub esploracookiefile: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "USER:PASS",
        help = "Static credentials when --esploraauth=userpass"
    )]
    pub esplorauserpass: Option<String>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Run the native Electrum protocol server (default: false). Requires --addressindex=1 and --txindex=1."
    )]
    pub electrum: Option<bool>,

    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "Bind the Electrum plain-TCP listener (default: 127.0.0.1:50001, or none when --electrumproxybind is given)"
    )]
    pub electrumbind: Option<String>,

    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "Bind the Electrum TLS listener (requires --electrumtlscert and --electrumtlskey)"
    )]
    pub electrumtlsbind: Option<String>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM-encoded TLS certificate for the Electrum server"
    )]
    pub electrumtlscert: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM-encoded TLS private key for the Electrum server"
    )]
    pub electrumtlskey: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Require mutual TLS on the Electrum TLS listener (default: false). Requires --electrumtlsbind and --electrummtlsclientca."
    )]
    pub electrummtls: Option<bool>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM CA bundle used to verify client certificates when --electrummtls=1"
    )]
    pub electrummtlsclientca: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "NAME",
        help = "Allowlist of accepted client-cert CN / DNS-SAN values (repeatable, comma-separated). Empty = any cert validly signed by the CA."
    )]
    pub electrummtlsclientallow: Vec<String>,

    #[arg(
        long,
        value_name = "N",
        help = "Hard cap on simultaneously-open Electrum connections (default: 64)"
    )]
    pub electrummaxconns: Option<usize>,

    #[arg(
        long,
        value_name = "N",
        help = "Most Electrum connections per IPv4 address or IPv6 /64, loopback exempt; 0 disables (default: 12)"
    )]
    pub electrummaxconnsperip: Option<usize>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Read a PROXY protocol (v1/v2) header at the start of every Electrum connection, from loopback only, and apply the per-client limits to the client it names (default: false). For an onion service or reverse proxy in front of Electrum."
    )]
    pub electrumproxyprotocol: Option<bool>,

    #[arg(
        long,
        value_name = "N",
        help = "Electrum requests a second per client, each request in a batch counted, with 20 seconds' worth at once; loopback exempt without PROXY protocol; 0 disables (default: 100 with --electrumproxyprotocol=1, else 0)"
    )]
    pub electrumratelimit: Option<u32>,

    #[arg(
        long,
        value_name = "N",
        help = "Scripthash subscriptions per client across its Electrum connections; loopback exempt without PROXY protocol; 0 disables (default: 10000 with --electrumproxyprotocol=1, else 0)"
    )]
    pub electrummaxsubsperclient: Option<usize>,

    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "Open an extra Electrum listener that requires a PROXY protocol (v1/v2) header on every connection, on a loopback address only, with the per-client limits at their PROXY-on defaults (repeat for several). Without --electrumbind no plain listener opens."
    )]
    pub electrumproxybind: Vec<String>,

    #[arg(
        long,
        value_name = "N",
        help = "Per-connection scripthash subscription cap (default: 10000)"
    )]
    pub electrummaxsubsperconn: Option<usize>,

    #[arg(
        long,
        value_name = "SECS",
        help = "Per-request handler timeout for Electrum (default: 30)"
    )]
    pub electrumrequesttimeout: Option<u64>,

    #[arg(
        long,
        value_name = "SECS",
        help = "Close an Electrum connection that sends no request for this long; 0 never closes one (default: 600)"
    )]
    pub electrumidletimeout: Option<u64>,

    #[arg(
        long,
        value_name = "N",
        help = "Max requests per JSON-RPC batch line (default: 345)"
    )]
    pub electrummaxbatchrequests: Option<usize>,

    #[arg(
        long,
        value_name = "BYTES",
        help = "Max bytes in one JSON-RPC batch reply; a batch over it is answered with one error (default: 16777216)"
    )]
    pub electrummaxreplybytes: Option<usize>,

    #[arg(
        long,
        value_name = "N",
        help = "Max txs per blockchain.transaction.broadcast_package (default: 25)"
    )]
    pub electrummaxbroadcastpackagetxs: Option<usize>,

    #[arg(
        long,
        value_name = "SECS",
        help = "TTL (seconds) for mempool.get_fee_histogram cache (default: 10)"
    )]
    pub electrumfeehistogramttl: Option<u64>,

    #[arg(
        long,
        value_name = "TEXT",
        help = "Custom banner returned by server.banner"
    )]
    pub electrumbanner: Option<String>,

    #[arg(
        long,
        value_name = "TEXT",
        help = "Server name reported by server.version (default satd-electrs-electrumx-compatible/<version>)"
    )]
    pub electrumservername: Option<String>,

    /// The Stratum mining server flags; see [`StratumArgs`] for why they are
    /// a separate, hand-built group.
    #[command(flatten)]
    pub stratum_args: StratumArgs,

    /// `-cmpctblockprefill` and `-cmpctblockprefillbytes`, hand-built for the
    /// same stack-frame reason as [`StratumArgs`].
    #[command(flatten)]
    pub compact_prefill_args: CompactPrefillArgs,

    /// `-rpcwhitelist` and `-rpcwhitelistdefault`, hand-built for the same
    /// stack-frame reason as [`StratumArgs`].
    #[command(flatten)]
    pub rpc_whitelist_args: RpcWhitelistArgs,

    /// `-minimumchainwork`, hand-built for the same stack-frame reason as
    /// [`StratumArgs`].
    #[command(flatten)]
    pub chain_work_args: ChainWorkArgs,

    /// `-bytespersigop`, `-limitclustersize` and the ancestor, descendant and
    /// cluster count limits, hand-built for the same stack-frame reason as
    /// [`StratumArgs`].
    #[command(flatten)]
    pub policy_size_args: PolicySizeArgs,

    /// `-addrindexsubscriptions`, `-addrindexmaxhistory`,
    /// `-addrindexmaxfullrecompute` and `-addrindexfullrecomputebudget`, hand-built for the same stack-frame reason as [`StratumArgs`].
    #[command(flatten)]
    pub addrindex_args: AddrIndexArgs,

    /// `-txannouncedelay`, hand-built for the same stack-frame reason as
    /// [`StratumArgs`].
    #[command(flatten)]
    pub tx_announce_args: TxAnnounceArgs,

    /// `-nap`, `-napstorerecover`, `-napmaxattestations` and `-napaggregator`, hand-built for the same stack-frame reason as
    /// [`StratumArgs`].
    #[command(flatten)]
    pub nap_args: NapArgs,

    /// `-peersurvey`, `-peersurveyinterval`, `-peersurveyprobes` and
    /// `-peerflagpolicy`, hand-built for the same stack-frame reason as
    /// [`StratumArgs`].
    #[command(flatten)]
    pub peer_survey_args: PeerSurveyArgs,

    /// `-crawl` and its options, hand-built for the same stack-frame reason
    /// as [`StratumArgs`].
    #[command(flatten)]
    pub crawl_args: CrawlArgs,

    /// `-maxoutboundfullrelay` and the alt-slot options, hand-built for the
    /// same stack-frame reason as [`StratumArgs`].
    #[command(flatten)]
    pub alt_slot_args: AltSlotArgs,

    /// Bitcoin Core's `-zmqpub<topic>` and `-zmqpub<topic>hwm` flags,
    /// hand-built for the same stack-frame reason as [`StratumArgs`].
    #[command(flatten)]
    pub zmq_pub_args: ZmqPubArgs,

    /// `-pruneopreturn`, `-pruneopreturnsize`, `-pruneopreturnpeers`,
    /// `-restoreopreturns` and the hidden `-allowteststrip`, hand-built for the same stack-frame reason as
    /// [`StratumArgs`].
    #[command(flatten)]
    pub opreturn_prune_args: OpReturnPruneArgs,

    #[arg(
        long,
        value_name = "BOOL_OR_BASIC",
        value_parser = parse_blockfilterindex_arg,
        num_args = 0..=1,
        default_missing_value = "basic",
        help = "Build a BIP 158 compact-block-filter index (default: false). Accepts 0/1/basic, or no value at all for \"basic\", matching Bitcoin Core; \"basic\" is the BIP 158 SCRIPT_FILTER (the only filter type defined today). Required by --peerblockfilters=1 and `getblockfilter`."
    )]
    pub blockfilterindex: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Accepted for Bitcoin Core drop-in config compat. satd does not implement a UTXO-set hash index; the flag is accepted silently and the index is reported as always-synced in getindexinfo."
    )]
    pub coinstatsindex: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Maintain a transaction output spender index, used by the gettxspendingprevout rpc call (default: 0). satd answers from the address index, so this needs -addressindex; incompatible with -prune."
    )]
    pub txospenderindex: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Advertise NODE_COMPACT_FILTERS and answer getcfilters / getcfheaders / getcfcheckpt over P2P (default: false). Implies --blockfilterindex=basic."
    )]
    pub peerblockfilters: Option<bool>,

    #[arg(
        long,
        value_name = "MB",
        help = "Prune block data to target size in MB (0 = no pruning, default: 0)"
    )]
    pub prune: Option<u64>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Rebuild block index and chain state from block files on disk"
    )]
    pub reindex: Option<bool>,

    #[arg(
        long = "reindex-chainstate",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Rebuild UTXO set from existing block files"
    )]
    pub reindex_chainstate: Option<bool>,

    #[arg(
        long = "upgradechainstate",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Rebuild the UTXO set from the block files automatically when this satd's \
                chainstate schema is newer than the datadir's, or when a previous rebuild was \
                interrupted. A no-op otherwise. Never downgrades; a pruned node is refused \
                instead"
    )]
    pub upgradechainstate: Option<bool>,

    /// Bitcoin Core's `-blocksxor` (v28+). Unset: honor an existing
    /// `blocks/xor.dat` key and keep fresh dirs plaintext.
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "XOR-obfuscate a freshly initialized blocks dir with a random key \
                (Core v28+ xor.dat); an existing key is always honored, and \
                blocksxor=0 refuses a dir with a nonzero stored key"
    )]
    pub blocksxor: Option<bool>,

    #[arg(
        long = "fastprune",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Roll block files every 64 KiB instead of 128 MiB, so a prune on a short chain has whole files to delete (testing)"
    )]
    pub fastprune: Option<bool>,

    #[arg(
        long = "checkblockindex",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Audit block-index/active-chain consistency at startup (default: on for regtest)"
    )]
    pub checkblockindex: Option<bool>,

    // P2P flags
    #[arg(
        long,
        value_name = "N",
        value_parser = parse_maxconnections_arg,
        help = "Maximum total connections (default: 200, maximum: 2000)"
    )]
    pub maxconnections: Option<usize>,

    #[arg(
        long,
        value_name = "N",
        allow_negative_numbers = true,
        help = "Percent of inbound connections that may relay transactions, 0 to 100 (default: 50)"
    )]
    pub inboundrelaypercent: Option<i64>,

    #[arg(
        long,
        value_name = "N",
        help = "Maximum simultaneous inbound peers from the same source IP (default: 3)"
    )]
    pub maxinboundperip: Option<usize>,

    #[arg(
        long,
        value_name = "N",
        help = "Extra transactions kept in memory for compact block reconstruction (default: 100)"
    )]
    pub blockreconstructionextratxn: Option<i64>,

    /// Bitcoin Core's `-maxuploadtarget`: cap historical block upload per
    /// 24h. Plain number = MiB; suffix `B/K/M/G/T` (or `KiB`/`MiB`/…)
    /// overrides. 0 = unlimited.
    #[arg(
        long,
        value_name = "SIZE",
        help = "Max historical upload per 24h (e.g. 500M; 0=off)"
    )]
    pub maxuploadtarget: Option<String>,

    /// Bitcoin Core's `-bind=addr[:port][=onion]`. Repeatable: a node may
    /// listen on several addresses.
    #[arg(
        long,
        value_name = "ADDR[:PORT][=onion]",
        help = "Bind P2P to this address; repeatable (default: 0.0.0.0)"
    )]
    pub bind: Vec<String>,

    /// P2P connection timeout. Bitcoin Core's `-timeout` takes
    /// milliseconds (default 5000); satd matches that interpretation
    /// for bare integers. Suffix-disambiguated forms — `5s`, `5000ms`
    /// — are also accepted so an operator can be explicit. Stored in
    /// `Config::timeout` as milliseconds.
    #[arg(
        long,
        value_name = "MS|Ns|Nms",
        help = "P2P connection timeout, in milliseconds (default 5000). Accepts `5s` or `5000ms` for explicit units."
    )]
    pub timeout: Option<String>,

    #[arg(
        long,
        value_name = "ADDR",
        help = "Add a node to connect to (does not disable DNS seeding)"
    )]
    pub addnode: Vec<String>,

    #[arg(
        long,
        value_name = "COMMENT",
        help = "Append a comment to the user agent string (repeatable)"
    )]
    pub uacomment: Vec<String>,

    #[arg(
        long,
        value_name = "ADDR",
        help = "Connect to a node to retrieve peer addresses (repeatable). All networks."
    )]
    pub seednode: Vec<String>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Allow DNS seeding (default: true)"
    )]
    pub dns: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Query DNS seeds for peer addresses (default: true; requires -dns)"
    )]
    pub dnsseed: Option<bool>,

    /// Bitcoin Core's `-discover`: announce to an outbound clearnet peer the
    /// address it reports seeing us at, when no `-externalip` covers that IP
    /// family. Off by default (Core's is on).
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Announce the address outbound peers report seeing us at (default: false)"
    )]
    pub discover: Option<bool>,

    /// Bitcoin Core's `-forcednsseed`: always query DNS seeds, even when
    /// the address book is already populated.
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Always query DNS seeds even with a populated address book (default: false)"
    )]
    pub forcednsseed: Option<bool>,

    /// Bitcoin Core's `-fixedseeds`: allow the compiled-in fixed-seed
    /// fallback (default true; set 0 to forbid it).
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Allow the compiled-in fixed seed fallback (default: true)"
    )]
    pub fixedseeds: Option<bool>,

    #[arg(
        long,
        value_name = "SECS",
        help = "Default duration (in seconds) of manually configured bans (default: 86400)"
    )]
    pub bantime: Option<u64>,

    #[arg(
        long,
        value_name = "SECONDS",
        help = "Seconds between rebroadcasts of unconfirmed local transactions to peers (0 = auto: randomized 10-15 min, matching Bitcoin Core). Default: 0."
    )]
    pub rebroadcastinterval: Option<u64>,

    #[arg(
        long,
        value_name = "N",
        help = "Number of distinct peers that must announce a locally-broadcast transaction back to this node before it is considered propagated and rebroadcast stops. Default: 1."
    )]
    pub broadcastconfirmpeers: Option<u64>,

    // Proxy / Tor flags
    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "SOCKS5 proxy for all outbound connections (e.g. 127.0.0.1:9050)"
    )]
    pub proxy: Option<String>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Randomize SOCKS5 credentials per connection so Tor isolates each peer on its own circuit (default: true)"
    )]
    pub proxyrandomize: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Broadcast transactions submitted locally (sendrawtransaction, Esplora POST /tx, Electrum broadcast, MCP send_transaction) only over short-lived connections through Tor, without putting them in the mempool first (default: false)"
    )]
    pub privatebroadcast: Option<bool>,

    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "SOCKS5 proxy for .onion connections (defaults to -proxy)"
    )]
    pub onion: Option<String>,

    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "Tor control port for hidden service (e.g. 127.0.0.1:9051)"
    )]
    pub torcontrol: Option<String>,

    #[arg(
        long,
        value_name = "PASS",
        help = "Tor control port password (HashedControlPassword). Omit to use SAFECOOKIE cookie auth."
    )]
    pub torpassword: Option<String>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Create a Tor hidden service via the control port (default: off; an explicit -torcontrol implies on)"
    )]
    pub listenonion: Option<bool>,

    #[arg(
        long,
        value_name = "NET",
        help = "Restrict to network types: ipv4, ipv6, onion"
    )]
    pub onlynet: Vec<String>,

    #[arg(
        long,
        value_name = "NAME",
        help = "Bring back a deprecated RPC behaviour, as Core's -deprecatedrpc (repeatable). satd knows: warnings"
    )]
    pub deprecatedrpc: Vec<String>,

    // Mining flags
    #[arg(
        long,
        value_name = "WU",
        help = "Maximum block weight for templates, coinbase reserve included (Core -blockmaxweight; default: 4000000). Above 4000000 is refused at startup; below the 8000 WU coinbase reserve is raised to it"
    )]
    pub blockmaxweight: Option<usize>,

    #[arg(
        long,
        value_name = "AMT",
        value_parser = parse_fee_rate_value,
        help = "Minimum fee rate for a transaction to enter a block template, as BTC/kvB (Bitcoin Core's spelling, e.g. 0.00001) or a bare integer of sat/kvB (default: 1)"
    )]
    pub blockmintxfee: Option<u64>,

    #[arg(
        long,
        value_name = "N",
        help = "Override block version to test forking scenarios (regtest only)",
        value_parser = parse_blockversion_arg
    )]
    pub blockversion: Option<i64>,

    // Misc flags
    #[arg(long, value_name = "FILE", help = "Write PID to file")]
    pub pid: Option<String>,

    // Cache
    #[arg(
        long,
        value_name = "MB|auto",
        help = "Total write cache size: integer MB, or 'auto' for adaptive sizing (default: 450)"
    )]
    pub dbcache: Option<String>,

    #[arg(
        long,
        value_name = "N",
        help = "Number of IBD prefetch worker threads (default: CPU core count)"
    )]
    pub prefetchworkers: Option<usize>,

    #[arg(
        long,
        value_name = "VALUE",
        help = "Max blocks ahead during IBD: number, 'N%', or 'all' (default: 50000)"
    )]
    pub maxahead: Option<String>,

    #[arg(
        long,
        value_name = "N",
        help = "RocksDB max_open_files cap; -1 = unlimited (default: 2048)"
    )]
    pub maxopenfiles: Option<i32>,

    #[arg(
        long,
        value_name = "PROFILE",
        help = "Storage class for chainstate tuning: ssd (default) or hdd. \
                ssd maxes background parallelism; hdd avoids seek thrash."
    )]
    pub storageprofile: Option<String>,

    #[arg(
        long,
        value_name = "N",
        help = "Override RocksDB max_background_jobs (advanced; default from \
                --storageprofile). Caps concurrent flush + compaction jobs."
    )]
    pub rocksdbbackgroundjobs: Option<i32>,

    #[arg(
        long,
        value_name = "N",
        help = "Override RocksDB max_subcompactions (advanced; default from \
                --storageprofile). Sub-thread parallelism per compaction job."
    )]
    pub rocksdbsubcompactions: Option<u32>,

    #[arg(
        long,
        value_name = "MB",
        help = "Override RocksDB max_total_wal_size in MB (advanced; default \
                from --storageprofile). Must exceed sum of per-CF write \
                buffers (~680 MB on stock schema) to avoid WAL-pressure flushes."
    )]
    pub rocksdbwalmb: Option<u64>,

    #[arg(
        long,
        value_name = "SECS",
        help = "Per-CF pending-compaction diagnostic log interval; 0 disables (default: 60)"
    )]
    pub compactiondiagintervalsecs: Option<u64>,

    #[arg(
        long,
        value_name = "N",
        help = "Pause IBD connector when chainstate L0 SST count >= N; 0 disables (default: 64)"
    )]
    pub ibdl0pauseat: Option<u32>,

    #[arg(
        long,
        value_name = "SECS",
        help = "Periodic forced-compaction interval in seconds; 0 disables (default: 1800)"
    )]
    pub compactionintervalsecs: Option<u64>,

    #[arg(
        long,
        value_name = "N",
        help = "Force chainstate compaction when L0 SST count >= N (default: 16)"
    )]
    pub compactionl0at: Option<u64>,

    #[arg(
        long,
        value_name = "SECS",
        help = "Stall watchdog forensic-dump threshold; 0 disables (default: 300)"
    )]
    pub stallwatchdogsecs: Option<u64>,

    #[arg(
        long,
        value_name = "SECS",
        help = "Stall watchdog additional grace before abort (default: 300)"
    )]
    pub stallabortsecs: Option<u64>,

    #[arg(
        long,
        value_name = "ENGINE",
        help = "Consensus engine: cpp-shadow, rust-shadow, rust, cpp (default: cpp-shadow)"
    )]
    pub consensus: Option<String>,

    #[arg(
        long,
        value_name = "N",
        help = "Shadow verification queue capacity (default: 4194304)"
    )]
    pub shadowqueuesize: Option<usize>,

    #[arg(
        long,
        value_name = "MB",
        help = "Memory the shadow verification queue may hold, in MiB; 0 for no byte bound (default: 128)"
    )]
    pub shadowqueuemb: Option<usize>,

    #[arg(
        long,
        value_name = "N",
        help = "Shadow verification worker threads (default: 4)"
    )]
    pub shadowworkers: Option<usize>,

    // MCP server flags
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Enable MCP (Model Context Protocol) server"
    )]
    pub mcp: Option<bool>,

    #[arg(
        long,
        value_name = "PORT",
        help = "Enable MCP HTTP transport on this port"
    )]
    pub mcpport: Option<u16>,

    #[arg(
        long,
        value_name = "ADDR",
        help = "MCP HTTP bind address (default: 127.0.0.1)"
    )]
    pub mcpbind: Option<String>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM-encoded TLS certificate for the MCP HTTP server (enables HTTPS; requires --mcpkey)"
    )]
    pub mcpcert: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM-encoded TLS private key for the MCP HTTP server (requires --mcpcert)"
    )]
    pub mcpkey: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Require mutual TLS on the MCP listener (default: false). Requires --mcpcert/--mcpkey and --mcpmtlsclientca."
    )]
    pub mcpmtls: Option<bool>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM CA bundle used to verify client certificates when --mcpmtls=1"
    )]
    pub mcpmtlsclientca: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "NAME",
        help = "Allowlist of accepted client-cert CN / DNS-SAN values (repeatable, comma-separated). Empty = any cert validly signed by the CA."
    )]
    pub mcpmtlsclientallow: Vec<String>,

    /// Require bearer tokens (mcp:* or mcp:read) on the MCP HTTP server.
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Require Authorization: Bearer tokens (mcp:* or mcp:read) on the MCP HTTP server (default: false). Requires --authfile."
    )]
    pub mcpauth: Option<bool>,

    /// Permit a non-loopback MCP HTTP bind.
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Permit a non-loopback MCP HTTP bind (default: false). Requires --mcpauth (and --authfile)."
    )]
    pub mcpallowremote: Option<bool>,

    /// Extra Host authorities the MCP listener accepts.
    #[arg(
        long,
        value_name = "HOST",
        help = "Additional Host header values the MCP server accepts, as `host` or `host:port` (repeatable, comma-separated). Loopback names are always accepted. Required to reach MCP by hostname."
    )]
    pub mcpallowedhost: Vec<String>,

    // Metrics / health HTTP server (unauthenticated — bind to loopback or firewall)
    #[arg(
        long,
        value_name = "PORT",
        help = "Enable Prometheus /metrics + /healthz + /readyz on this port (unauthenticated)"
    )]
    pub metricsport: Option<u16>,

    #[arg(
        long,
        value_name = "ADDR",
        help = "Metrics/health HTTP bind address (default: 127.0.0.1)"
    )]
    pub metricsbind: Option<String>,

    #[arg(
        long,
        value_name = "ADDR:PORT",
        help = "Also serve the metrics/health endpoints over TLS on this address (requires --metricsport, --metricstlscert and --metricstlskey)"
    )]
    pub metricstlsbind: Option<String>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM-encoded TLS certificate for the metrics TLS listener"
    )]
    pub metricstlscert: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM-encoded TLS private key for the metrics TLS listener"
    )]
    pub metricstlskey: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Require mutual TLS on the metrics TLS listener (default: false). Requires --metricstlsbind and --metricsmtlsclientca."
    )]
    pub metricsmtls: Option<bool>,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to PEM CA bundle used to verify client certificates when --metricsmtls=1"
    )]
    pub metricsmtlsclientca: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_name = "NAME",
        help = "Allowlist of accepted client-cert CN / DNS-SAN values on the metrics TLS listener (repeatable, comma-separated). Empty = any cert validly signed by the CA."
    )]
    pub metricsmtlsclientallow: Vec<String>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Serve a status page at /status on the metrics listener (default: false). Requires --metricsport. Unauthenticated, like /metrics."
    )]
    pub statuspage: Option<bool>,

    #[arg(
        long,
        value_name = "SURFACE=URL",
        help = "A connection string the status page shows: electrum, esplora, rpc or mcp, then = and a URL, e.g. electrum=ssl://node.local:50002 (repeatable, one per surface)."
    )]
    pub statusadvertise: Vec<String>,

    // No-op compatibility flags (accepted silently, not wired)
    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Accept RPC commands (always on, accepted for compatibility)"
    )]
    pub server: Option<bool>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Run in background (use systemd instead, accepted for compatibility)"
    )]
    pub daemon: Option<bool>,

    #[arg(
        long,
        value_name = "N",
        help = "Script verification threads (accepted for compatibility)"
    )]
    pub par: Option<usize>,

    #[arg(
        long,
        value_name = "CATEGORY",
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Enable debug logging for a category (repeatable; bare/'all'/'1' = everything)"
    )]
    pub debug: Vec<String>,

    #[arg(
        long,
        value_name = "CATEGORY",
        help = "Disable debug logging for a category that -debug would enable (repeatable)"
    )]
    pub debugexclude: Vec<String>,

    #[arg(
        long,
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Emit structured error payloads (category, suggestion, debug) on RPC errors. Default: off (Core-compat)"
    )]
    pub rpcextendederrors: Option<bool>,

    #[arg(
        long,
        value_name = "SECS",
        help = "Maximum graceful-shutdown flush duration before force exit (default: 30)"
    )]
    pub maxshutdownsecs: Option<u64>,

    #[arg(
        long,
        value_name = "UNIT",
        help = "Default units for RPC amount fields: 'btc' (Core-compatible, default) or 'sats' (integer satoshis)"
    )]
    pub rpcdefaultunits: Option<String>,

    #[arg(
        long = "log-format",
        value_name = "FORMAT",
        help = "Log output format: 'text' (default, human) or 'json' (one JSON object per event)"
    )]
    pub log_format: Option<String>,

    #[arg(
        long = "logtimestamps",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Prepend a timestamp to each log line (default: true; -nologtimestamps for journald/container runtimes that stamp their own)"
    )]
    pub logtimestamps: Option<bool>,

    #[arg(
        long = "logthreadnames",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Prepend the originating thread name to each log line (default: false)"
    )]
    pub logthreadnames: Option<bool>,

    #[arg(
        long = "logsourcelocations",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Prepend source file:line to each log line (default: false)"
    )]
    pub logsourcelocations: Option<bool>,

    #[arg(
        long = "loglevel",
        value_name = "LEVEL|CATEGORY:LEVEL",
        help = "Global log verbosity (trace|debug|info|warn|error) or a per-category override (e.g. net:debug). Repeatable for multiple category levels."
    )]
    pub loglevel: Vec<String>,

    #[arg(
        long = "checkpoints",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Enforce the built-in block checkpoints (default: true; -checkpoints=0 disables checkpoint validation)"
    )]
    pub checkpoints: Option<bool>,

    #[arg(
        long = "allowignoredconf",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Suppress startup warnings about includeconf files that had to be ignored (default: false)"
    )]
    pub allowignoredconf: Option<bool>,

    #[arg(
        long = "whitelistrelay",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Grant 'relay' permission to whitelisted peers with default permissions (default: true)"
    )]
    pub whitelistrelay: Option<bool>,

    #[arg(
        long = "whitelistforcerelay",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Grant 'forcerelay' permission to whitelisted peers with default permissions (default: false)"
    )]
    pub whitelistforcerelay: Option<bool>,

    #[arg(
        long,
        value_name = "NAME",
        help = "Named preset: archival | pruned-home | mining | regtest-dev | signet-watchtower. CLI flags override profile values."
    )]
    pub profile: Option<String>,

    #[arg(
        long = "blocknotify",
        value_name = "CMD",
        help = "Shell command to run on each new best block (%s is replaced by the block hash)"
    )]
    pub blocknotify: Option<String>,

    #[arg(
        long = "alertnotify",
        value_name = "CMD",
        help = "Shell command to run on each new node warning (%s is replaced by the warning text)"
    )]
    pub alertnotify: Option<String>,

    #[arg(
        long = "startupnotify",
        value_name = "CMD",
        help = "Shell command to run once after the node finishes starting up"
    )]
    pub startupnotify: Option<String>,

    #[arg(
        long = "shutdownnotify",
        value_name = "CMD",
        help = "Shell command to run once when the node begins a graceful shutdown"
    )]
    pub shutdownnotify: Option<String>,

    #[arg(
        long = "reorg-webhook",
        value_name = "URL",
        help = "HTTP(S) endpoint receiving POST bodies on reorg detection"
    )]
    pub reorg_webhook: Option<String>,

    #[arg(
        long = "reorg-webhook-secret",
        value_name = "SECRET",
        help = "HMAC-SHA256 secret used to sign webhook bodies via X-Satd-Signature"
    )]
    pub reorg_webhook_secret: Option<String>,

    #[arg(
        long = "alertfile",
        value_name = "PATH",
        help = "TOML file describing outbound alert webhooks (see the Operator Manual). Must be mode 0600 — it holds signing secrets."
    )]
    pub alertfile: Option<PathBuf>,

    #[arg(
        long = "alerttipstallseconds",
        value_name = "SECS",
        help = "Raise the tip_stall health alert after this many seconds with no connected block (default 3600, 0 on regtest; 0 disables)"
    )]
    pub alert_tip_stall_seconds: Option<u64>,

    #[arg(
        long = "alertdiskfreemb",
        value_name = "MIB",
        help = "Raise the disk_low health alert below this many MiB free on the data/blocks directory (default 10240; 0 disables)"
    )]
    pub alert_disk_free_mb: Option<u64>,

    #[arg(
        long = "alertmempoolfullpct",
        value_name = "PCT",
        help = "Raise the mempool_congested health alert at this percentage of the mempool byte cap (default 90; 0 disables)"
    )]
    pub alert_mempool_full_pct: Option<u64>,

    #[arg(
        long = "alertpeerfloor",
        value_name = "N",
        help = "Raise the peer_floor health alert below this many connected peers (default 3; 0 disables)"
    )]
    pub alert_peer_floor: Option<u64>,

    #[arg(
        long = "alertreorgdepth",
        value_name = "BLOCKS",
        help = "Emit the deep_reorg health alert for a reorg at least this many blocks deep (default 3; 0 disables)"
    )]
    pub alert_reorg_depth: Option<u64>,

    #[arg(
        long = "fast-start",
        value_name = "URL",
        help = "AssumeUTXO: download a UTXO snapshot from URL and load it at startup (https:// or a local file path). The snapshot is verified against satd's hardcoded anchor hash; a bad file is rejected. Incompatible with -prune."
    )]
    pub fast_start: Option<String>,

    #[arg(
        long = "fast-start-sha256",
        value_name = "HEX64",
        help = "Optional expected SHA-256 (64 hex chars) of the --fast-start snapshot file, checked right after download as a fast-fail integrity guard. Independent of the mandatory anchor-hash verification at load."
    )]
    pub fast_start_sha256: Option<String>,

    #[arg(
        long = "events-node-id",
        value_name = "HEX32",
        help = "Stable per-node identifier stamped on every events envelope (32-char hex). Default: auto-generated and persisted to <datadir>/node_id"
    )]
    pub events_node_id: Option<String>,

    #[arg(
        long = "events-region",
        value_name = "TAG",
        help = "Optional region tag stamped on every events envelope (\u{2264}8 printable ASCII bytes, e.g. 'us-east1')"
    )]
    pub events_region: Option<String>,

    #[arg(
        long = "events-grpc-bind",
        value_name = "ADDR",
        help = "host:port to bind the events gRPC streaming server. Loopback bind is unauthenticated by default; a remote bind requires --events-grpc-allow-remote AND either --events-grpc-mtls, or --events-grpc-auth together with --events-grpc-tls-cert/--events-grpc-tls-key. Default: disabled"
    )]
    pub events_grpc_bind: Option<String>,

    #[arg(
        long = "events-grpc-local-bind",
        value_name = "ADDR",
        help = "Open an extra events gRPC listener beside --events-grpc-bind, on a loopback address only, always plain h2c (never TLS), with the same auth and server-wide caps; for a gateway or reverse proxy on the same host. Requires --events-grpc-bind (repeat for several)"
    )]
    pub events_grpc_local_bind: Vec<String>,

    #[arg(
        long = "events-grpc-allow-remote",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Permit --events-grpc-bind to point at a non-loopback address. Requires --events-grpc-auth (a remote bind must be authenticated)"
    )]
    pub events_grpc_allow_remote: Option<bool>,

    /// Require bearer tokens (stream:subscribe) on the events gRPC server.
    #[arg(
        long = "events-grpc-auth",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Require Authorization: Bearer tokens (stream:subscribe) on the events gRPC server (default: false). Requires --authfile."
    )]
    pub events_grpc_auth: Option<bool>,

    #[arg(
        long = "events-grpc-max-conns",
        value_name = "N",
        help = "Hard cap on simultaneously-open events gRPC connections (default: 64; 0 disables the cap)"
    )]
    pub events_grpc_max_conns: Option<usize>,

    #[arg(
        long = "events-grpc-max-subscriptions",
        value_name = "N",
        help = "Hard cap on concurrent events gRPC Subscribe streams across all connections (default: 256; 0 disables the cap)"
    )]
    pub events_grpc_max_subscriptions: Option<usize>,

    #[arg(
        long = "events-grpc-tls-cert",
        value_name = "PATH",
        help = "Path to PEM TLS certificate for the events gRPC server. Setting cert+key upgrades the --events-grpc-bind listener to TLS in-process."
    )]
    pub events_grpc_tls_cert: Option<std::path::PathBuf>,

    #[arg(
        long = "events-grpc-tls-key",
        value_name = "PATH",
        help = "Path to PEM TLS private key for the events gRPC server (required with --events-grpc-tls-cert)"
    )]
    pub events_grpc_tls_key: Option<std::path::PathBuf>,

    #[arg(
        long = "events-grpc-mtls",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Require mutual TLS on the events gRPC server (default: false). Requires --events-grpc-tls-cert/key and --events-grpc-mtls-client-ca."
    )]
    pub events_grpc_mtls: Option<bool>,

    #[arg(
        long = "events-grpc-mtls-client-ca",
        value_name = "PATH",
        help = "Path to PEM CA bundle used to verify client certificates when --events-grpc-mtls=1"
    )]
    pub events_grpc_mtls_client_ca: Option<std::path::PathBuf>,

    #[arg(
        long = "events-grpc-mtls-client-allow",
        value_name = "NAME",
        help = "Allowlist of accepted client-cert CN / DNS-SAN values (repeatable, comma-separated). Empty = any cert validly signed by the CA."
    )]
    pub events_grpc_mtls_client_allow: Vec<String>,

    #[arg(
        long = "events-grpc-tls-handshake-timeout",
        value_name = "SECS",
        help = "Per-handshake timeout for the events gRPC TLS surface (default: 30, matching the Electrum/Esplora streaming surfaces)"
    )]
    pub events_grpc_tls_handshake_timeout: Option<u64>,

    #[arg(
        long = "streamws",
        value_name = "ADDR",
        help = "host:port to bind the streaming JSON-over-WebSocket + SSE transport (/ws + /sse). Loopback bind is unauthenticated by default; a remote bind requires --streamws-allow-remote AND --streamws-auth. Default: disabled"
    )]
    pub streamws_bind: Option<String>,

    #[arg(
        long = "streamws-allow-remote",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Permit --streamws to point at a non-loopback address. Requires --streamws-auth (a remote bind must be authenticated)"
    )]
    pub streamws_allow_remote: Option<bool>,

    #[arg(
        long = "streamws-auth",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Require Authorization: Bearer tokens (stream:subscribe) on the streamws transport (default: false). Requires --authfile."
    )]
    pub streamws_auth: Option<bool>,

    #[arg(
        long = "streamws-max-conns",
        value_name = "N",
        help = "Hard cap on simultaneously-open streamws connections (/ws + /sse). A connection beyond the cap gets HTTP 503 (default: 256)"
    )]
    pub streamws_max_conns: Option<usize>,

    #[arg(
        long = "streamws-max-sockets",
        value_name = "N",
        help = "Hard cap on open sockets on the streamws listener, counted at accept before any request is parsed; over the cap a socket is dropped (default: 1024; 0 disables)"
    )]
    pub streamws_max_sockets: Option<usize>,

    #[arg(
        long = "streamws-max-subscriptions",
        value_name = "N",
        help = "Hard cap on watch-set entries per streamws connection; an add beyond it is shed without dropping the connection (default: 256)"
    )]
    pub streamws_max_subscriptions: Option<usize>,

    #[arg(
        long = "streamws-max-message-bytes",
        value_name = "N",
        help = "Cap on a single inbound WebSocket message/frame in bytes (default: 262144)"
    )]
    pub streamws_max_message_bytes: Option<usize>,

    #[arg(
        long = "stream-max-resync-blocks",
        value_name = "N",
        help = "Max blocks the watch matcher re-scans in one catch-up after lagging the chain event broadcast (default: 10000; 0 disables the cap)"
    )]
    pub stream_max_resync_blocks: Option<u32>,

    #[arg(
        long = "stream-prefix-min-bits",
        value_name = "K",
        help = "Minimum bit-length for a privacy-preserving script-prefix watch; floors the bucket coarseness (default: 8)"
    )]
    pub stream_prefix_min_bits: Option<u32>,

    #[arg(
        long = "stream-prefix-max-bits",
        value_name = "K",
        help = "Maximum bit-length for a script-prefix watch; caps precision so a bucket always spans many scripts (default: 32, range [min,32])"
    )]
    pub stream_prefix_max_bits: Option<u32>,

    #[arg(
        long = "stream-prevout-meta",
        value_name = "LEVEL",
        help = "Per-input prevout metadata the mempool retains for the streaming watch matcher: hash | amount | full (default: amount)"
    )]
    pub stream_prevout_meta: Option<String>,

    #[arg(
        long = "events-zmq-bind",
        value_name = "ENDPOINT",
        help = "ZMQ endpoint for the events PUB sink (e.g. 'tcp://0.0.0.0:28332'). Default: disabled"
    )]
    pub events_zmq_bind: Option<String>,

    #[arg(
        long = "events-zmq-hashtx",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Enable Bitcoin Core-compatible 'hashtx' topic on the events ZMQ sink (default: enabled when --events-zmq-bind is set)"
    )]
    pub events_zmq_hashtx: Option<bool>,

    #[arg(
        long = "events-zmq-hashblock",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Enable Bitcoin Core-compatible 'hashblock' topic on the events ZMQ sink (default: enabled)"
    )]
    pub events_zmq_hashblock: Option<bool>,

    #[arg(
        long = "events-zmq-mpevict",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Enable 'mpevict' topic (mempool eviction with reason) on the events ZMQ sink (default: enabled)"
    )]
    pub events_zmq_mpevict: Option<bool>,

    #[arg(
        long = "events-zmq-mpreplace",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Enable 'mpreplace' topic (RBF replacement) on the events ZMQ sink (default: enabled)"
    )]
    pub events_zmq_mpreplace: Option<bool>,

    #[arg(
        long = "events-zmq-mpconfirm",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Enable 'mpconfirm' topic (mempool tx confirmed in block) on the events ZMQ sink (default: enabled)"
    )]
    pub events_zmq_mpconfirm: Option<bool>,

    #[arg(
        long = "events-zmq-nodeevent",
        value_name = "BOOL",
        value_parser = parse_bool_arg,
        num_args = 0..=1,
        default_missing_value = "1",
        help = "Enable 'nodeevent' topic (full envelope JSON) on the events ZMQ sink (default: enabled)"
    )]
    pub events_zmq_nodeevent: Option<bool>,
}

/// Translate Bitcoin-Core-compatible index-control aliases that don't
/// have a direct clap counterpart.
///
/// `-noindex=address` / `-index=address` (from Bitcoin Core's
/// `-noindex` / `-index` family) become `--addressindex=0` /
/// `--addressindex=1` so the existing clap parsing applies. Unknown
/// index names are passed through unchanged so the user sees a
/// "no such argument" error instead of silent dropping.
fn translate_index_aliases(args: Vec<String>) -> Vec<String> {
    args.into_iter()
        .map(|arg| match arg.as_str() {
            "-noindex=address" | "--noindex=address" => "--addressindex=0".to_string(),
            "-index=address" | "--index=address" => "--addressindex=1".to_string(),
            // BIP 158 filter-index aliases. Bitcoin Core treats
            // `-blockfilterindex=basic` as the canonical form; we
            // translate both the legacy single-dash and the
            // `-noindex=blockfilter` shorthand here.
            "-noindex=blockfilter" | "--noindex=blockfilter" => "--blockfilterindex=0".to_string(),
            "-index=blockfilter" | "--index=blockfilter" => "--blockfilterindex=basic".to_string(),
            _ => arg,
        })
        .collect()
}

/// The Stratum mining server flags (see [`CliArgs::stratum_args`]).
///
/// `clap::Args` is implemented by hand rather than derived. A derived
/// implementation builds every argument in one function whose debug-build
/// stack frame grows by several KiB per argument, and it runs nested inside
/// `CliArgs`'s own derived builder, whose frame is already close to a test
/// thread's 2 MiB stack. Building the arguments from [`STRATUM_ARG_SPECS`] one
/// at a time keeps the nested frame small.
#[derive(Debug, Clone, Default)]
pub struct StratumArgs {
    pub stratum: Option<bool>,
    pub stratumbind: Option<String>,
    pub stratumtlsbind: Option<String>,
    pub stratumtlscert: Option<std::path::PathBuf>,
    pub stratumtlskey: Option<std::path::PathBuf>,
    pub stratummtls: Option<bool>,
    pub stratummtlsclientca: Option<std::path::PathBuf>,
    pub stratummtlsclientallow: Vec<String>,
    pub stratumaddress: Option<String>,
    pub stratumdifficulty: Option<u64>,
    pub stratummaxconns: Option<usize>,
    pub stratumallowplaintextremote: Option<bool>,
    pub stratumv2bind: Option<String>,
    pub stratumv2key: Option<std::path::PathBuf>,
    pub stratumv2maxchannels: Option<usize>,
    pub stratumv2jd: Option<bool>,
}

/// The stack [`on_cli_stack`] gives clap.
const CLI_STACK: usize = 16 * 1024 * 1024;

/// Run `f` on a thread of its own with a [`CLI_STACK`] stack. clap's derived
/// builder for [`CliArgs`] is one frame of about 1.9 MiB in a debug build,
/// near the whole 2 MiB a test thread or a non-main thread gets, and each
/// derived option adds a few KiB. Building it here keeps every caller clear
/// of that limit without raising the stack of any other thread: the
/// node's own threads keep the size they have in production.
fn on_cli_stack<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .name("cli-parse".into())
            .stack_size(CLI_STACK)
            .spawn_scoped(s, f)
            .expect("spawn the command-line parser thread")
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// [`CliArgs::try_parse_from`] on [`on_cli_stack`]. Every parse of the
/// command line goes through here.
pub(crate) fn parse_cli<I, T>(argv: I) -> Result<CliArgs, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let argv: Vec<std::ffi::OsString> = argv.into_iter().map(Into::into).collect();
    on_cli_stack(move || CliArgs::try_parse_from(argv))
}

/// [`CliArgs::command`] on [`on_cli_stack`].
pub(crate) fn cli_command() -> clap::Command {
    on_cli_stack(CliArgs::command)
}

/// How a Stratum flag's value is parsed.
#[derive(Clone, Copy)]
enum StratumArgKind {
    Bool,
    Text,
    Path,
    TextList,
    U64,
    Usize,
}

/// `(name, value name, kind, help)` for every Stratum flag.
const STRATUM_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "stratum",
        "BOOL",
        StratumArgKind::Bool,
        "Run the Stratum V1 solo-mining server (default: false). Not available on signet.",
    ),
    (
        "stratumbind",
        "ADDR:PORT",
        StratumArgKind::Text,
        "Bind the plaintext Stratum listener (default: 127.0.0.1:3333)",
    ),
    (
        "stratumtlsbind",
        "ADDR:PORT",
        StratumArgKind::Text,
        "Bind the Stratum TLS listener (requires --stratumtlscert and --stratumtlskey)",
    ),
    (
        "stratumtlscert",
        "PATH",
        StratumArgKind::Path,
        "Path to PEM-encoded TLS certificate for the Stratum server",
    ),
    (
        "stratumtlskey",
        "PATH",
        StratumArgKind::Path,
        "Path to PEM-encoded TLS private key for the Stratum server",
    ),
    (
        "stratummtls",
        "BOOL",
        StratumArgKind::Bool,
        "Require mutual TLS on the Stratum TLS listener (default: false). Requires --stratumtlsbind and --stratummtlsclientca.",
    ),
    (
        "stratummtlsclientca",
        "PATH",
        StratumArgKind::Path,
        "Path to PEM CA bundle used to verify client certificates when --stratummtls=1",
    ),
    (
        "stratummtlsclientallow",
        "NAME",
        StratumArgKind::TextList,
        "Allowlist of accepted Stratum client-cert CN / DNS-SAN values (repeatable, comma-separated). Empty = any cert validly signed by the CA.",
    ),
    (
        "stratumaddress",
        "ADDRESS",
        StratumArgKind::Text,
        "Payout address for a miner whose username is not a valid address for this network",
    ),
    (
        "stratumdifficulty",
        "N",
        StratumArgKind::U64,
        "Initial Stratum share difficulty (default: 10000 mainnet, 1000 testnet, 1 regtest)",
    ),
    (
        "stratummaxconns",
        "N",
        StratumArgKind::Usize,
        "Hard cap on simultaneously-open Stratum connections (default: 64)",
    ),
    (
        "stratumallowplaintextremote",
        "BOOL",
        StratumArgKind::Bool,
        "Accept a non-loopback --stratumbind with no --stratumtlsbind (default: false)",
    ),
    (
        "stratumv2bind",
        "ADDR:PORT",
        StratumArgKind::Text,
        "Bind the Stratum V2 listener (Noise-encrypted; requires --stratum=1)",
    ),
    (
        "stratumv2key",
        "PATH",
        StratumArgKind::Path,
        "Stratum V2 authority key file (default: <datadir>/stratum_v2.key; created if absent)",
    ),
    (
        "stratumv2maxchannels",
        "N",
        StratumArgKind::Usize,
        "Channels one Stratum V2 connection may open (default: 16)",
    ),
    (
        "stratumv2jd",
        "BOOL",
        StratumArgKind::Bool,
        "Serve Stratum V2 Job Declaration on the V2 listener (default: false). Requires --stratumv2bind.",
    ),
];

#[inline(never)]
fn stratum_arg(spec: &(&'static str, &'static str, StratumArgKind, &'static str)) -> clap::Arg {
    use clap::{Arg, ArgAction, value_parser};
    let (name, value_name, kind, help) = *spec;
    let arg = Arg::new(name).long(name).value_name(value_name).help(help);
    match kind {
        StratumArgKind::Bool => arg
            .action(ArgAction::Set)
            .value_parser(parse_bool_arg)
            .num_args(0..=1)
            .default_missing_value("1"),
        StratumArgKind::Text => arg
            .action(ArgAction::Set)
            .value_parser(value_parser!(String)),
        StratumArgKind::Path => arg
            .action(ArgAction::Set)
            .value_parser(value_parser!(std::path::PathBuf)),
        StratumArgKind::TextList => arg
            .action(ArgAction::Append)
            .value_parser(value_parser!(String)),
        StratumArgKind::U64 => arg.action(ArgAction::Set).value_parser(value_parser!(u64)),
        StratumArgKind::Usize => arg
            .action(ArgAction::Set)
            .value_parser(value_parser!(usize)),
    }
}

impl clap::Args for StratumArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in STRATUM_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StratumArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            stratum: m.remove_one("stratum"),
            stratumbind: m.remove_one("stratumbind"),
            stratumtlsbind: m.remove_one("stratumtlsbind"),
            stratumtlscert: m.remove_one("stratumtlscert"),
            stratumtlskey: m.remove_one("stratumtlskey"),
            stratummtls: m.remove_one("stratummtls"),
            stratummtlsclientca: m.remove_one("stratummtlsclientca"),
            stratummtlsclientallow: m
                .remove_many("stratummtlsclientallow")
                .map(|v| v.collect())
                .unwrap_or_default(),
            stratumaddress: m.remove_one("stratumaddress"),
            stratumdifficulty: m.remove_one("stratumdifficulty"),
            stratummaxconns: m.remove_one("stratummaxconns"),
            stratumallowplaintextremote: m.remove_one("stratumallowplaintextremote"),
            stratumv2bind: m.remove_one("stratumv2bind"),
            stratumv2key: m.remove_one("stratumv2key"),
            stratumv2maxchannels: m.remove_one("stratumv2maxchannels"),
            stratumv2jd: m.remove_one("stratumv2jd"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// The compact block prefill flags (see [`CliArgs::compact_prefill_args`]).
#[derive(Debug, Clone, Default)]
pub struct CompactPrefillArgs {
    pub cmpctblockprefill: Option<bool>,
    pub cmpctblockprefillbytes: Option<usize>,
}

const COMPACT_PREFILL_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "cmpctblockprefill",
        "BOOL",
        StratumArgKind::Bool,
        "Prefill the transactions this node lacked when announcing a block as a cmpctblock (default: false)",
    ),
    (
        "cmpctblockprefillbytes",
        "BYTES",
        StratumArgKind::Usize,
        "Transaction bytes a cmpctblock prefill may carry beyond the coinbase (default: 8192)",
    ),
];

impl clap::Args for CompactPrefillArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in COMPACT_PREFILL_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for CompactPrefillArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            cmpctblockprefill: m.remove_one("cmpctblockprefill"),
            cmpctblockprefillbytes: m.remove_one("cmpctblockprefillbytes"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// Bitcoin Core's `-rpcwhitelist` / `-rpcwhitelistdefault` flags (see
/// [`CliArgs::rpc_whitelist_args`]).
#[derive(Debug, Clone, Default)]
pub struct RpcWhitelistArgs {
    pub rpcwhitelist: Vec<String>,
    pub rpcwhitelistdefault: Option<bool>,
}

/// Help text is Core's own (v31.1 `src/init.cpp:717-718`).
const RPC_WHITELIST_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "rpcwhitelist",
        "WHITELIST",
        StratumArgKind::TextList,
        "Set a whitelist to filter incoming RPC calls for a specific user. The field <whitelist> comes in the format: <USERNAME>:<rpc 1>,<rpc 2>,...,<rpc n>. If multiple whitelists are set for a given user, they are set-intersected. See -rpcwhitelistdefault documentation for information on default whitelist behavior.",
    ),
    (
        "rpcwhitelistdefault",
        "BOOL",
        StratumArgKind::Bool,
        "Sets default behavior for rpc whitelisting. Unless rpcwhitelistdefault is set to 0, if any -rpcwhitelist is set, the rpc server acts as if all rpc users are subject to empty-unless-otherwise-specified whitelists. If rpcwhitelistdefault is set to 1 and no -rpcwhitelist is set, rpc server acts as if all rpc users are subject to empty whitelists.",
    ),
];

impl clap::Args for RpcWhitelistArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in RPC_WHITELIST_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RpcWhitelistArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            rpcwhitelist: m
                .remove_many("rpcwhitelist")
                .map(|v| v.collect())
                .unwrap_or_default(),
            rpcwhitelistdefault: m.remove_one("rpcwhitelistdefault"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// `-bytespersigop`, the command line before the config file, default 20.
/// Out of line, as the other `resolve_*`, to keep `Config::from_cli`'s
/// frame from growing (the test threads' stack is tight).
#[inline(never)]
fn resolve_bytes_per_sigop(
    cli: &PolicySizeArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> Result<u32, String> {
    match cli
        .bytespersigop
        .clone()
        .or_else(|| file_get("bytespersigop"))
    {
        Some(v) => v
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid bytespersigop {v:?}: expected a non-negative integer")),
        None => Ok(node::mempool::policy::DEFAULT_BYTES_PER_SIGOP),
    }
}

/// Core v31's `-limitclustersize`, kvB, out of `CliArgs` for the same
/// reason as [`resolve_bytes_per_sigop`].
#[inline(never)]
fn resolve_limit_cluster_size(
    cli: &PolicySizeArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> Result<u64, String> {
    match cli
        .limitclustersize
        .clone()
        .or_else(|| file_get("limitclustersize"))
    {
        Some(v) => v.trim().parse::<u64>().map_err(|_| {
            format!("invalid limitclustersize {v:?}: expected a non-negative integer")
        }),
        None => Ok(node::mempool::policy::DEFAULT_CLUSTER_SIZE_LIMIT_KVB),
    }
}

/// Bitcoin Core's `-bytespersigop`, `-limitclustersize` and the ancestor,
/// descendant and cluster count limits (see [`CliArgs::policy_size_args`]).
#[derive(Debug, Clone, Default)]
pub struct PolicySizeArgs {
    pub bytespersigop: Option<String>,
    pub limitclustersize: Option<String>,
    pub limitancestorcount: Option<usize>,
    pub limitdescendantcount: Option<usize>,
    pub limitclustercount: Option<usize>,
}

/// Help text is Core's own (v31.1 `src/init.cpp`).
const POLICY_SIZE_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "bytespersigop",
        "N",
        StratumArgKind::Text,
        "Equivalent bytes per sigop in transactions for relay and mining (default: 20)",
    ),
    (
        "limitclustersize",
        "N",
        StratumArgKind::Text,
        "Do not accept transactions whose virtual size with all in-mempool connected transactions exceeds <n> kilobytes (default: 101)",
    ),
    (
        "limitancestorcount",
        "N",
        StratumArgKind::Usize,
        "Maximum unconfirmed ancestor count (default: 25)",
    ),
    (
        "limitdescendantcount",
        "N",
        StratumArgKind::Usize,
        "Maximum unconfirmed descendant count (default: 25)",
    ),
    (
        "limitclustercount",
        "N",
        StratumArgKind::Usize,
        "Do not accept transactions connected to N or more other unconfirmed transactions (default: 64, maximum: 64)",
    ),
];

impl clap::Args for PolicySizeArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in POLICY_SIZE_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PolicySizeArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            bytespersigop: m.remove_one("bytespersigop"),
            limitclustersize: m.remove_one("limitclustersize"),
            limitancestorcount: m.remove_one("limitancestorcount"),
            limitdescendantcount: m.remove_one("limitdescendantcount"),
            limitclustercount: m.remove_one("limitclustercount"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// `-txannouncedelay`, a satd extension, out of `CliArgs` for the same
/// reason as [`resolve_bytes_per_sigop`]. Default true: Core's timers.
#[inline(never)]
fn resolve_tx_announce_delay(
    cli: &TxAnnounceArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> bool {
    cli.txannouncedelay
        .or_else(|| file_get("txannouncedelay").map(|v| conf_bool(&v)))
        .unwrap_or(true)
}

/// `-txannouncedelay` (see [`CliArgs::tx_announce_args`]).
#[derive(Debug, Clone, Default)]
pub struct TxAnnounceArgs {
    pub txannouncedelay: Option<bool>,
}

const TX_ANNOUNCE_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[(
    "txannouncedelay",
    "BOOL",
    StratumArgKind::Bool,
    "Announce transactions to each peer on Bitcoin Core's random timers (every 2 s on average outbound, 5 s inbound). 0 announces them to every peer at once, as Core does to a noban peer, which tells peers when each transaction arrived (default: 1)",
)];

impl clap::Args for TxAnnounceArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in TX_ANNOUNCE_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for TxAnnounceArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            txannouncedelay: m.remove_one("txannouncedelay"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// `-pruneopreturn`, `-pruneopreturnsize` and `-pruneopreturnpeers` (see
/// [`CliArgs::opreturn_prune_args`]), satd extensions. Taken as text and
/// parsed by [`resolve_opreturn_prune`], so a bad value on the command line
/// and in the config file fail with the same message. `-restoreopreturns`,
/// which undoes them, rides in the same group ([`resolve_opreturn_restore`]).
///
/// The group also carries `-allowteststrip`, which registers the test-only
/// `stripopreturns` RPC on regtest: hidden from `--help`, never documented,
/// command line only. One group, not two: each flattened group adds to
/// `CliArgs`'s derived builder frame.
#[derive(Debug, Clone, Default)]
pub struct OpReturnPruneArgs {
    pub pruneopreturn: Option<String>,
    pub pruneopreturnsize: Option<String>,
    pub pruneopreturnpeers: Option<String>,
    pub restoreopreturns: Option<bool>,
    pub allowteststrip: Option<bool>,
}

const OPRETURN_PRUNE_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "pruneopreturn",
        "N",
        StratumArgKind::Text,
        "Strip the payloads of large OP_RETURN outputs from stored blocks more than N blocks deep \
         (satd extension; default: 0, off). At least 288; 1 or all mean 288. 4320 is about 30 days, \
         52560 about a year. Blocks are still fully validated, but the node stops serving old blocks \
         to peers (NODE_NETWORK_LIMITED). Turning it off restores nothing. Needs a filesystem with \
         hole-punch support.",
    ),
    (
        "pruneopreturnsize",
        "BYTES",
        StratumArgKind::Text,
        "Strip only OP_RETURN outputs whose scriptPubKey is at least this size (satd extension; \
         default: 4096). Bytes, or with a suffix: k/M (1000s) or KiB/MiB (1024s). 0 strips every \
         non-coinbase OP_RETURN output.",
    ),
    (
        "pruneopreturnpeers",
        "limited|intact",
        StratumArgKind::Text,
        "What a node with stripped blocks serves to peers (satd extension; default: limited). \
         limited: only the last 288 blocks, as a pruned Core node. intact: any block it still holds \
         intact, at any depth, and notfound for stripped ones. Both advertise only \
         NODE_NETWORK_LIMITED.",
    ),
];

const RESTORE_OPRETURNS_HELP: &str = "Download the blocks OP_RETURN pruning stripped again, from peers that \
     keep every block, until none is left; the node then serves the full chain (NODE_NETWORK) without a \
     restart (satd extension; default: 0). Refused with -pruneopreturn, -pruneopreturnsize or \
     -pruneopreturnpeers. Does nothing on a node with no stripped block, so it may stay set.";

impl clap::Args for OpReturnPruneArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in OPRETURN_PRUNE_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd.arg(stratum_arg(&(
            "restoreopreturns",
            "BOOL",
            StratumArgKind::Bool,
            RESTORE_OPRETURNS_HELP,
        )))
        .arg(
            stratum_arg(&(
                "allowteststrip",
                "BOOL",
                StratumArgKind::Bool,
                "Register the test-only stripopreturns RPC (regtest only)",
            ))
            .hide(true),
        )
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for OpReturnPruneArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            pruneopreturn: m.remove_one("pruneopreturn"),
            pruneopreturnsize: m.remove_one("pruneopreturnsize"),
            pruneopreturnpeers: m.remove_one("pruneopreturnpeers"),
            restoreopreturns: m.remove_one("restoreopreturns"),
            allowteststrip: m.remove_one("allowteststrip"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// `-pruneopreturn` (plan §2.1): `0` is off, `1` and `all` are the minimum
/// depth, and any other value must be a block count at or above it.
fn parse_opreturn_prune_depth(v: &str) -> Result<u32, String> {
    use node::storage::opreturn_strip::MIN_STRIP_DEPTH;
    let refuse = || {
        format!(
            "-pruneopreturn={v}: must be 0 (off), 1 or all (as soon as allowed, {MIN_STRIP_DEPTH} \
             blocks), or a depth of at least {MIN_STRIP_DEPTH} blocks"
        )
    };
    match v {
        "0" => Ok(0),
        "1" | "all" => Ok(MIN_STRIP_DEPTH),
        _ => match v.parse::<u32>() {
            Ok(n) if n >= MIN_STRIP_DEPTH => Ok(n),
            _ => Err(refuse()),
        },
    }
}

/// A byte count with an optional SI or IEC suffix (plan §2.1, D7): `10k` is
/// 10,000 and `10KiB` 10,240. Whole numbers only, no space. The ceiling is the
/// consensus block weight limit, past which no scriptPubKey can reach.
fn parse_opreturn_prune_size(v: &str) -> Result<u64, String> {
    const MAX: u64 = 4_000_000;
    let refuse = |why: &str| {
        format!(
            "-pruneopreturnsize={v}: {why}; use a whole number of bytes, optionally with k, kB, M, MB \
             (1000s), KiB or MiB (1024s), at most {MAX} bytes"
        )
    };
    let digits = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
    let (number, suffix) = v.split_at(digits);
    if number.is_empty() {
        return Err(refuse("not a number"));
    }
    let n: u64 = number.parse().map_err(|_| refuse("not a number"))?;
    let multiplier = match suffix {
        "" | "B" => 1,
        "k" | "K" | "kB" | "KB" => 1_000,
        "M" | "MB" => 1_000_000,
        "KiB" => 1_024,
        "MiB" => 1_048_576,
        _ => return Err(refuse("unknown unit")),
    };
    let bytes = n
        .checked_mul(multiplier)
        .filter(|b| *b <= MAX)
        .ok_or_else(|| refuse("too large"))?;
    Ok(bytes)
}

fn parse_opreturn_prune_peers(
    v: &str,
) -> Result<node::storage::opreturn_strip::PrunePeers, String> {
    use node::storage::opreturn_strip::PrunePeers;
    match v {
        "limited" => Ok(PrunePeers::Limited),
        "intact" => Ok(PrunePeers::Intact),
        _ => Err(format!(
            "-pruneopreturnpeers={v}: must be limited or intact"
        )),
    }
}

/// The three OP_RETURN pruning options, command line first, then the config
/// file. Out of `CliArgs` for the same reason as [`resolve_bytes_per_sigop`].
#[inline(never)]
fn resolve_opreturn_prune(
    cli: &OpReturnPruneArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> Result<(u32, u64, node::storage::opreturn_strip::PrunePeers), String> {
    let get = |cli: &Option<String>, key: &str| cli.clone().or_else(|| file_get(key));
    let depth = get(&cli.pruneopreturn, "pruneopreturn")
        .map(|v| parse_opreturn_prune_depth(&v))
        .transpose()?
        .unwrap_or(0);
    let size = get(&cli.pruneopreturnsize, "pruneopreturnsize")
        .map(|v| parse_opreturn_prune_size(&v))
        .transpose()?
        .unwrap_or(node::storage::opreturn_strip::DEFAULT_STRIP_SIZE);
    let peers = get(&cli.pruneopreturnpeers, "pruneopreturnpeers")
        .map(|v| parse_opreturn_prune_peers(&v))
        .transpose()?
        .unwrap_or_default();
    Ok((depth, size, peers))
}

/// `-restoreopreturns` (plan §11.3), command line first, then the config
/// file. Refused, naming both options, alongside any OP_RETURN pruning
/// option at any value, `pruneopreturn=0` included, and alongside
/// `-allowteststrip`: a node told both to strip and to restore has no
/// meaning to settle on.
#[inline(never)]
fn resolve_opreturn_restore(
    cli: &OpReturnPruneArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> Result<bool, String> {
    let restore = match (cli.restoreopreturns, file_get("restoreopreturns")) {
        (Some(on), _) => on,
        (None, Some(v)) => conf_bool_strict(&v)
            .ok_or_else(|| format!("-restoreopreturns: expected empty, an integer, or one of true/false/yes/no, not \"{v}\""))?,
        (None, None) => false,
    };
    if !restore {
        return Ok(false);
    }
    let given = |cli: &Option<String>, key: &str| cli.is_some() || file_get(key).is_some();
    for (cli, key) in [
        (&cli.pruneopreturn, "pruneopreturn"),
        (&cli.pruneopreturnsize, "pruneopreturnsize"),
        (&cli.pruneopreturnpeers, "pruneopreturnpeers"),
    ] {
        if given(cli, key) {
            return Err(format!(
                "-restoreopreturns cannot be combined with -{key}: one downloads the stripped blocks \
                 again, the other strips them. Remove -{key} to restore, or -restoreopreturns to keep pruning"
            ));
        }
    }
    if cli.allowteststrip == Some(true) {
        return Err("-restoreopreturns cannot be combined with -allowteststrip".to_string());
    }
    Ok(true)
}

/// `-nap`, `-napstorerecover` and `-napaggregator`, satd extensions, out of
/// `CliArgs` for the same reason as [`resolve_bytes_per_sigop`]. All default
/// false.
#[inline(never)]
fn resolve_nap(cli: &Option<bool>, key: &str, file_get: &dyn Fn(&str) -> Option<String>) -> bool {
    cli.or_else(|| file_get(key).map(|v| conf_bool(&v)))
        .unwrap_or(false)
}

/// `-napmaxattestations` and `-napaggregatormax`, out of `CliArgs` for the
/// same reason. A config-file value that is not a count is refused, as the
/// command line refuses one.
#[inline(never)]
fn resolve_nap_count(
    cli: &Option<usize>,
    key: &str,
    default: usize,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> Result<usize, String> {
    match (cli, file_get(key)) {
        (Some(n), _) => Ok(*n),
        (None, Some(v)) => v
            .trim()
            .parse()
            .map_err(|_| format!("-{key} must be a whole number of attestations, not \"{v}\"")),
        (None, None) => Ok(default),
    }
}

/// `-nap`, `-napstorerecover`, `-napmaxattestations` and `-napaggregator`
/// (see [`CliArgs::nap_args`]).
#[derive(Debug, Clone, Default)]
pub struct NapArgs {
    pub nap: Option<bool>,
    pub napstorerecover: Option<bool>,
    pub napmaxattestations: Option<usize>,
    pub napaggregator: Option<bool>,
    pub napaggregatormax: Option<usize>,
}

const NAP_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "nap",
        "BOOL",
        StratumArgKind::Bool,
        "Publish Node Attestation Protocol attestations submitted over RPC (default: 0)",
    ),
    (
        "napstorerecover",
        "BOOL",
        StratumArgKind::Bool,
        "With -nap, move an attestation store that does not read back aside and start with an empty one, instead of refusing to start (default: 0)",
    ),
    (
        "napmaxattestations",
        "N",
        StratumArgKind::Usize,
        "With -nap, store at most N attestations; a submission that would add one more is refused (default: 0, no limit)",
    ),
    (
        "napaggregator",
        "BOOL",
        StratumArgKind::Bool,
        "Collect Node Attestation Protocol attestations from publishers over P2P and enable listnapaggregate, getnapreport and exportnapsnapshot (default: 0)",
    ),
    (
        "napaggregatormax",
        "N",
        StratumArgKind::Usize,
        "With -napaggregator, hold at most N attestations; past it new coin-and-key pairs are refused (default: 1000000)",
    ),
];

impl clap::Args for NapArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in NAP_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for NapArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            nap: m.remove_one("nap"),
            napstorerecover: m.remove_one("napstorerecover"),
            napmaxattestations: m.remove_one("napmaxattestations"),
            napaggregator: m.remove_one("napaggregator"),
            napaggregatormax: m.remove_one("napaggregatormax"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// `-peersurvey` and `-peersurveyinterval` as they run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SurveyResolved {
    on: bool,
    /// On only because `-altslots` is above 0.
    implied: bool,
    interval: u64,
}

/// `-peersurvey` and `-peersurveyinterval`, out of `CliArgs` for the same
/// reason as [`resolve_nap`]. `-altslots` above 0 turns the survey on unless
/// `-peersurvey` was set (D26), at [`IMPLIED_SURVEY_INTERVAL_SECS`] unless
/// `-peersurveyinterval` was set: the alt-slots draw their candidates from
/// it. The interval is whole seconds, at least one; a config-file value that
/// is not one is refused, as the command line refuses one.
#[inline(never)]
fn resolve_survey(
    cli: &PeerSurveyArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
    altslots: usize,
) -> Result<SurveyResolved, String> {
    let set = cli
        .peersurvey
        .or_else(|| file_get("peersurvey").map(|v| conf_bool(&v)));
    let implied = set.is_none() && altslots > 0;
    let on = set.unwrap_or(implied);
    let interval = match (cli.peersurveyinterval, file_get("peersurveyinterval")) {
        (Some(n), _) => n,
        (None, Some(v)) => v.trim().parse().map_err(|_| {
            format!("-peersurveyinterval must be a whole number of seconds, not \"{v}\"")
        })?,
        (None, None) if implied => IMPLIED_SURVEY_INTERVAL_SECS,
        (None, None) => node::net::survey::DEFAULT_INTERVAL_SECS,
    };
    if interval == 0 {
        return Err("-peersurveyinterval must be at least 1 second".to_string());
    }
    Ok(SurveyResolved {
        on,
        implied,
        interval,
    })
}

/// `-peersurveyinterval`'s default when `-altslots` turned the survey on: a
/// feeler's pace, one survey connection every two minutes.
const IMPLIED_SURVEY_INTERVAL_SECS: u64 = 120;

/// `-peerflagpolicy`, the command line over the file. A value other than
/// `observe` or `evict` is a startup error, as the command line refuses one.
#[inline(never)]
fn resolve_flag_policy(
    cli: &Option<String>,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let policy = match cli.clone().or_else(|| file_get("peerflagpolicy")) {
        Some(v) => node::net::flags::FlagPolicy::parse(&v)?,
        None => node::net::flags::FlagPolicy::default(),
    };
    Ok(policy.name().to_string())
}

/// `-peersurvey`, `-peersurveyinterval`, `-peersurveyprobes` and
/// `-peerflagpolicy` (see [`CliArgs::peer_survey_args`]).
#[derive(Debug, Clone, Default)]
pub struct PeerSurveyArgs {
    pub peersurvey: Option<bool>,
    pub peersurveyinterval: Option<u64>,
    pub peersurveyprobes: Option<bool>,
    pub peerflagpolicy: Option<String>,
}

const PEER_SURVEY_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "peersurvey",
        "BOOL",
        StratumArgKind::Bool,
        "Survey the network: one short outbound connection at a time to an address drawn uniformly from the address book, recording which implementation each peer runs in peersurvey.dat, which holds peer addresses. See getpeersurvey (default: 0, or 1 with -altslots above 0)",
    ),
    (
        "peersurveyinterval",
        "SECS",
        StratumArgKind::U64,
        "With -peersurvey, seconds between survey connections (default: 60, or 120 when -altslots turned the survey on)",
    ),
    (
        "peersurveyprobes",
        "BOOL",
        StratumArgKind::Bool,
        "With -peersurvey, send a few harmless probes (ping, getheaders, getdata for an unknown transaction, an unknown message type) on each survey connection before it closes. They make survey connections recognisable (default: 1)",
    ),
    (
        "peerflagpolicy",
        "POLICY",
        StratumArgKind::Text,
        "What peer behaviour flags change: observe (nothing) or evict (inbound peers flagged crawler, spy or fingerprint mismatch lose eviction protection and are evicted first when an inbound slot is needed; never while slots are free, never a ban, never an outbound peer or one with noban or relay permission) (default: observe)",
    ),
];

impl clap::Args for PeerSurveyArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in PEER_SURVEY_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PeerSurveyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            peersurvey: m.remove_one("peersurvey"),
            peersurveyinterval: m.remove_one("peersurveyinterval"),
            peersurveyprobes: m.remove_one("peersurveyprobes"),
            peerflagpolicy: m.remove_one("peerflagpolicy"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// `-crawl` and its options (see [`CliArgs::crawl_args`]).
#[derive(Debug, Clone, Default)]
pub struct CrawlArgs {
    pub crawl: Option<bool>,
    pub crawlconcurrency: Option<usize>,
    pub crawltorconcurrency: Option<usize>,
    pub crawlrate: Option<u64>,
    pub crawlliveness: Option<u64>,
    pub crawlmaxage: Option<u64>,
    pub crawlnet: Vec<String>,
    pub crawlbind: Vec<String>,
    pub crawlproxy: Option<String>,
    pub crawlseed: Vec<String>,
    pub crawluacomment: Option<String>,
    pub crawlprobes: Option<bool>,
    pub crawlexportkeyfile: Option<String>,
    pub crawlexportmink: Option<u64>,
}

const CRAWL_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "crawl",
        "BOOL",
        StratumArgKind::Bool,
        "Crawl the reachable network: short sessions, as a declared crawler, to every address nodes name, recording which complete a handshake in crawlbook.dat, which holds peer addresses. It dials tens of thousands of addresses from this host's IP; other operators' monitors record that IP as a crawler. Supersedes -peersurvey (default: 0)",
    ),
    (
        "crawlconcurrency",
        "N",
        StratumArgKind::Usize,
        "With -crawl, clearnet crawl sessions open at once, 1 to 256 (default: 32)",
    ),
    (
        "crawltorconcurrency",
        "N",
        StratumArgKind::Usize,
        "With -crawl, onion crawl sessions open at once, 1 to 256 (default: 8)",
    ),
    (
        "crawlrate",
        "N",
        StratumArgKind::U64,
        "With -crawl, new crawl sessions a second, all networks, 1 to 100 (default: 10)",
    ),
    (
        "crawlliveness",
        "SECS",
        StratumArgKind::U64,
        "With -crawl, seconds between handshake-only checks of a reachable address, at least 7200 (default: 7200)",
    ),
    (
        "crawlmaxage",
        "SECS",
        StratumArgKind::U64,
        "With -crawl, ignore an address in an answer whose time is older than this, at least 3600 (default: 432000)",
    ),
    (
        "crawlnet",
        "NET",
        StratumArgKind::TextList,
        "With -crawl, dial only these networks (ipv4, ipv6, onion; repeatable), within those the node reaches (default: every one the node reaches)",
    ),
    (
        "crawlbind",
        "IP",
        StratumArgKind::TextList,
        "With -crawl, the source address of direct crawl dials, at most one IPv4 and one IPv6 (repeatable) (default: the system's choice)",
    ),
    (
        "crawlproxy",
        "IP:PORT",
        StratumArgKind::Text,
        "With -crawl, a SOCKS5 proxy (no authentication) every IPv4 and IPv6 crawl dial goes through, so they leave from the proxy's host; even under -proxy, with no direct fallback and -crawlbind not applying. Onion dials and the node's own connections do not use it (default: none)",
    ),
    (
        "crawlseed",
        "ADDR",
        StratumArgKind::TextList,
        "With -crawl, an IP address or onion to start the crawl from (repeatable)",
    ),
    (
        "crawluacomment",
        "TEXT",
        StratumArgKind::Text,
        "With -crawl, a comment for the crawler's user agent, /satd:<version>(crawler; TEXT)/",
    ),
    (
        "crawlprobes",
        "BOOL",
        StratumArgKind::Bool,
        "With -crawl, send the survey's harmless probes on each discovery session (default: 1)",
    ),
    (
        "crawlexportkeyfile",
        "PATH",
        StratumArgKind::Text,
        "With -crawl, the 32-byte key dumpcrawlsnapshot's node IDs are computed under; never created or rotated by satd. Relative paths are under the network's data directory (default: crawlexport.key, created by the first keyed export)",
    ),
    (
        "crawlexportmink",
        "N",
        StratumArgKind::U64,
        "With -crawl, an autonomous system with fewer nodes than this in a keyed dumpcrawlsnapshot is listed as \"other\", 1 to 100000 (default: 10)",
    ),
];

impl clap::Args for CrawlArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in CRAWL_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for CrawlArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let list = |m: &mut clap::ArgMatches, key: &str| -> Vec<String> {
            m.remove_many::<String>(key)
                .map(Iterator::collect)
                .unwrap_or_default()
        };
        Ok(Self {
            crawl: m.remove_one("crawl"),
            crawlconcurrency: m.remove_one("crawlconcurrency"),
            crawltorconcurrency: m.remove_one("crawltorconcurrency"),
            crawlrate: m.remove_one("crawlrate"),
            crawlliveness: m.remove_one("crawlliveness"),
            crawlmaxage: m.remove_one("crawlmaxage"),
            crawlnet: list(m, "crawlnet"),
            crawlbind: list(m, "crawlbind"),
            crawlproxy: m.remove_one("crawlproxy"),
            crawlseed: list(m, "crawlseed"),
            crawluacomment: m.remove_one("crawluacomment"),
            crawlprobes: m.remove_one("crawlprobes"),
            crawlexportkeyfile: m.remove_one("crawlexportkeyfile"),
            crawlexportmink: m.remove_one("crawlexportmink"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// The crawl options as read, each checked.
struct CrawlSettings {
    crawl: bool,
    concurrency: usize,
    tor_concurrency: usize,
    rate: u32,
    liveness: u64,
    max_age: u64,
    nets: Vec<String>,
    binds: Vec<std::net::IpAddr>,
    proxy: Option<std::net::SocketAddr>,
    seeds: Vec<String>,
    ua_comment: Option<String>,
    probes: bool,
    export_key_file: Option<std::path::PathBuf>,
    export_min_k: u32,
}

/// `-crawl` and its options. Each limit is refused past its ceiling
/// (concurrency 256, rate 100 a second), which no option lifts; the
/// liveness interval below two hours (more than 14 sessions a target a
/// day), a `-crawlnet` that names a network the crawl never dials, two
/// `-crawlbind` addresses of one family, a `-crawlproxy` that is not an IP
/// address and port, a `-crawlseed` that is not an IP address or onion, and
/// a `-crawluacomment` that cannot go in a user agent are refused too. Command-line lists replace the config file's.
#[inline(never)]
fn resolve_crawl(
    cli: &CrawlArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
    file_get_all: &dyn Fn(&str) -> Vec<String>,
    chain: Chain,
) -> Result<CrawlSettings, String> {
    use node::net::crawl;
    let number =
        |cli: Option<u64>, key: &str, default: u64, lo: u64, hi: u64| -> Result<u64, String> {
            let n = match (cli, file_get(key)) {
                (Some(n), _) => n,
                (None, Some(v)) => v
                    .trim()
                    .parse()
                    .map_err(|_| format!("-{key} must be a whole number, not \"{v}\""))?,
                (None, None) => default,
            };
            if n < lo || n > hi {
                return Err(format!("-{key}={n} is out of range: {lo} to {hi}"));
            }
            Ok(n)
        };
    let max = crawl::MAX_CONCURRENCY as u64;
    let concurrency = number(
        cli.crawlconcurrency.map(|n| n as u64),
        "crawlconcurrency",
        crawl::DEFAULT_CONCURRENCY as u64,
        1,
        max,
    )? as usize;
    let tor_concurrency = number(
        cli.crawltorconcurrency.map(|n| n as u64),
        "crawltorconcurrency",
        crawl::DEFAULT_TOR_CONCURRENCY as u64,
        1,
        max,
    )? as usize;
    let rate = number(
        cli.crawlrate,
        "crawlrate",
        u64::from(crawl::DEFAULT_RATE),
        1,
        u64::from(crawl::MAX_RATE),
    )? as u32;
    let liveness = number(
        cli.crawlliveness,
        "crawlliveness",
        node::net::crawlbook::DEFAULT_LIVENESS_SECS,
        crawl::MIN_LIVENESS_SECS,
        u64::from(u32::MAX),
    )?;
    let max_age = number(
        cli.crawlmaxage,
        "crawlmaxage",
        node::net::crawlbook::DEFAULT_MAX_AGE_SECS,
        crawl::MIN_MAX_AGE_SECS,
        u64::from(u32::MAX),
    )?;
    let list = |cli: &Vec<String>, key: &str| {
        if cli.is_empty() {
            file_get_all(key)
        } else {
            cli.clone()
        }
    };
    let mut nets = Vec::new();
    for v in list(&cli.crawlnet, "crawlnet") {
        for part in v.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let name = crawl::parse_network(part)?.name().to_string();
            if !nets.contains(&name) {
                nets.push(name);
            }
        }
    }
    let mut binds: Vec<std::net::IpAddr> = Vec::new();
    for v in list(&cli.crawlbind, "crawlbind") {
        let ip: std::net::IpAddr = v
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .map_err(|_| format!("-crawlbind={v}: not an IP address"))?;
        if binds.iter().any(|b| b.is_ipv4() == ip.is_ipv4()) {
            return Err(format!(
                "-crawlbind={v}: a second {} address",
                if ip.is_ipv4() { "IPv4" } else { "IPv6" }
            ));
        }
        binds.push(ip);
    }
    // An IP address and port, never a name: a name would need a lookup of
    // its own, outside the proxy.
    let proxy = match cli.crawlproxy.clone().or_else(|| file_get("crawlproxy")) {
        None => None,
        Some(v) if v.trim().is_empty() => None,
        Some(v) => {
            let sa: std::net::SocketAddr = v.trim().parse().map_err(|_| {
                format!("-crawlproxy={v}: an IP address and port (127.0.0.1:1080, [::1]:1080)")
            })?;
            if sa.port() == 0 {
                return Err(format!("-crawlproxy={v}: port 0"));
            }
            // 0.0.0.0 and [::] name no proxy, and a connect to one reaches
            // this host's loopback, where the Tor proxy may listen. Checked
            // canonical, so [::ffff:0.0.0.0] is 0.0.0.0.
            if sa.ip().to_canonical().is_unspecified() {
                return Err(format!(
                    "-crawlproxy={v}: an unspecified address (0.0.0.0, [::]) names no proxy"
                ));
            }
            Some(sa)
        }
    };
    let port = node::net::peer::default_p2p_port(chain);
    let mut seeds = Vec::new();
    for v in list(&cli.crawlseed, "crawlseed") {
        let mut v = v.trim().to_string();
        if node::net::dns::is_name_target(&v) {
            return Err(format!(
                "-crawlseed={v}: an IP address or onion, not a name"
            ));
        }
        // An onion with no port takes the network's, as a bare IP does: the
        // shared parser (also -connect's) asks for a port on an onion.
        if v.ends_with(".onion") {
            v = format!("{v}:{port}");
        }
        node::net::peer::PeerAddr::parse_with_default_port(&v, port)
            .map_err(|e| format!("-crawlseed={v}: {e}"))?;
        seeds.push(v);
    }
    let ua_comment = cli
        .crawluacomment
        .clone()
        .or_else(|| file_get("crawluacomment"));
    if let Some(c) = &ua_comment {
        crawl::user_agent(Some(c))?;
    }
    let export_key_file = cli
        .crawlexportkeyfile
        .clone()
        .or_else(|| file_get("crawlexportkeyfile"));
    if export_key_file
        .as_deref()
        .is_some_and(|f| f.trim().is_empty())
    {
        return Err("-crawlexportkeyfile: an empty path".to_string());
    }
    let export_min_k = number(
        cli.crawlexportmink,
        "crawlexportmink",
        u64::from(node::net::crawlsnapshot::DEFAULT_EXPORT_MIN_K),
        1,
        u64::from(node::net::crawlsnapshot::MAX_EXPORT_MIN_K),
    )? as u32;
    Ok(CrawlSettings {
        crawl: resolve_nap(&cli.crawl, "crawl", file_get),
        concurrency,
        tor_concurrency,
        rate,
        liveness,
        max_age,
        nets,
        binds,
        proxy,
        seeds,
        ua_comment,
        probes: cli
            .crawlprobes
            .or_else(|| file_get("crawlprobes").map(|v| conf_bool(&v)))
            .unwrap_or(true),
        export_key_file: export_key_file.map(|f| std::path::PathBuf::from(f.trim())),
        export_min_k,
    })
}

/// `-crawlproxy` must not be the node's Tor proxy (`-proxy` or `-onion`):
/// the clearnet crawl would leave through Tor exits, which the crawl never
/// does. Each of `-proxy` and `-onion` is taken as an IP address and port
/// or, with `resolve_names`, failing that resolved as a host name and port
/// (`ToSocketAddrs`); a value that resolves to nothing (no port, an
/// unknown name, no resolver) is not refused on that basis. Nothing is
/// resolved without `-crawlproxy`, nor without `resolve_names`: config
/// parsing passes false (it runs on every reload), startup true, once.
fn check_crawlproxy_not_tor(
    crawlproxy: Option<std::net::SocketAddr>,
    proxy: Option<&str>,
    onion: Option<&str>,
    resolve_names: bool,
) -> Result<(), String> {
    let Some(crawl) = crawlproxy else {
        return Ok(());
    };
    let resolve = |value: Option<&str>| -> Vec<std::net::SocketAddr> {
        use std::net::ToSocketAddrs as _;
        let Some(v) = value.map(str::trim) else {
            return Vec::new();
        };
        if let Ok(sa) = v.parse::<std::net::SocketAddr>() {
            return vec![sa];
        }
        if !resolve_names {
            return Vec::new();
        }
        v.to_socket_addrs()
            .map(Iterator::collect)
            .unwrap_or_default()
    };
    crawlproxy_clashes(
        crawl,
        &[("-proxy", resolve(proxy)), ("-onion", resolve(onion))],
    )
}

/// Whether `crawl` is any of the addresses each Tor proxy option resolved
/// to, compared as socket addresses with the IP canonical (`[::ffff:a.b.c.d]`
/// is `a.b.c.d`), so another spelling of one address is caught. Every
/// loopback address is one host: `127.0.0.1:9050` and `[::1]:9050` clash,
/// since one Tor daemon may listen on both.
fn crawlproxy_clashes(
    crawl: std::net::SocketAddr,
    tor: &[(&str, Vec<std::net::SocketAddr>)],
) -> Result<(), String> {
    let same = |a: &std::net::SocketAddr, b: &std::net::SocketAddr| {
        let (ia, ib) = (a.ip().to_canonical(), b.ip().to_canonical());
        a.port() == b.port() && (ia == ib || (ia.is_loopback() && ib.is_loopback()))
    };
    for (flag, addrs) in tor {
        if addrs.iter().any(|sa| same(sa, &crawl)) {
            return Err(format!(
                "-crawlproxy must not be the Tor proxy ({flag}): the clearnet crawl would go through Tor exits"
            ));
        }
    }
    Ok(())
}

impl Config {
    /// [`check_crawlproxy_not_tor`] with `-proxy` and `-onion` host names
    /// resolved: called once at startup, never on a reload (a lookup there
    /// could stall it). Literal addresses were already compared when the
    /// config was read.
    pub fn check_crawlproxy_tor_names(&self) -> Result<(), String> {
        check_crawlproxy_not_tor(
            self.crawlproxy,
            self.proxy.as_deref(),
            self.onion.as_deref(),
            true,
        )
    }

    /// The crawl's settings as the peer manager takes them. Every value was
    /// checked when the config was read. `datadir`, the network's data
    /// directory, holds the book, the snapshots and the default export key,
    /// and is where a relative `-crawlexportkeyfile` is read; without it the
    /// crawl keeps no file.
    pub fn crawl_config(&self, datadir: Option<&std::path::Path>) -> node::net::crawl::CrawlConfig {
        use node::net::{crawl, crawlsnapshot};
        let networks = (!self.crawlnet.is_empty()).then(|| {
            self.crawlnet
                .iter()
                .filter_map(|n| crawl::parse_network(n).ok())
                .collect()
        });
        let port = node::net::peer::default_p2p_port(self.chain);
        crawl::CrawlConfig {
            limits: crawl::Limits::new(
                self.crawlconcurrency,
                self.crawltorconcurrency,
                self.crawlrate,
            ),
            liveness_secs: self.crawlliveness,
            max_age_secs: self.crawlmaxage,
            networks,
            bind_v4: self.crawlbind.iter().find_map(|ip| match ip {
                std::net::IpAddr::V4(v4) => Some(*v4),
                _ => None,
            }),
            bind_v6: self.crawlbind.iter().find_map(|ip| match ip {
                std::net::IpAddr::V6(v6) => Some(*v6),
                _ => None,
            }),
            proxy: self.crawlproxy,
            seeds: self
                .crawlseed
                .iter()
                .filter_map(|s| node::net::peer::PeerAddr::parse_with_default_port(s, port).ok())
                .collect(),
            ua_comment: self.crawluacomment.clone(),
            probes: self.crawlprobes,
            dns_seeds: self.dns && self.dnsseed,
            fixed_seeds: self.fixedseeds,
            signet_seeds: self.signet_seed_nodes.clone(),
            path: datadir.map(|d| d.join(node::net::crawlbook::CRAWL_FILE)),
            snapshot_dir: datadir.map(|d| d.join(crawlsnapshot::SNAPSHOT_DIR)),
            export_key: datadir.map(|d| match &self.crawlexportkeyfile {
                Some(f) => crawlsnapshot::KeySource::Supplied(d.join(f)),
                None => crawlsnapshot::KeySource::Default(d.join(crawlsnapshot::EXPORT_KEY_FILE)),
            }),
            export_min_k: self.crawlexportmink,
            timings: crawl::Timings::DEFAULT,
        }
    }
}

/// `-maxoutboundfullrelay`, `-enable-dangerously-large-outbound-peer-limit`,
/// `-altslots`, `-altprefer`, `-altuatrust`, `-altfillwait` and
/// `-altrotate` (see [`CliArgs::alt_slot_args`]).
#[derive(Debug, Clone, Default)]
pub struct AltSlotArgs {
    pub maxoutboundfullrelay: Option<usize>,
    pub dangerous_outbound_limit: Option<bool>,
    pub altslots: Option<usize>,
    pub altprefer: Vec<String>,
    pub altuatrust: Option<String>,
    pub altfillwait: Option<u64>,
    pub altrotate: Option<u64>,
}

const ALT_SLOT_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "maxoutboundfullrelay",
        "N",
        StratumArgKind::Usize,
        "Full-relay outbound connections to keep once synced (default: 8). Above 8 a warning; above 16 needs -enable-dangerously-large-outbound-peer-limit; never above 64",
    ),
    (
        "enable-dangerously-large-outbound-peer-limit",
        "BOOL",
        StratumArgKind::Bool,
        "Allow -maxoutboundfullrelay above 16 (up to 64). Each outbound connection takes an inbound slot on another node (default: 0)",
    ),
    (
        "altslots",
        "N",
        StratumArgKind::Usize,
        "Fill N of the full-relay outbound slots with peers matching -altprefer instead of plain address-book selection, at most -maxoutboundfullrelay. The matching peers are a far smaller pool than the address book, which eases an eclipse attack on transaction and address relay (default: 0)",
    ),
    (
        "altprefer",
        "RULE",
        StratumArgKind::TextList,
        "An alt-slot preference rule, repeatable, earlier first: terms family:<name> (or family:non-core), ua:<glob>, svc:<service> joined by +, with an optional @k cap (default with -altslots: family:non-core)",
    ),
    (
        "altuatrust",
        "MODE",
        StratumArgKind::Text,
        "How far a ua: term trusts the user agent: strict (the fingerprint confirms it), consistent (confirmed or unknown) or any (default: consistent)",
    ),
    (
        "altfillwait",
        "SECS",
        StratumArgKind::U64,
        "Seconds an alt-slot waits for a matching peer before an ordinary peer fills it, until a match turns up (default: 600)",
    ),
    (
        "altrotate",
        "HOURS",
        StratumArgKind::U64,
        "Hours a matched alt-slot peer keeps its slot before another matching peer replaces it, connected before the old one is dropped; with no other match the peer keeps it. 0 never rotates (default: 0)",
    ),
];

impl clap::Args for AltSlotArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in ALT_SLOT_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AltSlotArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            maxoutboundfullrelay: m.remove_one("maxoutboundfullrelay"),
            dangerous_outbound_limit: m.remove_one("enable-dangerously-large-outbound-peer-limit"),
            altslots: m.remove_one("altslots"),
            altprefer: m
                .remove_many("altprefer")
                .map(|v| v.collect())
                .unwrap_or_default(),
            altuatrust: m.remove_one("altuatrust"),
            altfillwait: m.remove_one("altfillwait"),
            altrotate: m.remove_one("altrotate"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// The resolved alt-slot settings, before they go into [`Config`].
struct AltSlotSettings {
    maxoutboundfullrelay: usize,
    dangerous_outbound_limit: bool,
    altslots: usize,
    altprefer: Vec<String>,
    altuatrust: String,
    altfillwait: u64,
    altrotate: u64,
}

/// `-maxoutboundfullrelay` and the alt-slot options, the command line over
/// the file, checked against their limits and `-maxconnections`
/// ([`node::net::altslots::check_outbound_limits`]). A bad value is a
/// startup error, and a reload carrying one is refused whole.
#[inline(never)]
fn resolve_alt_slots(
    cli: &AltSlotArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
    file_get_all: &dyn Fn(&str) -> Vec<String>,
    maxconnections: usize,
) -> Result<AltSlotSettings, String> {
    use node::net::altslots;
    let count = |cli: Option<usize>, key: &str, default: usize| -> Result<usize, String> {
        match (cli, file_get(key)) {
            (Some(n), _) => Ok(n),
            (None, Some(v)) => v
                .trim()
                .parse()
                .map_err(|_| format!("-{key} must be a whole number, not \"{v}\"")),
            (None, None) => Ok(default),
        }
    };
    let maxoutboundfullrelay = count(
        cli.maxoutboundfullrelay,
        "maxoutboundfullrelay",
        altslots::DEFAULT_MAX_OUTBOUND_FULL_RELAY,
    )?;
    let dangerous_outbound_limit = resolve_nap(
        &cli.dangerous_outbound_limit,
        "enable-dangerously-large-outbound-peer-limit",
        file_get,
    );
    let slots = count(cli.altslots, "altslots", 0)?;
    altslots::check_outbound_limits(
        maxoutboundfullrelay,
        dangerous_outbound_limit,
        slots,
        maxconnections,
    )?;
    let raw = if cli.altprefer.is_empty() {
        file_get_all("altprefer")
    } else {
        cli.altprefer.clone()
    };
    let mut altprefer = Vec::with_capacity(raw.len());
    for v in &raw {
        altprefer.push(altslots::Rule::parse(v)?.to_string());
    }
    let altuatrust = match cli.altuatrust.clone().or_else(|| file_get("altuatrust")) {
        Some(v) => altslots::UaTrust::parse(&v)?,
        None => altslots::UaTrust::default(),
    }
    .name()
    .to_string();
    let altfillwait = match (cli.altfillwait, file_get("altfillwait")) {
        (Some(n), _) => n,
        (None, Some(v)) => v
            .trim()
            .parse()
            .map_err(|_| format!("-altfillwait must be a whole number of seconds, not \"{v}\""))?,
        (None, None) => altslots::DEFAULT_ALT_FILL_WAIT_SECS,
    };
    let altrotate = match (cli.altrotate, file_get("altrotate")) {
        (Some(n), _) => n,
        (None, Some(v)) => v
            .trim()
            .parse()
            .map_err(|_| format!("-altrotate must be a whole number of hours, not \"{v}\""))?,
        (None, None) => 0,
    };
    if altrotate > altslots::MAX_ALT_ROTATE_HOURS {
        return Err(format!(
            "-altrotate={altrotate} is above {} hours",
            altslots::MAX_ALT_ROTATE_HOURS
        ));
    }
    Ok(AltSlotSettings {
        maxoutboundfullrelay,
        dangerous_outbound_limit,
        altslots: slots,
        altprefer,
        altuatrust,
        altfillwait,
        altrotate,
    })
}

impl Config {
    /// `-peerflagpolicy`, checked when the config was read.
    pub fn flag_policy(&self) -> node::net::flags::FlagPolicy {
        node::net::flags::FlagPolicy::parse(&self.peerflagpolicy).unwrap_or_default()
    }

    /// The alt-slot settings as the peer manager takes them. Every value was
    /// checked when the config was read.
    pub fn alt_slot_config(&self) -> node::net::altslots::AltConfig {
        use node::net::altslots;
        altslots::AltConfig::new(
            self.altslots,
            self.altprefer
                .iter()
                .filter_map(|r| altslots::Rule::parse(r).ok())
                .collect(),
            altslots::UaTrust::parse(&self.altuatrust).unwrap_or_default(),
            std::time::Duration::from_secs(self.altfillwait),
        )
        .with_rotate(std::time::Duration::from_secs(self.altrotate * 3600))
    }
}

/// The address-index limits (see [`CliArgs::addrindex_args`]).
#[derive(Debug, Clone, Default)]
pub struct AddrIndexArgs {
    pub addrindexsubscriptions: Option<usize>,
    pub addrindexmaxhistory: Option<usize>,
    pub addrindexmaxfullrecompute: Option<usize>,
    pub addrindexfullrecomputebudget: Option<u64>,
}

const ADDRINDEX_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "addrindexsubscriptions",
        "N",
        StratumArgKind::Usize,
        "Maximum concurrent per-scripthash subscriptions, server-wide (default: 50000)",
    ),
    (
        "addrindexmaxhistory",
        "N",
        StratumArgKind::Usize,
        "Refuse Electrum and Esplora queries for a script with more than N transactions; 0 = no cap (default: 200000)",
    ),
    (
        "addrindexmaxfullrecompute",
        "N",
        StratumArgKind::Usize,
        "Recompute every subscribed script on each block while at most N are subscribed; above that, only the scripts the block touched; 0 = always only those (default: 1000)",
    ),
    (
        "addrindexfullrecomputebudget",
        "MS",
        StratumArgKind::U64,
        "Milliseconds per block for recomputing the subscribed scripts the block did not touch; the rest continue on the next block; 0 = no limit (default: 2000)",
    ),
];

impl clap::Args for AddrIndexArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in ADDRINDEX_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AddrIndexArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            addrindexsubscriptions: m.remove_one("addrindexsubscriptions"),
            addrindexmaxhistory: m.remove_one("addrindexmaxhistory"),
            addrindexmaxfullrecompute: m.remove_one("addrindexmaxfullrecompute"),
            addrindexfullrecomputebudget: m.remove_one("addrindexfullrecomputebudget"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// Bitcoin Core's `-minimumchainwork` (see [`CliArgs::chain_work_args`]).
#[derive(Debug, Clone, Default)]
pub struct ChainWorkArgs {
    pub minimumchainwork: Option<String>,
}

/// Help text is Core's own (v31.1 `src/init.cpp:512`), less its per-network
/// defaults.
const CHAIN_WORK_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[(
    "minimumchainwork",
    "HEX",
    StratumArgKind::Text,
    "Minimum work assumed to exist on a valid chain in hex (default: the network's)",
)];

impl clap::Args for ChainWorkArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in CHAIN_WORK_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ChainWorkArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            minimumchainwork: m.remove_one("minimumchainwork"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// Bitcoin Core's `-zmqpub<topic>` and `-zmqpub<topic>hwm` flags (see
/// [`CliArgs::zmq_pub_args`]), indexed by [`CoreZmqTopic::index`].
#[derive(Debug, Clone, Default)]
pub struct ZmqPubArgs {
    /// Every `-zmqpub<topic>=<address>` value, in command-line order.
    pub addresses: [Vec<String>; 5],
    /// The last `-zmqpub<topic>hwm=<n>`, unparsed: Core reads a value that is
    /// not a number as 0, so clap must not refuse one.
    pub hwm: [Option<String>; 5],
}

/// Help text is Core's own (v31.1 `src/init.cpp:617-626`).
const ZMQ_PUB_ARG_SPECS: &[(&str, &str, StratumArgKind, &str)] = &[
    (
        "zmqpubhashblock",
        "ADDRESS",
        StratumArgKind::TextList,
        "Enable publish hash block in <address>",
    ),
    (
        "zmqpubhashtx",
        "ADDRESS",
        StratumArgKind::TextList,
        "Enable publish hash transaction in <address>",
    ),
    (
        "zmqpubrawblock",
        "ADDRESS",
        StratumArgKind::TextList,
        "Enable publish raw block in <address>",
    ),
    (
        "zmqpubrawtx",
        "ADDRESS",
        StratumArgKind::TextList,
        "Enable publish raw transaction in <address>",
    ),
    (
        "zmqpubsequence",
        "ADDRESS",
        StratumArgKind::TextList,
        "Enable publish hash block and tx sequence in <address>",
    ),
    (
        "zmqpubhashblockhwm",
        "N",
        StratumArgKind::Text,
        "Set publish hash block outbound message high water mark (default: 1000)",
    ),
    (
        "zmqpubhashtxhwm",
        "N",
        StratumArgKind::Text,
        "Set publish hash transaction outbound message high water mark (default: 1000)",
    ),
    (
        "zmqpubrawblockhwm",
        "N",
        StratumArgKind::Text,
        "Set publish raw block outbound message high water mark (default: 1000)",
    ),
    (
        "zmqpubrawtxhwm",
        "N",
        StratumArgKind::Text,
        "Set publish raw transaction outbound message high water mark (default: 1000)",
    ),
    (
        "zmqpubsequencehwm",
        "N",
        StratumArgKind::Text,
        "Set publish hash sequence message high water mark (default: 1000)",
    ),
];

impl clap::Args for ZmqPubArgs {
    fn augment_args(mut cmd: clap::Command) -> clap::Command {
        for spec in ZMQ_PUB_ARG_SPECS {
            cmd = cmd.arg(stratum_arg(spec));
        }
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ZmqPubArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(m: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let mut args = Self::default();
        for topic in CoreZmqTopic::ALL {
            args.addresses[topic.index()] = m
                .remove_many(topic.option())
                .map(|v| v.collect())
                .unwrap_or_default();
            args.hwm[topic.index()] = m.remove_one(topic.hwm_option());
        }
        Ok(args)
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, m: &mut clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches_mut(m)?;
        Ok(())
    }
}

/// The resolved `-zmqpub*` [`Config`] fields.
struct ZmqPubFields {
    zmq_pub: Vec<(CoreZmqTopic, String)>,
    zmq_hwm: [i64; 5],
    notes: Vec<String>,
}

/// Core's `LocaleIndependentAtoi<int64_t>`: surrounding whitespace and a
/// leading `+` allowed, the leading digits read, anything after them
/// ignored, out-of-range saturated, and 0 for a value with no leading
/// number at all.
fn core_atoi_i64(value: &str) -> i64 {
    let s = value.trim();
    let s = match s.strip_prefix('+') {
        Some(rest) if rest.starts_with('-') => return 0,
        Some(rest) => rest,
        None => s,
    };
    let (negative, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    if end == 0 {
        return 0;
    }
    let mut n: i64 = 0;
    for b in digits[..end].bytes() {
        let d = i64::from(b - b'0');
        n = match n.checked_mul(10).and_then(|n| {
            if negative {
                n.checked_sub(d)
            } else {
                n.checked_add(d)
            }
        }) {
            Some(n) => n,
            None => return if negative { i64::MIN } else { i64::MAX },
        };
    }
    n
}

/// Resolve the `-zmqpub*` options the way Core's
/// `CZMQNotificationInterface::Create` reads them.
///
/// - An address option is multi-valued, and every value is a notifier. Core
///   takes the command line's values, then the config file's network
///   section's, then its default section's (`GetSettingsList`), so all three
///   count, in that order.
/// - A `unix:` prefix becomes libzmq's `ipc://`, the form Core stores and
///   reports. A literal `ipc://` address is also accepted, which Core's
///   startup check refuses; see `CORE_DIFFERENCES.md`.
/// - An address with exactly one `:` must have a port of 1-65535, or startup
///   fails with Core's `Invalid port specified in -zmqpub<topic>: '<value>'`
///   (`CheckHostPortOptions`). Nothing else is checked here: an address that
///   cannot be bound turns ZMQ off at startup, as in Core.
/// - A high-water mark is single-valued (command line last, then the config
///   file's first). Core reads it with `GetIntArg`, which takes a value that
///   is not a number as 0 (unlimited), then narrows it to an `int` and
///   ignores a negative result, keeping the default of 1000.
#[inline(never)]
fn resolve_zmq_pub(
    cli: ZmqPubArgs,
    config_file: Option<&ConfigFile>,
    section: &str,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> Result<ZmqPubFields, String> {
    let mut zmq_pub = Vec::new();
    let mut zmq_hwm = [DEFAULT_ZMQ_SNDHWM; 5];
    let mut notes = Vec::new();
    let ZmqPubArgs { addresses, hwm } = cli;
    for (topic, (cli_values, cli_hwm)) in CoreZmqTopic::ALL
        .into_iter()
        .zip(addresses.into_iter().zip(hwm))
    {
        let option = topic.option();
        let mut values = cli_values;
        if let Some(cf) = config_file {
            if let Some(v) = cf.sections.get(section).and_then(|s| s.get(option)) {
                values.extend(v.iter().cloned());
            }
            if let Some(v) = cf.global.get(option) {
                values.extend(v.iter().cloned());
            }
        }
        for value in values {
            let local = value.starts_with("unix:") || value.starts_with("ipc://");
            if !local && rpcbind_port_is_invalid(&value) {
                return Err(format!("Invalid port specified in -{option}: '{value}'"));
            }
            let address = match value.strip_prefix("unix:") {
                Some(path) => format!("ipc://{path}"),
                None => value,
            };
            zmq_pub.push((topic, address));
        }

        let hwm_option = topic.hwm_option();
        if let Some(raw) = cli_hwm.or_else(|| file_get(hwm_option)) {
            let parsed = core_atoi_i64(&raw);
            // Core's `static_cast<int>`: keep the low 32 bits.
            let narrowed = i64::from(parsed as i32);
            if narrowed >= 0 {
                zmq_hwm[topic.index()] = narrowed;
                if raw.trim().parse::<i64>() != Ok(narrowed) {
                    notes.push(format!(
                        "-{hwm_option}={raw:?} is read as {narrowed}, as Bitcoin Core reads it{}",
                        if narrowed == 0 { " (no limit)" } else { "" }
                    ));
                }
            } else {
                notes.push(format!(
                    "-{hwm_option}={raw:?} is negative; the default of {DEFAULT_ZMQ_SNDHWM} applies, \
                     as in Bitcoin Core"
                ));
            }
        }
    }
    Ok(ZmqPubFields {
        zmq_pub,
        zmq_hwm,
        notes,
    })
}

/// The resolved Stratum [`Config`] fields.
struct StratumFields {
    stratum: bool,
    stratum_bind: String,
    stratum_tls_bind: Option<String>,
    stratum_tls_cert: Option<std::path::PathBuf>,
    stratum_tls_key: Option<std::path::PathBuf>,
    stratum_mtls: bool,
    stratum_mtls_client_ca: Option<std::path::PathBuf>,
    stratum_mtls_client_allow: Vec<String>,
    stratum_address: Option<String>,
    stratum_difficulty: Option<u64>,
    stratum_max_conns: usize,
    stratum_allow_plaintext_remote: bool,
    stratum_v2_bind: Option<String>,
    stratum_v2_key: Option<std::path::PathBuf>,
    stratum_v2_max_channels: usize,
    stratum_v2_jd: bool,
}

/// Resolve `-rpcwhitelist` and `-rpcwhitelistdefault` from the command line
/// and the config file.
///
/// Core's `GetArgs` returns the command line's values AND the config file's
/// (v31.1 `common/settings.cpp` GetSettingsList), so, unlike `-rpcauth`, the
/// two are not alternatives: every entry counts, and a user listed in both
/// places keeps the intersection. Taking only one source would leave a user
/// less restricted than the operator's Core config intends.
///
/// The file value reads as Core's `InterpretBool` does ([`conf_bool`]):
/// empty is true, `2` is true. One that is no boolean at all is refused
/// rather than read as false: `rpcwhitelistdefault=on` with no list would
/// otherwise leave every user unrestricted on a node its operator meant to
/// lock.
#[inline(never)]
fn resolve_rpc_whitelist(
    cli: RpcWhitelistArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
    file_get_all: &dyn Fn(&str) -> Vec<String>,
) -> Result<node::rpc::whitelist::RpcWhitelist, String> {
    let mut entries = cli.rpcwhitelist;
    entries.extend(file_get_all("rpcwhitelist"));
    let default = match cli.rpcwhitelistdefault {
        Some(v) => Some(v),
        None => match file_get("rpcwhitelistdefault") {
            None => None,
            Some(v) => Some(conf_bool_strict(&v).ok_or_else(|| {
                format!(
                    "Invalid rpcwhitelistdefault value {v:?}: expected empty, an integer, \
                     or one of true/false/yes/no"
                )
            })?),
        },
    };
    Ok(node::rpc::whitelist::RpcWhitelist::new(&entries, default))
}

/// A whole number from the command line, else the config file, else
/// `default`. A file value that is not one is an error, an empty value
/// included: 0 can mean something an operator did not ask for.
fn file_whole_number<T: std::str::FromStr>(
    cli: Option<T>,
    key: &str,
    default: T,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> Result<T, String> {
    match (cli, file_get(key)) {
        (Some(n), _) => Ok(n),
        (None, Some(v)) => v
            .parse()
            .map_err(|_| format!("invalid {key} {v:?}: expected a non-negative integer")),
        (None, None) => Ok(default),
    }
}

/// The address-index limits, resolved.
struct AddrIndexLimits {
    subscriptions: usize,
    max_history: usize,
    max_full_recompute: usize,
    full_recompute_budget: u64,
}

/// Resolve `-addrindexsubscriptions`, `-addrindexmaxhistory`,
/// `-addrindexmaxfullrecompute` and `-addrindexfullrecomputebudget` from CLI
/// then config file.
#[inline(never)]
fn resolve_addrindex_limits(
    cli: AddrIndexArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> Result<AddrIndexLimits, String> {
    let subscriptions = cli
        .addrindexsubscriptions
        .or(file_value("addrindexsubscriptions", &file_get)?)
        .unwrap_or(node_index::config::DEFAULT_MAX_SUBSCRIPTIONS);
    let max_history = cli
        .addrindexmaxhistory
        .or(file_value("addrindexmaxhistory", &file_get)?)
        .unwrap_or(node_index::DEFAULT_MAX_HISTORY_ENTRIES);
    let max_full_recompute = file_whole_number(
        cli.addrindexmaxfullrecompute,
        "addrindexmaxfullrecompute",
        node_index::config::DEFAULT_MAX_FULL_RECOMPUTE,
        file_get,
    )?;
    let full_recompute_budget = file_whole_number(
        cli.addrindexfullrecomputebudget,
        "addrindexfullrecomputebudget",
        node_index::config::DEFAULT_FULL_RECOMPUTE_BUDGET_MS,
        file_get,
    )?;
    Ok(AddrIndexLimits {
        subscriptions,
        max_history,
        max_full_recompute,
        full_recompute_budget,
    })
}

/// Resolve `-cmpctblockprefill` and `-cmpctblockprefillbytes` from CLI then
/// config file.
#[inline(never)]
fn resolve_cmpctblock_prefill(
    cli: CompactPrefillArgs,
    file_get: &dyn Fn(&str) -> Option<String>,
) -> Result<(bool, usize), String> {
    let prefill = cli
        .cmpctblockprefill
        .or_else(|| file_get("cmpctblockprefill").map(|v| conf_bool(&v)))
        .unwrap_or(false);
    let bytes = match cli
        .cmpctblockprefillbytes
        .map(|n| n.to_string())
        .or_else(|| file_get("cmpctblockprefillbytes"))
    {
        None => node::net::compact::DEFAULT_CMPCTBLOCK_PREFILL_BYTES,
        Some(v) => v
            .trim()
            .parse::<usize>()
            .map_err(|_| format!("cmpctblockprefillbytes: invalid number {v:?}"))?,
    };
    Ok((prefill, bytes))
}

/// Resolve the Stratum keys from CLI then config file, and validate them.
#[inline(never)]
fn resolve_stratum(
    cli: StratumArgs,
    chain: Chain,
    file_get: &dyn Fn(&str) -> Option<String>,
    file_get_all: &dyn Fn(&str) -> Vec<String>,
) -> Result<StratumFields, String> {
    let stratum = cli
        .stratum
        .or_else(|| file_get("stratum").map(|v| conf_bool(&v)))
        .unwrap_or(false);
    let stratum_bind = cli
        .stratumbind
        .or_else(|| file_get("stratumbind"))
        .unwrap_or_else(|| "127.0.0.1:3333".to_string());
    let stratum_tls_bind = cli.stratumtlsbind.or_else(|| file_get("stratumtlsbind"));
    let stratum_tls_cert = cli
        .stratumtlscert
        .or_else(|| file_get("stratumtlscert").map(std::path::PathBuf::from));
    let stratum_tls_key = cli
        .stratumtlskey
        .or_else(|| file_get("stratumtlskey").map(std::path::PathBuf::from));
    let stratum_mtls = cli
        .stratummtls
        .or_else(|| file_get("stratummtls").map(|v| conf_bool(&v)))
        .unwrap_or(false);
    let stratum_mtls_client_ca = cli
        .stratummtlsclientca
        .or_else(|| file_get("stratummtlsclientca").map(std::path::PathBuf::from));
    let stratum_mtls_client_allow: Vec<String> = {
        let mut values: Vec<String> = cli.stratummtlsclientallow;
        if values.is_empty() {
            values = file_get_all("stratummtlsclientallow");
        }
        values
            .into_iter()
            .flat_map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let stratum_address = cli.stratumaddress.or_else(|| file_get("stratumaddress"));
    let stratum_difficulty = match cli.stratumdifficulty {
        Some(d) => Some(d),
        None => match file_get("stratumdifficulty") {
            Some(v) => Some(v.trim().parse::<u64>().map_err(|_| {
                format!("invalid stratumdifficulty={v:?}: expected a positive integer")
            })?),
            None => None,
        },
    };
    let stratum_max_conns = cli
        .stratummaxconns
        .or(file_value("stratummaxconns", &file_get)?)
        .unwrap_or(64);
    let stratum_allow_plaintext_remote = cli
        .stratumallowplaintextremote
        .or_else(|| file_get("stratumallowplaintextremote").map(|v| conf_bool(&v)))
        .unwrap_or(false);
    let stratum_v2_bind = cli.stratumv2bind.or_else(|| file_get("stratumv2bind"));
    let stratum_v2_key = cli
        .stratumv2key
        .or_else(|| file_get("stratumv2key").map(std::path::PathBuf::from));
    let stratum_v2_max_channels = cli
        .stratumv2maxchannels
        .or(file_value("stratumv2maxchannels", &file_get)?)
        .unwrap_or(16);
    let stratum_v2_jd = cli
        .stratumv2jd
        .or_else(|| file_get("stratumv2jd").map(|v| conf_bool(&v)))
        .unwrap_or(false);
    if stratum_v2_jd && stratum_v2_bind.is_none() {
        return Err("--stratumv2jd=1 requires --stratumv2bind".to_string());
    }
    validate_stratum(&StratumSettings {
        chain,
        enabled: stratum,
        bind: &stratum_bind,
        tls_bind: stratum_tls_bind.as_deref(),
        tls_cert: stratum_tls_cert.is_some(),
        tls_key: stratum_tls_key.is_some(),
        mtls: stratum_mtls,
        mtls_client_ca: stratum_mtls_client_ca.is_some(),
        mtls_client_allow: !stratum_mtls_client_allow.is_empty(),
        address: stratum_address.as_deref(),
        difficulty: stratum_difficulty,
        allow_plaintext_remote: stratum_allow_plaintext_remote,
        v2_bind: stratum_v2_bind.as_deref(),
        v2_max_channels: stratum_v2_max_channels,
    })?;
    Ok(StratumFields {
        stratum,
        stratum_bind,
        stratum_tls_bind,
        stratum_tls_cert,
        stratum_tls_key,
        stratum_mtls,
        stratum_mtls_client_ca,
        stratum_mtls_client_allow,
        stratum_address,
        stratum_difficulty,
        stratum_max_conns,
        stratum_allow_plaintext_remote,
        stratum_v2_bind,
        stratum_v2_key,
        stratum_v2_max_channels,
        stratum_v2_jd,
    })
}

/// The Stratum settings [`validate_stratum`] judges, resolved from CLI and
/// config file.
struct StratumSettings<'a> {
    chain: Chain,
    enabled: bool,
    bind: &'a str,
    tls_bind: Option<&'a str>,
    tls_cert: bool,
    tls_key: bool,
    mtls: bool,
    mtls_client_ca: bool,
    mtls_client_allow: bool,
    address: Option<&'a str>,
    difficulty: Option<u64>,
    allow_plaintext_remote: bool,
    v2_bind: Option<&'a str>,
    v2_max_channels: usize,
}

/// Refuse Stratum configurations that cannot work or would be unsafe.
///
/// The TLS rules hold whether or not the server is enabled, as they do for
/// Electrum. The rest apply only to an enabled server.
fn validate_stratum(s: &StratumSettings<'_>) -> Result<(), String> {
    if s.tls_bind.is_some() && !(s.tls_cert && s.tls_key) {
        return Err("--stratumtlsbind requires --stratumtlscert AND --stratumtlskey".to_string());
    }
    if s.mtls && s.tls_bind.is_none() {
        return Err("--stratummtls=1 requires --stratumtlsbind".to_string());
    }
    if s.mtls && !s.mtls_client_ca {
        return Err("--stratummtls=1 requires --stratummtlsclientca".to_string());
    }
    // Without a client certificate there is nothing for the allowlist to
    // match, and it would refuse every connection.
    if !s.mtls && s.mtls_client_allow {
        return Err("--stratummtlsclientallow requires --stratummtls=1".to_string());
    }
    if !s.enabled {
        if s.v2_bind.is_some() {
            return Err("--stratumv2bind requires --stratum=1".to_string());
        }
        return Ok(());
    }
    // No template carries a signet block solution (BIP 325), so every block
    // a miner found would be invalid.
    if s.chain == Chain::Signet {
        return Err(
            "--stratum is not available on signet: signet blocks require the network's signing key"
                .to_string(),
        );
    }
    let bind: std::net::SocketAddr = s
        .bind
        .parse()
        .map_err(|e| format!("invalid --stratumbind {:?}: {e}", s.bind))?;
    if let Some(tls_bind) = s.tls_bind {
        tls_bind
            .parse::<std::net::SocketAddr>()
            .map_err(|e| format!("invalid --stratumtlsbind {tls_bind:?}: {e}"))?;
    }
    // A Stratum V1 session carries the payout address in the clear on every
    // `mining.authorize`, and an on-path attacker can rewrite it.
    if !bind.ip().is_loopback() && s.tls_bind.is_none() && !s.allow_plaintext_remote {
        return Err(format!(
            "--stratumbind={} is not a loopback address and no\n\
             --stratumtlsbind is configured. Miners on the network would receive work\n\
             and submit shares in cleartext. Set --stratumtlsbind (recommended) or\n\
             --stratumallowplaintextremote=1 to accept this.",
            s.bind
        ));
    }
    if let Some(address) = s.address {
        address
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .map_err(|e| format!("invalid --stratumaddress {address:?}: {e}"))?
            .require_network(s.chain.network())
            .map_err(|_| {
                format!("--stratumaddress {address:?} is not an address for this network")
            })?;
    }
    if s.difficulty == Some(0) {
        return Err("--stratumdifficulty must be at least 1".to_string());
    }
    // Stratum V2 is Noise-encrypted and authenticated by the authority key,
    // so the plaintext-remote refusal above does not apply to its bind.
    if let Some(v2_bind) = s.v2_bind {
        v2_bind
            .parse::<std::net::SocketAddr>()
            .map_err(|e| format!("invalid --stratumv2bind {v2_bind:?}: {e}"))?;
    }
    if s.v2_max_channels == 0 {
        return Err("--stratumv2maxchannels must be at least 1".to_string());
    }
    Ok(())
}

/// A list option's values, as Core's `GetSettingsList`
/// (`src/common/settings.cpp`) merges them: the command line's, then the
/// config file's (#995). satd used the command line's *instead of* the config
/// file's whenever it had any, so `bind=127.0.0.1` in `bitcoin.conf` and
/// `-bind=...=onion` on the command line listened only on the onion bind.
///
/// `negation` is the sentinel a `-no<option>` rides as, for the options that
/// take one. Each source keeps only its values after its own last negation
/// (`SettingsSpan::begin`), and a command line that *ends* negated drops the
/// config file's values too. One that is negated and then given a value
/// keeps them: Core's "zombie" config values, which it preserves for
/// backwards compatibility.
fn merge_list(cli: Vec<String>, file: Vec<String>, negation: Option<&str>) -> Vec<String> {
    let after_last_negation =
        |values: Vec<String>| match negation.and_then(|n| values.iter().rposition(|v| v == n)) {
            Some(i) => values[i + 1..].to_vec(),
            None => values,
        };
    let cli_ends_negated = negation.is_some_and(|n| cli.last().is_some_and(|v| v == n));
    let mut merged = after_last_negation(cli);
    if !cli_ends_negated {
        merged.extend(after_last_negation(file));
    }
    merged
}

/// `<56 base32 chars>.onion[:port]`, a v3 onion address, as `(host, port)`.
fn parse_onion_externalip(s: &str, default_port: u16) -> Option<(String, u16)> {
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (s, default_port),
    };
    let host = host.to_ascii_lowercase();
    node::net::peer::onion_host_to_torv3_pubkey(&host)?;
    Some((host, port))
}

/// Boolean options Core negates with a `-no` prefix, which [`normalize_args`]
/// rewrites to an explicit value.
const NEGATABLE_BOOL_FLAGS: &[&str] = &[
    "regtest",
    "testnet",
    "testnet4",
    "testnet5",
    "signet",
    "listen",
    "blocksonly",
    "cmpctblockprefill",
    "blocksxor",
    "v2transport",
    "v2only",
    "dns",
    "discover",
    "dnsseed",
    "forcednsseed",
    "fixedseeds",
    "listenonion",
    "proxyrandomize",
    "privatebroadcast",
    "txannouncedelay",
    "txindex",
    "addressindex",
    "silentpaymentindex",
    "peerblockfilters",
    "coinstatsindex",
    "txospenderindex",
    "mempoolfullrbf",
    "datacarrier",
    "permitbaremultisig",
    "persistmempool",
    "acceptnonstdtxn",
    "allowdangerousfilters",
    "nap",
    "napstorerecover",
    "napaggregator",
    "peersurvey",
    "peersurveyprobes",
    "crawl",
    "crawlprobes",
    "enable-dangerously-large-outbound-peer-limit",
    "networkactive",
    "esplora",
    "esploramtls",
    "esploraproxyprotocol",
    "esploraauthbearer",
    "electrum",
    "electrummtls",
    "electrumproxyprotocol",
    "rpcmtls",
    "rpcdisableauth",
    "rpcauthbearer",
    "rpcwhitelistdefault",
    "rpcextendederrors",
    "logtimestamps",
    "logthreadnames",
    "logsourcelocations",
    "checkpoints",
    "allowignoredconf",
    "whitelistrelay",
    "whitelistforcerelay",
    "reindex",
    "reindex-chainstate",
    "checkblockindex",
    "fastprune",
    "upgradechainstate",
    "mcp",
    "mcpmtls",
    "mcpauth",
    "mcpallowremote",
    "server",
    "daemon",
    "events-grpc-allow-remote",
    "events-grpc-mtls",
    "events-grpc-tls-cert",
    "events-grpc-tls-key",
    "events-grpc-mtls-client-ca",
    "events-grpc-mtls-client-allow",
    "events-grpc-tls-handshake-timeout",
    "streamws-allow-remote",
    "streamws-auth",
    "events-zmq-hashtx",
    "events-zmq-hashblock",
    "events-zmq-mpevict",
    "events-zmq-mpreplace",
    "events-zmq-mpconfirm",
    "events-zmq-nodeevent",
];

/// Convert Bitcoin Core-style single-dash long flags to clap-compatible double-dash.
/// e.g. `-regtest` → `--regtest`, `-datadir=/path` → `--datadir=/path`
/// Core's `-minimumchainwork` value (`uint256::FromUserHex`): an optional
/// `0x` prefix and at most 64 hex digits, left-padded with zeros. Anything
/// else is Core's startup error.
fn parse_minimum_chain_work(value: &str) -> Result<[u8; 32], String> {
    let digits = value.strip_prefix("0x").unwrap_or(value);
    let err = || format!("Invalid minimum work specified ({value}), must be up to 64 hex digits");
    if digits.len() > 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err());
    }
    let padded = format!("{digits:0>64}");
    let mut work = [0u8; 32];
    hex::decode_to_slice(&padded, &mut work).map_err(|_| err())?;
    Ok(work)
}

/// What [`check_private_broadcast`] reads.
struct PrivateBroadcastInputs<'a> {
    privatebroadcast: bool,
    reachable: &'a node::net::reachable::ReachableNets,
    proxy: bool,
    onion: bool,
    noonion: bool,
    automatic_outbound: bool,
}

/// Core's startup refusals for `-privatebroadcast` (`AppInitMain`,
/// `src/init.cpp`), in Core's words.
///
/// - Onion must be reachable: allowed by `-onlynet` and with a proxy that
///   reaches it (`-onion`, or `-proxy` without `-onion=0`). Core also
///   accepts `-listenonion` alone, since its Tor controller can supply the
///   proxy later; satd's does not, so `-listenonion` alone is refused here
///   too. satd has no I2P, so Tor is the only private network.
/// - `-connect` is refused: private broadcast opens its own connections.
///
/// With `-proxyrandomize=0` Core warns that the circuits may be correlated;
/// satd does not, because it gives every private broadcast connection
/// credentials of its own whatever `-proxyrandomize` says.
fn check_private_broadcast(i: &PrivateBroadcastInputs<'_>) -> Result<(), String> {
    if !i.privatebroadcast {
        return Ok(());
    }
    let onion_proxy = i.onion || (i.proxy && !i.noonion);
    if !(i.reachable.onion && onion_proxy) {
        return Err(
            "Private broadcast of own transactions requested (-privatebroadcast), but none of Tor \
             or I2P networks is reachable"
                .to_string(),
        );
    }
    if !i.automatic_outbound {
        return Err(
            "Private broadcast of own transactions requested (-privatebroadcast), but -connect is \
             also configured. They are incompatible because the private broadcast needs to open \
             new connections to randomly chosen Tor or I2P peers. Consider using \
             -maxconnections=0 -addnode=... instead"
                .to_string(),
        );
    }
    Ok(())
}

/// What [`resolve_reachable`] reads.
struct ReachableInputs<'a> {
    onlynet: &'a [String],
    cjdnsreachable_set: bool,
    cjdnsreachable: bool,
    proxy: bool,
    onion: bool,
    noonion: bool,
    listenonion: bool,
}

/// Core's `g_reachable_nets` from `-onlynet` and the proxies
/// (`AppInitMain`, `src/init.cpp`), with Core's refusals and their
/// messages. satd has no I2P or CJDNS transport, so it never dials either
/// automatically; `-onlynet=i2p` is refused as Core refuses it without
/// `-i2psam`, which satd does not implement.
fn resolve_reachable(
    i: &ReachableInputs<'_>,
) -> Result<node::net::reachable::ReachableNets, String> {
    use node::net::reachable::{Network, ReachableNets, parse_network};
    // An onion proxy is `-onion`, or `-proxy` unless `-onion=0`.
    let onion_proxy = i.onion || (i.proxy && !i.noonion);
    let mut nets = ReachableNets {
        cjdns_flip: i.cjdnsreachable,
        ..ReachableNets::default()
    };
    if !i.onlynet.is_empty() {
        nets = ReachableNets {
            ipv4: false,
            ipv6: false,
            onion: false,
            cjdns: false,
            cjdns_flip: i.cjdnsreachable,
        };
        let mut i2p = false;
        for name in i.onlynet {
            match parse_network(name) {
                Some(Network::Ipv4) => nets.ipv4 = true,
                Some(Network::Ipv6) => nets.ipv6 = true,
                Some(Network::Onion) => nets.onion = true,
                Some(Network::Cjdns) => nets.cjdns = true,
                Some(Network::I2p) => i2p = true,
                None => return Err(format!("Unknown network specified in -onlynet: '{name}'")),
            }
        }
        if nets.cjdns && !i.cjdnsreachable_set {
            return Err(
                "Outbound connections restricted to CJDNS (-onlynet=cjdns) but -cjdnsreachable is \
                 not provided"
                    .to_string(),
            );
        }
        if nets.onion && i.noonion {
            return Err("Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching \
                 the Tor network is explicitly forbidden: -onion=0"
                .to_string());
        }
        if nets.onion && !onion_proxy && !i.listenonion {
            return Err("Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching \
                 the Tor network is not provided: none of -proxy, -onion or -listenonion is given"
                .to_string());
        }
        // Core accepts `-listenonion` alone, because its Tor controller takes
        // Tor's SOCKS port from the control connection and makes onion
        // reachable later. satd's does not, so the node would have no
        // outbound transport at all; refuse it instead (CORE_DIFFERENCES.md).
        if nets.onion && !onion_proxy {
            return Err("Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching \
                 the Tor network is not provided: neither -proxy nor -onion is given (satd does not take \
                 the proxy from the Tor control port, so -listenonion alone cannot reach Tor)"
                .to_string());
        }
        if i2p {
            return Err(
                "Outbound connections restricted to i2p (-onlynet=i2p) but -i2psam is not provided"
                    .to_string(),
            );
        }
    }
    if !i.cjdnsreachable_set {
        nets.cjdns = false;
    }
    // Without an onion proxy onion is not reachable (Core removes it, and
    // satd cannot add it back later from the Tor control port).
    if !onion_proxy {
        nets.onion = false;
    }
    Ok(nets)
}

/// Check `--events-grpc-local-bind` values: each an `addr:port` on a
/// loopback address, none repeated, none the same as `--events-grpc-bind`
/// (`main`), and only with `main` set. A local listener is plain h2c, so one
/// off loopback would expose an unencrypted stream (and any bearer token
/// sent on it) to the network; that is refused, not warned about.
fn validate_events_grpc_local_binds(binds: &[String], main: Option<&String>) -> Result<(), String> {
    if binds.is_empty() {
        return Ok(());
    }
    if main.is_none() {
        return Err(
            "--events-grpc-local-bind requires --events-grpc-bind (it adds a listener beside \
             that one). For a loopback-only events gRPC server, set --events-grpc-bind to a \
             loopback address instead."
                .to_string(),
        );
    }
    let main_addr = main.and_then(|m| m.parse::<SocketAddr>().ok());
    let mut seen: Vec<SocketAddr> = Vec::with_capacity(binds.len());
    for raw in binds {
        let addr: SocketAddr = raw.parse().map_err(|e| {
            format!(
                "invalid --events-grpc-local-bind {raw:?}: {e}. Use [host]:port notation for IPv6."
            )
        })?;
        if !addr.ip().to_canonical().is_loopback() {
            return Err(format!(
                "--events-grpc-local-bind={raw} is not a loopback address. A local listener is \
                 plain h2c with no TLS; bind it to 127.0.0.1 or [::1], and use \
                 --events-grpc-bind with TLS for remote clients."
            ));
        }
        // Port 0 asks the OS for a free port, so it never clashes.
        if addr.port() == 0 {
            continue;
        }
        let canonical = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        if seen.contains(&canonical) {
            return Err(format!("--events-grpc-local-bind={raw} is given twice"));
        }
        // The same address, or the same port under a wildcard main bind
        // (0.0.0.0 or [::], which also takes loopback), would fail later at
        // bind time with a vaguer error.
        let overlaps_main = main_addr.is_some_and(|m| {
            let (mi, ai) = (m.ip().to_canonical(), addr.ip().to_canonical());
            m.port() == addr.port() && (mi == ai || mi.is_unspecified())
        });
        if overlaps_main {
            return Err(format!(
                "--events-grpc-local-bind={raw} overlaps --events-grpc-bind (same address, or \
                 the same port under a wildcard bind); a local listener needs a port of its own"
            ));
        }
        seen.push(canonical);
    }
    Ok(())
}

/// Check `-esploraproxybind` / `-electrumproxybind` values (`flag`): each
/// an `addr:port` on a loopback address, none repeated, none the same as
/// one of the server's other listeners (`others`, by flag name). A PROXY
/// listener admits only loopback peers (the local proxy or Tor daemon), so
/// one bound to any other address would refuse every connection while
/// looking open; that is refused here rather than warned about.
fn validate_proxy_binds(
    flag: &str,
    binds: &[String],
    others: &[(&str, Option<&String>)],
) -> Result<(), String> {
    let mut seen: Vec<SocketAddr> = Vec::with_capacity(binds.len());
    for raw in binds {
        let addr: SocketAddr = raw.parse().map_err(|e| {
            format!("invalid --{flag} {raw:?}: {e}. Use [host]:port notation for IPv6.")
        })?;
        if !addr.ip().to_canonical().is_loopback() {
            return Err(format!(
                "--{flag}={raw} is not a loopback address. A PROXY listener admits only \
                 loopback peers (the local proxy or Tor daemon); bind it to 127.0.0.1 or [::1]."
            ));
        }
        // Port 0 asks the OS for a free port, so it never clashes.
        if addr.port() == 0 {
            continue;
        }
        if seen.contains(&addr) {
            return Err(format!("--{flag}={raw} is given twice"));
        }
        for (other_flag, other) in others {
            if let Some(other) = other
                && other.parse::<SocketAddr>().ok() == Some(addr)
            {
                return Err(format!(
                    "--{flag}={raw} is the same address as --{other_flag}; a PROXY listener \
                     needs an address of its own"
                ));
            }
        }
        seen.push(addr);
    }
    Ok(())
}

pub fn normalize_args(args: Vec<String>) -> Vec<String> {
    // Translate index-control aliases first so the rest of the
    // pipeline sees the canonical `--addressindex` form.
    let args = translate_index_aliases(args);

    // Known long flags that Bitcoin Core accepts with a single dash
    let known_flags = [
        "regtest",
        "testnet",
        "testnet4",
        "testnet5",
        "signet",
        "chain",
        "datadir",
        "blocksdir",
        "signetseednode",
        "signetchallenge",
        "conf",
        "includeconf",
        "rpcport",
        "rpcuser",
        "rpcpassword",
        "rpcthreads",
        "rpcworkqueue",
        "rpcservertimeout",
        "rpctlsbind",
        "rpctlscert",
        "rpctlskey",
        "rpcmtls",
        "rpcmtlsclientca",
        "rpcmtlsclientallow",
        "rpcdisableauth",
        "rpctlshandshaketimeout",
        "rpcbind",
        "rpcallowip",
        "rpcreadonlybind",
        "rpcreadonlyport",
        "rpcreadonlyallowip",
        "rpcreadonlythreads",
        "rpcreadonlyworkqueue",
        "rpcreadonlytlsbind",
        "rpcreadonlytlscert",
        "rpcreadonlytlskey",
        "rpcreadonlymtls",
        "rpcreadonlymtlsclientca",
        "rpcreadonlymtlsclientallow",
        "rpcauth",
        "rpcwhitelist",
        "rpcwhitelistdefault",
        "authfile",
        "rpcauthbearer",
        "rpccookiefile",
        "rpccookieperms",
        "listen",
        "port",
        "connect",
        "assumevalid",
        "assumevalidage",
        "stopatheight",
        "test",
        "checksigmuxrelay",
        "testactivationheight",
        "vbparams",
        "mempoolfullrbf",
        "maxmempool",
        "quarantinemempool",
        "policyfile",
        "allowdangerousfilters",
        "nap",
        "napstorerecover",
        "napaggregator",
        "peersurvey",
        "peersurveyinterval",
        "peersurveyprobes",
        "peerflagpolicy",
        "crawl",
        "crawlconcurrency",
        "crawltorconcurrency",
        "crawlrate",
        "crawlliveness",
        "crawlmaxage",
        "crawlnet",
        "crawlbind",
        "crawlproxy",
        "crawlseed",
        "crawluacomment",
        "crawlprobes",
        "crawlexportkeyfile",
        "crawlexportmink",
        "maxoutboundfullrelay",
        "enable-dangerously-large-outbound-peer-limit",
        "altslots",
        "altprefer",
        "altuatrust",
        "altfillwait",
        "altrotate",
        "minrelaytxfee",
        "dustrelayfee",
        "datacarriersize",
        "datacarrier",
        "limitancestorcount",
        "limitdescendantcount",
        "limitclustercount",
        "limitclustersize",
        "mempoolexpiry",
        "maxtipage",
        "minimumchainwork",
        "bytespersigop",
        "peertimeout",
        "cjdnsreachable",
        "persistmempool",
        "permitbaremultisig",
        "acceptnonstdtxn",
        "networkactive",
        "txindex",
        "addressindex",
        "silentpaymentindex",
        "addrindexsubscriptions",
        "addrindexmaxhistory",
        "addrindexmaxfullrecompute",
        "addrindexfullrecomputebudget",
        "esplora",
        "esplorabind",
        "esploratlsbind",
        "esploratlscert",
        "esploratlskey",
        "esploramtls",
        "esploramtlsclientca",
        "esploramtlsclientallow",
        "esploraprefix",
        "esploracors",
        "esplorarequesttimeout",
        "esploramaxconns",
        "esplorasseconns",
        "esploramaxsockets",
        "esploraproxyprotocol",
        "esploraratelimit",
        "esploramaxinflightperclient",
        "esploramaxsseperclient",
        "esploraproxybind",
        "esploraproxyauth",
        "broadcastratelimit",
        "broadcastratelimittotal",
        "esploraauth",
        "esploraauthbearer",
        "esploracookiefile",
        "esplorauserpass",
        "electrum",
        "electrumbind",
        "electrumtlsbind",
        "electrumtlscert",
        "electrumtlskey",
        "electrummtls",
        "electrummtlsclientca",
        "electrummtlsclientallow",
        "electrummaxconns",
        "electrummaxconnsperip",
        "electrumproxyprotocol",
        "electrumratelimit",
        "electrummaxsubsperclient",
        "electrumproxybind",
        "electrummaxsubsperconn",
        "electrumrequesttimeout",
        "electrumidletimeout",
        "electrummaxbatchrequests",
        "electrummaxreplybytes",
        "electrummaxbroadcastpackagetxs",
        "electrumfeehistogramttl",
        "electrumbanner",
        "electrumservername",
        "stratum",
        "stratumbind",
        "stratumtlsbind",
        "stratumtlscert",
        "stratumtlskey",
        "stratummtls",
        "stratummtlsclientca",
        "stratummtlsclientallow",
        "stratumaddress",
        "stratumdifficulty",
        "stratummaxconns",
        "stratumallowplaintextremote",
        "stratumv2bind",
        "stratumv2key",
        "stratumv2maxchannels",
        "stratumv2jd",
        "prune",
        "pruneopreturn",
        "pruneopreturnsize",
        "pruneopreturnpeers",
        "restoreopreturns",
        "reindex",
        "reindex-chainstate",
        "checkblockindex",
        "fastprune",
        "upgradechainstate",
        "maxconnections",
        "maxinboundperip",
        "inboundrelaypercent",
        "blockreconstructionextratxn",
        "cmpctblockprefill",
        "cmpctblockprefillbytes",
        "maxuploadtarget",
        "bind",
        "timeout",
        "addnode",
        "seednode",
        "dns",
        "discover",
        "dnsseed",
        "forcednsseed",
        "fixedseeds",
        "blocksonly",
        "blocksxor",
        "v2transport",
        "v2only",
        "externalip",
        "whitelist",
        "whitebind",
        "asmap",
        "countryfile",
        "bantime",
        "rebroadcastinterval",
        "broadcastconfirmpeers",
        "txannouncedelay",
        "proxy",
        "proxyrandomize",
        "privatebroadcast",
        "onion",
        "torcontrol",
        "torpassword",
        "listenonion",
        "onlynet",
        "deprecatedrpc",
        "blockmaxweight",
        "blockmintxfee",
        "blockversion",
        "pid",
        "mcp",
        "mcpport",
        "mcpbind",
        "mcpcert",
        "mcpkey",
        "mcpmtls",
        "mcpmtlsclientca",
        "mcpmtlsclientallow",
        "mcpauth",
        "mcpallowremote",
        "mcpallowedhost",
        "metricsport",
        "metricsbind",
        "metricstlsbind",
        "metricstlscert",
        "metricstlskey",
        "metricsmtls",
        "metricsmtlsclientca",
        "metricsmtlsclientallow",
        "statuspage",
        "statusadvertise",
        "server",
        "daemon",
        "dbcache",
        "par",
        "maxahead",
        "rpcextendederrors",
        "maxshutdownsecs",
        "rpcdefaultunits",
        "log-format",
        "logformat",
        "logtimestamps",
        "logthreadnames",
        "logsourcelocations",
        "loglevel",
        "checkpoints",
        "allowignoredconf",
        "whitelistrelay",
        "whitelistforcerelay",
        "debug",
        "debugexclude",
        "profile",
        "blocknotify",
        "alertnotify",
        "startupnotify",
        "shutdownnotify",
        "reorg-webhook",
        "reorgwebhook",
        "reorg-webhook-secret",
        "reorgwebhooksecret",
    ];

    // Bitcoin Core negates a boolean option with a `-no` prefix
    // (`-nolistenonion` == `-listenonion=0`, `-noserver` == `-server=0`).
    // satd now mirrors this comprehensively: every boolean CLI flag is
    // value-accepting and listed here, so `-no<flag>` / `--no<flag>`
    // rewrites to `--<flag>=0` for all of them. Entries are the clap
    // long-name spelling (dash form for renamed flags) so the rewritten
    // `--<flag>=0` is a flag clap recognises. `blockfilterindex` is
    // intentionally absent: it is not a plain bool (accepts `basic`), so
    // its `-no` form is handled via translate_index_aliases instead.

    args.into_iter()
        .map(|arg| {
            // `-no<flag>` / `--no<flag>` negation (no explicit value).
            if arg.starts_with('-') && !arg.contains('=') {
                let stripped = arg.trim_start_matches('-');
                if let Some(flag) = stripped.strip_prefix("no")
                    && NEGATABLE_BOOL_FLAGS.contains(&flag)
                {
                    return format!("--{flag}=0");
                }
            }
            // `-no<flag>=<value>`: Core's `InterpretValue` negates the value,
            // so `-nolisten=0` is `-listen=1` (with the warning
            // [`double_negative_warnings`] reports).
            if let Some((flag, value)) = negated_bool_with_value(&arg) {
                return format!("--{flag}={}", u8::from(!core_interpret_bool(value)));
            }

            // `-noconnect`: Core's `IsArgNegated("-connect")`, which
            // `InitParameterInteraction` and `AppInitMain` treat exactly like
            // a `-connect` — "make no automatic connections", with no address
            // to dial. That is what `-connect=0` already means here, so the
            // negation is rewritten to it rather than given a second path.
            //
            // `connect` is a `Vec<String>`, so it is not in
            // `NEGATABLE_BOOL_FLAGS` and cannot be handled by the generic
            // rewrite above. Only the forms whose meaning is unambiguous are
            // translated: `-noconnect=0` is Core's double negation, which
            // resolves to the *address* `1` and dials it, and reproducing that
            // is worse than letting clap reject the spelling.
            if arg.starts_with('-') {
                let stripped = arg.trim_start_matches('-');
                if stripped == "noconnect" || stripped == "noconnect=1" {
                    return format!("--connect={CONNECT_NEGATED}");
                }
                // `-rpcauth` with no value is an empty entry, which Core
                // refuses at startup; clap would refuse it earlier, in its
                // own words. `-norpcauth` rides as a sentinel entry.
                if stripped == "rpcauth" {
                    return "--rpcauth=".to_string();
                }
                // A bare `-rpcwhitelist` is Core's empty value: the user
                // named `""` with an empty list, which turns the default to
                // deny for everyone else.
                if stripped == "rpcwhitelist" {
                    return "--rpcwhitelist=".to_string();
                }
                if stripped == "norpcauth" || stripped == "norpcauth=1" {
                    return format!("--rpcauth={RPCAUTH_NEGATED}");
                }
                if stripped == "norpccookiefile" || stripped == "norpccookiefile=1" {
                    return format!("--rpccookiefile={RPCCOOKIEFILE_NEGATED}");
                }
            }

            // Special handling for `-noincludeconf` negation, matching
            // Bitcoin Core's `ParseParameters`.  `includeconf` is not in
            // `NEGATABLE_BOOL_FLAGS` (it is a Vec<String>), but Core
            // interprets `-noincludeconf=0` as "don't NOT include" →
            // `-includeconf=true` (double negation).  The command-line
            // check will then reject it with the right error message.
            if arg.starts_with('-') {
                let stripped = arg.trim_start_matches('-');
                if let Some(rest) = stripped.strip_prefix("noincludeconf") {
                    // Core's `SettingsSpan` skips *negated* values, so the
                    // "-includeconf cannot be used from commandline" gate
                    // never sees `-noincludeconf`: it is the supported way to
                    // tell the node to ignore the config file's `includeconf`
                    // directives. `-noincludeconf=0` is Core's double
                    // negation and *does* reach the gate.
                    //
                    // satd used to rewrite the negated form to a valueless
                    // `--includeconf`, which clap refused with its own error
                    // before the gate — so the option could not be used at
                    // all.
                    if rest.is_empty() || rest == "=1" {
                        return format!("--includeconf={INCLUDECONF_NEGATED}");
                    } else if rest == "=0" {
                        return "--includeconf=true".to_string();
                    }
                }
            }

            // Skip the binary name or already double-dashed args
            if !arg.starts_with('-') || arg.starts_with("--") {
                return arg;
            }
            // Strip the single dash
            let rest = &arg[1..];
            // Check if the rest (before any =) matches a known flag
            let flag_name = rest.split('=').next().unwrap_or(rest);
            if known_flags.contains(&flag_name) || is_satd_long_flag(flag_name) {
                format!("-{}", arg) // prepend another dash
            } else {
                arg
            }
        })
        .collect()
}

/// `-no<flag>=<value>` for a negatable boolean: `(flag, value)`.
fn negated_bool_with_value(arg: &str) -> Option<(&str, &str)> {
    if !arg.starts_with('-') {
        return None;
    }
    let (key, value) = arg.trim_start_matches('-').split_once('=')?;
    let flag = key.strip_prefix("no")?;
    NEGATABLE_BOOL_FLAGS
        .contains(&flag)
        .then_some((flag, value))
}

/// Core's `InterpretBool`: empty is true, otherwise the leading integer is
/// nonzero (`LocaleIndependentAtoi`, so `abc` is 0 and `2x` is 2).
fn core_interpret_bool(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let s = value.trim_start();
    let digits = s.strip_prefix(['-', '+']).unwrap_or(s);
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    digits[..end].bytes().any(|b| b != b'0')
}

/// Core's warning for each double negative on the command line
/// (`-nolisten=0`), logged at startup.
pub fn double_negative_warnings(args: &[String]) -> Vec<String> {
    args.iter()
        .skip(1)
        .filter_map(|arg| negated_bool_with_value(arg))
        .filter(|(_, value)| !core_interpret_bool(value))
        .map(|(flag, value)| {
            format!("Parsed potentially confusing double-negative -{flag}={value}")
        })
        .collect()
}

/// Is `name` a long option satd's own CLI defines?
///
/// [`normalize_args`] carries a hand-maintained table of Core-spelled options,
/// which drifted: satd grew flags (`-blockfilterindex`, `-peerblockfilters`,
/// `-streamws`, the `-events-*` family, ...) that never got an entry, so they
/// were reachable only in `--double-dash` form even though Bitcoin Core spells
/// every option with a single dash. Deriving the set from the parser itself
/// means a newly added flag can never fall out of single-dash reach again.
///
/// The table is kept as-is and merely unioned with this: it also holds
/// spellings that are not clap long names (compatibility aliases), so it is
/// not redundant.
fn is_satd_long_flag(name: &str) -> bool {
    static SATD_LONG_FLAGS: std::sync::OnceLock<std::collections::HashSet<String>> =
        std::sync::OnceLock::new();
    SATD_LONG_FLAGS
        .get_or_init(|| {
            let mut set = std::collections::HashSet::new();
            // `build()` is required: clap only materialises the auto-generated
            // `--help` / `--version` arguments during it, and Core spells both
            // with a single dash. Without this they fall through to the
            // unsupported-option filter and `satd -version` starts a node
            // instead of printing a version.
            let mut cmd = cli_command();
            cmd.build();
            for arg in cmd.get_arguments() {
                if let Some(long) = arg.get_long() {
                    set.insert(long.to_string());
                }
                for alias in arg.get_all_aliases().unwrap_or_default() {
                    set.insert(alias.to_string());
                }
            }
            set
        })
        .contains(name)
}

/// Drop recognized-but-unsupported Bitcoin Core options from the command line,
/// returning one warning per dropped option, or an error for an option that is
/// fatal to skip.
///
/// Bitcoin Core treats command-line options and `bitcoin.conf` keys as a single
/// namespace: `-fallbackfee=0.0002` and a `fallbackfee=0.0002` line mean the
/// same thing. satd honoured that for the file — an unsupported-but-recognized
/// key is skipped with a warning so a Core operator's config is drop-in — but
/// not for the command line, where the same option reached clap as an unknown
/// argument and aborted startup. That asymmetry is the bug this closes.
///
/// Only options satd *recognises as Core's, and does not itself implement,* are
/// dropped. A genuine typo is left in place so clap still rejects it: silently
/// swallowing `-daatdir=/x` would start the node against the wrong directory,
/// which is far worse than a hard error. Run this after [`normalize_args`],
/// which has already rewritten every option satd implements into
/// `--double-dash` form.
///
/// Two things are deliberately never dropped:
///
/// - An option satd supports. `normalize_args` rewrites those to `--long`
///   form, but only for spellings it knows: a negation like `-noproxy` or
///   `-noonion` (neither is one of its negatable booleans) arrives here still
///   single-dashed, and its base key *is* a Core key. Dropping it would
///   silently discard the operator's directive — for those two, a privacy
///   directive. Keep it, and let clap reject it loudly. Honouring `-no<opt>`
///   for satd's non-boolean options is done case by case (`-noconnect` is
///   rewritten to `--connect=0` in [`normalize_args`]); being loud about the
///   ones that are not is the fallback.
/// - An option that is fatal to skip. `bitcoin.conf` refuses to load with one
///   of these present, because skipping it would leave the node less
///   restricted, more exposed, or less private than the config asks for. Core
///   treats the command line and the file as one namespace, so the command
///   line must refuse too — otherwise moving a key from the file to a flag
///   downgrades a hard error into a warning nobody reads.
pub fn filter_unsupported_core_cli_args(
    args: Vec<String>,
) -> Result<(Vec<String>, Vec<String>), String> {
    let mut kept = Vec::with_capacity(args.len());
    let mut warnings = Vec::new();

    for (idx, arg) in args.iter().enumerate() {
        // argv[0] is the binary name; never treat it as an option.
        if idx == 0 || !arg.starts_with('-') || arg.starts_with("--") {
            kept.push(arg.clone());
            continue;
        }
        let rest = &arg[1..];
        let key = rest.split('=').next().unwrap_or(rest);
        // Core negates a boolean with a `-no` prefix; classify on the base key
        // so `-nodebuglogfile` is recognised as `debuglogfile`.
        let base = key
            .strip_prefix("no")
            .filter(|b| is_core_v30_key(b))
            .unwrap_or(key);

        if !is_core_v30_key(base) {
            kept.push(arg.clone());
            continue;
        }
        // satd implements it (or its negation's base): never silently drop.
        if is_known_config_key(base) || is_satd_long_flag(base) {
            kept.push(arg.clone());
            continue;
        }
        if let Some(reason) = classify_unsupported_key(base) {
            return Err(format!(
                "'{base}' is a Bitcoin Core option that satd does not support. {reason} \
                 Remove it from the command line before starting satd."
            ));
        }
        warnings.push(format!(
            "ignoring unsupported Bitcoin Core v30 option '{base}' (command line); satd \
             does not implement it, so the node will run without it."
        ));
    }

    Ok((kept, warnings))
}

/// The `bitcoin.conf` sections satd reads: each network's [`Chain::chain_name`].
/// A key qualified with one of these (`regtest.rpcport=`) belongs to it.
const NETWORK_SECTIONS: &[&str] = &["main", "test", "testnet4", "testnet5", "signet", "regtest"];

/// Trim a `bitcoin.conf` line, key or value the way Bitcoin Core does
/// (`TrimString(str, " \t\r\n")` in src/common/config.cpp): spaces, tabs,
/// CRs and LFs only, not every Unicode whitespace character.
fn trim_conf_whitespace(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\r', '\n'])
}

/// Parsed bitcoin.conf file.
#[derive(Debug, Default)]
pub struct ConfigFile {
    pub global: HashMap<String, Vec<String>>,
    pub sections: HashMap<String, HashMap<String, Vec<String>>>,
    /// Warnings for recognized-but-unsupported Core keys that were skipped
    /// (drop-in compatibility). Surfaced to the operator via config notes.
    pub ignored: Vec<String>,
}

impl ConfigFile {
    pub fn parse_file(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Cannot read {}: {}", path.display(), e))?;
        Self::parse(&content)
    }

    /// Parse Bitcoin-Core-format `bitcoin.conf` content. Returns an
    /// error on any unrecognised key (key not in [`KNOWN_CONFIG_KEYS`]):
    /// Bitcoin Core hard-errors here too, and silent acceptance of
    /// typos is the kind of misconfiguration nobody catches until it
    /// matters in production (e.g. `rpcusser=alice` in a hardened
    /// node config that never opens the RPC).
    pub fn parse(content: &str) -> Result<Self, String> {
        let mut file = ConfigFile::default();
        let mut current_section: Option<String> = None;

        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            // Bitcoin Core's GetConfigOptions (src/common/config.cpp): a `#`
            // anywhere on a line starts a comment, and what is left is
            // trimmed of spaces, tabs, CRs and LFs.
            let (line, used_hash) = match line.find('#') {
                Some(pos) => (&line[..pos], true),
                None => (line, false),
            };
            let trimmed = trim_conf_whitespace(line);
            if trimmed.is_empty() {
                continue;
            }

            // Section header: [name]
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                let name = trimmed[1..trimmed.len() - 1].trim().to_string();
                current_section = Some(name);
                continue;
            }

            // `key=value`. A line without `=` is a parse error, as in Core's
            // GetConfigOptions; it used to be read as `key=1`, which made a
            // bare `maxmempool` a 1 MB mempool. Core's hint for a `no…` line
            // is kept word for word.
            let Some(eq_pos) = trimmed.find('=') else {
                let mut err = format!(
                    "Error reading configuration file: parse error on line {line_no}: {trimmed}"
                );
                // Core's hint here is `use no<key>=1`, which satd's file does
                // not take (no `no` negation in the file): point at `<key>=0`.
                if let Some(base) = trimmed.strip_prefix("no").filter(|b| !b.is_empty()) {
                    err.push_str(&format!(
                        ", if you intended to specify a negated option, use {base}=0 instead"
                    ));
                }
                return Err(err);
            };
            let key = trim_conf_whitespace(&trimmed[..eq_pos]).to_string();
            let value = trim_conf_whitespace(&trimmed[eq_pos + 1..]).to_string();

            // Core refuses a `#` on an rpcpassword line rather than guess
            // whether it starts a comment or belongs to the password. Its
            // check is a substring match on the key, as here.
            if used_hash && key.contains("rpcpassword") {
                return Err(format!(
                    "Error reading configuration file: parse error on line {line_no}, using # \
                     in rpcpassword can be ambiguous and should be avoided"
                ));
            }

            // A network-qualified key outside a section (`regtest.rpcport=`)
            // means the key inside that section, as in Core, where a section
            // header only prefixes `<section>.` to the keys under it and
            // `InterpretKey` (common/args.cpp) splits the name at its first
            // `.`. Inside a section the prefix comes on top of the section's,
            // so Core reads `[main]` + `regtest.rpcport=` as the key
            // `regtest.rpcport` and refuses it as unknown; so does satd, below.
            // Every check from here on is on the key without its prefix. A
            // key qualified for another network lands in that network's
            // section and is never read on this one. Only a network's name
            // is split off: Core takes any prefix and only warns about an
            // unknown one ("Section [regetst] is not recognized"), but a
            // typo'd prefix would make the key silently unread, so here
            // `regetst.rpcport` stays one key and is refused as unknown.
            let (scope, key) = match (&current_section, key.split_once('.')) {
                (None, Some((prefix, rest))) if NETWORK_SECTIONS.contains(&prefix) => {
                    (Some(prefix.to_string()), rest.to_string())
                }
                // A leading `.` names the default section, as in Core.
                (None, Some(("", rest))) => (None, rest.to_string()),
                _ => (current_section.clone(), key),
            };

            // Accept Bitcoin Core's hyphenated `reindex-chainstate` config
            // spelling — Core's own conf-file key is hyphenated, so a
            // migrated bitcoin.conf carries this form. satd's canonical key
            // is `reindexchainstate`; normalise to it before validation so
            // the value resolves through the usual `reindexchainstate` path.
            let key = if key == "reindex-chainstate" {
                "reindexchainstate".to_string()
            } else {
                key
            };

            // Hard-error on Bitcoin Core keys we RECOGNISE but do not
            // accept. Silently accepting them is the dangerous case the
            // strict parser exists to prevent: e.g. `includeconf` would
            // make a config look valid while every setting in the
            // included file is silently dropped. The message differs by
            // reason so the operator knows whether to wait for support
            // (not-yet-implemented) or remove the line for good
            // (intentionally-excluded).
            // Disposition for a key satd does not honor. The goal is drop-in
            // bitcoin.conf compatibility, so an unsupported-but-recognized Core
            // key is skipped with a warning (the node still starts) rather than
            // being fatal — except where skipping would mislead the operator
            // about the node's security / exposure / privacy posture. A key that
            // is neither a satd option nor a known Core v30 option is a typo.
            if !is_known_config_key(&key) {
                if let Some(reason) = classify_unsupported_key(&key) {
                    // Fatal to skip (auth / exposure / privacy).
                    return Err(format!(
                        "Error reading configuration file: parse error on line {line_no}: \
                        '{key}' is a Bitcoin Core option that satd does not support. \
                        {reason} Remove this line before starting satd."
                    ));
                } else if is_core_v30_key(&key) {
                    // Recognized Core v30 option satd does not implement and is
                    // safe to skip: warn and continue so the config still loads.
                    let msg = match skip_guidance(&key) {
                        Some(g) => format!(
                            "ignoring unsupported Bitcoin Core option '{key}' (bitcoin.conf line {line_no}); the node will run without it. {g}"
                        ),
                        None => format!(
                            "ignoring unsupported Bitcoin Core v30 option '{key}' (bitcoin.conf line {line_no}); satd does not implement it, so the node will run without it."
                        ),
                    };
                    file.ignored.push(msg);
                    continue;
                } else {
                    // Neither a satd key nor a known Core v30 key — almost
                    // certainly a typo. Reject so a fat-fingered security option
                    // (e.g. `rpcusser=`) can't silently disable auth.
                    return Err(format!(
                        "Error reading configuration file: parse error on line {line_no}: \
                        unrecognized key '{key}'. This is neither a satd option nor a \
                        known Bitcoin Core v30 option — check for a typo."
                    ));
                }
            }

            let map = match scope {
                Some(section) => file.sections.entry(section).or_default(),
                None => &mut file.global,
            };
            map.entry(key).or_default().push(value);
        }

        Ok(file)
    }

    /// Drain `includeconf` directives from the global scope and the
    /// active-network `section`, in that order. Other sections are
    /// ignored: Bitcoin Core only processes includes from the global
    /// scope plus the section matching the running network.
    fn drain_includeconf(&mut self, section: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(v) = self.global.remove("includeconf") {
            out.extend(v);
        }
        if let Some(s) = self.sections.get_mut(section)
            && let Some(v) = s.remove("includeconf")
        {
            out.extend(v);
        }
        out
    }

    /// Merge another parsed config into this one. Included values are
    /// appended after existing values, matching Bitcoin Core, which reads
    /// the whole main config file before reading any `includeconf` file
    /// (common/config.cpp `ReadConfigFiles`). Single-valued keys are read
    /// first-wins (see `file_get`), so a key set in both the main file and
    /// an included file resolves to the main file's value; repeatable keys
    /// keep main-then-included order. The common case is an included file
    /// holding keys (e.g. `rpcpassword`) the main file never sets, which
    /// take effect unopposed.
    fn merge_from(&mut self, mut other: ConfigFile) {
        for (k, mut v) in other.global {
            self.global.entry(k).or_default().append(&mut v);
        }
        for (sec, map) in other.sections {
            let dst = self.sections.entry(sec).or_default();
            for (k, mut v) in map {
                dst.entry(k).or_default().append(&mut v);
            }
        }
        // Carry skipped-key warnings from included files up to the parent so
        // they surface even when an exotic key lives in an `includeconf` file.
        self.ignored.append(&mut other.ignored);
    }

    /// Resolve `includeconf` directives (global + active `section`)
    /// relative to `datadir`, parsing and merging each referenced file.
    ///
    /// Matches Bitcoin Core's semantics: paths are resolved against the
    /// data directory (absolute paths are used as-is), and an
    /// `includeconf` found *inside* an included file is ignored with a
    /// warning rather than followed — this is what prevents infinite
    /// include recursion. Returns operator-facing notes for any such
    /// ignored nested includes.
    pub fn resolve_includes(
        &mut self,
        datadir: &Path,
        section: &str,
    ) -> Result<Vec<ConfigNote>, String> {
        let mut notes = Vec::new();
        let includes = self.drain_includeconf(section);
        for rel in includes {
            let inc_path = if Path::new(&rel).is_absolute() {
                PathBuf::from(&rel)
            } else {
                datadir.join(&rel)
            };
            let mut included = ConfigFile::parse_file(&inc_path).map_err(|e| {
                format!(
                    "Error reading configuration file: \
                     includeconf: failed to include {rel}: {e}"
                )
            })?;
            // No recursion: drain any includeconf the included file
            // carries (global or any section) and warn, matching Core.
            // The warning goes to stderr in Core's exact format so
            // `stop_node(expected_stderr=...)` in the functional tests
            // can match it verbatim.
            let mut nested = included.global.remove("includeconf").unwrap_or_default();
            for s in included.sections.values_mut() {
                if let Some(v) = s.remove("includeconf") {
                    nested.extend(v);
                }
            }
            for n in &nested {
                eprintln!(
                    "warning: -includeconf cannot be used from included \
                     files; ignoring -includeconf={n}"
                );
            }
            for n in nested {
                notes.push(ConfigNote {
                    level: NoteLevel::Warn,
                    message: format!(
                        "includeconf='{n}' inside included file {} ignored: nested includes \
                         are not processed (matches Bitcoin Core; prevents recursion)",
                        inc_path.display()
                    ),
                });
            }
            self.merge_from(included);
        }
        Ok(notes)
    }
}

/// Every config-file key satd recognises today. Sorted by source-of-
/// truth: this list is derived from the union of (a) every `file_get`
/// / `file_get_all` call in `Config::load`, (b) the CLI flags that
/// have a `clap` long form, and (c) the Bitcoin-Core-compatibility
/// aliases tracked in `SATD_CLI_COMPAT_AUDIT.md`.
///
/// Keys for Core features satd recognises but has NOT yet implemented
/// are deliberately NOT in this list — see [`RECOGNIZED_UNSUPPORTED_KEYS`].
/// Those hard-error rather than being silently accepted, because an
/// accepted-but-ignored option (e.g. `includeconf`) is more dangerous
/// than a rejected one.
pub const KNOWN_CONFIG_KEYS: &[&str] = &[
    // Network selection
    "regtest",
    "testnet",
    "testnet4",
    "testnet5",
    "signet",
    "chain",
    // Filesystem
    "datadir",
    "blocksdir",
    "conf",
    "includeconf",
    "pid",
    "profile",
    // Daemon control
    "daemon",
    "server",
    "logformat",
    "logtimestamps",
    "logthreadnames",
    "logsourcelocations",
    "loglevel",
    "checkpoints",
    "allowignoredconf",
    "whitelistrelay",
    "whitelistforcerelay",
    "debug",
    "debugexclude",
    "maxshutdownsecs",
    // RPC server
    "rpcport",
    "rpcbind",
    "rpcallowip",
    "rpcuser",
    "rpcpassword",
    "rpcthreads",
    "rpcworkqueue",
    "rpcservertimeout",
    "apithreads",
    "rpcreadonlybind",
    "rpcreadonlyport",
    "rpcreadonlyallowip",
    "rpcreadonlythreads",
    "rpcreadonlyworkqueue",
    "rpcreadonlytlsbind",
    "rpcreadonlytlscert",
    "rpcreadonlytlskey",
    "rpcreadonlymtls",
    "rpcreadonlymtlsclientca",
    "rpcreadonlymtlsclientallow",
    "rpcauth",
    "rpcwhitelist",
    "rpcwhitelistdefault",
    "authfile",
    "rpcauthbearer",
    "rpccookiefile",
    "rpccookieperms",
    "rpcdefaultunits",
    "rpcdisableauth",
    "rpcextendederrors",
    // RPC TLS
    "rpctlsbind",
    "rpctlscert",
    "rpctlskey",
    "rpctlshandshaketimeout",
    "rpcmtls",
    "rpcmtlsclientca",
    "rpcmtlsclientallow",
    // P2P
    "listen",
    "blocksonly",
    "v2transport",
    "v2only",
    "externalip",
    "whitelist",
    "whitebind",
    "asmap",
    "countryfile",
    "port",
    "bind",
    "connect",
    "addnode",
    "uacomment",
    "seednode",
    "maxconnections",
    "maxinboundperip",
    "inboundrelaypercent",
    "blockreconstructionextratxn",
    "cmpctblockprefill",
    "cmpctblockprefillbytes",
    "maxuploadtarget",
    "dns",
    "discover",
    "dnsseed",
    "forcednsseed",
    "fixedseeds",
    "bantime",
    "rebroadcastinterval",
    "broadcastconfirmpeers",
    "txannouncedelay",
    "timeout",
    "onlynet",
    "deprecatedrpc",
    "signetseednode",
    "signetchallenge",
    // Proxy / Tor
    "proxy",
    "proxyrandomize",
    "privatebroadcast",
    "onion",
    "torcontrol",
    "torpassword",
    "listenonion",
    // Consensus
    "assumevalid",
    "assumevalidage",
    "stopatheight",
    "test",
    "checksigmuxrelay",
    "testactivationheight",
    "vbparams",
    "mocktime",
    "consensus",
    // Indexing
    "txindex",
    "addressindex",
    "silentpaymentindex",
    "addrindexsubscriptions",
    "addrindexmaxhistory",
    "addrindexmaxfullrecompute",
    "addrindexfullrecomputebudget",
    "blockfilterindex",
    "coinstatsindex",
    "txospenderindex",
    "peerblockfilters",
    // Mempool / relay policy
    "mempoolfullrbf",
    "maxmempool",
    "minrelaytxfee",
    "dustrelayfee",
    "datacarrier",
    "datacarriersize",
    "limitancestorcount",
    "limitdescendantcount",
    "limitclustercount",
    "limitclustersize",
    "mempoolexpiry",
    "maxtipage",
    "minimumchainwork",
    "bytespersigop",
    "peertimeout",
    "cjdnsreachable",
    "persistmempool",
    "permitbaremultisig",
    "acceptnonstdtxn",
    "quarantinemempool",
    "policyfile",
    "allowdangerousfilters",
    "nap",
    "napstorerecover",
    "napmaxattestations",
    "napaggregator",
    "napaggregatormax",
    "peersurvey",
    "peersurveyinterval",
    "peersurveyprobes",
    "peerflagpolicy",
    "crawl",
    "crawlconcurrency",
    "crawltorconcurrency",
    "crawlrate",
    "crawlliveness",
    "crawlmaxage",
    "crawlnet",
    "crawlbind",
    "crawlproxy",
    "crawlseed",
    "crawluacomment",
    "crawlprobes",
    "crawlexportkeyfile",
    "crawlexportmink",
    "maxoutboundfullrelay",
    "enable-dangerously-large-outbound-peer-limit",
    "altslots",
    "altprefer",
    "altuatrust",
    "altfillwait",
    "altrotate",
    "networkactive",
    // Esplora
    "esplora",
    "esplorabind",
    "esploratlsbind",
    "esploratlscert",
    "esploratlskey",
    "esploramtls",
    "esploramtlsclientca",
    "esploramtlsclientallow",
    "esploraprefix",
    "esploracors",
    "esplorarequesttimeout",
    "esploramaxconns",
    "esplorasseconns",
    "esploramaxsockets",
    "esploraproxyprotocol",
    "esploraratelimit",
    "esploramaxinflightperclient",
    "esploramaxsseperclient",
    "esploraproxybind",
    "esploraproxyauth",
    "broadcastratelimit",
    "broadcastratelimittotal",
    "esploraauth",
    "esploraauthbearer",
    "esploracookiefile",
    "esplorauserpass",
    // Electrum
    "electrum",
    "electrumbind",
    "electrumtlsbind",
    "electrumtlscert",
    "electrumtlskey",
    "electrummtls",
    "electrummtlsclientca",
    "electrummtlsclientallow",
    "electrummaxconns",
    "electrummaxconnsperip",
    "electrumproxyprotocol",
    "electrumratelimit",
    "electrummaxsubsperclient",
    "electrumproxybind",
    "electrummaxsubsperconn",
    "electrumrequesttimeout",
    "electrumidletimeout",
    "electrummaxbatchrequests",
    "electrummaxreplybytes",
    "electrummaxbroadcastpackagetxs",
    "electrumfeehistogramttl",
    "electrumbanner",
    "electrumservername",
    "stratum",
    "stratumbind",
    "stratumtlsbind",
    "stratumtlscert",
    "stratumtlskey",
    "stratummtls",
    "stratummtlsclientca",
    "stratummtlsclientallow",
    "stratumaddress",
    "stratumdifficulty",
    "stratummaxconns",
    "stratumallowplaintextremote",
    "stratumv2bind",
    "stratumv2key",
    "stratumv2maxchannels",
    "stratumv2jd",
    // Storage / pruning / reindex
    "prune",
    "pruneopreturn",
    "pruneopreturnsize",
    "pruneopreturnpeers",
    "restoreopreturns",
    "reindex",
    "reindexchainstate",
    "checkblockindex",
    "fastprune",
    "upgradechainstate",
    "blocksxor",
    "dbcache",
    "storageprofile",
    "prefetchworkers",
    "maxahead",
    "maxopenfiles",
    "rocksdbbackgroundjobs",
    "rocksdbsubcompactions",
    "rocksdbwalmb",
    "compactiondiagintervalsecs",
    "compactionintervalsecs",
    "compactionl0at",
    "ibdl0pauseat",
    "stallwatchdogsecs",
    "stallabortsecs",
    "shadowqueuesize",
    "shadowqueuemb",
    "shadowworkers",
    // Mining
    "blockmaxweight",
    "blockmintxfee",
    // Regtest only, as in Core: main.rs applies it on regtest alone.
    "blockversion",
    "par",
    // Events
    "eventsnodeid",
    "eventsregion",
    "eventsgrpcbind",
    "eventsgrpclocalbind",
    "eventsgrpcallowremote",
    "eventsgrpcauth",
    "eventsgrpcmaxconns",
    "eventsgrpcmaxsubscriptions",
    "eventsgrpctlscert",
    "eventsgrpctlskey",
    "eventsgrpcmtls",
    "eventsgrpcmtlsclientca",
    "eventsgrpcmtlsclientallow",
    "eventsgrpctlshandshaketimeout",
    "streamws",
    "streamwsallowremote",
    "streamwsauth",
    "streamwsmaxconns",
    "streamwsmaxsockets",
    "streamwsmaxsubscriptions",
    "streamwsmaxmessagebytes",
    "streammaxresyncblocks",
    "streamprefixminbits",
    "streamprefixmaxbits",
    "streamprevoutmeta",
    "eventszmqbind",
    "eventszmqhashtx",
    "eventszmqhashblock",
    "eventszmqmpevict",
    "eventszmqmpreplace",
    "eventszmqmpconfirm",
    "eventszmqnodeevent",
    // Bitcoin Core's ZMQ notifications.
    "zmqpubhashblock",
    "zmqpubhashtx",
    "zmqpubrawblock",
    "zmqpubrawtx",
    "zmqpubsequence",
    "zmqpubhashblockhwm",
    "zmqpubhashtxhwm",
    "zmqpubrawblockhwm",
    "zmqpubrawtxhwm",
    "zmqpubsequencehwm",
    // Webhooks / notifications
    "blocknotify",
    "alertnotify",
    "startupnotify",
    "shutdownnotify",
    "reorgwebhook",
    "reorgwebhooksecret",
    // Health alerts + webhook dispatcher (A3)
    "alertfile",
    "alerttipstallseconds",
    "alertdiskfreemb",
    "alertmempoolfullpct",
    "alertpeerfloor",
    "alertreorgdepth",
    // MCP
    "mcp",
    "mcpport",
    "mcpbind",
    "mcpcert",
    "mcpkey",
    "mcpmtls",
    "mcpmtlsclientca",
    "mcpmtlsclientallow",
    "mcpauth",
    "mcpallowremote",
    "mcpallowedhost",
    // Metrics / health
    "metricsport",
    "metricsbind",
    "metricstlsbind",
    "metricstlscert",
    "metricstlskey",
    "metricsmtls",
    "metricsmtlsclientca",
    "metricsmtlsclientallow",
    "statuspage",
    "statusadvertise",
];

// Disposition of a Bitcoin Core config key that satd does not honor.
//
// The goal is drop-in `bitcoin.conf` compatibility: an existing Core config
// should start satd with little or no editing. So an unsupported-but-recognized
// Core key is **skipped with a warning** (the node still starts) rather than
// being a fatal error — *except* a small set where silently skipping would
// mislead the operator about the node's security / exposure / privacy posture,
// which stay fatal. A key that is neither a satd option nor a known Core v30
// option is treated as a typo and rejected (this is what protects a fat-
// fingered `rpcusser=` from silently disabling auth).
//
// See `SATD_CORE_CONFIG_SUPERSET_GAP.md` (monorepo) for the policy.

/// Core keys that are **fatal** to skip: skipping them would leave the operator
/// believing the node is more locked-down / private than it is. Each carries an
/// actionable reason naming the satd equivalent. (Default is warn-and-continue;
/// only auth / exposure / privacy keys belong here.)
const FATAL_UNSUPPORTED_KEYS: &[(&str, &str)] = &[
    (
        "i2psam",
        "I2P is out of scope; Tor is satd's supported anonymity network (-proxy / -onion / -torcontrol). Leaving this in place would route traffic over clearnet instead of the privacy network you configured.",
    ),
    (
        "i2pacceptincoming",
        "I2P is out of scope (see i2psam); Tor is satd's supported anonymity network.",
    ),
];

/// Optional, richer guidance appended to the warning when a *skipped* Core key
/// has a satd-specific replacement the operator should switch to. Keys not
/// listed here get a generic "recognized but not implemented" warning.
const SKIP_GUIDANCE: &[(&str, &str)] = &[
    (
        "rest",
        "satd ships a native Esplora REST API instead of Core's /rest/ surface; enable it with -esplora (on by default).",
    ),
    (
        "peerbloomfilters",
        "BIP37 bloom filters are intentionally unsupported (privacy / DoS); use BIP157/158 compact filters via -blockfilterindex / -peerblockfilters.",
    ),
    (
        "maxorphantx",
        "this option was removed in Bitcoin Core v30 as well.",
    ),
    (
        "natpmp",
        "satd does not implement PCP/NAT-PMP port mapping; configure port forwarding externally.",
    ),
    (
        "debuglogfile",
        "satd logs to stdout/journald and has no debug.log; manage retention via journald or your container runtime.",
    ),
    (
        "shrinkdebugfile",
        "satd logs to stdout/journald and has no debug.log to shrink; manage retention via journald or your container runtime.",
    ),
    (
        "printtoconsole",
        "satd always logs to stdout; there is no debug.log alternative to toggle.",
    ),
    // The *notify shell-hook family. satd honors -blocknotify, -alertnotify,
    // -startupnotify and -shutdownnotify for Core convenience (see
    // KNOWN_CONFIG_KEYS), but the supported way to build on satd is the
    // Streaming Consumption API (reorg-safe, replayable, decoupled from
    // consensus). Only -walletnotify is unsupported — satd is keyless.
    (
        "walletnotify",
        "satd is keyless (no wallet), so -walletnotify has nothing to fire on; watch addresses/scripts via the Streaming Consumption API or the Esplora API.",
    ),
    // satd's structured logger always emits high-precision (sub-second)
    // timestamps; there is no seconds-only mode to toggle, so this Core knob
    // is a no-op rather than a behavior change. Skipped, not honored.
    (
        "logtimemicros",
        "satd's logger always emits sub-second timestamps; there is no seconds-only mode, so this toggle has no effect. Use -logtimestamps=0 to drop timestamps entirely.",
    ),
];

/// The frozen set of Bitcoin Core **v30** config keys (bitcoind node + wallet +
/// chainparams + logging args). Used purely to tell a real-but-unsupported Core
/// option (→ warn and skip) apart from a typo (→ reject). Extracted from the
/// `v30.0` tag:
/// ```text
/// for f in src/init.cpp src/init/common.cpp src/common/args.cpp \
///          src/chainparamsbase.cpp src/wallet/init.cpp; do git show v30.0:$f; done \
///   | perl -0777 -ne 'while(/AddArg\(\s*"-([a-zA-Z0-9-]+)/g){print "$1\n"}' | sort -u
/// ```
/// Note: the logging / `-debug` family (`debug`, `debuglogfile`, `printtoconsole`,
/// `shrinkdebugfile`, `log*`, …) lives in `src/init/common.cpp`, and many AddArg
/// calls wrap the option name onto a second line — hence the slurp-mode perl
/// rather than a line-oriented `grep`.
/// Compatibility is pinned to v30, plus the keys Core v31 and v32.1 added
/// (the same extraction at `v32.1`, listed last). Keys Core adds in later
/// releases are treated as typos until this list is bumped.
const CORE_V30_KEYS: &[&str] = &[
    "acceptnonstdtxn",
    "acceptstalefeeestimates",
    "addnode",
    "addresstype",
    "alertnotify",
    "allowignoredconf",
    "asmap",
    "assumevalid",
    "avoidpartialspends",
    "bantime",
    "bind",
    "blockfilterindex",
    "blockmaxweight",
    "blockmintxfee",
    "blocknotify",
    "blockreconstructionextratxn",
    "blockreservedweight",
    "blocksdir",
    "blocksonly",
    "blockversion",
    "bytespersigop",
    "capturemessages",
    "chain",
    "changetype",
    "checkaddrman",
    "checkblockindex",
    "checkblocks",
    "checklevel",
    "checkmempool",
    "checkpoints",
    "cjdnsreachable",
    "coinstatsindex",
    "conf",
    "connect",
    "consolidatefeerate",
    "daemon",
    "daemonwait",
    "datacarrier",
    "datacarriersize",
    "datadir",
    "dbbatchsize",
    "dbcache",
    "debug",
    "debugexclude",
    "debuglogfile",
    "deprecatedrpc",
    "disablewallet",
    "discardfee",
    "discover",
    "dns",
    "dnsseed",
    "dustrelayfee",
    "externalip",
    "fallbackfee",
    "fastprune",
    "fixedseeds",
    "forcednsseed",
    "help",
    "help-debug",
    "i2pacceptincoming",
    "i2psam",
    "includeconf",
    "incrementalrelayfee",
    "ipcbind",
    "keypool",
    "limitancestorcount",
    "limitancestorsize",
    "limitdescendantcount",
    "limitdescendantsize",
    "listen",
    "listenonion",
    "loadblock",
    "logips",
    "loglevel",
    "loglevelalways",
    "logratelimit",
    "logsourcelocations",
    "logthreadnames",
    "logtimemicros",
    "logtimestamps",
    "maxapsfee",
    "maxconnections",
    "maxmempool",
    "maxorphantx",
    "maxreceivebuffer",
    "maxsendbuffer",
    "maxsigcachesize",
    "maxtipage",
    "maxtxfee",
    "maxuploadtarget",
    "mempoolexpiry",
    "minimumchainwork",
    "minrelaytxfee",
    "mintxfee",
    "mocktime",
    "natpmp",
    "networkactive",
    "onion",
    "onlynet",
    "par",
    "paytxfee",
    "peerblockfilters",
    "peerbloomfilters",
    "peertimeout",
    "permitbaremultisig",
    "persistmempool",
    "persistmempoolv1",
    "pid",
    "port",
    "printpriority",
    "printtoconsole",
    "proxy",
    "proxyrandomize",
    "prune",
    "regtest",
    "reindex",
    "reindex-chainstate",
    "rest",
    "rpcallowip",
    "rpcauth",
    "rpcbind",
    "rpccookiefile",
    "rpccookieperms",
    "rpcdoccheck",
    "rpcpassword",
    "rpcport",
    "rpcservertimeout",
    "rpcthreads",
    "rpcuser",
    "rpcwhitelist",
    "rpcwhitelistdefault",
    "rpcworkqueue",
    "seednode",
    "server",
    "settings",
    "shrinkdebugfile",
    "shutdownnotify",
    "signer",
    "signet",
    "signetchallenge",
    "signetseednode",
    "spendzeroconfchange",
    "startupnotify",
    "stopafterblockimport",
    "stopatheight",
    "test",
    "testactivationheight",
    "testnet",
    "testnet4",
    "testnet5",
    "timeout",
    "torcontrol",
    "torpassword",
    "txconfirmtarget",
    "txindex",
    "txospenderindex",
    "txreconciliation",
    "uacomment",
    "unsafesqlitesync",
    "v2transport",
    "vbparams",
    "version",
    "wallet",
    "walletbroadcast",
    "walletcrosschain",
    "walletdir",
    "walletnotify",
    "walletrbf",
    "walletrejectlongchains",
    "whitebind",
    "whitelist",
    "whitelistforcerelay",
    "whitelistrelay",
    "zmqpubhashblock",
    "zmqpubhashblockhwm",
    "zmqpubhashtx",
    "zmqpubhashtxhwm",
    "zmqpubrawblock",
    "zmqpubrawblockhwm",
    "zmqpubrawtx",
    "zmqpubrawtxhwm",
    "zmqpubsequence",
    "zmqpubsequencehwm",
    // Added by Core v31 and v32.1.
    "inboundrelaypercent",
    "limitclustercount",
    "limitclustersize",
    "prevoutfetchthreads",
    "privatebroadcast",
    "rpcmaxconnections",
    "txsendrate",
];

/// Is the given config-file key recognised? Returns true for any
/// entry in [`KNOWN_CONFIG_KEYS`]. Case-sensitive — Bitcoin Core's
/// behaviour is too.
pub fn is_known_config_key(key: &str) -> bool {
    KNOWN_CONFIG_KEYS.contains(&key)
}

/// If `key` is a Core option that is **fatal to skip** (auth / exposure /
/// privacy), return the actionable reason; otherwise `None`. Kept as the
/// public classifier name for callers/tests.
pub fn classify_unsupported_key(key: &str) -> Option<&'static str> {
    FATAL_UNSUPPORTED_KEYS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, reason)| *reason)
}

/// Is `key` a recognized Bitcoin Core v30 option (whether or not satd honors
/// it)? Distinguishes a real-but-unsupported Core key from a typo.
pub fn is_core_v30_key(key: &str) -> bool {
    CORE_V30_KEYS.contains(&key)
}

/// Optional richer guidance for a *skipped* (warned) Core key.
fn skip_guidance(key: &str) -> Option<&'static str> {
    SKIP_GUIDANCE
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, g)| *g)
}

/// Map a Bitcoin Core `-debug` category to the satd `tracing` target
/// prefix it controls. Core's categories don't correspond 1:1 to Rust
/// module paths, so this is a best-effort grouping onto satd's
/// subsystems. Returns `None` for categories satd has no equivalent
/// for (e.g. `qt`, `zmq`, `walletdb`, `leveldb`) — those are accepted
/// but produce no directive, matching the spirit of Core where a
/// category for an inactive subsystem simply yields no extra output.
/// Every Bitcoin Core `-debug` category satd can act on — that is, every one
/// [`debug_category_target`] maps onto a real subsystem.
///
/// This is what the `logging` RPC lists. Core names about thirty; satd names
/// the ones it can honestly answer for, because a category with no target is
/// one satd could neither enable nor report on. Kept in sync with the match
/// below by `debug_categories_all_map`.
pub const DEBUG_CATEGORIES: &[&str] = &[
    "addrman",
    "bench",
    "blockstorage",
    "cmpctblock",
    "coindb",
    "estimatefee",
    "http",
    "i2p",
    "leveldb",
    "mempool",
    "mempoolrej",
    "net",
    "privatebroadcast",
    "proxy",
    "prune",
    "reindex",
    "rpc",
    "stratum",
    "tor",
    "txpackages",
    "txreconciliation",
    "validation",
    "zmq",
];

pub(crate) fn debug_category_target(category: &str) -> Option<&'static str> {
    match category {
        "net" | "addrman" | "cmpctblock" | "txreconciliation" | "proxy" => Some("node::net"),
        "tor" | "i2p" => Some("node::net::tor"),
        "mempool" | "mempoolrej" | "estimatefee" | "txpackages" => Some("node::mempool"),
        "rpc" | "http" => Some("node::rpc"),
        "validation" | "bench" => Some("node::validation"),
        "coindb" | "blockstorage" | "leveldb" | "prune" | "reindex" => Some("node::storage"),
        // satd's own: Core has no Stratum server. Per-miner connection,
        // share and status lines for verifying a mining device.
        "stratum" => Some("node::stratum"),
        // Both ZMQ publishers: Core's `-zmqpub*` and satd's `-eventszmqbind`.
        "zmq" => Some("events::zmq"),
        // `-privatebroadcast`'s connections and queue, as Core's
        // `privatebroadcast` category.
        "privatebroadcast" => Some("privatebroadcast"),
        _ => None,
    }
}

/// Translate Bitcoin Core `-debug` / `-debugexclude` categories into
/// `tracing_subscriber` `EnvFilter` directives layered on the base
/// filter. Returns `(enable_all, directives)`:
///
/// - `enable_all` is true when any `-debug` value is `1` or `all` — the
///   caller should base the filter on `debug` rather than `info`.
/// - `directives` are per-target overrides to add: `target=debug` for
///   each included subsystem (when not enabling all), or `target=info`
///   for each excluded subsystem (when enabling all, to claw it back).
///
/// Categories with no satd subsystem (see [`debug_category_target`])
/// are silently dropped from the directive set.
pub fn debug_directives(debug: &[String], debugexclude: &[String]) -> (bool, Vec<String>) {
    let norm = |s: &str| s.trim().to_ascii_lowercase();
    // Core's `SetLoggingCategories` (`src/init/common.cpp`): categories
    // before the last `0` or `none` are disregarded, and the ones after it
    // still apply. `-debug=net -debug=0` enabled `net` here.
    let debug = match debug
        .iter()
        .rposition(|c| matches!(norm(c).as_str(), "0" | "none"))
    {
        Some(i) => &debug[i + 1..],
        None => debug,
    };
    let enable_all = debug
        .iter()
        .any(|c| matches!(norm(c).as_str(), "1" | "all"));

    let excluded: std::collections::BTreeSet<&'static str> = debugexclude
        .iter()
        .filter_map(|c| debug_category_target(&norm(c)))
        .collect();

    let mut directives = Vec::new();
    if enable_all {
        for t in &excluded {
            directives.push(format!("{t}=info"));
        }
    } else {
        let mut included: std::collections::BTreeSet<&'static str> = debug
            .iter()
            .filter_map(|c| debug_category_target(&norm(c)))
            .collect();
        for t in &excluded {
            included.remove(t);
        }
        for t in &included {
            directives.push(format!("{t}=debug"));
        }
    }
    (enable_all, directives)
}

/// Build the tracing `EnvFilter` for the current config.
///
/// This is the single source of truth for log verbosity, shared by the initial
/// subscriber init at startup and the SIGHUP reload path (`satd::reload`), so
/// the two can never drift. The base filter follows the historical behavior:
/// with no `-debug`/`-debugexclude` flags it honors `RUST_LOG` (else `info`);
/// when debug flags are present an explicit `RUST_LOG` still wins as the base,
/// otherwise the base is `debug` for `-debug=all/1` else `info`, and each mapped
/// category from [`debug_directives`] is layered on top.
pub fn build_env_filter(config: &Config) -> tracing_subscriber::EnvFilter {
    use tracing_subscriber::EnvFilter;

    let (debug_all, debug_directives) = debug_directives(&config.debug, &config.debugexclude);
    let debug_flags_given = !config.debug.is_empty() || !config.debugexclude.is_empty();
    let mut env_filter = if !debug_flags_given {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
    } else {
        match std::env::var("RUST_LOG") {
            Ok(rl) if !rl.trim().is_empty() => EnvFilter::new(rl),
            _ => EnvFilter::new(if debug_all { "debug" } else { "info" }),
        }
    };
    for d in &debug_directives {
        match d.parse() {
            Ok(directive) => env_filter = env_filter.add_directive(directive),
            Err(e) => eprintln!("Warning: ignoring invalid debug directive {d:?}: {e}"),
        }
    }
    // -loglevel: a bare level sets the global/default verbosity for targets
    // not already overridden by `-debug`/`RUST_LOG`; a `category:level` pair
    // overrides a single satd subsystem. Applied after `-debug` so a
    // per-category loglevel wins over a `-debug` directive for the same
    // target. Note: because this maps onto the tracing EnvFilter, a bare
    // level does NOT lower a more specific `-debug`/`RUST_LOG` target
    // directive (EnvFilter is most-specific-wins) — e.g. `-debug=net
    // -loglevel=error` still logs net at debug. Documented in the manual.
    // `-loglevel` is repeatable (Core's `GetArgs`); each entry may itself be a
    // comma-separated list. Applied in order: a later bare level overrides the
    // global (add_directive replaces it), per-category entries accumulate.
    for entry in &config.log_level {
        for tok in entry.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            let directive = if let Some((cat, lvl)) = tok.split_once(':') {
                match (
                    debug_category_target(&cat.trim().to_ascii_lowercase()),
                    normalize_log_level(lvl),
                ) {
                    (Some(target), Some(lvl)) => Some(format!("{target}={lvl}")),
                    _ => None,
                }
            } else {
                normalize_log_level(tok).map(str::to_string)
            };
            match directive {
                Some(d) => match d.parse() {
                    Ok(parsed) => env_filter = env_filter.add_directive(parsed),
                    Err(e) => eprintln!("Warning: ignoring invalid -loglevel {tok:?}: {e}"),
                },
                None => eprintln!("Warning: ignoring unrecognized -loglevel {tok:?}"),
            }
        }
    }
    env_filter
}

/// Target prefixes of dependency crates whose TRACE output prints raw
/// requests. jsonrpsee-server logs each HTTP request with its headers,
/// `Authorization` included, before satd's auth layer has run
/// (jsonrpsee-server 0.26 `src/server.rs:1026`), and jsonrpsee-core logs call
/// parameters, raw request bodies and responses (`src/server/rpc_module.rs:310,
/// 356, 409`). tungstenite logs every WebSocket frame with its payload
/// (`src/protocol/frame/mod.rs:228, 257`). Bitcoin Core logs no credentials
/// and no RPC parameters at any level.
const REQUEST_DUMP_TARGET_PREFIXES: [&str; 2] = ["jsonrpsee", "tungstenite"];

/// Whether `meta` is TRACE output from one of [`REQUEST_DUMP_TARGET_PREFIXES`].
fn is_request_dump(meta: &tracing::Metadata<'_>) -> bool {
    *meta.level() == tracing::Level::TRACE
        && REQUEST_DUMP_TARGET_PREFIXES
            .iter()
            .any(|prefix| meta.target().starts_with(prefix))
}

/// A global filter layer that drops [`is_request_dump`] spans and events. Their
/// DEBUG and higher output still follows the [`build_env_filter`] filter.
///
/// It is a separate layer rather than an `EnvFilter` directive because
/// `EnvFilter` lets the most specific directive win: a `RUST_LOG` naming a
/// longer target, such as `jsonrpsee_core::server=trace`, would override a
/// `jsonrpsee_core=debug` cap. No `-loglevel`, `-debug`, `logging` call or
/// `RUST_LOG` value can turn this layer off.
pub fn request_dump_guard<S: tracing::Subscriber>() -> impl tracing_subscriber::Layer<S> {
    tracing_subscriber::filter::FilterFn::new(|meta: &tracing::Metadata<'_>| !is_request_dump(meta))
        // Allows any level itself, so the EnvFilter's hint still sets the
        // global maximum level.
        .with_max_level_hint(tracing_subscriber::filter::LevelFilter::TRACE)
}

/// Normalize a Bitcoin Core `-loglevel` severity to a `tracing` level.
/// Core accepts `trace|debug|info|warning|error`; `tracing` spells the
/// warning level `warn`. Returns `None` for an unrecognized level.
fn normalize_log_level(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "trace" => Some("trace"),
        "debug" => Some("debug"),
        "info" => Some("info"),
        "warn" | "warning" => Some("warn"),
        "error" => Some("error"),
        _ => None,
    }
}

fn default_datadir() -> PathBuf {
    dirs_home().join(".bitcoin")
}

fn dirs_home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

/// Default worker count for the isolated API runtime: a modest fraction of
/// host parallelism (the consensus/P2P core runtime keeps the rest),
/// floored at 2 so the API surfaces always have more than one worker.
/// `available_parallelism()` honors cgroup CPU quota on modern Linux, so
/// this auto-fits a constrained container.
fn default_api_threads() -> usize {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    (cores / 4).max(2)
}

fn default_rpc_port(chain: Chain) -> u16 {
    chain.default_rpc_port()
}

fn default_p2p_port(chain: Chain) -> u16 {
    chain.default_p2p_port()
}

/// Parse a single `-rpcbind=<addr>[:port]` value. Accepts:
///   - `127.0.0.1`                  → 127.0.0.1:<default_port>
///   - `127.0.0.1:18443`            → 127.0.0.1:18443
///   - `[::1]`                      → [::1]:<default_port>
///   - `[::1]:18443`                → [::1]:18443
///   - `0.0.0.0`, `::`              → wildcards (also legal in Core)
///
/// Bare IPv6 without brackets is rejected — `::1:18443` is ambiguous
/// (could be the IPv6 address `::1:18443` or the address `::1` with
/// port `18443`). Matches Core's behaviour: square brackets are
/// mandatory for IPv6 with port.
/// Whether `entry` names a host with a port that is not 1-65535: Core's
/// `SplitHostPort` failure, which it reports as
/// `Invalid port specified in -rpcbind: '<entry>'`. `127.0.0.1:notaport`, `[::1]:0`, `127.0.0.1:65536`.
fn rpcbind_port_is_invalid(entry: &str) -> bool {
    let entry = entry.trim();
    let port = if let Some(rest) = entry.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((_, port)) => port,
            None => return false,
        }
    } else {
        match entry.rsplit_once(':') {
            // A bare IPv6 literal has several colons and no port.
            Some((host, port)) if !host.contains(':') => port,
            _ => return false,
        }
    };
    !matches!(port.parse::<u16>(), Ok(p) if p != 0)
}

fn parse_rpcbind_entry(s: &str, default_port: u16) -> Result<SocketAddr, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty value".to_string());
    }
    // Bracketed IPv6 form
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "missing closing `]` for IPv6 address".to_string())?;
        let ip: Ipv6Addr = host
            .parse()
            .map_err(|e| format!("invalid IPv6 address {host:?}: {e}"))?;
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|e| format!("invalid port {p:?}: {e}"))?
        } else {
            return Err(format!("unexpected suffix after IPv6 address: {after:?}"));
        };
        return Ok(SocketAddr::new(IpAddr::V6(ip), port));
    }
    // Already-formed addr:port (no brackets) — accept if it parses
    // directly as a SocketAddr (covers IPv4:port and bare IPv4-mapped
    // forms that std accepts).
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    // Bare host: parse as IpAddr, then attach default port. Reject
    // bare IPv6 without brackets per the doc comment above; std's
    // IpAddr::from_str accepts `::1` so we have to filter
    // post-hoc — anything that parses as IPv4 is fine.
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        return Ok(SocketAddr::new(IpAddr::V4(ip), default_port));
    }
    if s.parse::<Ipv6Addr>().is_ok() {
        return Err(format!(
            "bare IPv6 address {s:?} requires square brackets: use `[{s}]`"
        ));
    }
    Err(
        "could not parse as IPv4/IPv6 address (with optional :port). Examples: \
        `127.0.0.1`, `127.0.0.1:8332`, `[::1]`, `[::1]:8332`, `0.0.0.0`."
            .to_string(),
    )
}

/// Parse a `-timeout=<value>` argument, returning milliseconds.
///
/// Accepts:
///   - bare integer (`5000`)      → treated as ms (matches Bitcoin Core)
///   - `Nms` suffix (`5000ms`)    → explicit ms
///   - `Ns` suffix (`5s`)         → seconds × 1000
///
/// A bare integer ≤ 300 emits a one-time stderr warning: that range
/// is suspiciously short for a real ms timeout (300ms ≈ 0.3s) and is
/// almost certainly a leftover from satd's old `-timeout=N` interpretation
/// where N was seconds. The value is still treated as ms — the
/// warning is purely informational, the operator can update or use
/// `Ns` to be explicit. Future release: turn into a hard error.
pub fn parse_timeout_value(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("--timeout: empty value".to_string());
    }
    // Suffix forms first so `5ms` doesn't trip the bare-int warning
    // on the substring "5".
    if let Some(rest) = trimmed.strip_suffix("ms") {
        let n: u64 = rest
            .parse()
            .map_err(|e| format!("--timeout: invalid ms value {rest:?}: {e}"))?;
        return Ok(n);
    }
    if let Some(rest) = trimmed.strip_suffix('s') {
        let n: u64 = rest
            .parse()
            .map_err(|e| format!("--timeout: invalid seconds value {rest:?}: {e}"))?;
        return Ok(n.saturating_mul(1000));
    }
    // Bare integer: ms (Core semantics). Warn if it looks like
    // seconds-style legacy.
    let n: u64 = trimmed
        .parse()
        .map_err(|e| format!("--timeout: expected integer or N[ms|s], got {trimmed:?}: {e}"))?;
    if n > 0 && n <= 300 {
        eprintln!(
            "warning: --timeout={n} interpreted as {n} milliseconds (matches Bitcoin Core's \
            -timeout=). If you meant {n} seconds, write --timeout={n}s explicitly. \
            satd-of-the-past used seconds; this warning will become an error in a future release."
        );
    }
    Ok(n)
}

/// Parse a Bitcoin Core `-chain=<name>` value to a `bitcoin::Network`.
/// Accepts every canonical name Core does plus a few common aliases.
/// Parse a `-maxuploadtarget` size into bytes. A bare number is MiB
/// (Bitcoin Core's historical unit); a `B/K/M/G/T` suffix (optionally
/// `iB`) overrides. `0` means unlimited.
fn parse_maxuploadtarget(s: &str) -> Result<u64, String> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("maxuploadtarget: empty value".to_string());
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_str, unit) = s.split_at(split);
    let num: f64 = num_str
        .parse()
        .map_err(|_| format!("maxuploadtarget: invalid number in {s:?}"))?;
    let mult: u64 = match unit.trim() {
        "" | "m" | "mb" | "mib" => 1024 * 1024, // bare = MiB (Core default)
        "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024u64.pow(4),
        other => {
            return Err(format!(
                "maxuploadtarget: unknown unit {other:?}; use B, K, M, G or T"
            ));
        }
    };
    Ok((num * mult as f64) as u64)
}

fn parse_chain_name(s: &str) -> Result<Chain, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "main" | "mainnet" | "bitcoin" => Ok(Chain::Main),
        "test" | "testnet" | "testnet3" => Ok(Chain::Testnet3),
        "testnet4" => Ok(Chain::Testnet4),
        "testnet5" => Ok(Chain::Testnet5),
        "signet" => Ok(Chain::Signet),
        "regtest" => Ok(Chain::Regtest),
        other => Err(format!(
            "--chain: unknown network {other:?}. Accepted values: main, test, testnet4, testnet5, signet, regtest."
        )),
    }
}

/// A boolean read from the config file: Core's `InterpretBool`
/// ([`core_interpret_bool`]: empty is true, otherwise the leading integer is
/// nonzero), plus satd's spellings `true` and `yes`, which the command line
/// also takes. Every config-file boolean goes through here, so `k=` and
/// `k=2` mean what they mean to Core instead of silently taking the default.
fn conf_bool(value: &str) -> bool {
    matches!(value, "true" | "yes") || core_interpret_bool(value)
}

/// [`conf_bool`] for the keys that refuse a value that is no boolean at all
/// (`on`, `maybe`) rather than read it as false: `None` unless the value is
/// empty, one of `true`/`false`/`yes`/`no`, or starts with an integer.
fn conf_bool_strict(value: &str) -> Option<bool> {
    let s = value.trim_start();
    let digits = s.strip_prefix(['-', '+']).unwrap_or(s);
    let readable = value.is_empty()
        || matches!(value, "true" | "false" | "yes" | "no")
        || digits.starts_with(|c: char| c.is_ascii_digit());
    readable.then(|| conf_bool(value))
}

/// The command line's boolean spellings, which clap refuses outside this set.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// Clap value-parser wrapper for `parse_bool` so CLI flags can accept
/// the Bitcoin Core convention `=0` / `=1` alongside `true` / `false`.
fn parse_bool_arg(s: &str) -> Result<bool, String> {
    parse_bool(s).ok_or_else(|| format!("expected one of 0/1/true/false/yes/no, got '{s}'"))
}

/// Parse the `blockfilterindex` config value. Bitcoin Core accepts
/// `0`, `1`, and the string `basic` (alias for `1`); we mirror that
/// plus the usual bool spellings. Any other value yields `None` so
/// the caller can fall back to the default (off).
fn parse_blockfilterindex_value(s: String) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        // Core reads an empty value as "index enabled": its init.cpp treats
        // `blockfilterindex_value == ""` exactly like `"1"`.
        "basic" | "" => Some(true),
        other => parse_bool(other),
    }
}

/// Clap value-parser wrapper for `parse_blockfilterindex_value` so the
/// CLI can take `--blockfilterindex=basic` alongside `=0` / `=1`.
fn parse_blockfilterindex_arg(s: &str) -> Result<bool, String> {
    parse_blockfilterindex_value(s.to_string())
        .ok_or_else(|| format!("expected one of 0/1/basic/true/false/yes/no, got '{s}'"))
}

/// One `-bind` listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindSpec {
    pub addr: SocketAddr,
    /// `-bind=addr[:port]=onion`: the listener a Tor hidden service points at.
    pub onion: bool,
    /// True when satd added this listener itself rather than the operator
    /// naming it — the default onion bind below.
    ///
    /// It decides whether a bind failure is fatal. An address the operator
    /// wrote down must not fail quietly; one satd chose is satd's problem to
    /// report and step around.
    pub derived: bool,
}

impl std::fmt::Display for BindSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.addr)?;
        if self.onion {
            write!(f, "=onion")?;
        }
        Ok(())
    }
}

/// Parse one Bitcoin Core `-bind=addr[:port][=onion]` entry.
///
/// Core's rules, taken from its own `feature_port.py`: a `-bind` carrying a
/// port uses it and `-port` is ignored for that entry; a `-bind` without one
/// combines with `-port` — except an `=onion` entry, which combines with
/// `-port + 1` (Core's `default_bind_port_onion`). That offset is why the
/// stock Tor config `bind=127.0.0.1` + `bind=127.0.0.1=onion` describes two
/// different sockets; reading both as `-port` would make it a self-collision
/// and point a `HiddenServicePort` at a closed port.
///
/// Not implemented, and deliberately: Core also opens an automatic
/// `127.0.0.1:<port + 1>` onion listener when `-listen` is set and no `-bind`
/// is given at all. That is an extra listening socket on every default node,
/// so it is left for a separate change rather than folded in here. satd
/// accepts and binds an explicit `=onion` entry; it just does not synthesise
/// one.
pub fn parse_bind_spec(raw: &str, default_port: u16) -> Result<BindSpec, String> {
    let raw = raw.trim();
    let (addr_part, onion) = match raw.strip_suffix("=onion") {
        Some(rest) => (rest.trim(), true),
        None => (raw, false),
    };
    if addr_part.is_empty() {
        return Err(format!("-bind={raw} names no address"));
    }
    // An entry that already carries a port is used as-is; otherwise the bare
    // address is joined to -port, or to -port + 1 for an onion entry. Core
    // computes that offset in uint16_t, so it wraps rather than saturating.
    let addr = match addr_part.parse::<SocketAddr>() {
        Ok(sa) => sa,
        Err(_) => {
            let port = if onion {
                default_port.wrapping_add(1)
            } else {
                default_port
            };
            parse_p2p_bind(addr_part, port)?
        }
    };
    Ok(BindSpec {
        addr,
        onion,
        derived: false,
    })
}

/// Join a `-bind` address and `-port` into a P2P socket address.
///
/// `-bind` carries a bare IP, so an IPv6 literal must be bracketed before it
/// can be joined to a port: `::1` and `18444` make `[::1]:18444`, not
/// `::1:18444`, which is not an address at all. Returns an error rather than
/// panicking — `-bind` is operator input, and satd does not abort on a
/// stack trace for a value a human typed.
pub fn parse_p2p_bind(bind: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    let bind = bind.trim();
    let spec = if bind.contains(':') && !bind.starts_with('[') {
        format!("[{bind}]:{port}")
    } else {
        format!("{bind}:{port}")
    };
    spec.parse()
        .map_err(|e| format!("-bind={bind} with -port={port} is not a valid address ({e})"))
}

/// Parse a Bitcoin-Core-style fee-rate option (`-minrelaytxfee`,
/// `-dustrelayfee`) into satd's internal sat/kvB.
///
/// Core spells both as a BTC-per-kvB decimal amount (`0.00001`); satd has
/// always documented them as an integer sat/kvB rate (`1000`). Both spellings
/// are accepted, because in practice they are disjoint: a Core value is a
/// fraction of a coin, a satd value is a whole number of satoshis. A value
/// carrying a decimal point is read as BTC/kvB, a bare integer as sat/kvB, so
/// no existing config file changes meaning. The two agree on the defaults —
/// `0.00001` BTC/kvB is 1000 sat/kvB, `0.00003` is 3000.
fn parse_fee_rate_value(s: &str) -> Result<u64, String> {
    const SATS_PER_BTC: u64 = 100_000_000;
    const EXPECTED: &str = "expected a fee rate in BTC/kvB (0.00001) or sat/kvB (1000)";

    let t = s.trim();
    if t.is_empty() {
        return Err(format!("{EXPECTED}, got an empty value"));
    }
    if t.starts_with('-') {
        return Err(format!("fee rate must not be negative, got '{s}'"));
    }

    let Some((whole, frac)) = t.split_once('.') else {
        // satd spelling: a bare integer, already in sat/kvB.
        let rate = t
            .parse::<u64>()
            .map_err(|_| format!("{EXPECTED}, got '{s}'"))?;
        return check_money_range(rate, s);
    };

    // Core spelling: BTC/kvB. One satoshi is the smallest representable
    // amount, so more than 8 decimal places is an error rather than a
    // silent truncation of the operator's value.
    if whole.is_empty() && frac.is_empty() {
        return Err(format!("{EXPECTED}, got '{s}'"));
    }
    if frac.len() > 8 {
        return Err(format!(
            "fee rate '{s}' has more than 8 decimal places; one satoshi is the smallest unit"
        ));
    }
    if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{EXPECTED}, got '{s}'"));
    }

    let whole: u64 = if whole.is_empty() {
        0
    } else {
        whole
            .parse()
            .map_err(|_| format!("fee rate '{s}' is too large"))?
    };
    let frac: u64 = format!("{frac:0<8}")
        .parse()
        .map_err(|_| format!("{EXPECTED}, got '{s}'"))?;

    let rate = whole
        .checked_mul(SATS_PER_BTC)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| format!("fee rate '{s}' is too large"))?;
    check_money_range(rate, s)
}

/// Core's `ParseMoney` refuses anything outside `MoneyRange`, so a fee rate
/// above 21 million BTC/kvB is an error rather than a value the node carries
/// into arithmetic that then has to saturate around it.
fn check_money_range(rate: u64, raw: &str) -> Result<u64, String> {
    const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
    if rate > MAX_MONEY {
        return Err(format!(
            "fee rate '{raw}' is outside the valid money range \
             (at most 21000000.00000000 BTC/kvB)"
        ));
    }
    Ok(rate)
}

#[cfg(test)]
#[path = "config_localharden_tests.rs"]
mod localharden_tests;

#[cfg(test)]
#[path = "config_minchainwork_tests.rs"]
mod minchainwork_tests;

#[cfg(test)]
#[path = "config_onlynet_tests.rs"]
mod onlynet_tests;

#[cfg(test)]
#[path = "config_addrindexmaxhistory_tests.rs"]
mod addrindexmaxhistory_tests;

#[cfg(test)]
#[path = "config_addrindexmaxfullrecompute_tests.rs"]
mod addrindexmaxfullrecompute_tests;

#[cfg(test)]
#[path = "config_bytespersigop_tests.rs"]
mod bytespersigop_tests;

#[cfg(test)]
#[path = "config_listmerge_tests.rs"]
mod listmerge_tests;

#[cfg(test)]
#[path = "config_externalip_tests.rs"]
mod externalip_tests;

#[cfg(test)]
#[path = "config_consensus_tests.rs"]
mod consensus_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_args() {
        let args = vec![
            "satd".to_string(),
            "-regtest".to_string(),
            "-datadir=/tmp/test".to_string(),
            "-rpcport".to_string(),
            "18443".to_string(),
        ];
        let normalized = normalize_args(args);
        assert_eq!(normalized[1], "--regtest");
        assert_eq!(normalized[2], "--datadir=/tmp/test");
        assert_eq!(normalized[3], "--rpcport");
    }

    /// Every long option satd's own parser defines must be reachable in Bitcoin
    /// Core's single-dash spelling. This is a property over the whole CLI rather
    /// than a fixed list, so a flag added later cannot quietly become
    /// double-dash-only the way `-blockfilterindex` and the `-events-*` family
    /// did. Deleting the `is_satd_long_flag` arm in `normalize_args` fails here.
    #[test]
    fn every_satd_flag_is_reachable_in_single_dash_form() {
        let longs: Vec<String> = cli_command()
            .get_arguments()
            .filter_map(|a| a.get_long().map(str::to_string))
            .filter(|l| l != "help" && l != "version")
            .collect();
        assert!(
            longs.len() > 100,
            "expected a large CLI surface, got {}",
            longs.len()
        );

        let mut unreachable = Vec::new();
        for long in &longs {
            let args = vec!["satd".to_string(), format!("-{long}=1")];
            let normalized = normalize_args(args);
            if normalized[1] != format!("--{long}=1") {
                unreachable.push(long.clone());
            }
        }
        assert!(
            unreachable.is_empty(),
            "these satd flags are not reachable with Core's single-dash spelling: {unreachable:?}"
        );
    }

    /// Core spells both of these with a single dash, and both must keep
    /// working: `-version` silently starting a node instead of printing a
    /// version is the exact failure the unsupported-option filter is supposed
    /// to prevent. clap only materialises them when the command is built, so
    /// this pins that `is_satd_long_flag` builds it.
    #[test]
    fn core_spelled_version_and_help_are_not_swallowed() {
        for flag in ["-version", "-help"] {
            let args = normalize_args(vec!["satd".to_string(), flag.to_string()]);
            assert_eq!(
                args[1],
                format!("-{flag}"),
                "{flag} must normalize to its double-dash form"
            );
            let (kept, warnings) = filter_unsupported_core_cli_args(args).expect("no fatal key");
            assert_eq!(kept.len(), 2, "{flag} was dropped");
            assert!(warnings.is_empty(), "{flag} warned: {warnings:?}");
            // clap reports these as errors of a display kind, which the caller
            // turns into a successful print-and-exit.
            let err = parse_cli(kept).expect_err("display flag");
            assert!(matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayVersion | clap::error::ErrorKind::DisplayHelp
            ));
        }
    }

    /// Core's own flag names must survive as themselves, not be mistaken for
    /// unsupported options and dropped.
    #[test]
    fn core_named_satd_flags_are_not_dropped() {
        for flag in [
            "-blockfilterindex=1",
            "-peerblockfilters=1",
            "-txindex=1",
            "-prune=550",
        ] {
            let args = normalize_args(vec!["satd".to_string(), flag.to_string()]);
            let (kept, warnings) = filter_unsupported_core_cli_args(args).expect("no fatal key");
            assert_eq!(kept.len(), 2, "{flag} was dropped");
            assert!(warnings.is_empty(), "{flag} warned: {warnings:?}");
        }
    }

    /// Bitcoin Core denominates `-minrelaytxfee` / `-dustrelayfee` in BTC/kvB.
    /// satd documents them in sat/kvB. Both spellings must resolve, and they
    /// must agree on the values Core ships as defaults.
    #[test]
    fn core_btc_fee_rates_and_satd_sat_rates_both_parse() {
        // Core's spelling, including the exact defaults from Core's init.cpp.
        assert_eq!(parse_fee_rate_value("0.00001"), Ok(1_000));
        assert_eq!(parse_fee_rate_value("0.00001000"), Ok(1_000));
        assert_eq!(parse_fee_rate_value("0.00003"), Ok(3_000));
        assert_eq!(parse_fee_rate_value("0.00000500"), Ok(500));
        assert_eq!(parse_fee_rate_value("0.00000100"), Ok(100));
        assert_eq!(parse_fee_rate_value("0.00000001"), Ok(1));
        assert_eq!(parse_fee_rate_value("1.0"), Ok(100_000_000));
        // satd's spelling: a bare integer is already sat/kvB.
        assert_eq!(parse_fee_rate_value("1000"), Ok(1_000));
        assert_eq!(parse_fee_rate_value("0"), Ok(0));
        assert_eq!(parse_fee_rate_value("  1000  "), Ok(1_000));

        // Core's `ParseMoney` refuses anything outside `MoneyRange`, so an
        // absurd rate is an error rather than a number the node then has to
        // saturate around in every fee computation. 21 million BTC/kvB is the
        // ceiling, in either spelling.
        assert_eq!(
            parse_fee_rate_value("21000000.0"),
            Ok(21_000_000 * 100_000_000)
        );
        assert!(parse_fee_rate_value("21000001.0").is_err());
        assert_eq!(
            parse_fee_rate_value("2100000000000000"),
            Ok(21_000_000 * 100_000_000)
        );
        assert!(parse_fee_rate_value("2100000000000001").is_err());
        assert!(parse_fee_rate_value(&u64::MAX.to_string()).is_err());
    }

    /// A value satd cannot represent is rejected rather than silently rounded
    /// or truncated to something the operator did not ask for.
    #[test]
    fn unrepresentable_fee_rates_are_rejected() {
        for bad in [
            "-0.001",
            "abc",
            "",
            ".",
            "0.000000001",
            "1.2.3",
            "0x10",
            "1e-5",
        ] {
            assert!(parse_fee_rate_value(bad).is_err(), "{bad:?} was accepted");
        }
    }

    /// `-minrelaytxfee=0.00001000` is what Bitcoin Core's own functional tests
    /// pass. It used to abort startup as an unparseable integer.
    #[test]
    fn core_spelled_fee_rate_is_accepted_on_the_command_line() {
        let args = normalize_args(
            ["satd", "-minrelaytxfee=0.00001000", "-dustrelayfee=0.00003"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        let cli = parse_cli(args).expect("Core-spelled fee rates must parse");
        assert_eq!(cli.minrelaytxfee, Some(1_000));
        assert_eq!(cli.dustrelayfee, Some(3_000));
    }

    /// Core accepts `-blockfilterindex` with no value, meaning `basic`. satd
    /// required a value, so a Core config or command line that omitted it
    /// failed to start.
    #[test]
    fn bare_blockfilterindex_means_basic() {
        for spelling in [
            "-blockfilterindex",
            "-blockfilterindex=basic",
            "-blockfilterindex=1",
        ] {
            let args = normalize_args(vec!["satd".to_string(), spelling.to_string()]);
            let cli = parse_cli(args).unwrap_or_else(|e| panic!("{spelling}: {e}"));
            assert_eq!(cli.blockfilterindex, Some(true), "{spelling}");
        }
        let args = normalize_args(vec!["satd".to_string(), "-blockfilterindex=0".to_string()]);
        let cli = parse_cli(args).expect("explicit 0 must still parse");
        assert_eq!(cli.blockfilterindex, Some(false));
    }

    /// `-blockmaxweight` (#836): the consensus maximum is accepted and is the
    /// default, one above it is refused with Core's `InitError` whether it
    /// comes from the command line or the file, and an unparseable file value
    /// stops the node instead of becoming the default. A value below the
    /// coinbase reserve is accepted here; the block assembler raises it.
    /// `-pruneopreturnsize`'s units (plan §2.1, D7): every accepted form, and
    /// every rejected one named by the plan.
    #[test]
    fn opreturn_prune_size_takes_si_and_iec_suffixes() {
        for (v, want) in [
            ("0", 0),
            ("4096", 4096),
            ("100B", 100),
            ("10k", 10_000),
            ("10K", 10_000),
            ("10kB", 10_000),
            ("10KB", 10_000),
            ("2M", 2_000_000),
            ("2MB", 2_000_000),
            ("10KiB", 10_240),
            ("3MiB", 3_145_728),
            ("4000000", 4_000_000),
        ] {
            assert_eq!(parse_opreturn_prune_size(v), Ok(want), "{v}");
        }
        for v in [
            "", "1.5k", "10 k", "10kib", "-5", "5G", "1GiB", "4000001", "5MiB", "k", "10KiBs",
        ] {
            let err = parse_opreturn_prune_size(v).expect_err(v);
            assert!(
                err.contains("KiB or MiB"),
                "{v}: lists the accepted forms: {err}"
            );
        }
    }

    /// `-pruneopreturn` (plan §2.1): 0 is off, 1 and all are 288, a depth of
    /// 288 or more is taken as is, and anything else is refused naming the
    /// minimum.
    #[test]
    fn opreturn_prune_depth_has_a_288_block_floor() {
        assert_eq!(parse_opreturn_prune_depth("0"), Ok(0));
        assert_eq!(parse_opreturn_prune_depth("1"), Ok(288));
        assert_eq!(parse_opreturn_prune_depth("all"), Ok(288));
        assert_eq!(parse_opreturn_prune_depth("288"), Ok(288));
        assert_eq!(parse_opreturn_prune_depth("4320"), Ok(4320));
        for v in ["2", "287", "-1", "yes", "", "ALL"] {
            let err = parse_opreturn_prune_depth(v).expect_err(v);
            assert!(err.contains("at least 288"), "{v}: {err}");
        }
        assert!(parse_opreturn_prune_peers("limited").is_ok());
        assert!(parse_opreturn_prune_peers("intact").is_ok());
        assert!(parse_opreturn_prune_peers("all").is_err());
    }

    /// The three options resolve command line first, then the config file,
    /// with a bad value in either a startup error and not a default.
    #[test]
    fn opreturn_prune_options_resolve_from_the_cli_and_the_file() {
        use node::storage::opreturn_strip::PrunePeers;
        let dir = tempfile::tempdir().expect("tempdir");
        let build = |body: &str, extra: &[&str]| {
            let conf = dir.path().join("strip.conf");
            std::fs::write(&conf, body).unwrap();
            let mut args = vec![
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(parse_cli(args).unwrap())
        };
        let off = build("", &[]).unwrap();
        assert_eq!(
            (
                off.opreturn_prune_depth,
                off.opreturn_prune_size,
                off.opreturn_prune_peers
            ),
            (0, 4096, PrunePeers::Limited),
            "defaults: off, 4096, limited"
        );
        let file = build(
            "pruneopreturn=all\npruneopreturnsize=10KiB\npruneopreturnpeers=intact\n",
            &[],
        )
        .unwrap();
        assert_eq!(
            (
                file.opreturn_prune_depth,
                file.opreturn_prune_size,
                file.opreturn_prune_peers
            ),
            (288, 10_240, PrunePeers::Intact)
        );
        let cli = build(
            "pruneopreturn=4320\n",
            &["--pruneopreturn=52560", "--pruneopreturnsize=1k"],
        )
        .unwrap();
        assert_eq!(
            (cli.opreturn_prune_depth, cli.opreturn_prune_size),
            (52560, 1000),
            "the CLI wins"
        );
        assert!(
            build("pruneopreturn=100\n", &[])
                .unwrap_err()
                .contains("at least 288")
        );
        assert!(
            build("", &["--pruneopreturnsize=1.5k"])
                .unwrap_err()
                .contains("KiB or MiB")
        );
        assert!(
            build("pruneopreturnpeers=open\n", &[])
                .unwrap_err()
                .contains("limited or intact")
        );
    }

    /// Plan §11.3: `-restoreopreturns` with any OP_RETURN pruning option, at
    /// any value and from either source, fails naming both; alone it starts.
    #[test]
    fn restoreopreturns_conflicts_with_every_pruning_option() {
        let dir = tempfile::tempdir().expect("tempdir");
        let build = |body: &str, extra: &[&str]| {
            let conf = dir.path().join("restore.conf");
            std::fs::write(&conf, body).unwrap();
            let mut args = vec![
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(parse_cli(args).unwrap())
        };
        assert!(!build("", &[]).unwrap().restore_opreturns, "off by default");
        assert!(
            build("", &["--restoreopreturns"])
                .unwrap()
                .restore_opreturns,
            "alone, from the CLI"
        );
        assert!(
            build("restoreopreturns=1\n", &[])
                .unwrap()
                .restore_opreturns,
            "alone, from the file"
        );
        for option in [
            "pruneopreturn=0",
            "pruneopreturn=all",
            "pruneopreturnsize=0",
            "pruneopreturnpeers=limited",
        ] {
            let key = option.split('=').next().unwrap();
            for (body, cli) in [
                (format!("restoreopreturns=1\n{option}\n"), vec![]),
                (
                    String::new(),
                    vec!["--restoreopreturns".to_string(), format!("--{option}")],
                ),
                (
                    format!("{option}\n"),
                    vec!["--restoreopreturns=1".to_string()],
                ),
            ] {
                let cli: Vec<&str> = cli.iter().map(String::as_str).collect();
                let err = build(&body, &cli).expect_err(option);
                assert!(
                    err.contains("-restoreopreturns") && err.contains(&format!("-{key}")),
                    "{option}: {err}"
                );
            }
        }
        // Turned off, it conflicts with nothing.
        assert!(
            !build("restoreopreturns=0\npruneopreturn=all\n", &[])
                .unwrap()
                .restore_opreturns
        );
        let err = build("", &["--restoreopreturns", "--allowteststrip"]).unwrap_err();
        assert!(err.contains("-allowteststrip"), "{err}");
        assert!(
            build("restoreopreturns=maybe\n", &[])
                .unwrap_err()
                .contains("expected empty, an integer")
        );
    }

    #[test]
    fn blockmaxweight_is_refused_above_the_consensus_maximum_and_when_malformed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let build = |body: &str, extra: &[&str]| {
            let conf = dir.path().join("weight.conf");
            std::fs::write(&conf, body).unwrap();
            let mut args = vec![
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(parse_cli(args).unwrap())
        };
        let core_refusal =
            "Specified -blockmaxweight (4000001) exceeds consensus maximum block weight (4000000)";

        assert_eq!(
            build("", &[]).unwrap().blockmaxweight,
            4_000_000,
            "Core's default is the consensus maximum"
        );
        assert_eq!(
            build("blockmaxweight=4000000\n", &[])
                .unwrap()
                .blockmaxweight,
            4_000_000
        );
        assert_eq!(
            build("blockmaxweight=100000\n", &[])
                .unwrap()
                .blockmaxweight,
            100_000
        );
        assert_eq!(
            build("blockmaxweight=100\n", &[]).unwrap().blockmaxweight,
            100
        );
        assert_eq!(
            build("", &["--blockmaxweight=4000000"])
                .unwrap()
                .blockmaxweight,
            4_000_000
        );
        assert_eq!(
            build("blockmaxweight=4000001\n", &[]).expect_err("above the maximum in the file"),
            core_refusal
        );
        assert_eq!(
            build("", &["--blockmaxweight=4000001"])
                .expect_err("above the maximum on the command line"),
            core_refusal
        );
        let err = build("blockmaxweight=abc\n", &[]).expect_err("garbage must not be accepted");
        assert!(
            err.contains("blockmaxweight in config file") && err.contains("\"abc\""),
            "unhelpful error: {err}"
        );
        let err =
            build("blockmaxweight=-1\n", &[]).expect_err("a negative weight must not be accepted");
        assert!(err.contains("blockmaxweight"), "unhelpful error: {err}");
    }

    /// A Core-spelled fee rate in a dropped-in `bitcoin.conf` must take effect,
    /// and an unparseable one must stop the node instead of being discarded.
    /// The old `.parse().ok()` swallowed both cases: `minrelaytxfee=0.00001`
    /// left the node relaying at the built-in default the operator never chose.
    #[test]
    fn config_file_fee_rates_take_effect_and_never_silently_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let build = |body: &str| {
            let conf = dir.path().join("fee.conf");
            std::fs::write(&conf, body).unwrap();
            Config::from_cli(
                parse_cli([
                    "satd",
                    "--datadir",
                    dir.path().to_str().unwrap(),
                    "--conf",
                    conf.to_str().unwrap(),
                ])
                .unwrap(),
            )
        };

        let cfg = build(
            "minrelaytxfee=0.00002
dustrelayfee=0.00005
blockmintxfee=0.00001
",
        )
        .expect("Core-spelled fee rates must be honoured");
        assert_eq!(cfg.minrelaytxfee, 2_000, "BTC/kvB was not applied");
        assert_eq!(cfg.dustrelayfee, 5_000, "BTC/kvB was not applied");
        assert_eq!(cfg.blockmintxfee, 1_000, "BTC/kvB was not applied");

        // satd's own spelling keeps working.
        let cfg = build(
            "minrelaytxfee=1500
",
        )
        .expect("sat/kvB must still be honoured");
        assert_eq!(cfg.minrelaytxfee, 1_500);

        let err = build(
            "minrelaytxfee=wat
",
        )
        .expect_err("garbage must not be accepted");
        assert!(err.contains("minrelaytxfee"), "unhelpful error: {err}");
        let err = build(
            "blockmintxfee=wat
",
        )
        .expect_err("garbage must not be accepted");
        assert!(err.contains("blockmintxfee"), "unhelpful error: {err}");
    }

    /// Bitcoin Core takes the LAST value when a command-line option is given
    /// twice ("later settings take precedence" -- GetSetting in Core's
    /// settings.cpp). satd used to reject the duplicate outright, which breaks
    /// any wrapper that appends an override onto a base command line; Core's
    /// own tests pass `-v2transport` twice for exactly that reason.
    /// Core's double negative: `-nolisten=0` is `-listen=1`, with a warning;
    /// `-nolisten=1` is `-listen=0`, without one.
    #[test]
    fn a_negated_boolean_with_a_value_negates_the_value() {
        let norm = |a: &str| normalize_args(vec!["satd".into(), a.into()])[1].clone();
        assert_eq!(norm("-nolisten=0"), "--listen=1");
        assert_eq!(norm("-nolisten=1"), "--listen=0");
        assert_eq!(norm("-nolisten=abc"), "--listen=1");
        assert_eq!(norm("-nolisten="), "--listen=0");
        let cli = parse_cli(normalize_args(vec!["satd".into(), "-nolisten=0".into()]))
            .expect("Core accepts -nolisten=0");
        assert_eq!(cli.listen, Some(true));
        assert_eq!(
            double_negative_warnings(&["satd".into(), "-nolisten=0".into(), "-nolisten=1".into()]),
            vec!["Parsed potentially confusing double-negative -listen=0".to_string()]
        );
    }

    #[test]
    fn a_repeated_scalar_option_takes_the_last_value() {
        let args = normalize_args(
            ["satd", "-v2transport=0", "-v2transport=1"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        let cli = parse_cli(args).expect("a repeated option must not abort startup");
        assert_eq!(cli.v2transport, Some(true), "the last value must win");

        let args = normalize_args(
            ["satd", "-port=1111", "-port=2222"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        assert_eq!(parse_cli(args).unwrap().port, Some(2222));
    }

    /// Last-wins must not silently swallow a genuinely repeatable option --
    /// `-connect`/`-bind`/`-whitebind` accumulate in Core, and collapsing them
    /// would quietly drop peers or listeners the operator asked for.
    #[test]
    fn repeatable_options_still_accumulate() {
        let args = normalize_args(
            [
                "satd",
                "-bind=127.0.0.1",
                "-bind=127.0.0.2",
                "-connect=10.0.0.1:8333",
                "-connect=10.0.0.2:8333",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        );
        let cli = parse_cli(args).expect("repeatable options must parse");
        assert_eq!(cli.bind.len(), 2, "-bind must accumulate: {:?}", cli.bind);
        assert_eq!(cli.connect.len(), 2, "-connect must accumulate");
    }

    /// Core refuses a `-maxmempool` too small to hold 40 of its largest
    /// clusters, with this message, and allows 0. satd accepted any size.
    #[test]
    fn maxmempool_below_cores_floor_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |mb: &str| {
            Config::from_cli(
                parse_cli([
                    "satd",
                    "--regtest",
                    "--datadir",
                    dir.path().to_str().unwrap(),
                    &format!("--maxmempool={mb}"),
                ])
                .unwrap(),
            )
        };
        assert_eq!(
            load("4").err().as_deref(),
            Some("-maxmempool must be at least 5 MB")
        );
        assert_eq!(load("5").expect("Core's floor is allowed").maxmempool, 5);
        assert_eq!(load("0").expect("Core allows 0").maxmempool, 0);
    }

    /// `-txannouncedelay`, a satd extension: on by default, off from the
    /// command line in either spelling or from the file.
    #[test]
    fn txannouncedelay_is_on_by_default_and_can_be_turned_off() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
            .expect("loads")
            .txannouncedelay
        };
        assert!(load(&[]));
        assert!(!load(&["-txannouncedelay=0"]));
        assert!(!load(&["-notxannouncedelay"]));
        assert!(load(&["-txannouncedelay"]));
        std::fs::write(dir.path().join("bitcoin.conf"), "txannouncedelay=0\n").unwrap();
        assert!(!load(&[]), "from the file");
        assert!(load(&["-txannouncedelay=1"]), "the command line wins");
    }

    /// `-deprecatedrpc` from either source, repeatable; a name satd has no
    /// deprecated form for is kept but warned about (#956).
    #[test]
    fn deprecatedrpc_is_read_and_unknown_names_warned() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
            .expect("loads")
        };
        assert!(load(&[]).deprecatedrpc.is_empty());
        assert_eq!(
            load(&["-deprecatedrpc=warnings"]).deprecatedrpc,
            vec!["warnings"]
        );
        std::fs::write(
            dir.path().join("bitcoin.conf"),
            "deprecatedrpc=warnings\ndeprecatedrpc=create_bdb\n",
        )
        .unwrap();
        let c = load(&[]);
        assert_eq!(c.deprecatedrpc, vec!["warnings", "create_bdb"]);
        let notes: Vec<&str> = c.pending_notes.iter().map(|n| n.message.as_str()).collect();
        assert!(
            notes
                .iter()
                .any(|m| m.contains("-deprecatedrpc=create_bdb")),
            "{notes:?}"
        );
        assert!(
            !notes.iter().any(|m| m.contains("-deprecatedrpc=warnings")),
            "{notes:?}"
        );
    }

    /// `reindex` and `reindexchainstate` are read from the file, as Core
    /// reads them (#840), in Core's hyphenated spelling too, and the command
    /// line still wins.
    #[test]
    fn reindex_keys_are_read_from_the_config_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            let c = Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
            .expect("loads");
            (c.reindex, c.reindex_chainstate)
        };
        assert_eq!(load(&[]), (false, false));
        std::fs::write(dir.path().join("bitcoin.conf"), "reindex=1\n").unwrap();
        assert_eq!(load(&[]), (true, false), "reindex from the file");
        assert_eq!(
            load(&["-reindex=0"]),
            (false, false),
            "the command line wins"
        );
        std::fs::write(dir.path().join("bitcoin.conf"), "reindexchainstate=1\n").unwrap();
        assert_eq!(load(&[]), (false, true), "reindexchainstate from the file");
        std::fs::write(dir.path().join("bitcoin.conf"), "reindex-chainstate=1\n").unwrap();
        assert_eq!(load(&[]), (false, true), "Core's hyphenated spelling");
        std::fs::write(dir.path().join("bitcoin.conf"), "reindex=0\n").unwrap();
        assert_eq!(load(&[]), (false, false));
        // Core's `InterpretBool("")` is true.
        std::fs::write(
            dir.path().join("bitcoin.conf"),
            "reindex=\nreindexchainstate=\n",
        )
        .unwrap();
        assert_eq!(
            load(&[]),
            (true, true),
            "an empty value asks for the rebuild, as in Core"
        );
    }

    /// `-nap`, a satd extension: off by default, on from the command line in
    /// either spelling or from the file.
    #[test]
    fn nap_is_off_by_default_and_can_be_turned_on() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
            .expect("loads")
            .nap
        };
        assert!(!load(&[]));
        assert!(load(&["-nap"]));
        assert!(load(&["--nap=1"]));
        assert!(!load(&["-nonap"]));
        std::fs::write(dir.path().join("bitcoin.conf"), "nap=1\n").unwrap();
        assert!(load(&[]), "from the file");
        assert!(!load(&["-nap=0"]), "the command line wins");
    }

    /// `-napaggregator`: off by default, independent of `-nap`, from either
    /// source, the command line winning.
    #[test]
    fn napaggregator_defaults_off_and_reads_both_sources() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
            .map(|c| (c.napaggregator, c.nap))
        };
        assert_eq!(load(&[]), Ok((false, false)));
        assert_eq!(
            load(&["-napaggregator=1"]),
            Ok((true, false)),
            "independent of -nap"
        );
        std::fs::write(dir.path().join("bitcoin.conf"), "napaggregator=1\n").unwrap();
        assert_eq!(load(&[]), Ok((true, false)), "from the file");
        assert_eq!(
            load(&["--napaggregator=0"]),
            Ok((false, false)),
            "the command line wins"
        );
    }

    /// `-napaggregatormax`: 1,000,000 by default, from either source, the
    /// command line winning, and a file value that is not a count refused.
    #[test]
    fn napaggregatormax_defaults_to_a_million() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
            .map(|c| c.napaggregatormax)
        };
        assert_eq!(load(&[]), Ok(1_000_000));
        assert_eq!(load(&["-napaggregatormax=5"]), Ok(5));
        std::fs::write(dir.path().join("bitcoin.conf"), "napaggregatormax=40\n").unwrap();
        assert_eq!(load(&[]), Ok(40), "from the file");
        assert_eq!(
            load(&["--napaggregatormax=7"]),
            Ok(7),
            "the command line wins"
        );
        std::fs::write(dir.path().join("bitcoin.conf"), "napaggregatormax=lots\n").unwrap();
        assert!(load(&[]).unwrap_err().contains("-napaggregatormax"));
    }

    /// `-napmaxattestations`: 0 (no limit) by default, from either source,
    /// the command line winning, and a file value that is not a count refused.
    #[test]
    fn napmaxattestations_defaults_to_no_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
            .map(|c| c.napmaxattestations)
        };
        assert_eq!(load(&[]), Ok(0));
        assert_eq!(load(&["-napmaxattestations=500"]), Ok(500));
        std::fs::write(dir.path().join("bitcoin.conf"), "napmaxattestations=40\n").unwrap();
        assert_eq!(load(&[]), Ok(40), "from the file");
        assert_eq!(
            load(&["--napmaxattestations=7"]),
            Ok(7),
            "the command line wins"
        );
        std::fs::write(dir.path().join("bitcoin.conf"), "napmaxattestations=lots\n").unwrap();
        assert!(load(&[]).unwrap_err().contains("-napmaxattestations"));
        assert!(parse_cli(["satd", "--napmaxattestations=-1"]).is_err());
    }

    /// `-peerflagpolicy`: `observe` by default, `evict` from either source,
    /// the command line winning, anything else refused; reported by
    /// `getconfig`.
    #[test]
    fn peerflagpolicy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
        };
        let c = load(&[]).unwrap();
        assert_eq!(c.flag_policy(), node::net::flags::FlagPolicy::Observe);
        assert_eq!(c.effective_view()["p2p"]["peer_flag_policy"], "observe");
        let c = load(&["-peerflagpolicy=EVICT"]).unwrap();
        assert_eq!(
            (c.peerflagpolicy.as_str(), c.flag_policy()),
            ("evict", node::net::flags::FlagPolicy::Evict)
        );
        assert!(
            load(&["-peerflagpolicy=ban"])
                .unwrap_err()
                .contains("-peerflagpolicy must be observe or evict")
        );
        std::fs::write(dir.path().join("bitcoin.conf"), "peerflagpolicy=evict\n").unwrap();
        assert_eq!(
            load(&[]).unwrap().flag_policy(),
            node::net::flags::FlagPolicy::Evict,
            "from the file"
        );
        assert_eq!(
            load(&["--peerflagpolicy=observe"]).unwrap().flag_policy(),
            node::net::flags::FlagPolicy::Observe,
            "the command line wins"
        );
    }

    /// `-maxoutboundfullrelay` and the alt-slot options: Core's 8 and no
    /// alt-slots by default; the limits refused as startup errors; rules
    /// from both sources, canonicalized, the command line winning.
    #[test]
    fn maxoutboundfullrelay_and_altslots() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
        };
        let c = load(&[]).unwrap();
        assert_eq!(
            (c.maxoutboundfullrelay, c.altslots, c.altfillwait),
            (8, 0, 600)
        );
        assert_eq!(c.altuatrust, "consistent");
        assert_eq!(c.alt_slot_config().rules.len(), 1, "family:non-core");
        assert_eq!(
            load(&["-maxoutboundfullrelay=16"])
                .unwrap()
                .maxoutboundfullrelay,
            16
        );
        assert!(
            load(&["-maxoutboundfullrelay=17"])
                .unwrap_err()
                .contains("-enable-dangerously-large-outbound-peer-limit")
        );
        let c = load(&[
            "-maxoutboundfullrelay=17",
            "-enable-dangerously-large-outbound-peer-limit",
        ])
        .unwrap();
        assert!(c.dangerous_outbound_limit && c.maxoutboundfullrelay == 17);
        assert!(
            load(&[
                "-maxoutboundfullrelay=65",
                "-enable-dangerously-large-outbound-peer-limit"
            ])
            .is_err()
        );
        assert!(load(&["-maxoutboundfullrelay=0"]).is_err());
        assert!(load(&["-altslots=9"]).unwrap_err().contains("-altslots"));
        assert!(
            load(&["-altslots=4", "-maxconnections=3"])
                .unwrap_err()
                .contains("-maxconnections")
        );
        assert!(
            load(&["-altslots=2", "-altprefer=family:knots"])
                .unwrap_err()
                .contains("unknown family")
        );
        assert!(load(&["-altuatrust=sometimes"]).is_err());
        let c = load(&[
            "-altslots=3",
            "-altprefer=FAMILY:btcd@1",
            "-altprefer=svc:COMPACT_FILTERS",
            "-altuatrust=strict",
            "-altfillwait=30",
        ])
        .unwrap();
        assert_eq!(
            c.altprefer,
            vec![
                "family:btcd@1".to_string(),
                "svc:compact_filters".to_string()
            ]
        );
        let alt = c.alt_slot_config();
        assert_eq!(
            (alt.slots, alt.rules.len(), alt.ua_trust),
            (3, 2, node::net::altslots::UaTrust::Strict)
        );
        assert_eq!(alt.fill_wait, std::time::Duration::from_secs(30));
        assert_eq!(alt.rotate, std::time::Duration::ZERO, "-altrotate is off");
        let c = load(&["-altslots=2", "-altrotate=6"]).unwrap();
        assert_eq!(c.altrotate, 6);
        assert_eq!(
            c.alt_slot_config().rotate,
            std::time::Duration::from_secs(6 * 3600)
        );
        assert_eq!(c.effective_view()["p2p"]["alt_slots"]["rotate_hours"], 6);
        assert!(
            load(&["-altrotate=87601"])
                .unwrap_err()
                .contains("-altrotate")
        );
        std::fs::write(
            dir.path().join("bitcoin.conf"),
            "altslots=2\naltprefer=family:floresta\naltprefer=family:btcd\n",
        )
        .unwrap();
        let c = load(&[]).unwrap();
        assert_eq!(
            (c.altslots, c.altprefer.len()),
            (2, 2),
            "from the file, repeatable"
        );
        assert_eq!(
            load(&["-altprefer=family:bcoin"]).unwrap().altprefer,
            vec!["family:bcoin".to_string()]
        );
        std::fs::write(dir.path().join("bitcoin.conf"), "altslots=lots\n").unwrap();
        assert!(load(&[]).is_err());
    }

    /// D26: `-altslots` above 0 turns the survey on at 120 s unless
    /// `-peersurvey` was set, on either source; `-peersurveyinterval` still
    /// sets the pace; with no alt-slots the survey stays off at 60 s.
    #[test]
    fn altslots_turn_the_survey_on() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
            .unwrap()
        };
        let got = |c: Config| (c.peersurvey, c.peersurvey_implied, c.peersurveyinterval);
        assert_eq!(got(load(&[])), (false, false, 60));
        assert_eq!(got(load(&["-altslots=0"])), (false, false, 60));
        assert_eq!(got(load(&["-altslots=2"])), (true, true, 120));
        assert_eq!(
            got(load(&["-altslots=2", "-peersurveyinterval=30"])),
            (true, true, 30)
        );
        assert_eq!(
            got(load(&["-altslots=2", "-peersurvey=0"])),
            (false, false, 60)
        );
        assert_eq!(
            got(load(&["-altslots=2", "-peersurvey=1"])),
            (true, false, 60)
        );
        assert_eq!(got(load(&["-peersurvey=1"])), (true, false, 60));
        std::fs::write(dir.path().join("bitcoin.conf"), "peersurvey=0\n").unwrap();
        assert_eq!(
            got(load(&["-altslots=1"])),
            (false, false, 60),
            "set off in the file"
        );
        std::fs::write(dir.path().join("bitcoin.conf"), "altslots=1\n").unwrap();
        assert_eq!(got(load(&[])), (true, true, 120), "alt-slots from the file");
        let json = load(&[]).effective_view();
        assert_eq!(json["peer_survey"]["implied_by_altslots"], true);
    }

    /// `-crawl` and its options: off by default with the plan's defaults;
    /// every limit refused past its ceiling, which no option lifts; the
    /// networks, source addresses, seeds and user-agent comment checked;
    /// the config file read, the command line winning.
    #[test]
    fn crawl_options() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
        };
        let c = load(&[]).unwrap();
        assert!(!c.crawl);
        assert_eq!(
            (c.crawlconcurrency, c.crawltorconcurrency, c.crawlrate),
            (32, 8, 10)
        );
        assert_eq!((c.crawlliveness, c.crawlmaxage), (7200, 432000));
        assert!(
            c.crawlprobes
                && c.crawlnet.is_empty()
                && c.crawlbind.is_empty()
                && c.crawlseed.is_empty()
        );
        let cc = c.crawl_config(None);
        assert_eq!(cc.limits, node::net::crawl::Limits::new(32, 8, 10));
        assert_eq!(cc.networks, None);

        assert!(load(&["-crawl"]).unwrap().crawl);
        assert!(!load(&["-nocrawl"]).unwrap().crawl);
        assert_eq!(
            load(&["-crawlconcurrency=256"]).unwrap().crawlconcurrency,
            256
        );
        for bad in [
            "-crawlconcurrency=257",
            "-crawlconcurrency=0",
            "-crawltorconcurrency=257",
            "-crawlrate=101",
            "-crawlrate=0",
            "-crawlliveness=3600",
            "-crawlmaxage=60",
            "-crawlnet=i2p",
            "-crawlnet=cjdns",
            "-crawlnet=tor",
            "-crawlbind=not-an-ip",
            "-crawlseed=seed.example.com",
            "-crawluacomment=a/b",
        ] {
            assert!(load(&[bad]).is_err(), "{bad} accepted");
        }
        assert!(
            load(&["-crawlbind=192.0.2.1", "-crawlbind=192.0.2.2"])
                .unwrap_err()
                .contains("second IPv4")
        );
        // An onion with no port takes the network's, as a bare IP does.
        let onion = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
        let c = load(&[&format!("-crawlseed={onion}")]).expect("a portless onion seed");
        assert_eq!(
            c.crawlseed,
            vec![format!("{onion}:18444")],
            "the regtest port"
        );

        let c = load(&[
            "-crawl=1",
            "-crawlnet=IPv4,onion",
            "-crawlbind=192.0.2.1",
            "-crawlbind=[2001:db8::1]",
            "-crawlseed=203.0.113.9",
            "-crawlseed=pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:8333",
            "-crawluacomment=census",
            "-crawlprobes=0",
            "-crawlliveness=10800",
        ])
        .unwrap();
        assert_eq!(c.crawlnet, vec!["ipv4".to_string(), "onion".to_string()]);
        let cc = c.crawl_config(None);
        use node::net::crawlbook::Network as Net;
        assert_eq!(cc.networks, Some(vec![Net::Ipv4, Net::Onion]));
        assert_eq!(cc.bind_v4, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(cc.bind_v6, Some("2001:db8::1".parse().unwrap()));
        assert_eq!(cc.seeds.len(), 2);
        assert_eq!(cc.seeds[0].port(), 18444, "the network's port by default");
        assert_eq!(cc.ua_comment.as_deref(), Some("census"));
        assert!(!cc.probes);
        assert_eq!(cc.liveness_secs, 10800);

        std::fs::write(
            dir.path().join("bitcoin.conf"),
            "crawl=1\ncrawlrate=20\ncrawlseed=203.0.113.1\ncrawlseed=203.0.113.2\n",
        )
        .unwrap();
        let c = load(&[]).unwrap();
        assert!(c.crawl);
        assert_eq!(
            (c.crawlrate, c.crawlseed.len()),
            (20, 2),
            "from the file, repeatable"
        );
        let c = load(&["-crawlrate=5", "-crawlseed=203.0.113.3"]).unwrap();
        assert_eq!(
            (c.crawlrate, c.crawlseed.len()),
            (5, 1),
            "the command line wins"
        );
        std::fs::write(dir.path().join("bitcoin.conf"), "crawlrate=1000\n").unwrap();
        assert!(load(&[]).is_err(), "the ceiling holds in the file too");
        std::fs::write(dir.path().join("bitcoin.conf"), "crawlnope=1\n").unwrap();
        assert!(load(&[]).is_err(), "an unknown crawl key is refused");
    }

    /// `-crawlproxy`: an IP address and port, v4 or v6, from the command
    /// line or the file, into the crawl's config and the effective view; a
    /// name, a bare address or port 0 is refused at startup. Unset, none.
    #[test]
    fn crawlproxy_is_an_ip_address_and_port() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
        };
        let c = load(&[]).unwrap();
        assert_eq!(c.crawlproxy, None);
        assert_eq!(c.crawl_config(None).proxy, None);
        assert_eq!(
            c.effective_view()["crawl"]["proxy"],
            serde_json::Value::Null
        );

        let c = load(&["-crawlproxy=127.0.0.1:1081"]).unwrap();
        let want: std::net::SocketAddr = "127.0.0.1:1081".parse().unwrap();
        assert_eq!(c.crawlproxy, Some(want));
        assert_eq!(c.crawl_config(None).proxy, Some(want));
        assert_eq!(c.effective_view()["crawl"]["proxy"], "127.0.0.1:1081");
        let c = load(&["-crawlproxy=[::1]:1081"]).unwrap();
        assert_eq!(c.crawlproxy, Some("[::1]:1081".parse().unwrap()));

        for bad in [
            "-crawlproxy=proxy.example.com:1080",
            "-crawlproxy=127.0.0.1",
            "-crawlproxy=127.0.0.1:0",
            "-crawlproxy=127.0.0.1:99999",
            "-crawlproxy=::1:1080",
            "-crawlproxy=0.0.0.0:9050",
            "-crawlproxy=[::]:9050",
            "-crawlproxy=[::ffff:0.0.0.0]:9050",
        ] {
            let err = load(&[bad]).expect_err(bad);
            assert!(err.contains("-crawlproxy"), "{bad}: {err}");
        }

        std::fs::write(
            dir.path().join("bitcoin.conf"),
            "crawlproxy=192.0.2.7:1080\n",
        )
        .unwrap();
        assert_eq!(
            load(&[]).unwrap().crawlproxy,
            Some("192.0.2.7:1080".parse().unwrap()),
            "from the file"
        );
        std::fs::write(dir.path().join("bitcoin.conf"), "crawlproxy=nope\n").unwrap();
        assert!(load(&[]).is_err(), "a bad value in the file is refused too");
        std::fs::write(dir.path().join("bitcoin.conf"), "").unwrap();

        // Never the Tor proxy: -proxy or -onion at the same address, in
        // another spelling too.
        for tor in [
            "-proxy=127.0.0.1:9050",
            "-onion=127.0.0.1:9050",
            "-proxy=[::ffff:127.0.0.1]:9050",
        ] {
            let err = load(&[tor, "-crawlproxy=127.0.0.1:9050"]).expect_err(tor);
            assert!(
                err.contains("-crawlproxy must not be the Tor proxy"),
                "{tor}: {err}"
            );
        }
        let err = load(&[
            "-proxy=127.0.0.1:9050",
            "-crawlproxy=[::ffff:127.0.0.1]:9050",
        ])
        .expect_err("the crawl proxy spelled another way");
        assert!(err.contains("Tor exits"), "{err}");
        // Loopback in the other family, or another loopback address, is the
        // same host: one Tor daemon may listen on all of them.
        for (tor, crawl) in [
            ("-proxy=127.0.0.1:9050", "-crawlproxy=[::1]:9050"),
            ("-onion=[::1]:9050", "-crawlproxy=127.0.0.1:9050"),
            ("-proxy=127.0.0.1:9050", "-crawlproxy=127.0.0.2:9050"),
        ] {
            let err = load(&[tor, crawl]).expect_err(crawl);
            assert!(err.contains("Tor exits"), "{tor} {crawl}: {err}");
        }
        assert!(load(&["-proxy=127.0.0.1:9050", "-crawlproxy=[::1]:1081"]).is_ok());
        assert!(load(&["-proxy=127.0.0.1:9050", "-crawlproxy=127.0.0.1:1081"]).is_ok());
        // A host name is resolved, at startup only: whatever this host's
        // `localhost` names first is refused there, never while the config
        // is read (a reload must not wait on a lookup); a name that
        // resolves to nothing is not refused.
        use std::net::ToSocketAddrs as _;
        if let Some(local) = "localhost:9050"
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
        {
            let c = load(&["-proxy=localhost:9050", &format!("-crawlproxy={local}")])
                .expect("no name is looked up while the config is read");
            let err = c
                .check_crawlproxy_tor_names()
                .expect_err("a -proxy host name is resolved");
            assert!(err.contains("(-proxy)"), "{err}");
            let c = load(&["-onion=localhost:9050", &format!("-crawlproxy={local}")])
                .expect("no name is looked up while the config is read");
            let err = c
                .check_crawlproxy_tor_names()
                .expect_err("an -onion host name is resolved");
            assert!(err.contains("(-onion)"), "{err}");
        }
        let c = load(&["-proxy=proxy.invalid:9050", "-crawlproxy=127.0.0.1:9050"]).unwrap();
        assert!(c.check_crawlproxy_tor_names().is_ok());
    }

    /// The comparison against resolved addresses: any of a name's addresses
    /// matching `-crawlproxy`, canonically, is refused; none matching is
    /// not; an option that resolved to nothing never refuses.
    #[test]
    fn crawlproxy_clashes_with_any_resolved_tor_address() {
        let localhost: Vec<std::net::SocketAddr> = vec![
            "127.0.0.1:9050".parse().unwrap(),
            "[::1]:9050".parse().unwrap(),
        ];
        for crawl in ["127.0.0.1:9050", "[::1]:9050", "[::ffff:127.0.0.1]:9050"] {
            let err = crawlproxy_clashes(
                crawl.parse().unwrap(),
                &[("-proxy", localhost.clone()), ("-onion", Vec::new())],
            )
            .expect_err(crawl);
            assert!(err.contains("(-proxy)"), "{crawl}: {err}");
        }
        let err = crawlproxy_clashes(
            "[::1]:9050".parse().unwrap(),
            &[("-proxy", Vec::new()), ("-onion", localhost.clone())],
        )
        .unwrap_err();
        assert!(err.contains("(-onion)"), "{err}");
        assert!(
            crawlproxy_clashes(
                "127.0.0.1:1081".parse().unwrap(),
                &[("-proxy", localhost.clone()), ("-onion", localhost)],
            )
            .is_ok()
        );
        assert!(
            crawlproxy_clashes(
                "127.0.0.1:9050".parse().unwrap(),
                &[("-proxy", Vec::new()), ("-onion", Vec::new())],
            )
            .is_ok(),
            "unresolved: not refused"
        );
    }

    /// The crawl's export options: `crawlexportkeyfile` relative to the
    /// network's data directory and never the default file, which the
    /// first keyed export creates; `crawlexportmink` 10 by default, 1 to
    /// 100000; the book, the snapshots and the key all under the data
    /// directory, and none without one.
    #[test]
    fn crawl_export_options() {
        use node::net::crawlsnapshot::KeySource;
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
        };
        let net = std::path::Path::new("/data/regtest");
        let c = load(&[]).unwrap();
        assert_eq!(
            (c.crawlexportkeyfile.as_ref(), c.crawlexportmink),
            (None, 10)
        );
        let cc = c.crawl_config(Some(net));
        assert_eq!(cc.path, Some(net.join("crawlbook.dat")));
        assert_eq!(cc.snapshot_dir, Some(net.join("crawl")));
        assert_eq!(
            cc.export_key,
            Some(KeySource::Default(net.join("crawlexport.key")))
        );
        assert_eq!(cc.export_min_k, 10);
        let none = c.crawl_config(None);
        assert!(none.path.is_none() && none.snapshot_dir.is_none() && none.export_key.is_none());

        let c = load(&["-crawlexportkeyfile=census.key", "-crawlexportmink=25"]).unwrap();
        let cc = c.crawl_config(Some(net));
        assert_eq!(
            cc.export_key,
            Some(KeySource::Supplied(net.join("census.key"))),
            "relative to the data directory"
        );
        assert_eq!(cc.export_min_k, 25);
        let c = load(&["-crawlexportkeyfile=/keys/census.key"]).unwrap();
        assert_eq!(
            c.crawl_config(Some(net)).export_key,
            Some(KeySource::Supplied("/keys/census.key".into()))
        );
        for bad in [
            "-crawlexportmink=0",
            "-crawlexportmink=100001",
            "-crawlexportkeyfile=",
        ] {
            assert!(load(&[bad]).is_err(), "{bad} accepted");
        }
        assert_eq!(load(&["-crawlexportmink=1"]).unwrap().crawlexportmink, 1);
        std::fs::write(
            dir.path().join("bitcoin.conf"),
            "crawlexportmink=12\ncrawlexportkeyfile=k\n",
        )
        .unwrap();
        let c = load(&[]).unwrap();
        assert_eq!(
            (c.crawlexportmink, c.crawlexportkeyfile),
            (12, Some("k".into())),
            "from the file"
        );
        assert_eq!(
            load(&["-crawlexportmink=3"]).unwrap().crawlexportmink,
            3,
            "the command line wins"
        );
    }

    /// `-napstorerecover`: off by default, on from the command line in either
    /// spelling or from the file, and independent of `-nap`.
    #[test]
    fn napstorerecover_is_off_by_default_and_can_be_turned_on() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            let c = Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
            .expect("loads");
            (c.nap, c.napstorerecover)
        };
        assert_eq!(load(&[]), (false, false));
        assert_eq!(load(&["-nap", "-napstorerecover"]), (true, true));
        assert_eq!(load(&["--napstorerecover=1"]), (false, true));
        assert_eq!(load(&["-nonapstorerecover"]), (false, false));
        std::fs::write(dir.path().join("bitcoin.conf"), "napstorerecover=1\n").unwrap();
        assert_eq!(load(&[]), (false, true), "from the file");
        assert_eq!(
            load(&["-napstorerecover=0"]),
            (false, false),
            "the command line wins"
        );
    }

    /// The derived builder runs on [`on_cli_stack`]'s own thread, so a caller
    /// with a small stack (a test thread, a reload on a worker) parses fine.
    #[test]
    fn the_command_line_parses_from_a_small_thread() {
        let parsed = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
                (
                    cfg.limitclustercount,
                    cli_command().get_arguments().count() > 100,
                )
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(parsed, (64, true));
    }

    /// The count limits live in the hand-built `PolicySizeArgs` group; they
    /// still parse as integers on the command line, as the derived args did.
    #[test]
    fn mempool_count_limits_parse_from_the_command_line() {
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--limitancestorcount=7",
                "--limitdescendantcount=8",
                "--limitclustercount=9",
            ])
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            (
                cfg.limitancestorcount,
                cfg.limitdescendantcount,
                cfg.limitclustercount
            ),
            (7, 8, 9)
        );
        assert!(parse_cli(["satd", "--limitclustercount=x"]).is_err());
        assert!(
            Config::from_cli(parse_cli(["satd", "--regtest", "--limitclustercount=65"]).unwrap())
                .is_err()
        );
    }

    /// `-limitclustersize` is Core v31's, in kvB, and moves the `-maxmempool`
    /// floor with it: room for 40 of the largest cluster. It used to be an
    /// unknown option, so Core's own tests could not start satd with it.
    #[test]
    fn limitclustersize_is_read_and_moves_the_maxmempool_floor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
        };
        assert_eq!(load(&[]).expect("defaults").limitclustersize, 101);
        assert_eq!(
            load(&["-limitclustersize=10"])
                .expect("Core's spelling")
                .limitclustersize,
            10
        );
        assert_eq!(
            load(&["-limitclustersize=200", "-maxmempool=7"])
                .err()
                .as_deref(),
            Some("-maxmempool must be at least 8 MB")
        );
        assert_eq!(
            load(&["-limitclustersize=200", "-maxmempool=8"])
                .expect("at the floor")
                .maxmempool,
            8
        );
    }

    /// `-txospenderindex` is refused with pruning, as in Core, and without the
    /// address index whose spend rows serve it.
    #[test]
    fn txospenderindex_needs_the_address_index_and_no_pruning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
        };
        assert!(
            load(&["-txospenderindex"])
                .expect("with the default address index")
                .txospenderindex
        );
        assert_eq!(
            load(&["-txospenderindex", "-prune=550"]).err().as_deref(),
            Some("Prune mode is incompatible with -txospenderindex.")
        );
        assert!(load(&["-prune=550"]).is_ok(), "pruning alone still loads");
        let without = load(&[
            "-txospenderindex",
            "-addressindex=0",
            "-esplora=0",
            "-electrum=0",
        ])
        .err()
        .unwrap_or_default();
        assert!(
            without.starts_with("txospenderindex=1 with addressindex=0"),
            "{without}"
        );
        assert!(
            load(&["-addressindex=0", "-esplora=0", "-electrum=0"]).is_ok(),
            "no address index alone still loads"
        );
    }

    /// Core's stock Tor configuration must load: the two bare entries are
    /// different sockets, so they are not a duplicate binding.
    #[test]
    fn cores_stock_tor_bind_pair_is_accepted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--port=9000",
                "--bind=127.0.0.1",
                "--bind=127.0.0.1=onion",
            ])
            .unwrap(),
        )
        .expect("Core's documented Tor bind pair must be accepted");
        let addrs: Vec<String> = cfg.binds.iter().map(|b| b.addr.to_string()).collect();
        assert_eq!(addrs, vec!["127.0.0.1:9000", "127.0.0.1:9001"]);
    }

    /// Core refuses -bind/-whitebind together with -listen=0 rather than
    /// starting a node that binds nothing while its config names listeners.
    #[test]
    fn bind_with_listen_disabled_is_refused_like_core() {
        let dir = tempfile::tempdir().expect("tempdir");
        let with = |extra: &[&str]| {
            let mut argv = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            argv.extend_from_slice(extra);
            Config::from_cli(parse_cli(argv).unwrap())
        };
        for extra in [
            vec!["--listen=0", "--bind=127.0.0.1"],
            vec!["--listen=0", "--whitebind=noban@127.0.0.1:9000"],
        ] {
            let err = with(&extra).unwrap_err();
            assert!(err.contains("together with -listen=0"), "{extra:?}: {err}");
        }
        // Either alone is fine.
        assert!(with(&["--listen=0"]).is_ok());
        assert!(with(&["--bind=127.0.0.1"]).is_ok());
    }

    /// Core's `-bind=addr[:port][=onion]`, per its own feature_port.py: an
    /// entry carrying a port uses it and `-port` is ignored for that entry; an
    /// entry without one combines with `-port`.
    #[test]
    fn bind_specs_follow_cores_port_rules() {
        // Port on the -bind entry wins over -port.
        let b = parse_bind_spec("0.0.0.0:8888", 7777).unwrap();
        assert_eq!(b.addr.to_string(), "0.0.0.0:8888");
        assert!(!b.onion);
        // No port on the entry: combine with -port.
        assert_eq!(
            parse_bind_spec("0.0.0.0", 7777).unwrap().addr.to_string(),
            "0.0.0.0:7777"
        );
        // IPv6, bare and bracketed.
        assert_eq!(
            parse_bind_spec("::1", 7777).unwrap().addr.to_string(),
            "[::1]:7777"
        );
        assert_eq!(
            parse_bind_spec("[::1]:8888", 7777)
                .unwrap()
                .addr
                .to_string(),
            "[::1]:8888"
        );
        // The onion suffix is recognised, with and without a port.
        let o = parse_bind_spec("127.0.0.1:8888=onion", 7777).unwrap();
        assert!(o.onion);
        assert_eq!(o.addr.to_string(), "127.0.0.1:8888");
        // A bare onion entry combines with -port + 1, not -port: Core's
        // default_bind_port_onion. This is what makes the stock Tor config
        // (`bind=127.0.0.1` + `bind=127.0.0.1=onion`) two sockets rather than
        // a duplicate-binding error, and what a torrc HiddenServicePort is
        // written against.
        let bare = parse_bind_spec("127.0.0.1=onion", 7777).unwrap();
        assert!(bare.onion);
        assert_eq!(bare.addr.to_string(), "127.0.0.1:7778");
        // Still an error, never a panic.
        for bad in ["", "=onion", "nope", "1.2.3.4:99999"] {
            assert!(parse_bind_spec(bad, 7777).is_err(), "{bad:?} was accepted");
        }
    }

    /// More than one `-bind` produces more than one listener, and an explicit
    /// `-bind` replaces the default rather than adding to it.
    #[test]
    fn multiple_binds_resolve_to_multiple_listeners() {
        let dir = tempfile::tempdir().expect("tempdir");
        let with = |extra: &[&str]| {
            let mut a = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            a.extend_from_slice(extra);
            Config::from_cli(parse_cli(a).unwrap()).unwrap()
        };

        let cfg = with(&[]);
        assert_eq!(cfg.binds.len(), 1, "default is one listener");
        assert_eq!(cfg.binds[0].addr.ip().to_string(), "0.0.0.0");

        let cfg = with(&["--bind", "127.0.0.1:8001", "--bind", "127.0.0.2:8002=onion"]);
        assert_eq!(cfg.binds.len(), 2);
        assert_eq!(cfg.binds[0].addr.to_string(), "127.0.0.1:8001");
        assert!(
            cfg.binds[1].onion,
            "the =onion suffix must survive resolution"
        );
        assert!(
            !cfg.binds
                .iter()
                .any(|b| b.addr.ip().to_string() == "0.0.0.0"),
            "an explicit -bind must replace the default, not add to it",
        );

        // The config file is the same namespace, and repeatable there too.
        let conf = dir.path().join("bind.conf");
        std::fs::write(
            &conf,
            "bind=127.0.0.1:9001
bind=127.0.0.1:9002
",
        )
        .unwrap();
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg.binds.len(),
            2,
            "bind= is repeatable in bitcoin.conf too"
        );
    }

    /// Two listeners cannot share an address, so Core refuses the config up
    /// front rather than letting the second bind fail later with a bare
    /// "address already in use" that reads like a clash with another program.
    /// `-bind=X` and `-bind=X=onion` are the same socket and collide too.
    #[test]
    fn a_duplicate_binding_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = |extra: &[&str]| {
            let mut a = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            a.extend_from_slice(extra);
            Config::from_cli(parse_cli(a).unwrap())
        };
        const A: &str = "127.0.0.1:11012";
        for pair in [
            [format!("--bind={A}"), format!("--bind={A}")],
            [format!("--bind={A}"), format!("--bind={A}=onion")],
            [format!("--bind={A}"), format!("--whitebind=noban@{A}")],
            [
                format!("--bind={A}=onion"),
                format!("--whitebind=noban@{A}"),
            ],
        ] {
            let args: Vec<&str> = pair.iter().map(|s| s.as_str()).collect();
            let err = cfg(&args).expect_err(&format!("{pair:?} must be refused"));
            assert!(
                err.contains("Duplicate binding configuration"),
                "{pair:?} gave an unhelpful error: {err}"
            );
        }
        // Distinct addresses are still fine.
        assert!(cfg(&["--bind=127.0.0.1:11012", "--bind=127.0.0.1:11013"]).is_ok());
    }

    /// `-bind` is operator input. A value that cannot be joined to `-port`
    /// must produce an error the operator can act on, never a panic.
    #[test]
    fn malformed_bind_is_an_error_not_a_panic() {
        assert!(parse_p2p_bind("not-an-ip", 18444).is_err());
        assert!(parse_p2p_bind("127.0.0.1:8333", 18444).is_err());
        assert!(parse_p2p_bind("", 18444).is_err());
    }

    /// A malformed fee rate in the config file must not stop a node whose
    /// command line already answers the key: Core parses the effective value,
    /// so the file's typo is never read. Without the command-line value it is
    /// still an error, not a silent fall-through to the default.
    #[test]
    fn bad_config_fee_rate_is_shadowed_by_the_command_line() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf = dir.path().join("bitcoin.conf");
        std::fs::write(&conf, "regtest=1\nminrelaytxfee=0,00001\n").unwrap();
        let base = ["satd", "--datadir", dir.path().to_str().unwrap(), "--conf"];

        let mut argv: Vec<&str> = base.to_vec();
        argv.push(conf.to_str().unwrap());
        let err = Config::from_cli(parse_cli(&argv).unwrap()).unwrap_err();
        assert!(err.contains("minrelaytxfee"), "{err}");

        argv.push("--minrelaytxfee=2000");
        let cfg = Config::from_cli(parse_cli(&argv).unwrap()).unwrap();
        assert_eq!(cfg.minrelaytxfee, 2000);
    }

    /// Core raises `minrelaytxfee` to a higher `incrementalrelayfee` only when
    /// `-minrelaytxfee` was not supplied (`ApplyArgsManOptions`, an `else if`).
    /// Doing it unconditionally silently overrules an operator who asked for a
    /// specific floor — `-minrelaytxfee=0` being the case Core's own
    /// functional tests depend on.
    #[test]
    fn minrelaytxfee_is_only_raised_when_it_was_not_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = |extra: &[&str]| -> Config {
            let mut argv: Vec<String> = vec![
                "satd".into(),
                "--regtest".into(),
                "--datadir".into(),
                dir.path().to_str().unwrap().into(),
            ];
            argv.extend(extra.iter().map(|s| (*s).to_string()));
            Config::from_cli(parse_cli(&argv).unwrap()).expect("config")
        };

        // Neither set: Core's DEFAULT_MIN_RELAY_TX_FEE.
        assert_eq!(base(&[]).minrelaytxfee, 100);

        // Only incrementalrelayfee set, and higher: the raise applies. This is
        // the "allow only setting incremental fee to control both" case.
        assert_eq!(
            base(&["--incrementalrelayfee=0.00001"]).minrelaytxfee,
            1_000
        );

        // Both set: the operator's floor stands, even below the incremental.
        assert_eq!(
            base(&["--minrelaytxfee=0.000005", "--incrementalrelayfee=0.00001"]).minrelaytxfee,
            500
        );

        // The case that matters: an explicit zero must survive.
        assert_eq!(
            base(&["--minrelaytxfee=0", "--incrementalrelayfee=0.00001"]).minrelaytxfee,
            0,
            "an explicit -minrelaytxfee=0 must not be raised to the incremental fee"
        );
        assert_eq!(base(&["--minrelaytxfee=0"]).minrelaytxfee, 0);

        // Set from the config file rather than the command line: same rule.
        let confdir = tempfile::tempdir().expect("tempdir");
        let conf = confdir.path().join("bitcoin.conf");
        std::fs::write(
            &conf,
            "regtest=1\nminrelaytxfee=0\nincrementalrelayfee=0.00001\n",
        )
        .unwrap();
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--datadir",
                confdir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .expect("config");
        assert_eq!(cfg.minrelaytxfee, 0);
    }

    /// Core reads `blockfilterindex=` (empty) as "on" and hard-errors on a
    /// value it cannot name. Silently disabling the index instead is only
    /// discovered when a light client finds no NODE_COMPACT_FILTERS.
    #[test]
    fn blockfilterindex_matches_core_value_handling() {
        let load = |body: &str| {
            let dir = tempfile::tempdir().expect("tempdir");
            let conf = dir.path().join("bitcoin.conf");
            std::fs::write(&conf, body).unwrap();
            let argv = [
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
            ];
            Config::from_cli(parse_cli(argv).unwrap())
        };

        assert!(
            load("regtest=1\nblockfilterindex=\n")
                .unwrap()
                .blockfilterindex
        );
        assert!(
            load("regtest=1\nblockfilterindex=basic\n")
                .unwrap()
                .blockfilterindex
        );
        assert!(
            load("regtest=1\nblockfilterindex=1\n")
                .unwrap()
                .blockfilterindex
        );
        assert!(
            !load("regtest=1\nblockfilterindex=0\n")
                .unwrap()
                .blockfilterindex
        );

        let err = load("regtest=1\nblockfilterindex=basci\n").unwrap_err();
        assert!(err.contains("Unknown -blockfilterindex value"), "{err}");
    }

    /// An IPv6 literal has to be bracketed before it is joined to a port.
    /// `-bind=::1` used to build `::1:18444`, which parses as nothing and
    /// panicked, so satd could not bind an IPv6 address at all.
    #[test]
    fn ipv6_bind_addresses_are_bracketed() {
        let addr = parse_p2p_bind("::1", 18444).expect("-bind=::1 must resolve");
        assert!(addr.is_ipv6());
        assert_eq!(addr.to_string(), "[::1]:18444");
        assert_eq!(
            parse_p2p_bind("[::1]", 18444).map(|a| a.to_string()),
            Ok("[::1]:18444".into())
        );
        assert_eq!(
            parse_p2p_bind("0.0.0.0", 18444).map(|a| a.to_string()),
            Ok("0.0.0.0:18444".into())
        );
    }

    /// A recognized-but-unsupported Core option on the command line warns and
    /// is skipped, exactly as the same key in bitcoin.conf already did. Before
    /// this, `satd -fallbackfee=0.0002` aborted startup while
    /// `fallbackfee=0.0002` in the file only warned.
    #[test]
    fn unsupported_core_cli_options_warn_instead_of_aborting() {
        let args = normalize_args(
            [
                "satd",
                "-datadir=/tmp/x",
                "-fallbackfee=0.0002",
                "-uacomment=node0",
                "-logtimemicros",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        );
        let (kept, warnings) = filter_unsupported_core_cli_args(args).expect("no fatal key");
        // -uacomment is implemented, so it survives the filter rather than
        // being warned about and dropped.
        assert_eq!(
            kept,
            vec![
                "satd".to_string(),
                "--datadir=/tmp/x".to_string(),
                "--uacomment=node0".to_string(),
            ]
        );
        assert_eq!(warnings.len(), 2, "got: {warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("fallbackfee")));
        // The surviving args must still parse.
        assert!(parse_cli(kept).is_ok());
    }

    /// Core spells a boolean's negation `-nofoo`; classify on the base key so
    /// the negated form of an unsupported option is skipped too.
    #[test]
    fn negated_unsupported_core_option_is_skipped() {
        let args = normalize_args(vec!["satd".to_string(), "-nodebuglogfile".to_string()]);
        let (kept, warnings) = filter_unsupported_core_cli_args(args).expect("no fatal key");
        assert_eq!(kept, vec!["satd".to_string()]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("debuglogfile"), "got: {warnings:?}");
    }

    /// A typo must never be swallowed: dropping `-daatdir=/x` would silently
    /// start the node against the default directory instead of the intended
    /// one. Unrecognized options stay in place so clap rejects them.
    #[test]
    fn typos_are_left_for_clap_to_reject() {
        let args = normalize_args(vec!["satd".to_string(), "-daatdir=/tmp/x".to_string()]);
        let (kept, warnings) = filter_unsupported_core_cli_args(args).expect("no fatal key");
        assert_eq!(
            kept,
            vec!["satd".to_string(), "-daatdir=/tmp/x".to_string()]
        );
        assert!(warnings.is_empty());
        assert!(parse_cli(kept).is_err(), "clap must still reject the typo");
    }

    /// A Core option that is fatal to skip must be fatal on the command line
    /// too. Core treats the file and the command line as one namespace, so if
    /// `i2psam=` in bitcoin.conf refuses to start the node, `-i2psam=`
    /// must as well — otherwise moving the key to a flag silently downgrades
    /// RPC restriction to a warning.
    #[test]
    fn fatal_core_cli_options_abort_like_the_config_file() {
        for flag in ["-i2psam=127.0.0.1:7656", "-i2pacceptincoming=1"] {
            let args = normalize_args(vec!["satd".to_string(), flag.to_string()]);
            let err = filter_unsupported_core_cli_args(args)
                .expect_err("{flag} must be fatal on the command line");
            assert!(err.contains("does not support"), "{flag}: {err}");
        }
    }

    /// The negated form of an option satd *implements* must never be dropped.
    /// Silently discarding it would leave a node the operator believes is
    /// isolated connecting out normally. `-noconnect` is now obeyed (see
    /// `noconnect_is_honoured_like_core`); the rest must still be loud.
    #[test]
    fn negated_supported_option_is_not_silently_dropped() {
        for flag in ["-noonion", "-noproxy"] {
            let args = normalize_args(vec!["satd".to_string(), flag.to_string()]);
            let (kept, warnings) = filter_unsupported_core_cli_args(args).expect("not a fatal key");
            assert!(
                kept.iter()
                    .any(|a| a.contains(flag.trim_start_matches('-'))),
                "{flag} was dropped: kept={kept:?} warnings={warnings:?}"
            );
            assert!(
                warnings.is_empty(),
                "{flag} warned instead of erroring: {warnings:?}"
            );
            assert!(
                parse_cli(kept).is_err(),
                "{flag} must reach clap and be rejected"
            );
        }
    }

    /// `DEBUG_CATEGORIES` is what the `logging` RPC lists, and
    /// `debug_category_target` is what actually maps a category onto a
    /// subsystem. A name in one and not the other is either a category the
    /// RPC advertises and cannot enable, or one satd honours but never
    /// mentions — both of which are the "reports something it did not derive"
    /// defect this list exists to prevent.
    #[test]
    fn debug_categories_all_map() {
        for cat in DEBUG_CATEGORIES {
            assert!(
                debug_category_target(cat).is_some(),
                "{cat} is listed by `logging` but maps to no subsystem"
            );
        }
        assert!(
            DEBUG_CATEGORIES.windows(2).all(|w| w[0] < w[1]),
            "the list must be sorted and free of duplicates"
        );
        // The reverse direction: every category the mapping honours must be
        // listed. Core's full category set is the search space.
        for cat in [
            "addrman",
            "bench",
            "blockstorage",
            "cmpctblock",
            "coindb",
            "estimatefee",
            "http",
            "i2p",
            "leveldb",
            "libevent",
            "lock",
            "mempool",
            "mempoolrej",
            "net",
            "prune",
            "proxy",
            "qt",
            "rand",
            "reindex",
            "rpc",
            "scan",
            "selectcoins",
            "tor",
            "txpackages",
            "txreconciliation",
            "validation",
            "walletdb",
            "zmq",
            "kernel",
            "privatebroadcast",
            // satd-only categories.
            "stratum",
        ] {
            if debug_category_target(cat).is_some() {
                assert!(
                    DEBUG_CATEGORIES.contains(&cat),
                    "{cat} maps to a subsystem but `logging` never lists it"
                );
            }
        }
    }

    /// Tor forwards a hidden service to whatever socket it is pointed at. If
    /// that socket is the clearnet listener, every inbound onion peer arrives
    /// indistinguishable from a genuine local one and inherits any
    /// `-whitelist=127.0.0.1` the operator wrote for a local integration —
    /// `noban` included. Core gives the service its own listener
    /// (`onion_binds`, defaulting to `127.0.0.1:<port+1>`), which is what
    /// lets the accept path tell the two apart.
    #[test]
    fn listenonion_gets_its_own_bind() {
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();

        // No -listenonion: no onion bind, and the clearnet default is intact.
        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, "--port=19000"])
            .expect("starts");
        assert!(
            !cfg.binds.iter().any(|b| b.onion),
            "no -listenonion, no onion bind"
        );

        // -listenonion with no explicit entry: Core's port+1 default.
        let cfg = parse_negation(&[
            "satd",
            "--regtest",
            "--datadir",
            dd,
            "--port=19000",
            "--listenonion=1",
        ])
        .expect("starts");
        let onion: Vec<_> = cfg.binds.iter().filter(|b| b.onion).collect();
        assert_eq!(onion.len(), 1, "exactly one onion bind: {:?}", cfg.binds);
        assert_eq!(onion[0].addr.to_string(), "127.0.0.1:19001");
        // The clearnet listener is still there.
        assert!(cfg.binds.iter().any(|b| !b.onion), "{:?}", cfg.binds);

        // An explicit `=onion` entry wins; no default is added beside it.
        let cfg = parse_negation(&[
            "satd",
            "--regtest",
            "--datadir",
            dd,
            "--listenonion=1",
            "--bind=127.0.0.1:19500=onion",
        ])
        .expect("starts");
        let onion: Vec<_> = cfg.binds.iter().filter(|b| b.onion).collect();
        assert_eq!(onion.len(), 1, "{:?}", cfg.binds);
        assert_eq!(onion[0].addr.to_string(), "127.0.0.1:19500");

        // An operator who already bound port+1 keeps it: adding a second
        // listener on the same address would turn a working config into a
        // duplicate-binding startup error.
        let cfg = parse_negation(&[
            "satd",
            "--regtest",
            "--datadir",
            dd,
            "--port=19000",
            "--listenonion=1",
            "--bind=127.0.0.1:19001",
        ])
        .expect("an already-bound port+1 must not become a startup error");
        assert_eq!(
            cfg.binds
                .iter()
                .filter(|b| b.addr.to_string() == "127.0.0.1:19001")
                .count(),
            1,
            "{:?}",
            cfg.binds
        );

        // With -listen=0 there is no accept loop to serve it, so no phantom
        // bind is invented.
        let cfg = parse_negation(&[
            "satd",
            "--regtest",
            "--datadir",
            dd,
            "--listenonion=1",
            "--listen=0",
        ])
        .expect("starts");
        assert!(!cfg.binds.iter().any(|b| b.onion), "{:?}", cfg.binds);
    }

    #[test]
    fn test_config_file_parse() {
        let content = r#"
# Global settings
rpcuser=alice
rpcpassword=secret

[regtest]
rpcport=18443
listen=0

[main]
rpcport=8332
"#;
        let cf = ConfigFile::parse(content).unwrap();
        assert_eq!(cf.global.get("rpcuser").unwrap().last().unwrap(), "alice");
        assert_eq!(
            cf.sections
                .get("regtest")
                .unwrap()
                .get("rpcport")
                .unwrap()
                .last()
                .unwrap(),
            "18443"
        );
        assert_eq!(
            cf.sections
                .get("main")
                .unwrap()
                .get("rpcport")
                .unwrap()
                .last()
                .unwrap(),
            "8332"
        );
    }

    #[test]
    fn test_config_file_bare_keys_are_refused() {
        // Core refuses a key without `=`; see
        // `a_line_without_equals_is_a_parse_error`.
        assert!(ConfigFile::parse("listen\nserver\n").is_err());
    }

    #[test]
    fn test_default_ports() {
        assert_eq!(default_rpc_port(Chain::Regtest), 18443);
        assert_eq!(default_rpc_port(Chain::Main), 8332);
        assert_eq!(default_p2p_port(Chain::Regtest), 18444);
    }

    #[test]
    fn rpc_admission_keys_recognized() {
        // A Core-shaped config carrying `-rpcthreads` / `-rpcworkqueue` (and
        // satd's events gRPC caps) must parse rather than hit the
        // unknown-key hard error — that rejection was the Core-compat gap
        // this change closes.
        for key in [
            "rpcthreads",
            "rpcworkqueue",
            "eventsgrpcmaxconns",
            "eventsgrpcmaxsubscriptions",
        ] {
            assert!(is_known_config_key(key), "{key} should be a known key");
        }
        let content = "rpcthreads=8\nrpcworkqueue=128\n";
        let cf = ConfigFile::parse(content)
            .expect("config carrying rpcthreads/rpcworkqueue should parse");
        assert_eq!(cf.global.get("rpcthreads").unwrap().last().unwrap(), "8");
        assert_eq!(
            cf.global.get("rpcworkqueue").unwrap().last().unwrap(),
            "128"
        );
    }

    #[test]
    fn rpc_admission_defaults_match_core() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        // Bitcoin Core's defaults.
        assert_eq!(cfg.rpc_threads, 16);
        assert_eq!(cfg.rpc_workqueue, 64);
        // satd's events gRPC defaults.
        assert_eq!(cfg.events_grpc_max_conns, 64);
        assert_eq!(cfg.events_grpc_max_subscriptions, 256);
        // streamws cap defaults.
        assert_eq!(cfg.streamws_max_conns, 256);
        assert_eq!(cfg.streamws_max_subscriptions, 256);
        assert_eq!(cfg.streamws_max_message_bytes, 262_144);
        // Script-prefix watch granularity defaults (§7.5).
        assert_eq!(cfg.stream_prefix_min_bits, 8);
        assert_eq!(cfg.stream_prefix_max_bits, 32);
    }

    /// Parse `argv` into a heap-allocated `Config`. `CliArgs` and `Config`
    /// are each several KiB, and a test holding a few of them inline sits
    /// at the edge of the 2 MiB test-thread stack (#1002).
    #[inline(never)]
    fn parse_boxed(argv: &[&str]) -> Box<Config> {
        let cli = Box::new(parse_cli(argv).unwrap());
        Box::new(Config::from_cli(*cli).unwrap())
    }

    #[test]
    fn health_alert_threshold_defaults_and_parsing() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Defaults come from the single source of truth in `node::health`, so
        // the config layer and the detector can never disagree about them.
        let cfg = parse_boxed(&[
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
        ]);
        assert_eq!(cfg.alert_disk_free_mb, 10_240);
        assert_eq!(cfg.alert_mempool_full_pct, 90);
        // Three defaults are network-dependent, all because the alert would
        // otherwise fire on the network behaving exactly as designed.
        //
        // A regtest node normally runs with no peers at all, reorgs on purpose
        // and constantly — competing-chain and `invalidateblock` tests are the
        // point of the harness — and only has blocks when a test mines them, so
        // an idle chain is its resting state rather than a stall.
        assert_eq!(
            cfg.alert_tip_stall_seconds, 0,
            "regtest only has blocks on demand"
        );
        assert_eq!(
            cfg.alert_peer_floor, 0,
            "regtest defaults the peer floor off"
        );
        assert_eq!(cfg.alert_reorg_depth, 0, "regtest reorgs deliberately");

        // ...all armed where the condition really does mean something is
        // wrong.
        let cfg_mainnet = parse_boxed(&["satd", "--datadir", dir.path().to_str().unwrap()]);
        assert_eq!(
            cfg_mainnet.alert_tip_stall_seconds, 3_600,
            "mainnet keeps the hour"
        );
        assert_eq!(cfg_mainnet.alert_peer_floor, 3, "mainnet keeps the floor");
        assert_eq!(
            cfg_mainnet.alert_reorg_depth, 3,
            "3 deep is an incident on mainnet"
        );

        // Test networks reorg a few blocks deep as an ordinary consequence of
        // thin hashrate. Paging on that trains the operator to ignore the
        // alert, which costs them the mainnet one too — so the floor is raised
        // rather than defaulted to mainnet's sensitivity.
        let cfg_signet = parse_boxed(&[
            "satd",
            "--signet",
            "--datadir",
            dir.path().to_str().unwrap(),
        ]);
        assert_eq!(
            cfg_signet.alert_reorg_depth, 10,
            "signet does not page on routine reorgs"
        );
        assert_eq!(
            cfg_signet.alert_peer_floor, 3,
            "but signet is a real network with peers"
        );
        // A stall is not an ordinary property of a thin-hashrate chain the way
        // a shallow reorg is, so the hour holds on the test networks.
        assert_eq!(
            cfg_signet.alert_tip_stall_seconds, 3_600,
            "and it should still make blocks"
        );

        // Explicit CLI values parse through, including 0 (= detector off),
        // which must not be swallowed by the `unwrap_or(default)`.
        let cfg = parse_boxed(&[
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--alerttipstallseconds",
            "7200",
            "--alertdiskfreemb",
            "0",
            "--alertmempoolfullpct",
            "75",
            "--alertpeerfloor",
            "0",
            "--alertreorgdepth",
            "6",
        ]);
        assert_eq!(cfg.alert_tip_stall_seconds, 7_200);
        assert_eq!(cfg.alert_disk_free_mb, 0, "0 must disable, not fall back");
        assert_eq!(cfg.alert_mempool_full_pct, 75);
        assert_eq!(cfg.alert_peer_floor, 0, "0 must disable, not fall back");
        assert_eq!(cfg.alert_reorg_depth, 6);
    }

    /// The CHECKSIGMUX prototype's `-test=checksigmux`: accepted on regtest
    /// with `-consensus=rust` only. Under any other engine it is refused,
    /// since libbitcoinkernel does not know the rules; off regtest it is
    /// refused as every `-test` option is.
    #[test]
    fn test_checksigmux_needs_regtest_and_the_rust_engine() {
        let dir = tempfile::tempdir().expect("tempdir");
        let with = |args: &[&str]| {
            let mut argv = vec!["satd", "--datadir", dir.path().to_str().unwrap()];
            argv.extend_from_slice(args);
            Config::from_cli(parse_cli(argv).unwrap())
        };
        assert!(!with(&["--regtest"]).unwrap().regtest_checksigmux);
        let cfg = with(&["--regtest", "--test=checksigmux", "--consensus=rust"]).unwrap();
        assert!(cfg.regtest_checksigmux && !cfg.regtest_bip54 && !cfg.test_addrman);
        for engine in [None, Some("cpp"), Some("cpp-shadow"), Some("rust-shadow")] {
            let flag;
            let mut args = vec!["--regtest", "--test=checksigmux"];
            if let Some(e) = engine {
                flag = format!("--consensus={e}");
                args.push(&flag);
            }
            let Err(err) = with(&args) else {
                panic!("{engine:?}: accepted")
            };
            assert!(
                err.contains("requires -consensus=rust"),
                "{engine:?}: {err}"
            );
        }
        let Err(err) = with(&["--test=checksigmux", "--consensus=rust"]) else {
            panic!("accepted off regtest")
        };
        assert!(err.contains("only be used with regtest"), "{err}");
    }

    /// `-checksigmuxrelay`: scheme names, repeatable or comma-separated, or
    /// `none`; only with `-test=checksigmux`.
    #[test]
    fn checksigmuxrelay_takes_scheme_names_under_the_switch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let with = |args: &[&str]| {
            let mut argv = vec![
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--regtest",
                "--consensus=rust",
            ];
            argv.extend_from_slice(args);
            Config::from_cli(parse_cli(argv).unwrap())
        };
        let on = "--test=checksigmux";
        assert_eq!(with(&[on]).unwrap().checksigmux_relay, None);
        let cfg = with(&[
            on,
            "--checksigmuxrelay=bip340,shrincs",
            "--checksigmuxrelay=p521",
        ])
        .unwrap();
        assert_eq!(cfg.checksigmux_relay, Some(vec![0x02, 0xe4, 0xe3]));
        let cfg = with(&[on, "--checksigmuxrelay=none"]).unwrap();
        assert_eq!(cfg.checksigmux_relay, Some(vec![]));
        let Err(err) = with(&[on, "--checksigmuxrelay=ed25519"]) else {
            panic!("an unknown scheme accepted")
        };
        assert!(err.contains("unknown scheme \"ed25519\""), "{err}");
        let Err(err) = with(&["--checksigmuxrelay=bip340"]) else {
            panic!("accepted without the switch")
        };
        assert!(err.contains("requires -test=checksigmux"), "{err}");
    }

    /// Core's `-test=addrman`: accepted on regtest (it was refused by name),
    /// refused elsewhere with Core's message, as every `-test` option is.
    /// `reindex_after_failure_noninteractive_yes` is still refused.
    #[test]
    fn test_addrman_is_accepted_on_regtest_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let with = |args: &[&str]| {
            let mut argv = vec!["satd", "--datadir", dir.path().to_str().unwrap()];
            argv.extend_from_slice(args);
            Config::from_cli(parse_cli(argv).unwrap())
        };
        assert!(!with(&["--regtest"]).unwrap().test_addrman);
        let cfg = with(&["--regtest", "--test=addrman"]).unwrap();
        assert!(cfg.test_addrman && !cfg.regtest_bip94 && !cfg.regtest_bip54);
        let cfg = with(&["--regtest", "--test=addrman", "--test=bip94"]).unwrap();
        assert!(cfg.test_addrman && cfg.regtest_bip94);
        let err = with(&["--signet", "--test=addrman"]).unwrap_err();
        assert!(
            err.contains("-test=<option> can only be used with regtest"),
            "{err}"
        );
        let err = with(&[
            "--regtest",
            "--test=reindex_after_failure_noninteractive_yes",
        ])
        .unwrap_err();
        assert!(err.contains("does not support"), "{err}");
    }

    /// Core's `-testactivationheight=name@height` (#548): regtest-only,
    /// repeatable, five deployment names, last value wins per name.
    #[test]
    fn testactivationheight_parses_and_is_regtest_only() {
        use node::validation::script::TestActivationOverrides;
        let dir = tempfile::tempdir().expect("tempdir");
        let with = |args: &[&str]| {
            let mut argv = vec!["satd", "--datadir", dir.path().to_str().unwrap()];
            argv.extend_from_slice(args);
            Config::from_cli(parse_cli(argv).unwrap())
        };

        // Unset: no overrides.
        assert_eq!(
            with(&["--regtest"]).unwrap().test_activation_overrides,
            None
        );

        // Repeatable; each name moves its own deployment.
        let cfg = with(&[
            "--regtest",
            "--testactivationheight=segwit@500",
            "--testactivationheight=csv@432",
        ])
        .unwrap();
        assert_eq!(
            cfg.test_activation_overrides,
            Some(TestActivationOverrides {
                segwit: Some(500),
                csv: Some(432),
                ..Default::default()
            })
        );

        // A repeated name takes the last value (Core's map overwrite).
        let cfg = with(&[
            "--regtest",
            "--testactivationheight=segwit@500",
            "--testactivationheight=segwit@700",
        ])
        .unwrap();
        assert_eq!(cfg.test_activation_overrides.unwrap().segwit, Some(700));

        // Malformed values are startup errors, mirroring Core's messages.
        let err = with(&["--regtest", "--testactivationheight=segwit"]).unwrap_err();
        assert!(err.contains("Invalid format"), "{err}");
        let err = with(&["--regtest", "--testactivationheight=segwit@twelve"]).unwrap_err();
        assert!(err.contains("Invalid height value"), "{err}");
        let err = with(&["--regtest", "--testactivationheight=taproot@1"]).unwrap_err();
        assert!(err.contains("Invalid name"), "{err}");

        // Core parses the height as int32_t: negatives, >= INT_MAX, and a
        // leading '+' (rejected by its from_chars parse) are all invalid.
        for bad in [
            "segwit@-1",
            "segwit@2147483647",
            "segwit@99999999999",
            "segwit@+5",
        ] {
            let err = with(&["--regtest", &format!("--testactivationheight={bad}")]).unwrap_err();
            assert!(err.contains("Invalid height value"), "{bad}: {err}");
        }
        // One below INT_MAX is the largest Core accepts.
        let cfg = with(&["--regtest", "--testactivationheight=segwit@2147483646"]).unwrap();
        assert_eq!(
            cfg.test_activation_overrides.unwrap().segwit,
            Some(2147483646)
        );

        // Off regtest Core never reads the key (ReadRegTestArgs runs only for
        // the regtest branch), so satd warns and ignores rather than refusing
        // to start — a shared bitcoin.conf must not break a mainnet node.
        let cfg = with(&["--signet", "--testactivationheight=segwit@500"]).unwrap();
        assert_eq!(cfg.test_activation_overrides, None);
    }

    /// Core's `GetArgs` returns command-line values first and config-file
    /// values after, then assigns each into a per-deployment map: both
    /// sources apply, and for one name the config file wins.
    #[test]
    fn testactivationheight_merges_cli_and_config_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf = dir.path().join("bitcoin.conf");
        std::fs::write(
            &conf,
            "regtest=1
[regtest]
testactivationheight=csv@200
testactivationheight=segwit@900
",
        )
        .unwrap();
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
                "--testactivationheight=segwit@100",
                "--testactivationheight=bip34@7",
            ])
            .unwrap(),
        )
        .unwrap();
        let o = cfg.test_activation_overrides.expect("overrides");
        // CLI-only name survives, file-only name survives, and for the name
        // in both the file value wins (it is assigned last).
        assert_eq!(o.bip34, Some(7));
        assert_eq!(o.csv, Some(200));
        assert_eq!(o.segwit, Some(900));
    }

    #[test]
    fn uacomment_accumulates_across_the_command_line_and_the_config_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf = dir.path().join("bitcoin.conf");
        std::fs::write(&conf, "regtest=1\nuacomment=fromfile\n").unwrap();

        // Core's GetSettingsList walks the command line and then the config
        // file, stopping early only for a negated or forced setting, so a
        // list-valued option takes both sources. An earlier draft had the
        // command line replace the file wholesale, which silently dropped the
        // operator's config-file label whenever a wrapper appended one flag.
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
                "--uacomment=fromcli",
            ])
            .unwrap(),
        )
        .unwrap();
        assert!(
            cfg.user_agent.ends_with("(fromcli; fromfile)/"),
            "command line first, then config file: {}",
            cfg.user_agent
        );

        // Either source alone still works.
        let file_only = Config::from_cli(
            parse_cli([
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .unwrap();
        assert!(
            file_only.user_agent.ends_with("(fromfile)/"),
            "{}",
            file_only.user_agent
        );
    }

    /// `mocktime=` in `bitcoin.conf` reaches `Config::mocktime`, as it does in
    /// Bitcoin Core. It used to be a warn-and-skip key, so the file spelling
    /// was dropped before the resolver could read it.
    #[test]
    fn mocktime_from_config_file() {
        for body in [
            "regtest=1\n[regtest]\nmocktime=1700000000\n",
            "regtest=1\nmocktime=1700000000\n",
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let conf = dir.path().join("bitcoin.conf");
            std::fs::write(&conf, body).unwrap();
            let argv = [
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
            ];
            let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
            assert_eq!(cfg.mocktime, Some(1_700_000_000), "conf body {body:?}");
        }
    }

    /// The config-file spelling resolves through the same path.
    #[test]
    fn testactivationheight_from_config_file() {
        use node::validation::script::TestActivationOverrides;
        let dir = tempfile::tempdir().expect("tempdir");
        let conf = dir.path().join("bitcoin.conf");
        std::fs::write(
            &conf,
            "regtest=1
[regtest]
testactivationheight=segwit@500
testactivationheight=bip34@2
",
        )
        .unwrap();
        let argv = [
            "satd",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--conf",
            conf.to_str().unwrap(),
        ];
        let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
        assert_eq!(
            cfg.test_activation_overrides,
            Some(TestActivationOverrides {
                segwit: Some(500),
                bip34: Some(2),
                ..Default::default()
            })
        );
    }

    /// `-connect=` pins the node to exactly the peers named and turns off both
    /// DNS seeding and the fixed seeds, so the stock floor of 3 would raise a
    /// warning that nothing on the node could ever clear — and it would land in
    /// `getblockchaininfo.warnings`, which wallet software renders to end users.
    /// The declared peer count is the floor.
    #[test]
    fn the_peer_floor_default_follows_the_connect_list() {
        let dir = tempfile::tempdir().expect("tempdir");
        let with = |args: &[&str]| {
            let mut argv = vec!["satd", "--datadir", dir.path().to_str().unwrap()];
            argv.extend_from_slice(args);
            Config::from_cli(parse_cli(argv).unwrap()).unwrap()
        };

        // One trusted upstream: a floor of 1 is the most this node can ever
        // satisfy, and it still alerts if that peer goes away.
        assert_eq!(with(&["--connect", "10.0.0.5:8333"]).alert_peer_floor, 1);
        assert_eq!(
            with(&["--connect", "10.0.0.5:8333", "--connect", "10.0.0.6:8333"]).alert_peer_floor,
            2,
        );

        // Capped, not merely mirrored: past the stock floor the ordinary
        // threshold governs, so a node wired to eight peers is not held to
        // needing all eight.
        let many: Vec<&str> = vec![
            "--connect",
            "10.0.0.1:8333",
            "--connect",
            "10.0.0.2:8333",
            "--connect",
            "10.0.0.3:8333",
            "--connect",
            "10.0.0.4:8333",
        ];
        assert_eq!(
            with(&many).alert_peer_floor,
            3,
            "the cap is the stock floor"
        );

        // An explicit value still wins over the derived default, in both
        // directions.
        assert_eq!(
            with(&["--connect", "10.0.0.5:8333", "--alertpeerfloor", "0"]).alert_peer_floor,
            0,
            "explicit 0 disables even with -connect set",
        );
        assert_eq!(
            with(&["--connect", "10.0.0.5:8333", "--alertpeerfloor", "5"]).alert_peer_floor,
            5,
        );

        // Regtest stays off regardless: -connect there is routine, and the
        // network default already answered this question.
        assert_eq!(
            with(&["--regtest", "--connect", "10.0.0.5:8333"]).alert_peer_floor,
            0,
        );

        // The config file is the same path — this is where a -connect node's
        // settings actually live.
        let conf = dir.path().join("connect-floor.conf");
        std::fs::write(&conf, "connect=10.0.0.5:8333\nconnect=10.0.0.6:8333\n").unwrap();
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg.connect.len(),
            2,
            "the fixture must actually take effect"
        );
        assert_eq!(
            cfg.alert_peer_floor, 2,
            "connect= from bitcoin.conf counts too"
        );
    }

    #[test]
    fn health_alert_keys_are_known_and_parse_from_the_config_file() {
        for key in [
            "alerttipstallseconds",
            "alertdiskfreemb",
            "alertmempoolfullpct",
            "alertpeerfloor",
            "alertreorgdepth",
        ] {
            assert!(is_known_config_key(key), "{key} should be a known key");
        }
        let cf = ConfigFile::parse("alerttipstallseconds=120\nalertpeerfloor=1\n")
            .expect("alert threshold keys should parse from bitcoin.conf");
        assert_eq!(
            cf.global
                .get("alerttipstallseconds")
                .unwrap()
                .last()
                .unwrap(),
            "120"
        );
        assert_eq!(
            cf.global.get("alertpeerfloor").unwrap().last().unwrap(),
            "1"
        );
    }

    #[test]
    fn policy_engine_config_defaults_and_parsing() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Defaults: no policy file, 50 MB quarantine budget.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(cfg.policyfile.is_none());
        assert_eq!(cfg.quarantinemempool, 50);

        // Explicit values parse through.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--policyfile",
            "/etc/satd/policy.conf",
            "--quarantinemempool",
            "200",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(
            cfg.policyfile.as_deref(),
            Some(std::path::Path::new("/etc/satd/policy.conf"))
        );
        assert_eq!(cfg.quarantinemempool, 200);
    }

    #[test]
    fn policyfile_must_be_absolute() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--policyfile",
            "relative/policy.conf",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("policyfile") && err.contains("absolute"),
            "expected an absolute-path error, got: {err}"
        );
    }

    #[test]
    fn rpc_readonly_listener_disabled_by_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        // Opt-in: no read-only listener unless -rpcreadonlybind is set.
        assert!(cfg.rpc_readonly_bind.is_empty());
        assert_eq!(cfg.rpc_readonly_port, 8330);
        // Admission budget defaults to the main listener's.
        assert_eq!(cfg.rpc_readonly_threads, cfg.rpc_threads);
        assert_eq!(cfg.rpc_readonly_workqueue, cfg.rpc_workqueue);
    }

    #[test]
    fn rpc_readonly_listener_cli_enables_and_overrides() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--rpcreadonlybind",
            "127.0.0.1",
            "--rpcreadonlyport",
            "9330",
            "--rpcreadonlythreads",
            "32",
            "--rpcreadonlyworkqueue",
            "256",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.rpc_readonly_bind.len(), 1);
        // The port-less bind picked up -rpcreadonlyport.
        assert_eq!(cfg.rpc_readonly_bind[0].port(), 9330);
        assert!(cfg.rpc_readonly_bind[0].ip().is_loopback());
        assert_eq!(cfg.rpc_readonly_threads, 32);
        assert_eq!(cfg.rpc_readonly_workqueue, 256);
    }

    #[test]
    fn rpc_readonly_nonloopback_requires_allowip() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A non-loopback read-only bind with no allowlist must be rejected,
        // mirroring the main listener's accidental-exposure guard.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--rpcreadonlybind",
            "0.0.0.0:9330",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(err.contains("rpcreadonlyallowip"), "got: {err}");
    }

    /// `-rpcservertimeout` and `-peertimeout` from the file, not just the
    /// command line: an unknown key is dropped with a warning, which left
    /// every RPC connection on the 30-second default however the operator
    /// (or the Core functional framework, which writes 99000) set it.
    #[test]
    fn server_and_peer_timeouts_come_from_the_config_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf = dir.path().join("bitcoin.conf");
        std::fs::write(
            &conf,
            "regtest=1\n[regtest]\nrpcservertimeout=99000\npeertimeout=7\n",
        )
        .unwrap();
        let argv = [
            "satd",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--conf",
            conf.to_str().unwrap(),
        ];
        let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
        assert_eq!(
            cfg.rpc_server_timeout,
            Some(std::time::Duration::from_secs(99_000))
        );
        assert_eq!(cfg.peertimeout, 7);
        assert!(is_known_config_key("rpcservertimeout"));
        assert!(is_known_config_key("peertimeout"));
    }

    /// Core: `peertimeout must be a positive integer.`
    #[test]
    fn a_non_positive_peertimeout_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let argv = [
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--peertimeout=0",
        ];
        let err = Config::from_cli(parse_cli(argv).unwrap()).unwrap_err();
        assert_eq!(err, "peertimeout must be a positive integer.");
    }

    #[test]
    fn rpc_readonly_keys_recognized_in_config_file() {
        // A Core-shaped config carrying the read-only keys must load, not
        // hard-error (satd rejects unknown keys).
        for key in [
            "rpcreadonlybind",
            "rpcreadonlyport",
            "rpcreadonlyallowip",
            "rpcreadonlythreads",
            "rpcreadonlyworkqueue",
            "rpcreadonlytlsbind",
            "rpcreadonlytlscert",
            "rpcreadonlytlskey",
            "rpcreadonlymtls",
            "rpcreadonlymtlsclientca",
            "rpcreadonlymtlsclientallow",
        ] {
            assert!(is_known_config_key(key), "{key} must be a known config key");
        }
    }

    #[test]
    fn rpc_readonly_tls_partial_config_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        // TLS bind without cert/key must be rejected, mirroring -rpctlsbind.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--rpcreadonlytlsbind",
            "127.0.0.1:9443",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("rpcreadonlytlscert") && err.contains("rpcreadonlytlskey"),
            "got: {err}"
        );
    }

    #[test]
    fn rpc_readonly_mtls_requires_tls_bind_and_ca() {
        let dir = tempfile::tempdir().expect("tempdir");
        // mTLS without a TLS bind is rejected.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--rpcreadonlymtls",
            "true",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(err.contains("rpcreadonlytlsbind"), "got: {err}");
    }

    #[test]
    fn rpc_readonly_mtls_clientallow_requires_mtls() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--rpcreadonlymtlsclientallow",
            "CN=foo",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(err.contains("rpcreadonlymtls"), "got: {err}");
    }

    #[test]
    fn rpc_admission_cli_overrides() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--rpcthreads",
            "8",
            "--rpcworkqueue",
            "128",
            "--events-grpc-max-conns",
            "10",
            "--events-grpc-max-subscriptions",
            "20",
            "--streamws-max-conns",
            "30",
            "--streamws-max-subscriptions",
            "40",
            "--streamws-max-message-bytes",
            "50000",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.rpc_threads, 8);
        assert_eq!(cfg.rpc_workqueue, 128);
        assert_eq!(cfg.events_grpc_max_conns, 10);
        assert_eq!(cfg.events_grpc_max_subscriptions, 20);
        assert_eq!(cfg.streamws_max_conns, 30);
        assert_eq!(cfg.streamws_max_subscriptions, 40);
        assert_eq!(cfg.streamws_max_message_bytes, 50_000);
    }

    #[test]
    fn api_threads_default_and_override() {
        // Default: max(2, cores/4), and never below the floor of 2.
        assert!(default_api_threads() >= 2, "API thread floor is 2");
        assert!(
            is_known_config_key("apithreads"),
            "apithreads must be known"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ])
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.api_threads, default_api_threads());

        // CLI override (kebab `--api-threads`), with the >=1 clamp.
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--api-threads",
                "3",
            ])
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.api_threads, 3);

        // A pathological value is clamped to the ceiling, not passed to the
        // runtime builder (which would fail to spawn the threads and panic
        // the daemon at boot).
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--api-threads",
                "1000000000",
            ])
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.api_threads, 1024);

        // Config-file form (`apithreads`) is accepted, not rejected.
        assert!(
            ConfigFile::parse("apithreads=6\n").is_ok(),
            "apithreads config key should parse"
        );
    }

    #[test]
    fn test_config_from_cli_regtest() {
        let cli = CliArgs {
            regtest: Some(true),
            testnet: Some(false),
            signet: Some(false),
            testnet4: None,
            testnet5: None,
            chain: None,
            blocksdir: None,
            signetseednode: Vec::new(),
            signetchallenge: Vec::new(),
            maxtipage: None,
            chain_work_args: ChainWorkArgs::default(),
            policy_size_args: PolicySizeArgs::default(),
            addrindex_args: AddrIndexArgs::default(),
            tx_announce_args: TxAnnounceArgs::default(),
            opreturn_prune_args: OpReturnPruneArgs::default(),
            nap_args: NapArgs::default(),
            peer_survey_args: PeerSurveyArgs::default(),
            crawl_args: CrawlArgs::default(),
            alt_slot_args: AltSlotArgs::default(),
            peertimeout: None,
            cjdnsreachable: None,
            datadir: Some(PathBuf::from("/tmp/satd-test")),
            conf: None,
            includeconf: Vec::new(),
            rpcport: None,
            rpcuser: None,
            rpcpassword: None,
            rpcthreads: None,
            rpcworkqueue: None,
            rpcservertimeout: None,
            apithreads: None,
            rpcbind: Vec::new(),
            rpcallowip: Vec::new(),
            rpcreadonlybind: Vec::new(),
            rpcreadonlyport: None,
            rpcreadonlyallowip: Vec::new(),
            rpcreadonlythreads: None,
            rpcreadonlyworkqueue: None,
            rpcreadonlytlsbind: None,
            rpcreadonlytlscert: None,
            rpcreadonlytlskey: None,
            rpcreadonlymtls: None,
            rpcreadonlymtlsclientca: None,
            rpcreadonlymtlsclientallow: Vec::new(),
            rpcauth: Vec::new(),
            rpc_whitelist_args: RpcWhitelistArgs::default(),
            zmq_pub_args: ZmqPubArgs::default(),
            authfile: None,
            rpcauthbearer: None,
            rpccookiefile: None,
            rpccookieperms: None,
            rpctlsbind: None,
            rpctlscert: None,
            rpctlskey: None,
            rpcmtls: None,
            rpcmtlsclientca: None,
            rpcmtlsclientallow: vec![],
            rpcdisableauth: None,
            rpctlshandshaketimeout: None,
            listen: None,
            blocksonly: None,
            v2transport: None,
            v2only: None,
            port: None,
            connect: vec![],
            externalip: vec![],
            whitelist: vec![],
            whitebind: vec![],
            asmap: None,
            countryfile: None,
            assumevalid: None,
            assumevalidage: None,
            stopatheight: None,
            testactivationheight: Vec::new(),
            test: Vec::new(),
            checksigmuxrelay: Vec::new(),
            vbparams: Vec::new(),
            mocktime: None,
            mempoolfullrbf: None,
            maxmempool: None,
            quarantinemempool: None,
            policyfile: None,
            minrelaytxfee: None,
            incrementalrelayfee: None,
            dustrelayfee: None,
            datacarriersize: None,
            datacarrier: None,
            mempoolexpiry: None,
            persistmempool: None,
            permitbaremultisig: None,
            acceptnonstdtxn: None,
            allowdangerousfilters: None,
            networkactive: None,
            txindex: None,
            addressindex: None,
            silentpaymentindex: None,
            esplora: None,
            esplorabind: None,
            esploratlsbind: None,
            esploratlscert: None,
            esploratlskey: None,
            esploramtls: None,
            esploramtlsclientca: None,
            esploramtlsclientallow: vec![],
            esploraprefix: None,
            esploracors: vec![],
            esplorarequesttimeout: None,
            esploramaxconns: None,
            esplorasseconns: None,
            esploramaxsockets: None,
            esploraproxyprotocol: None,
            esploraratelimit: None,
            esploramaxinflightperclient: None,
            esploramaxsseperclient: None,
            esploraproxybind: vec![],
            esploraproxyauth: None,
            broadcastratelimit: None,
            broadcastratelimittotal: None,
            esploraauth: None,
            esploracookiefile: None,
            esploraauthbearer: None,
            esplorauserpass: None,
            electrum: None,
            electrumbind: None,
            electrumtlsbind: None,
            electrumtlscert: None,
            electrumtlskey: None,
            electrummtls: None,
            electrummtlsclientca: None,
            electrummtlsclientallow: vec![],
            electrummaxconns: None,
            electrummaxconnsperip: None,
            electrumproxyprotocol: None,
            electrumratelimit: None,
            electrummaxsubsperclient: None,
            electrumproxybind: vec![],
            electrummaxsubsperconn: None,
            electrumrequesttimeout: None,
            electrumidletimeout: None,
            electrummaxbatchrequests: None,
            electrummaxreplybytes: None,
            electrummaxbroadcastpackagetxs: None,
            electrumfeehistogramttl: None,
            electrumbanner: None,
            electrumservername: None,
            stratum_args: StratumArgs::default(),
            blockfilterindex: None,
            coinstatsindex: None,
            txospenderindex: None,
            peerblockfilters: None,
            prune: None,
            reindex: Some(false),
            reindex_chainstate: Some(false),
            blocksxor: None,
            checkblockindex: None,
            fastprune: None,
            upgradechainstate: None,
            maxconnections: None,
            maxinboundperip: None,
            inboundrelaypercent: None,
            blockreconstructionextratxn: None,
            compact_prefill_args: CompactPrefillArgs::default(),
            maxuploadtarget: None,
            bind: Vec::new(),
            timeout: None,
            addnode: vec![],
            uacomment: vec![],
            seednode: vec![],
            dns: None,
            dnsseed: None,
            discover: None,
            forcednsseed: None,
            fixedseeds: None,
            bantime: None,
            rebroadcastinterval: None,
            broadcastconfirmpeers: None,
            blockmaxweight: None,
            blockmintxfee: None,
            blockversion: None,
            pid: None,
            server: Some(false),
            daemon: Some(false),
            dbcache: None,
            prefetchworkers: None,
            par: None,
            proxy: None,
            proxyrandomize: None,
            privatebroadcast: None,
            onion: None,
            torcontrol: None,
            torpassword: None,
            listenonion: None,
            onlynet: vec![],
            deprecatedrpc: vec![],
            mcp: Some(false),
            mcpport: None,
            mcpbind: None,
            mcpcert: None,
            mcpkey: None,
            mcpmtls: None,
            mcpmtlsclientca: None,
            mcpmtlsclientallow: Vec::new(),
            mcpauth: None,
            mcpallowremote: None,
            mcpallowedhost: Vec::new(),
            metricsport: None,
            metricsbind: None,
            metricstlsbind: None,
            metricstlscert: None,
            metricstlskey: None,
            metricsmtls: None,
            metricsmtlsclientca: None,
            metricsmtlsclientallow: vec![],
            statuspage: None,
            statusadvertise: Vec::new(),
            maxahead: None,
            maxopenfiles: None,
            storageprofile: None,
            rocksdbbackgroundjobs: None,
            rocksdbsubcompactions: None,
            rocksdbwalmb: None,
            compactiondiagintervalsecs: None,
            ibdl0pauseat: None,
            compactionintervalsecs: None,
            compactionl0at: None,
            stallwatchdogsecs: None,
            stallabortsecs: None,
            consensus: None,
            shadowqueuesize: None,
            shadowqueuemb: None,
            shadowworkers: None,
            rpcextendederrors: Some(false),
            maxshutdownsecs: None,
            rpcdefaultunits: None,
            log_format: None,
            logtimestamps: None,
            logthreadnames: None,
            logsourcelocations: None,
            loglevel: vec![],
            checkpoints: None,
            allowignoredconf: None,
            whitelistrelay: None,
            whitelistforcerelay: None,
            debug: vec![],
            debugexclude: vec![],
            profile: None,
            blocknotify: None,
            alertnotify: None,
            startupnotify: None,
            shutdownnotify: None,
            reorg_webhook: None,
            reorg_webhook_secret: None,
            alertfile: None,
            alert_tip_stall_seconds: None,
            alert_disk_free_mb: None,
            alert_mempool_full_pct: None,
            alert_peer_floor: None,
            alert_reorg_depth: None,
            fast_start: None,
            fast_start_sha256: None,
            events_node_id: None,
            events_region: None,
            events_grpc_bind: None,
            events_grpc_local_bind: vec![],
            events_grpc_allow_remote: Some(false),
            events_grpc_auth: None,
            events_grpc_max_conns: None,
            events_grpc_max_subscriptions: None,
            events_grpc_tls_cert: None,
            events_grpc_tls_key: None,
            events_grpc_mtls: None,
            events_grpc_mtls_client_ca: None,
            events_grpc_mtls_client_allow: vec![],
            events_grpc_tls_handshake_timeout: None,
            streamws_bind: None,
            streamws_allow_remote: Some(false),
            streamws_auth: None,
            streamws_max_conns: None,
            streamws_max_sockets: None,
            streamws_max_subscriptions: None,
            streamws_max_message_bytes: None,
            stream_max_resync_blocks: None,
            stream_prefix_min_bits: None,
            stream_prefix_max_bits: None,
            stream_prevout_meta: None,
            events_zmq_bind: None,
            events_zmq_hashtx: None,
            events_zmq_hashblock: None,
            events_zmq_mpevict: None,
            events_zmq_mpreplace: None,
            events_zmq_mpconfirm: None,
            events_zmq_nodeevent: None,
        };
        let config = Config::from_cli(cli).unwrap();
        assert_eq!(config.chain, Chain::Regtest);
        assert_eq!(config.rpcport, 18443);
        assert_eq!(
            config.network_datadir(),
            PathBuf::from("/tmp/satd-test/regtest")
        );
        assert!(config.mempoolfullrbf); // full RBF on by default
    }

    #[test]
    fn blocks_dir_matches_core_layout() {
        use std::path::Path;
        let data = Path::new("/data");
        let blk = Path::new("/mnt/blocks");

        // No -blocksdir: blocks live under the network datadir. Mainnet
        // has no chain subdir; the others do.
        assert_eq!(
            resolve_blocks_dir(None, data, Chain::Main, None),
            PathBuf::from("/data/blocks")
        );
        assert_eq!(
            resolve_blocks_dir(None, data, Chain::Regtest, None),
            PathBuf::from("/data/regtest/blocks")
        );
        assert_eq!(
            resolve_blocks_dir(None, data, Chain::Signet, None),
            PathBuf::from("/data/signet/blocks")
        );
        assert_eq!(
            resolve_blocks_dir(None, data, Chain::Testnet3, None),
            PathBuf::from("/data/testnet3/blocks")
        );

        // With -blocksdir: the flag is the ROOT; the chain subdir + blocks
        // are appended so different networks never share a flat-file dir.
        assert_eq!(
            resolve_blocks_dir(Some(blk), data, Chain::Main, None),
            PathBuf::from("/mnt/blocks/blocks")
        );
        assert_eq!(
            resolve_blocks_dir(Some(blk), data, Chain::Regtest, None),
            PathBuf::from("/mnt/blocks/regtest/blocks")
        );
        assert_eq!(
            resolve_blocks_dir(Some(blk), data, Chain::Signet, None),
            PathBuf::from("/mnt/blocks/signet/blocks")
        );
    }

    #[test]
    fn test_config_auth_validation() {
        let cli = CliArgs {
            regtest: Some(true),
            testnet: Some(false),
            signet: Some(false),
            testnet4: None,
            testnet5: None,
            chain: None,
            blocksdir: None,
            signetseednode: Vec::new(),
            signetchallenge: Vec::new(),
            maxtipage: None,
            chain_work_args: ChainWorkArgs::default(),
            policy_size_args: PolicySizeArgs::default(),
            addrindex_args: AddrIndexArgs::default(),
            tx_announce_args: TxAnnounceArgs::default(),
            opreturn_prune_args: OpReturnPruneArgs::default(),
            nap_args: NapArgs::default(),
            peer_survey_args: PeerSurveyArgs::default(),
            crawl_args: CrawlArgs::default(),
            alt_slot_args: AltSlotArgs::default(),
            peertimeout: None,
            cjdnsreachable: None,
            datadir: Some(PathBuf::from("/tmp/satd-test")),
            conf: None,
            includeconf: Vec::new(),
            rpcport: None,
            rpcuser: Some("alice".to_string()),
            rpcpassword: None, // missing password
            rpcthreads: None,
            rpcworkqueue: None,
            rpcservertimeout: None,
            apithreads: None,
            rpcbind: Vec::new(),
            rpcallowip: Vec::new(),
            rpcreadonlybind: Vec::new(),
            rpcreadonlyport: None,
            rpcreadonlyallowip: Vec::new(),
            rpcreadonlythreads: None,
            rpcreadonlyworkqueue: None,
            rpcreadonlytlsbind: None,
            rpcreadonlytlscert: None,
            rpcreadonlytlskey: None,
            rpcreadonlymtls: None,
            rpcreadonlymtlsclientca: None,
            rpcreadonlymtlsclientallow: Vec::new(),
            rpcauth: Vec::new(),
            rpc_whitelist_args: RpcWhitelistArgs::default(),
            zmq_pub_args: ZmqPubArgs::default(),
            authfile: None,
            rpcauthbearer: None,
            rpccookiefile: None,
            rpccookieperms: None,
            rpctlsbind: None,
            rpctlscert: None,
            rpctlskey: None,
            rpcmtls: None,
            rpcmtlsclientca: None,
            rpcmtlsclientallow: vec![],
            rpcdisableauth: None,
            rpctlshandshaketimeout: None,
            listen: None,
            blocksonly: None,
            v2transport: None,
            v2only: None,
            port: None,
            connect: vec![],
            externalip: vec![],
            whitelist: vec![],
            whitebind: vec![],
            asmap: None,
            countryfile: None,
            assumevalid: None,
            assumevalidage: None,
            stopatheight: None,
            testactivationheight: Vec::new(),
            test: Vec::new(),
            checksigmuxrelay: Vec::new(),
            vbparams: Vec::new(),
            mocktime: None,
            mempoolfullrbf: None,
            maxmempool: None,
            quarantinemempool: None,
            policyfile: None,
            minrelaytxfee: None,
            incrementalrelayfee: None,
            dustrelayfee: None,
            datacarriersize: None,
            datacarrier: None,
            mempoolexpiry: None,
            persistmempool: None,
            permitbaremultisig: None,
            acceptnonstdtxn: None,
            allowdangerousfilters: None,
            networkactive: None,
            txindex: None,
            addressindex: None,
            silentpaymentindex: None,
            esplora: None,
            esplorabind: None,
            esploratlsbind: None,
            esploratlscert: None,
            esploratlskey: None,
            esploramtls: None,
            esploramtlsclientca: None,
            esploramtlsclientallow: vec![],
            esploraprefix: None,
            esploracors: vec![],
            esplorarequesttimeout: None,
            esploramaxconns: None,
            esplorasseconns: None,
            esploramaxsockets: None,
            esploraproxyprotocol: None,
            esploraratelimit: None,
            esploramaxinflightperclient: None,
            esploramaxsseperclient: None,
            esploraproxybind: vec![],
            esploraproxyauth: None,
            broadcastratelimit: None,
            broadcastratelimittotal: None,
            esploraauth: None,
            esploracookiefile: None,
            esploraauthbearer: None,
            esplorauserpass: None,
            electrum: None,
            electrumbind: None,
            electrumtlsbind: None,
            electrumtlscert: None,
            electrumtlskey: None,
            electrummtls: None,
            electrummtlsclientca: None,
            electrummtlsclientallow: vec![],
            electrummaxconns: None,
            electrummaxconnsperip: None,
            electrumproxyprotocol: None,
            electrumratelimit: None,
            electrummaxsubsperclient: None,
            electrumproxybind: vec![],
            electrummaxsubsperconn: None,
            electrumrequesttimeout: None,
            electrumidletimeout: None,
            electrummaxbatchrequests: None,
            electrummaxreplybytes: None,
            electrummaxbroadcastpackagetxs: None,
            electrumfeehistogramttl: None,
            electrumbanner: None,
            electrumservername: None,
            stratum_args: StratumArgs::default(),
            blockfilterindex: None,
            coinstatsindex: None,
            txospenderindex: None,
            peerblockfilters: None,
            prune: None,
            reindex: Some(false),
            reindex_chainstate: Some(false),
            blocksxor: None,
            checkblockindex: None,
            fastprune: None,
            upgradechainstate: None,
            maxconnections: None,
            maxinboundperip: None,
            inboundrelaypercent: None,
            blockreconstructionextratxn: None,
            compact_prefill_args: CompactPrefillArgs::default(),
            maxuploadtarget: None,
            bind: Vec::new(),
            timeout: None,
            addnode: vec![],
            uacomment: vec![],
            seednode: vec![],
            dns: None,
            dnsseed: None,
            discover: None,
            forcednsseed: None,
            fixedseeds: None,
            bantime: None,
            rebroadcastinterval: None,
            broadcastconfirmpeers: None,
            blockmaxweight: None,
            blockmintxfee: None,
            blockversion: None,
            pid: None,
            server: Some(false),
            daemon: Some(false),
            dbcache: None,
            prefetchworkers: None,
            par: None,
            proxy: None,
            proxyrandomize: None,
            privatebroadcast: None,
            onion: None,
            torcontrol: None,
            torpassword: None,
            listenonion: None,
            onlynet: vec![],
            deprecatedrpc: vec![],
            mcp: Some(false),
            mcpport: None,
            mcpbind: None,
            mcpcert: None,
            mcpkey: None,
            mcpmtls: None,
            mcpmtlsclientca: None,
            mcpmtlsclientallow: Vec::new(),
            mcpauth: None,
            mcpallowremote: None,
            mcpallowedhost: Vec::new(),
            metricsport: None,
            metricsbind: None,
            metricstlsbind: None,
            metricstlscert: None,
            metricstlskey: None,
            metricsmtls: None,
            metricsmtlsclientca: None,
            metricsmtlsclientallow: vec![],
            statuspage: None,
            statusadvertise: Vec::new(),
            maxahead: None,
            maxopenfiles: None,
            storageprofile: None,
            rocksdbbackgroundjobs: None,
            rocksdbsubcompactions: None,
            rocksdbwalmb: None,
            compactiondiagintervalsecs: None,
            ibdl0pauseat: None,
            compactionintervalsecs: None,
            compactionl0at: None,
            stallwatchdogsecs: None,
            stallabortsecs: None,
            consensus: None,
            shadowqueuesize: None,
            shadowqueuemb: None,
            shadowworkers: None,
            rpcextendederrors: Some(false),
            maxshutdownsecs: None,
            rpcdefaultunits: None,
            log_format: None,
            logtimestamps: None,
            logthreadnames: None,
            logsourcelocations: None,
            loglevel: vec![],
            checkpoints: None,
            allowignoredconf: None,
            whitelistrelay: None,
            whitelistforcerelay: None,
            debug: vec![],
            debugexclude: vec![],
            profile: None,
            blocknotify: None,
            alertnotify: None,
            startupnotify: None,
            shutdownnotify: None,
            reorg_webhook: None,
            reorg_webhook_secret: None,
            alertfile: None,
            alert_tip_stall_seconds: None,
            alert_disk_free_mb: None,
            alert_mempool_full_pct: None,
            alert_peer_floor: None,
            alert_reorg_depth: None,
            fast_start: None,
            fast_start_sha256: None,
            events_node_id: None,
            events_region: None,
            events_grpc_bind: None,
            events_grpc_local_bind: vec![],
            events_grpc_allow_remote: Some(false),
            events_grpc_auth: None,
            events_grpc_max_conns: None,
            events_grpc_max_subscriptions: None,
            events_grpc_tls_cert: None,
            events_grpc_tls_key: None,
            events_grpc_mtls: None,
            events_grpc_mtls_client_ca: None,
            events_grpc_mtls_client_allow: vec![],
            events_grpc_tls_handshake_timeout: None,
            streamws_bind: None,
            streamws_allow_remote: Some(false),
            streamws_auth: None,
            streamws_max_conns: None,
            streamws_max_sockets: None,
            streamws_max_subscriptions: None,
            streamws_max_message_bytes: None,
            stream_max_resync_blocks: None,
            stream_prefix_min_bits: None,
            stream_prefix_max_bits: None,
            stream_prevout_meta: None,
            events_zmq_bind: None,
            events_zmq_hashtx: None,
            events_zmq_hashblock: None,
            events_zmq_mpevict: None,
            events_zmq_mpreplace: None,
            events_zmq_mpconfirm: None,
            events_zmq_nodeevent: None,
        };
        assert!(Config::from_cli(cli).is_err());
    }

    fn fast_start_config(args: &[&str]) -> Result<Config, String> {
        Config::from_cli(parse_cli(args).unwrap())
    }

    /// `--esploratlsbind` without the matching cert/key flags must be
    /// rejected at config-load time. Catching it here surfaces a
    /// friendlier message than the server-side check; the server still
    /// validates so a programmatic caller that bypasses `Config::load`
    /// hits the same hard error. Mirrors the documented Electrum-TLS
    /// behaviour so an operator who learned the one rule applies it
    /// uniformly.
    #[test]
    fn test_fast_start_validation() {
        // Each parse runs in its own frame: `CliArgs` and `Config` are large
        // enough in a debug build that several of them live at once in one
        // test frame overflow the 2 MiB test-thread stack.
        // Plain http:// is refused (must be https).
        let args = [
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--fast-start=http://example.com/utxo-840000.dat",
        ];
        let err = fast_start_config(&args).unwrap_err();
        assert!(
            err.contains("https://"),
            "expected https-required error, got: {err}"
        );

        // https:// is accepted and preserved.
        let args = [
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--fast-start=https://example.com/utxo-840000.dat",
        ];
        let config = fast_start_config(&args).expect("https fast-start should load");
        assert_eq!(
            config.fast_start.as_deref(),
            Some("https://example.com/utxo-840000.dat")
        );

        // A bare local path is accepted (operator's own disk).
        let args = [
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--fast-start=/opt/utxo-840000.dat",
        ];
        let config = fast_start_config(&args).expect("local-path fast-start should load");
        assert_eq!(config.fast_start.as_deref(), Some("/opt/utxo-840000.dat"));

        // fast-start is incompatible with pruning.
        let args = [
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--fast-start=https://example.com/utxo-840000.dat",
            "--prune=550",
        ];
        let err = fast_start_config(&args).unwrap_err();
        assert!(
            err.contains("prune"),
            "expected prune-conflict error, got: {err}"
        );

        // An unsupported scheme is rejected.
        let args = [
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--fast-start=ftp://example.com/utxo-840000.dat",
        ];
        assert!(fast_start_config(&args).is_err());

        // --fast-start-sha256 requires --fast-start.
        let args = [
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--fast-start-sha256=b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
        ];
        let err = fast_start_config(&args).unwrap_err();
        assert!(err.contains("--fast-start"), "got: {err}");

        // A malformed (short) digest is rejected.
        let args = [
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--fast-start=https://example.com/utxo-840000.dat",
            "--fast-start-sha256=deadbeef",
        ];
        assert!(fast_start_config(&args).is_err());

        // A valid digest is accepted and normalized to lowercase.
        let args = [
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--fast-start=https://example.com/utxo-840000.dat",
            "--fast-start-sha256=B94D27B9934D3E08A52E52D7DA7DABFAC484EFE37A5380EE9088F7ACE2EFCDE9",
        ];
        let config = fast_start_config(&args).expect("valid digest should load");
        assert_eq!(
            config.fast_start_sha256.as_deref(),
            Some("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
        );
    }

    /// Load a config from `extra` flags and, when given, a `bitcoin.conf`.
    fn proxy_bind_config(extra: &[&str], conf: Option<&str>) -> Result<Config, String> {
        let dir = tempfile::tempdir().expect("tempdir");
        if let Some(body) = conf {
            std::fs::write(dir.path().join("bitcoin.conf"), body).unwrap();
        }
        let mut args = vec![
            "satd".to_string(),
            "--regtest".to_string(),
            format!("--datadir={}", dir.path().display()),
        ];
        args.extend(extra.iter().map(|a| a.to_string()));
        Config::from_cli(parse_cli(normalize_args(args)).unwrap())
    }

    /// With no new flag nothing changes: no PROXY listeners, Electrum's
    /// plain listener on its default, the per-client limits off on the
    /// ordinary listeners, and the PROXY-on defaults kept for PROXY binds.
    #[test]
    fn proxy_binds_default_to_none() {
        let c = proxy_bind_config(&[], None).unwrap();
        assert!(c.esplora_proxy_binds.is_empty() && c.electrum_proxy_binds.is_empty());
        assert_eq!(
            c.esplora_proxy_auth,
            esplora_handlers::ProxyBindAuth::Inherit
        );
        assert_eq!(c.electrum_bind.as_deref(), Some("127.0.0.1:50001"));
        assert_eq!(c.esplora_bind, "127.0.0.1:3000");
        assert_eq!(
            (
                c.esplora_rate_limit,
                c.esplora_max_inflight_per_client,
                c.esplora_max_sse_per_client
            ),
            (0, 0, 0)
        );
        assert_eq!(
            (c.electrum_rate_limit, c.electrum_max_subs_per_client),
            (0, 0)
        );
        assert_eq!(
            (
                c.esplora_proxy_bind_rate_limit,
                c.esplora_proxy_bind_max_inflight_per_client,
                c.esplora_proxy_bind_max_sse_per_client
            ),
            (50, 16, 8)
        );
        assert_eq!(
            (
                c.electrum_proxy_bind_rate_limit,
                c.electrum_proxy_bind_max_subs_per_client
            ),
            (100, 10_000)
        );
    }

    /// PROXY binds, repeatable from the command line or the file; their
    /// limits take the PROXY-on defaults while the ordinary listeners' stay
    /// off, and an explicit value applies to both.
    #[test]
    fn proxy_binds_are_read_with_their_own_limit_defaults() {
        let c = proxy_bind_config(
            &[
                "-esploraproxybind=127.0.0.1:3010",
                "-esploraproxybind=[::1]:3011",
                "-esploraproxyauth=none",
                "-electrumproxybind=127.0.0.1:50010",
                "-electrumratelimit=7",
            ],
            None,
        )
        .unwrap();
        assert_eq!(c.esplora_proxy_binds, ["127.0.0.1:3010", "[::1]:3011"]);
        assert_eq!(c.esplora_proxy_auth, esplora_handlers::ProxyBindAuth::None);
        assert_eq!(c.esplora_rate_limit, 0, "the ordinary listeners unchanged");
        assert_eq!(c.esplora_proxy_bind_rate_limit, 50);
        assert_eq!(c.electrum_proxy_binds, ["127.0.0.1:50010"]);
        assert_eq!(
            (c.electrum_rate_limit, c.electrum_proxy_bind_rate_limit),
            (7, 7)
        );
        assert_eq!(c.electrum_proxy_bind_max_subs_per_client, 10_000);

        let c = proxy_bind_config(
            &[],
            Some("esploraproxybind=127.0.0.1:3010\nesploraproxybind=127.0.0.1:3012\nelectrumproxybind=127.0.0.1:50010\n"),
        )
        .unwrap();
        assert_eq!(c.esplora_proxy_binds, ["127.0.0.1:3010", "127.0.0.1:3012"]);
        assert_eq!(c.electrum_proxy_binds, ["127.0.0.1:50010"]);
    }

    /// `-electrumproxybind` without `-electrumbind` opens no plain Electrum
    /// listener; with it, both. Esplora's plain listener is never dropped.
    #[test]
    fn an_electrum_proxy_bind_alone_opens_no_plain_listener() {
        let c = proxy_bind_config(&["-electrum=1", "-electrumproxybind=127.0.0.1:50010"], None)
            .unwrap();
        assert_eq!(c.electrum_bind, None);
        let c = proxy_bind_config(
            &[
                "-electrum=1",
                "-electrumproxybind=127.0.0.1:50010",
                "-electrumbind=127.0.0.1:50001",
            ],
            None,
        )
        .unwrap();
        assert_eq!(c.electrum_bind.as_deref(), Some("127.0.0.1:50001"));
        let c = proxy_bind_config(&["-esploraproxybind=127.0.0.1:3010"], None).unwrap();
        assert_eq!(c.esplora_bind, "127.0.0.1:3000");
    }

    /// Refused: a PROXY bind off loopback, one that does not parse, one
    /// given twice or equal to another listener of the server, an unknown
    /// `-esploraproxyauth`, and `-esploraproxyauth=none` with no PROXY bind.
    /// Binds from `bitcoin.conf` and the command line add up, as for
    /// `-rpcbind`; an address in both is refused as given twice.
    #[test]
    fn proxy_binds_merge_the_conf_file_and_the_command_line() {
        let c = proxy_bind_config(
            &[
                "-electrum=1",
                "-esploraproxybind=127.0.0.1:3010",
                "-electrumproxybind=127.0.0.1:50010",
            ],
            Some("esploraproxybind=127.0.0.1:3011\nelectrumproxybind=127.0.0.1:50011\n"),
        )
        .unwrap();
        assert_eq!(c.esplora_proxy_binds, ["127.0.0.1:3010", "127.0.0.1:3011"]);
        assert_eq!(
            c.electrum_proxy_binds,
            ["127.0.0.1:50010", "127.0.0.1:50011"]
        );
        let err = proxy_bind_config(
            &["-esploraproxybind=127.0.0.1:3010"],
            Some("esploraproxybind=127.0.0.1:3010\n"),
        )
        .expect_err("the same bind in the file and on the command line");
        assert!(err.contains("given twice"), "{err}");
    }

    #[test]
    fn proxy_bind_misconfigurations_are_refused() {
        for (args, needle) in [
            (
                vec!["-esploraproxybind=0.0.0.0:3010"],
                "not a loopback address",
            ),
            (
                vec!["-esploraproxybind=192.0.2.1:3010"],
                "not a loopback address",
            ),
            (
                vec!["-electrumproxybind=[::]:50010"],
                "not a loopback address",
            ),
            (
                vec!["-electrumproxybind=localhost:50010"],
                "invalid --electrumproxybind",
            ),
            (
                vec![
                    "-esploraproxybind=127.0.0.1:3010",
                    "-esploraproxybind=127.0.0.1:3010",
                ],
                "given twice",
            ),
            (
                vec!["-esploraproxybind=127.0.0.1:3000"],
                "same address as --esplorabind",
            ),
            (
                vec![
                    "-electrumproxybind=127.0.0.1:50001",
                    "-electrumbind=127.0.0.1:50001",
                ],
                "same address as --electrumbind",
            ),
            (vec!["-esploraproxyauth=open"], "--esploraproxyauth"),
            (
                vec!["-esploraproxyauth=none"],
                "requires --esploraproxybind",
            ),
        ] {
            let err = proxy_bind_config(&args, None).expect_err(&format!("{args:?} refused"));
            assert!(err.contains(needle), "{args:?}: {err}");
        }
        // `inherit` (the default) is accepted without a bind.
        assert!(proxy_bind_config(&["-esploraproxyauth=inherit"], None).is_ok());
    }

    /// Without `--events-grpc-local-bind` nothing changes: no local
    /// listeners, the main bind as given.
    #[test]
    fn events_grpc_local_binds_default_to_none() {
        let c = proxy_bind_config(&[], None).unwrap();
        assert!(c.events_grpc_local_binds.is_empty());
        assert_eq!(c.events_grpc_bind, None);
        let c = proxy_bind_config(&["--events-grpc-bind=127.0.0.1:50051"], None).unwrap();
        assert!(c.events_grpc_local_binds.is_empty());
        assert_eq!(c.events_grpc_bind.as_deref(), Some("127.0.0.1:50051"));
    }

    /// Local binds beside a main bind, repeatable, from the command line
    /// (both spellings) and `bitcoin.conf`, which add up.
    #[test]
    fn events_grpc_local_binds_are_read_and_merged() {
        let c = proxy_bind_config(
            &[
                "--events-grpc-bind=0.0.0.0:50051",
                "--events-grpc-local-bind=127.0.0.1:50052",
                "-events-grpc-local-bind=[::1]:50053",
                "--events-grpc-allow-remote=1",
                "--events-grpc-mtls=1",
                "--events-grpc-tls-cert=/nonexistent/cert.pem",
                "--events-grpc-tls-key=/nonexistent/key.pem",
                "--events-grpc-mtls-client-ca=/nonexistent/ca.pem",
            ],
            Some("eventsgrpclocalbind=127.0.0.1:50054\n"),
        )
        .unwrap();
        assert_eq!(
            c.events_grpc_local_binds,
            ["127.0.0.1:50052", "[::1]:50053", "127.0.0.1:50054"]
        );
        // From the file alone, with the main bind there too.
        let c = proxy_bind_config(
            &[],
            Some("eventsgrpcbind=127.0.0.1:50051\neventsgrpclocalbind=127.0.0.1:50052\n"),
        )
        .unwrap();
        assert_eq!(c.events_grpc_local_binds, ["127.0.0.1:50052"]);
        // Port 0 may repeat: the OS picks a free port for each.
        let c = proxy_bind_config(
            &[
                "--events-grpc-bind=127.0.0.1:0",
                "--events-grpc-local-bind=127.0.0.1:0",
                "--events-grpc-local-bind=127.0.0.1:0",
            ],
            None,
        )
        .unwrap();
        assert_eq!(c.events_grpc_local_binds.len(), 2);
    }

    /// Refused: a local bind off loopback, one that does not parse, one
    /// given twice (also across the file and the command line), one on the
    /// main bind's address, and a local bind with no main bind.
    #[test]
    fn events_grpc_local_bind_misconfigurations_are_refused() {
        let main = "--events-grpc-bind=127.0.0.1:50051";
        for (args, conf, needle) in [
            (
                vec![main, "--events-grpc-local-bind=0.0.0.0:50052"],
                None,
                "not a loopback address",
            ),
            (
                vec![main, "--events-grpc-local-bind=192.0.2.7:50052"],
                None,
                "not a loopback address",
            ),
            (
                vec![main, "--events-grpc-local-bind=[::]:50052"],
                None,
                "not a loopback address",
            ),
            (
                vec![main, "--events-grpc-local-bind=localhost:50052"],
                None,
                "invalid --events-grpc-local-bind",
            ),
            (
                vec![
                    main,
                    "--events-grpc-local-bind=127.0.0.1:50052",
                    "--events-grpc-local-bind=127.0.0.1:50052",
                ],
                None,
                "given twice",
            ),
            (
                vec![main, "--events-grpc-local-bind=127.0.0.1:50052"],
                Some("eventsgrpclocalbind=127.0.0.1:50052\n"),
                "given twice",
            ),
            (
                vec![main, "--events-grpc-local-bind=127.0.0.1:50051"],
                None,
                "overlaps --events-grpc-bind",
            ),
            (
                vec![
                    "--events-grpc-bind=0.0.0.0:50051",
                    "--events-grpc-local-bind=127.0.0.1:50051",
                ],
                None,
                "overlaps --events-grpc-bind",
            ),
            (
                vec![
                    "--events-grpc-bind=[::]:50051",
                    "--events-grpc-local-bind=[::1]:50051",
                ],
                None,
                "overlaps --events-grpc-bind",
            ),
            (
                vec![
                    "--events-grpc-bind=127.0.0.1:50051",
                    "--events-grpc-local-bind=[::ffff:127.0.0.1]:50051",
                ],
                None,
                "overlaps --events-grpc-bind",
            ),
            (
                vec![
                    main,
                    "--events-grpc-local-bind=127.0.0.1:50052",
                    "--events-grpc-local-bind=[::ffff:127.0.0.1]:50052",
                ],
                None,
                "given twice",
            ),
            (
                vec!["--events-grpc-local-bind=127.0.0.1:50052"],
                None,
                "requires --events-grpc-bind",
            ),
        ] {
            let err = proxy_bind_config(&args, conf).expect_err(&format!("{args:?} refused"));
            assert!(err.contains(needle), "{args:?}: {err}");
        }
    }

    #[test]
    fn test_esplora_tls_partial_config_is_rejected() {
        // Missing both cert and key.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--esploratlsbind=127.0.0.1:3001",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("esploratlsbind"),
            "expected partial-TLS error, got: {err}"
        );

        // Cert without key.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--esploratlsbind=127.0.0.1:3001",
            "--esploratlscert=/tmp/cert.pem",
        ])
        .unwrap();
        assert!(Config::from_cli(cli).is_err());

        // Key without cert.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--esploratlsbind=127.0.0.1:3001",
            "--esploratlskey=/tmp/key.pem",
        ])
        .unwrap();
        assert!(Config::from_cli(cli).is_err());

        // All three present — config loads cleanly. The actual cert
        // parsing happens at server bind time; here we only verify the
        // flag-shape gate is satisfied.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--esploratlsbind=127.0.0.1:3001",
            "--esploratlscert=/tmp/cert.pem",
            "--esploratlskey=/tmp/key.pem",
        ])
        .unwrap();
        let config = Config::from_cli(cli).expect("complete --esploratls* triple should load");
        assert_eq!(config.esplora_tls_bind.as_deref(), Some("127.0.0.1:3001"));
    }

    /// The metrics TLS listener refuses every partial configuration, and a
    /// complete one loads with the plain listener still configured.
    #[test]
    fn test_metrics_tls_partial_config_is_rejected() {
        let load = |extra: &[&str]| {
            let mut args = vec!["satd", "--regtest", "--datadir=/tmp/satd-test"];
            args.extend_from_slice(extra);
            Config::from_cli(parse_cli(args).unwrap())
        };
        let full = [
            "--metricsport=9332",
            "--metricstlsbind=127.0.0.1:9336",
            "--metricstlscert=/tmp/cert.pem",
            "--metricstlskey=/tmp/key.pem",
        ];
        let without = |flag: &str| -> Vec<&str> {
            full.iter()
                .copied()
                .filter(|a| !a.starts_with(flag))
                .collect()
        };

        let err = load(&without("--metricsport=")).unwrap_err();
        assert!(err.contains("requires --metricsport"), "got: {err}");
        let err = load(&without("--metricstlscert=")).unwrap_err();
        assert!(
            err.contains("--metricstlscert AND --metricstlskey"),
            "got: {err}"
        );
        let err = load(&without("--metricstlskey=")).unwrap_err();
        assert!(
            err.contains("--metricstlscert AND --metricstlskey"),
            "got: {err}"
        );

        let mut bad = without("--metricstlsbind=");
        bad.push("--metricstlsbind=localhost");
        let err = load(&bad).unwrap_err();
        assert!(err.contains("invalid --metricstlsbind"), "got: {err}");

        let err = load(&["--metricsport=9332", "--metricsmtls=1"]).unwrap_err();
        assert!(
            err.contains("--metricsmtls=1 requires --metricstlsbind"),
            "got: {err}"
        );
        let mut mtls = full.to_vec();
        mtls.push("--metricsmtls=1");
        let err = load(&mtls).unwrap_err();
        assert!(err.contains("requires --metricsmtlsclientca"), "got: {err}");
        let mut allow = full.to_vec();
        allow.push("--metricsmtlsclientallow=prometheus");
        let err = load(&allow).unwrap_err();
        assert!(err.contains("requires --metricsmtls=1"), "got: {err}");

        let config = load(&full).expect("a complete --metricstls* set loads");
        assert_eq!(config.metricsport, Some(9332));
        assert_eq!(config.metrics_tls_bind.as_deref(), Some("127.0.0.1:9336"));
        assert!(!config.metrics_mtls);

        mtls.push("--metricsmtlsclientca=/tmp/ca.pem");
        mtls.push("--metricsmtlsclientallow=prometheus,grafana");
        let config = load(&mtls).expect("a complete mTLS set loads");
        assert!(config.metrics_mtls);
        assert_eq!(
            config.metrics_mtls_client_allow,
            vec!["prometheus", "grafana"]
        );
    }

    /// `--rpctlsbind` without the matching cert/key flags must be
    /// rejected at config-load time. Mirrors the Electrum and Esplora
    /// TLS shape so an operator who learned the one rule applies it
    /// uniformly across all three surfaces.
    #[test]
    fn test_rpc_tls_partial_config_is_rejected() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpctlsbind=127.0.0.1:8333",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("rpctlsbind"),
            "expected partial-TLS error, got: {err}"
        );

        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpctlsbind=127.0.0.1:8333",
            "--rpctlscert=/tmp/cert.pem",
        ])
        .unwrap();
        assert!(Config::from_cli(cli).is_err());

        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpctlsbind=127.0.0.1:8333",
            "--rpctlskey=/tmp/key.pem",
        ])
        .unwrap();
        assert!(Config::from_cli(cli).is_err());

        // All three present — config loads cleanly. Cert parsing
        // happens at server bind time; here we only verify the
        // flag-shape gate is satisfied.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpctlsbind=127.0.0.1:8333",
            "--rpctlscert=/tmp/cert.pem",
            "--rpctlskey=/tmp/key.pem",
        ])
        .unwrap();
        let config = Config::from_cli(cli).expect("complete --rpctls* triple should load");
        assert_eq!(config.rpc_tls_bind.as_deref(), Some("127.0.0.1:8333"));
    }

    /// Electrum mTLS flag-shape validation. `--electrummtls=1` must
    /// pair with `--electrumtlsbind` AND `--electrummtlsclientca`;
    /// either alone is a config-load error. With all three set, the
    /// load proceeds (cert/CA parsing happens later at bind time).
    #[test]
    fn test_electrum_mtls_partial_config_is_rejected() {
        // No TLS surface at all — `--electrummtls=1` without
        // `--electrumtlsbind` must error.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--electrum=1",
            "--electrummtls=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("electrumtlsbind") || err.contains("electrummtls"),
            "expected mTLS-without-TLS error, got: {err}"
        );

        // TLS surface present, but no CA bundle — must error.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--electrum=1",
            "--electrumtlsbind=127.0.0.1:50002",
            "--electrumtlscert=/tmp/cert.pem",
            "--electrumtlskey=/tmp/key.pem",
            "--electrummtls=1",
            // missing --electrummtlsclientca
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("electrummtlsclientca"),
            "expected missing-CA error, got: {err}"
        );

        // All four present — config loads.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--electrum=1",
            "--electrumtlsbind=127.0.0.1:50002",
            "--electrumtlscert=/tmp/cert.pem",
            "--electrumtlskey=/tmp/key.pem",
            "--electrummtls=1",
            "--electrummtlsclientca=/tmp/ca.pem",
        ])
        .unwrap();
        let config = Config::from_cli(cli)
            .expect("complete --electrummtls* triple plus TLS triple should load");
        assert!(config.electrum_mtls);
        assert_eq!(
            config.electrum_mtls_client_ca.as_deref(),
            Some(std::path::Path::new("/tmp/ca.pem"))
        );
    }

    /// Esplora mTLS flag-shape validation. Mirrors the electrum test.
    #[test]
    fn test_esplora_mtls_partial_config_is_rejected() {
        // mTLS=1 without esplora TLS surface — must error.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--esplora=1",
            "--esploramtls=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("esploratlsbind") || err.contains("esploramtls"),
            "expected mTLS-without-TLS error, got: {err}"
        );

        // TLS surface present, but no CA bundle — must error.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--esplora=1",
            "--esploratlsbind=127.0.0.1:3001",
            "--esploratlscert=/tmp/cert.pem",
            "--esploratlskey=/tmp/key.pem",
            "--esploramtls=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("esploramtlsclientca"),
            "expected missing-CA error, got: {err}"
        );

        // All four present — config loads.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--esplora=1",
            "--esploratlsbind=127.0.0.1:3001",
            "--esploratlscert=/tmp/cert.pem",
            "--esploratlskey=/tmp/key.pem",
            "--esploramtls=1",
            "--esploramtlsclientca=/tmp/ca.pem",
        ])
        .unwrap();
        let config = Config::from_cli(cli).expect("complete mTLS quad should load");
        assert!(config.esplora_mtls);
        assert_eq!(
            config.esplora_mtls_client_ca.as_deref(),
            Some(std::path::Path::new("/tmp/ca.pem"))
        );
    }

    /// review C3: `--esploramtlsclientallow` without `--esploramtls=1`
    /// would reject every TLS connection (no peer cert to match).
    /// Reject the misconfiguration at startup.
    #[test]
    fn test_esplora_mtls_clientallow_requires_mtls() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--esplora=1",
            "--esploratlsbind=127.0.0.1:3001",
            "--esploratlscert=/tmp/cert.pem",
            "--esploratlskey=/tmp/key.pem",
            "--esploramtlsclientallow=alice",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("esploramtlsclientallow") && err.contains("esploramtls"),
            "expected allowlist-without-mtls error, got: {err}"
        );
    }

    /// RPC mTLS flag-shape validation. Mirrors the Electrum / Esplora
    /// tests so an operator who learned one rule applies it uniformly.
    #[test]
    fn test_rpc_mtls_partial_config_is_rejected() {
        // mTLS without TLS bind — error.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpcmtls=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("rpctlsbind") || err.contains("rpcmtls"),
            "expected mTLS-without-TLS error, got: {err}"
        );

        // TLS bind + cert + key, mTLS on, no CA — error.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpctlsbind=127.0.0.1:8333",
            "--rpctlscert=/tmp/cert.pem",
            "--rpctlskey=/tmp/key.pem",
            "--rpcmtls=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("rpcmtlsclientca"),
            "expected missing-CA error, got: {err}"
        );

        // Full quad — config loads.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpctlsbind=127.0.0.1:8333",
            "--rpctlscert=/tmp/cert.pem",
            "--rpctlskey=/tmp/key.pem",
            "--rpcmtls=1",
            "--rpcmtlsclientca=/tmp/ca.pem",
        ])
        .unwrap();
        let config = Config::from_cli(cli).expect("complete mTLS config should load");
        assert!(config.rpc_mtls);
        assert!(!config.rpc_disable_auth);
    }

    /// `--rpcdisableauth=1` without `--rpcmtls=1` is rejected. Without
    /// the gate an operator could accidentally open a no-auth HTTP
    /// port; we refuse to start to surface the misconfiguration.
    #[test]
    fn test_rpc_disable_auth_requires_mtls() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpcdisableauth=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("rpcdisableauth") || err.contains("rpcmtls"),
            "expected disable-auth-without-mtls error, got: {err}"
        );
    }

    /// `-rpcwhitelist` restricts users by name; the auth-disabled mTLS
    /// surface names none, so combining them is refused rather than leaving
    /// that surface's clients outside every list.
    #[test]
    fn rpcwhitelist_is_refused_with_rpcdisableauth() {
        let base = [
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpctlsbind=127.0.0.1:8333",
            "--rpctlscert=/tmp/cert.pem",
            "--rpctlskey=/tmp/key.pem",
            "--rpcmtls=1",
            "--rpcmtlsclientca=/tmp/ca.pem",
            "--rpcdisableauth=1",
        ];
        let ok =
            Config::from_cli(parse_cli(base).unwrap()).expect("auth-disabled mTLS alone loads");
        assert!(ok.rpc_whitelist.is_inert());
        for extra in ["--rpcwhitelist=u:getblockcount", "--rpcwhitelistdefault=1"] {
            let argv: Vec<&str> = base.iter().copied().chain([extra]).collect();
            let err = Config::from_cli(parse_cli(argv).unwrap()).unwrap_err();
            assert!(err.contains("rpcwhitelist"), "{extra}: {err}");
        }
        // An explicit default of 0 with no list restricts nobody: allowed.
        let argv: Vec<&str> = base
            .iter()
            .copied()
            .chain(["--rpcwhitelistdefault=0"])
            .collect();
        Config::from_cli(parse_cli(argv).unwrap()).expect("inert whitelist");
    }

    /// Both keys load from bitcoin.conf (they used to refuse startup), and a
    /// user listed on the command line and in the file keeps the intersection:
    /// Core's `GetArgs` returns both sources' values.
    #[test]
    fn rpcwhitelist_reads_the_file_and_the_command_line_together() {
        use node::rpc::whitelist::MethodScope;
        let dir = tempfile::tempdir().expect("tempdir");
        let conf = dir.path().join("bitcoin.conf");
        std::fs::write(
            &conf,
            "regtest=1\nrpcwhitelist=u:getblockcount,getbestblockhash\nrpcwhitelistdefault=0\n",
        )
        .unwrap();
        let dirs = dir.path().to_str().unwrap();
        let confs = conf.to_str().unwrap();
        let cfg =
            Config::from_cli(parse_cli(["satd", "--datadir", dirs, "--conf", confs]).unwrap())
                .unwrap();
        assert!(
            !cfg.rpc_whitelist.default_deny(),
            "the file's default=0 applies"
        );
        assert!(
            cfg.rpc_whitelist
                .scope_for("u")
                .unwrap()
                .allows("getbestblockhash")
        );
        assert_eq!(cfg.rpc_whitelist.scope_for("other"), None);

        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--datadir",
                dirs,
                "--conf",
                confs,
                "--rpcwhitelist=u:getblockcount",
                "--rpcwhitelistdefault=1",
            ])
            .unwrap(),
        )
        .unwrap();
        let scope = cfg.rpc_whitelist.scope_for("u").unwrap();
        assert!(scope.allows("getblockcount"));
        assert!(!scope.allows("getbestblockhash"), "command line ∩ file");
        assert!(
            cfg.rpc_whitelist.default_deny(),
            "the command line's default wins"
        );
        assert_eq!(
            cfg.rpc_whitelist.scope_for("other"),
            Some(MethodScope::DenyAll)
        );
    }

    /// An empty `rpcwhitelistdefault=` in the file is true, as in Core; a
    /// value that is not a boolean refuses startup instead of quietly taking
    /// the default, which with no list would leave everyone unrestricted.
    #[test]
    fn rpcwhitelistdefault_file_values_are_read_or_refused() {
        let load = |body: &str| {
            let dir = tempfile::tempdir().expect("tempdir");
            let conf = dir.path().join("bitcoin.conf");
            std::fs::write(&conf, format!("regtest=1\n{body}")).unwrap();
            Config::from_cli(
                parse_cli([
                    "satd",
                    "--datadir",
                    dir.path().to_str().unwrap(),
                    "--conf",
                    conf.to_str().unwrap(),
                ])
                .unwrap(),
            )
        };
        assert!(
            load("rpcwhitelistdefault=\n")
                .unwrap()
                .rpc_whitelist
                .default_deny()
        );
        assert!(
            load("rpcwhitelistdefault=1\n")
                .unwrap()
                .rpc_whitelist
                .default_deny()
        );
        assert!(
            !load("rpcwhitelistdefault=0\n")
                .unwrap()
                .rpc_whitelist
                .default_deny()
        );
        let err = load("rpcwhitelistdefault=on\n").unwrap_err();
        assert!(err.contains("rpcwhitelistdefault"), "{err}");
    }

    /// Core-style single-dash spellings reach clap: `-rpcwhitelistdefault`
    /// alone is true, `-norpcwhitelistdefault` false, and a bare
    /// `-rpcwhitelist` is Core's empty value (user `""`, deny by default).
    #[test]
    fn rpcwhitelist_core_spellings_normalize() {
        let parse = |flags: &[&str]| {
            let argv: Vec<String> = ["satd", "-regtest", "-datadir=/tmp/satd-test"]
                .iter()
                .chain(flags)
                .map(|s| s.to_string())
                .collect();
            let (kept, _) = filter_unsupported_core_cli_args(normalize_args(argv)).unwrap();
            Config::from_cli(parse_cli(kept).unwrap()).unwrap()
        };
        assert!(
            parse(&["-rpcwhitelistdefault"])
                .rpc_whitelist
                .default_deny()
        );
        assert!(
            !parse(&["-norpcwhitelistdefault"])
                .rpc_whitelist
                .default_deny()
        );
        let bare = parse(&["-rpcwhitelist"]).rpc_whitelist;
        assert!(bare.default_deny());
        assert_eq!(bare.users().map(|(u, _)| u).collect::<Vec<_>>(), vec![""]);
    }

    /// review C3 for the RPC surface: `--rpcmtlsclientallow` without
    /// `--rpcmtls=1` would reject every TLS connection.
    #[test]
    fn test_rpc_mtls_clientallow_requires_mtls() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpctlsbind=127.0.0.1:8333",
            "--rpctlscert=/tmp/cert.pem",
            "--rpctlskey=/tmp/key.pem",
            "--rpcmtlsclientallow=alice",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("rpcmtlsclientallow") && err.contains("rpcmtls"),
            "expected allowlist-without-mtls error, got: {err}"
        );
    }

    #[test]
    fn test_events_grpc_tls_cert_requires_key() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--events-grpc-bind=127.0.0.1:50051",
            "--events-grpc-tls-cert=/tmp/cert.pem",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("events-grpc-tls-cert") && err.contains("events-grpc-tls-key"),
            "expected cert-without-key error, got: {err}"
        );
    }

    #[test]
    fn test_events_grpc_mtls_requires_ca() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--events-grpc-bind=127.0.0.1:50051",
            "--events-grpc-tls-cert=/tmp/cert.pem",
            "--events-grpc-tls-key=/tmp/key.pem",
            "--events-grpc-mtls=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("events-grpc-mtls") && err.contains("events-grpc-mtls-client-ca"),
            "expected mtls-without-ca error, got: {err}"
        );
    }

    #[test]
    fn test_events_grpc_mtls_clientallow_requires_mtls() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--events-grpc-bind=127.0.0.1:50051",
            "--events-grpc-tls-cert=/tmp/cert.pem",
            "--events-grpc-tls-key=/tmp/key.pem",
            "--events-grpc-mtls-client-allow=alice",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("events-grpc-mtls-client-allow") && err.contains("events-grpc-mtls"),
            "expected allowlist-without-mtls error, got: {err}"
        );
    }

    /// A remote events-gRPC bind is permitted when authenticated by mTLS, with
    /// no `--events-grpc-auth` (and thus no `--authfile`) required.
    #[test]
    fn test_events_grpc_allow_remote_satisfied_by_mtls() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--events-grpc-bind=0.0.0.0:50051",
            "--events-grpc-allow-remote=1",
            "--events-grpc-tls-cert=/tmp/cert.pem",
            "--events-grpc-tls-key=/tmp/key.pem",
            "--events-grpc-mtls=1",
            "--events-grpc-mtls-client-ca=/tmp/ca.pem",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).expect("mTLS authenticates the remote bind");
        assert!(cfg.events_grpc_mtls);
        assert!(cfg.events_grpc_allow_remote);
        assert_eq!(cfg.events_grpc_tls_handshake_timeout, 30);
    }

    /// review H2: `--rpctlshandshaketimeout` is parsed and surfaced
    /// on the Config. Default 10s when unset.
    #[test]
    fn test_rpc_tls_handshake_timeout_parses() {
        let cli = parse_cli(["satd", "--regtest", "--datadir=/tmp/satd-test"]).unwrap();
        let config = Config::from_cli(cli).unwrap();
        assert_eq!(config.rpc_tls_handshake_timeout, 10);

        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--rpctlshandshaketimeout=45",
        ])
        .unwrap();
        let config = Config::from_cli(cli).unwrap();
        assert_eq!(config.rpc_tls_handshake_timeout, 45);
    }

    /// Allowlist parsing: comma-separated single flag, repeated
    /// flags, and a mix all collapse to the same `Vec<String>` shape.
    #[test]
    fn test_electrum_mtls_clientallow_parses() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--electrum=1",
            "--electrumtlsbind=127.0.0.1:50002",
            "--electrumtlscert=/tmp/cert.pem",
            "--electrumtlskey=/tmp/key.pem",
            "--electrummtls=1",
            "--electrummtlsclientca=/tmp/ca.pem",
            "--electrummtlsclientallow=alice,bob",
            "--electrummtlsclientallow=carol",
        ])
        .unwrap();
        let config = Config::from_cli(cli).unwrap();
        // Order is not guaranteed (we flatten through iterator), but
        // contents must be exactly the three names with no commas
        // hiding inside.
        let mut names = config.electrum_mtls_client_allow.clone();
        names.sort();
        assert_eq!(names, vec!["alice", "bob", "carol"]);
    }

    /// review C3: an allowlist set without `--electrummtls=1` would
    /// reject every connection at runtime (no peer cert to match).
    /// Surface that misconfiguration at startup.
    #[test]
    fn test_electrum_mtls_clientallow_requires_mtls() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-test",
            "--electrum=1",
            "--electrumtlsbind=127.0.0.1:50002",
            "--electrumtlscert=/tmp/cert.pem",
            "--electrumtlskey=/tmp/key.pem",
            "--electrummtlsclientallow=alice",
            // Deliberately omit --electrummtls=1.
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("electrummtlsclientallow") && err.contains("electrummtls"),
            "expected allowlist-without-mtls error, got: {err}"
        );
    }

    fn stratum_config(args: &[&str]) -> Result<Config, String> {
        let mut argv = vec!["satd", "--datadir=/tmp/satd-test"];
        argv.extend_from_slice(args);
        Config::from_cli(parse_cli(argv).unwrap())
    }

    /// A Stratum V1 session carries the payout address in cleartext, so a
    /// network-reachable plaintext listener needs TLS beside it or an
    /// explicit override.
    #[test]
    fn plaintext_remote_bind_without_tls_is_refused() {
        let err = stratum_config(&["--regtest", "--stratum=1", "--stratumbind=0.0.0.0:3333"])
            .unwrap_err();
        assert!(
            err.contains("--stratumbind=0.0.0.0:3333 is not a loopback address")
                && err.contains("--stratumallowplaintextremote=1"),
            "got: {err}"
        );

        // Each way out is accepted: the override, a TLS listener, loopback.
        stratum_config(&[
            "--regtest",
            "--stratum=1",
            "--stratumbind=0.0.0.0:3333",
            "--stratumallowplaintextremote=1",
        ])
        .unwrap();
        stratum_config(&[
            "--regtest",
            "--stratum=1",
            "--stratumbind=0.0.0.0:3333",
            "--stratumtlsbind=0.0.0.0:4333",
            "--stratumtlscert=/tmp/cert.pem",
            "--stratumtlskey=/tmp/key.pem",
        ])
        .unwrap();
        let config = stratum_config(&["--regtest", "--stratum=1"]).unwrap();
        assert_eq!(config.stratum_bind, "127.0.0.1:3333");
        assert_eq!(config.stratum_max_conns, 64);
        assert_eq!(config.stratum_difficulty, None);

        // With the server off, the bind is not judged.
        stratum_config(&["--regtest", "--stratumbind=0.0.0.0:3333"]).unwrap();
    }

    /// The Stratum flags are built by hand (see `StratumArgs`); every value
    /// shape must still parse the way the derived flags do.
    #[test]
    fn stratum_flags_parse_every_value_shape() {
        let config = Config::from_cli(
            parse_cli(normalize_args(
                [
                    "satd",
                    "-regtest",
                    "-datadir=/tmp/satd-test",
                    "-stratum",
                    "--stratumbind=127.0.0.1:3400",
                    "--stratumtlsbind=127.0.0.1:4400",
                    "--stratumtlscert=/tmp/cert.pem",
                    "--stratumtlskey=/tmp/key.pem",
                    "--stratummtls",
                    "--stratummtlsclientca=/tmp/ca.pem",
                    "--stratummtlsclientallow=alice,bob",
                    "--stratummtlsclientallow=carol",
                    "--stratumdifficulty=42",
                    "--stratummaxconns=5",
                    "--stratumallowplaintextremote=0",
                ]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            ))
            .unwrap(),
        )
        .unwrap();
        assert!(config.stratum, "a bare flag means 1");
        assert_eq!(config.stratum_bind, "127.0.0.1:3400");
        assert_eq!(config.stratum_tls_bind.as_deref(), Some("127.0.0.1:4400"));
        assert_eq!(
            config.stratum_tls_key,
            Some(std::path::PathBuf::from("/tmp/key.pem"))
        );
        assert!(config.stratum_mtls);
        let mut names = config.stratum_mtls_client_allow.clone();
        names.sort();
        assert_eq!(names, ["alice", "bob", "carol"]);
        assert_eq!(config.stratum_difficulty, Some(42));
        assert_eq!(config.stratum_max_conns, 5);
        assert!(!config.stratum_allow_plaintext_remote);

        assert!(parse_cli(["satd", "--stratumdifficulty=many"]).is_err());
        assert!(parse_cli(["satd", "--stratum=maybe"]).is_err());
    }

    /// Stratum V2 is encrypted and authenticated, so its bind may be
    /// network-reachable without TLS; it still needs the server enabled.
    #[test]
    fn stratum_v2_bind_rules() {
        let config =
            stratum_config(&["--regtest", "--stratum=1", "--stratumv2bind=0.0.0.0:3336"]).unwrap();
        assert_eq!(config.stratum_v2_bind.as_deref(), Some("0.0.0.0:3336"));
        assert_eq!(config.stratum_v2_max_channels, 16);
        assert_eq!(config.stratum_v2_key, None);

        let err = stratum_config(&["--regtest", "--stratumv2bind=127.0.0.1:3336"]).unwrap_err();
        assert!(
            err.contains("--stratumv2bind requires --stratum=1"),
            "got: {err}"
        );
        let err =
            stratum_config(&["--regtest", "--stratum=1", "--stratumv2bind=nope"]).unwrap_err();
        assert!(err.contains("invalid --stratumv2bind"), "got: {err}");
        let err =
            stratum_config(&["--regtest", "--stratum=1", "--stratumv2maxchannels=0"]).unwrap_err();
        assert!(
            err.contains("--stratumv2maxchannels must be at least 1"),
            "got: {err}"
        );
        let config = stratum_config(&[
            "--regtest",
            "--stratum=1",
            "--stratumv2key=/tmp/k.key",
            "--stratumv2maxchannels=2",
        ])
        .unwrap();
        assert_eq!(
            config.stratum_v2_key,
            Some(std::path::PathBuf::from("/tmp/k.key"))
        );
        assert_eq!(config.stratum_v2_max_channels, 2);
        assert!(!config.stratum_v2_jd, "Job Declaration is off by default");

        let err = stratum_config(&["--regtest", "--stratum=1", "--stratumv2jd=1"]).unwrap_err();
        assert!(
            err.contains("--stratumv2jd=1 requires --stratumv2bind"),
            "got: {err}"
        );
        let config = stratum_config(&[
            "--regtest",
            "--stratum=1",
            "--stratumv2bind=127.0.0.1:3336",
            "--stratumv2jd",
        ])
        .unwrap();
        assert!(config.stratum_v2_jd);
    }

    #[test]
    fn stratum_refused_on_signet() {
        let err = stratum_config(&["--signet", "--stratum=1"]).unwrap_err();
        assert!(
            err.contains("--stratum is not available on signet"),
            "got: {err}"
        );
        stratum_config(&["--signet"]).unwrap();
    }

    #[test]
    fn stratum_tls_address_and_difficulty_validation() {
        let err = stratum_config(&["--regtest", "--stratumtlsbind=127.0.0.1:4333"]).unwrap_err();
        assert!(err.contains("--stratumtlsbind requires"), "got: {err}");
        let err = stratum_config(&[
            "--regtest",
            "--stratumtlsbind=127.0.0.1:4333",
            "--stratumtlscert=/tmp/cert.pem",
            "--stratumtlskey=/tmp/key.pem",
            "--stratummtls=1",
        ])
        .unwrap_err();
        assert!(
            err.contains("--stratummtls=1 requires --stratummtlsclientca"),
            "got: {err}"
        );
        let err = stratum_config(&["--regtest", "--stratummtlsclientallow=rig"]).unwrap_err();
        assert!(
            err.contains("--stratummtlsclientallow requires --stratummtls=1"),
            "got: {err}"
        );

        // A mainnet address is not a regtest payout.
        let err = stratum_config(&[
            "--regtest",
            "--stratum=1",
            "--stratumaddress=bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        ])
        .unwrap_err();
        assert!(
            err.contains("not an address for this network"),
            "got: {err}"
        );
        let err =
            stratum_config(&["--regtest", "--stratum=1", "--stratumdifficulty=0"]).unwrap_err();
        assert!(
            err.contains("--stratumdifficulty must be at least 1"),
            "got: {err}"
        );
    }

    // ---- PR-1: --rpcbind / --rpcallowip / --rpcauth / cookie tests ----

    #[test]
    fn rpcbind_single_dash_alias_translates() {
        // The five new RPC compat flags must work in Core-style
        // single-dash form via the normalize_args shim. Regression
        // guard so PR-1 doesn't accidentally rely on GNU `--`.
        let args = vec![
            "satd".to_string(),
            "-rpcbind=0.0.0.0".to_string(),
            "-rpcallowip=192.168.1.0/24".to_string(),
            "-rpcauth=alice:abc$def".to_string(),
            "-rpccookiefile=/var/run/satd.cookie".to_string(),
            "-rpccookieperms=group".to_string(),
        ];
        let n = normalize_args(args);
        assert_eq!(n[1], "--rpcbind=0.0.0.0");
        assert_eq!(n[2], "--rpcallowip=192.168.1.0/24");
        assert_eq!(n[3], "--rpcauth=alice:abc$def");
        assert_eq!(n[4], "--rpccookiefile=/var/run/satd.cookie");
        assert_eq!(n[5], "--rpccookieperms=group");
    }

    #[test]
    fn rpcbind_parses_addr_port_combinations() {
        // Bare IPv4 inherits default port.
        let sa = parse_rpcbind_entry("127.0.0.1", 8332).unwrap();
        assert_eq!(sa, "127.0.0.1:8332".parse().unwrap());
        // IPv4 with explicit port.
        let sa = parse_rpcbind_entry("127.0.0.1:18443", 8332).unwrap();
        assert_eq!(sa, "127.0.0.1:18443".parse().unwrap());
        // IPv6 bracketed, no port.
        let sa = parse_rpcbind_entry("[::1]", 8332).unwrap();
        assert_eq!(sa, "[::1]:8332".parse().unwrap());
        // IPv6 bracketed, with port.
        let sa = parse_rpcbind_entry("[::1]:18443", 8332).unwrap();
        assert_eq!(sa, "[::1]:18443".parse().unwrap());
        // Wildcard.
        let sa = parse_rpcbind_entry("0.0.0.0", 8332).unwrap();
        assert_eq!(sa, "0.0.0.0:8332".parse().unwrap());
    }

    #[test]
    fn rpcbind_rejects_bare_ipv6_without_brackets() {
        // `::1:8332` is ambiguous (IPv6 address or `::1` with port?);
        // Core requires brackets for IPv6 + port, satd matches.
        let err = parse_rpcbind_entry("::1", 8332).unwrap_err();
        assert!(
            err.contains("square brackets"),
            "expected brackets advice, got: {err}"
        );
    }

    #[test]
    fn rpcbind_rejects_garbage() {
        assert!(parse_rpcbind_entry("", 8332).is_err());
        assert!(parse_rpcbind_entry("not-an-ip", 8332).is_err());
        assert!(parse_rpcbind_entry("999.0.0.1", 8332).is_err());
    }

    #[test]
    fn rpcauth_entry_parses_core_format() {
        // user:salt$hash. The salt is kept VERBATIM as the string from
        // the line (Core HMAC-keys on its ASCII bytes, not hex-decoded);
        // only the hash is hex-decoded to the 32-byte tag.
        let salt = "000102030405060708090a0b0c0d0e0f";
        let hash_hex = "0".repeat(64); // 32 bytes
        let entry = RpcAuthEntry::parse(&format!("alice:{salt}${hash_hex}")).unwrap();
        assert_eq!(entry.username, "alice");
        assert_eq!(entry.salt, salt);
        assert_eq!(entry.hash.len(), 32);
    }

    #[test]
    fn rpcauth_entry_keeps_non_hex_salt() {
        // Core's rpcauth.py salt is always hex, but the salt field is an
        // opaque HMAC key — we must not require it to be hex-decodable.
        let hash_hex = "0".repeat(64);
        let entry = RpcAuthEntry::parse(&format!("bob:zzNotHex!!${hash_hex}")).unwrap();
        assert_eq!(entry.salt, "zzNotHex!!");
    }

    #[test]
    fn rpcauth_entry_rejects_short_hash() {
        // 16-byte hash is not a valid HMAC-SHA256 tag — guard against
        // truncation typos.
        let err = RpcAuthEntry::parse("alice:abcd$00112233445566778899aabbccddeeff").unwrap_err();
        assert!(err.contains("32 bytes"), "got: {err}");
    }

    #[test]
    fn rpcauth_entry_rejects_missing_separator() {
        let err = RpcAuthEntry::parse("alice-no-colon").unwrap_err();
        assert!(err.contains("user:salt$hash"), "got: {err}");
        let err = RpcAuthEntry::parse("alice:no-dollar").unwrap_err();
        assert!(err.contains("$"), "got: {err}");
    }

    #[test]
    fn cookie_perms_parses_three_modes() {
        assert_eq!(CookiePerms::parse("owner").unwrap(), CookiePerms::Owner);
        assert_eq!(CookiePerms::parse("group").unwrap(), CookiePerms::Group);
        assert_eq!(CookiePerms::parse("all").unwrap(), CookiePerms::All);
        assert_eq!(CookiePerms::parse("OWNER").unwrap(), CookiePerms::Owner);
        assert!(CookiePerms::parse("world").is_err());
    }

    #[test]
    fn cookie_perms_octal_modes() {
        assert_eq!(CookiePerms::Owner.as_mode(), 0o600);
        assert_eq!(CookiePerms::Group.as_mode(), 0o640);
        assert_eq!(CookiePerms::All.as_mode(), 0o644);
    }

    #[test]
    fn non_loopback_bind_requires_allowlist() {
        // Operator binds to 0.0.0.0 without setting --rpcallowip ->
        // Config::load must refuse. This is the misconfigured-
        // exposure case Core specifically guards against, and the
        // single most important static check in PR-1.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-rpc-compat-test1",
            "--rpcbind=0.0.0.0",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("--rpcallowip"),
            "expected allowlist requirement error, got: {err}"
        );
        assert!(
            err.contains("0.0.0.0"),
            "error should echo the offending bind, got: {err}"
        );
    }

    #[test]
    fn loopback_bind_does_not_require_allowlist() {
        // Default + loopback explicit binds both bypass the
        // allowlist-required check.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-rpc-compat-test2",
            "--rpcbind=127.0.0.1",
            "--rpcbind=[::1]",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).expect("loopback-only binds should be accepted");
        assert_eq!(cfg.rpcbind.len(), 2);
        assert!(cfg.rpcbind.iter().all(|a| a.ip().is_loopback()));
    }

    #[test]
    fn non_loopback_bind_with_allowlist_is_accepted() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-rpc-compat-test3",
            "--rpcbind=0.0.0.0",
            "--rpcallowip=192.168.1.0/24",
            "--rpcallowip=10.0.0.0/8",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).expect("non-loopback bind with allowlist should pass");
        assert_eq!(cfg.rpcbind.len(), 1);
        assert_eq!(cfg.rpcallowip.len(), 2);
        assert_eq!(cfg.rpcallowip[0].raw, "192.168.1.0/24");
    }

    #[test]
    fn default_rpcbind_is_both_loopbacks() {
        let cli = parse_cli(["satd", "--regtest", "--datadir=/tmp/satd-rpc-compat-test4"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        // Core's `HTTPBindAddresses` default: 127.0.0.1 first, then ::1.
        assert!(cfg.rpcbind_is_default);
        assert_eq!(
            cfg.rpcbind,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cfg.rpcport),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), cfg.rpcport),
            ]
        );
    }

    #[test]
    fn rpcbind_invalid_port_uses_core_wording() {
        for entry in [
            "127.0.0.1:notaport",
            "127.0.0.1:-18443",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "[::1]:notaport",
            "[::1]:-18443",
            "[::1]:0",
            "[::1]:65536",
        ] {
            let cli = parse_cli([
                "satd",
                "--regtest",
                "--datadir=/tmp/satd-rpc-compat-test5",
                &format!("--rpcbind={entry}"),
            ])
            .unwrap();
            let err = Config::from_cli(cli).unwrap_err();
            assert_eq!(
                err,
                format!("Invalid port specified in -rpcbind: '{entry}'")
            );
        }
        // A valid port, and forms with no port at all, are not port errors.
        for entry in ["127.0.0.1:8332", "[::1]:8332", "127.0.0.1", "[::1]", "::1"] {
            assert!(!rpcbind_port_is_invalid(entry), "{entry}");
        }
    }

    #[test]
    fn rpccookiefile_must_be_absolute() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-rpc-compat-test5",
            "--rpccookiefile=relative/path/.cookie",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("absolute path"),
            "expected absolute-path error, got: {err}"
        );
    }

    #[test]
    fn authfile_defaults_to_none() {
        let cli = parse_cli(["satd", "--regtest", "--datadir=/tmp/satd-authfile-test1"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(cfg.authfile.is_none());
    }

    #[test]
    fn authfile_cli_sets_path() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-authfile-test2",
            "--authfile=/etc/satd/auth.toml",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(
            cfg.authfile.as_deref(),
            Some(std::path::Path::new("/etc/satd/auth.toml"))
        );
    }

    #[test]
    fn authfile_must_be_absolute() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-authfile-test3",
            "--authfile=relative/auth.toml",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("absolute path"),
            "expected absolute-path error, got: {err}"
        );
    }

    #[test]
    fn authfile_is_a_known_config_key() {
        assert!(is_known_config_key("authfile"));
        assert!(is_known_config_key("rpcauthbearer"));
    }

    #[test]
    fn rpcauthbearer_defaults_off() {
        let cli = parse_cli(["satd", "--regtest", "--datadir=/tmp/satd-bearer-test1"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(!cfg.rpc_auth_bearer);
    }

    #[test]
    fn rpcauthbearer_requires_authfile() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-bearer-test2",
            "--rpcauthbearer=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("authfile"),
            "expected authfile requirement, got: {err}"
        );
    }

    #[test]
    fn mcpauth_requires_authfile() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-mcp-test1",
            "--mcpauth=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(err.contains("authfile"), "got: {err}");
    }

    #[test]
    fn mcpallowremote_requires_mcpauth() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-mcp-test2",
            "--authfile=/etc/satd/auth.toml",
            "--mcpallowremote=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(err.contains("mcpauth"), "got: {err}");
    }

    #[test]
    fn mcpallowedhost_is_repeatable_and_comma_separated() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-mcp-test3",
            "--mcpallowedhost=node.example",
            "--mcpallowedhost=other.example:8339, spaced.example",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(
            cfg.mcp_allowed_hosts,
            vec!["node.example", "other.example:8339", "spaced.example"]
        );
    }

    #[test]
    fn mcpallowedhost_rejects_a_url() {
        // The `Host` header is an authority. An operator who pastes a URL here
        // would otherwise match nothing and see an unexplained 403.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-mcp-test4",
            "--mcpallowedhost=https://node.example/mcp",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(err.contains("mcpallowedhost"), "got: {err}");
    }

    #[test]
    fn mcpallowedhost_defaults_to_empty() {
        // Empty means "loopback only" downstream — the pre-existing behaviour.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-mcp-test5",
            "--mcp=1",
            "--mcpport=8339",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(cfg.mcp_allowed_hosts.is_empty());
    }

    #[test]
    fn eventsgrpcallowremote_requires_eventsgrpcauth() {
        // A remote events-gRPC bind without bearer auth would be an
        // unauthenticated public firehose — must hard-error at startup.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-grpc-remote-test",
            "--authfile=/etc/satd/auth.toml",
            "--events-grpc-allow-remote=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(err.contains("events-grpc-auth"), "got: {err}");
    }

    #[test]
    fn eventsgrpc_remote_auth_chain_is_accepted() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-grpc-remote-test2",
            "--authfile=/etc/satd/auth.toml",
            "--events-grpc-auth=1",
            "--events-grpc-allow-remote=1",
            // Required since #521: bearer auth on a remote bind must be
            // encrypted.
            "--events-grpc-tls-cert=/tmp/cert.pem",
            "--events-grpc-tls-key=/tmp/key.pem",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(cfg.events_grpc_auth && cfg.events_grpc_allow_remote);
    }

    /// #521: a remote events-gRPC bind with bearer auth must be encrypted. The
    /// token crosses the wire on every RPC, and so do the BIP 352 scan keys a
    /// Tier 2 watch registers. Same rule as `--mcpallowremote`.
    #[test]
    fn eventsgrpc_remote_auth_requires_tls() {
        let err = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir=/tmp/satd-grpc-remote-notls",
                "--authfile=/etc/satd/auth.toml",
                "--events-grpc-auth=1",
                "--events-grpc-allow-remote=1",
            ])
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("--events-grpc-tls-cert"), "got: {err}");
    }

    /// mTLS satisfies the encryption requirement without `--events-grpc-auth`:
    /// it already requires the TLS cert/key, and there is no bearer token to
    /// expose. Guards against the new rule being written so that it rejects the
    /// mTLS deployment shape.
    #[test]
    fn eventsgrpc_remote_mtls_without_bearer_auth_is_still_accepted() {
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir=/tmp/satd-grpc-remote-mtls-only",
                "--events-grpc-bind=0.0.0.0:50051",
                "--events-grpc-allow-remote=1",
                "--events-grpc-tls-cert=/tmp/cert.pem",
                "--events-grpc-tls-key=/tmp/key.pem",
                "--events-grpc-mtls=1",
                "--events-grpc-mtls-client-ca=/tmp/ca.pem",
            ])
            .unwrap(),
        )
        .expect("mTLS is encrypted and authenticated");
        assert!(cfg.events_grpc_allow_remote && !cfg.events_grpc_auth);
    }

    /// A loopback bind with bearer auth is unaffected — the new rule keys on
    /// `--events-grpc-allow-remote`, not on auth alone, so the ordinary local
    /// setup does not suddenly require a certificate.
    #[test]
    fn eventsgrpc_loopback_auth_does_not_require_tls() {
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir=/tmp/satd-grpc-loopback-auth",
                "--authfile=/etc/satd/auth.toml",
                "--events-grpc-auth=1",
            ])
            .unwrap(),
        )
        .expect("loopback bearer auth needs no certificate");
        assert!(cfg.events_grpc_auth && !cfg.events_grpc_allow_remote);
    }

    #[test]
    fn streamws_allow_remote_requires_streamws_auth() {
        // A remote streamws bind without bearer auth would be an
        // unauthenticated public firehose — must hard-error at startup.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-streamws-remote-test",
            "--authfile=/etc/satd/auth.toml",
            "--streamws-allow-remote=1",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(err.contains("streamws-auth"), "got: {err}");
    }

    #[test]
    fn streamws_remote_auth_chain_is_accepted() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-streamws-remote-test2",
            "--authfile=/etc/satd/auth.toml",
            "--streamws-auth=1",
            "--streamws-allow-remote=1",
            "--streamws=0.0.0.0:7799",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(cfg.streamws_auth && cfg.streamws_allow_remote);
        assert_eq!(cfg.streamws_bind.as_deref(), Some("0.0.0.0:7799"));
    }

    #[test]
    fn mcp_remote_auth_chain_is_accepted() {
        // A remote MCP bind needs auth AND TLS: bearer tokens must never cross
        // the wire in cleartext.
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-mcp-test3",
            "--authfile=/etc/satd/auth.toml",
            "--mcpauth=1",
            "--mcpallowremote=1",
            "--mcpcert=/etc/satd/mcp.crt",
            "--mcpkey=/etc/satd/mcp.key",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(cfg.mcp_auth && cfg.mcp_allow_remote);
        assert!(cfg.mcp_tls_cert.is_some() && cfg.mcp_tls_key.is_some());
    }

    #[test]
    fn mcp_allow_remote_requires_tls() {
        // Without --mcpcert/--mcpkey the remote bind is refused even with auth.
        let err = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir=/tmp/satd-mcp-notls",
                "--authfile=/etc/satd/auth.toml",
                "--mcpauth=1",
                "--mcpallowremote=1",
            ])
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("--mcpcert"), "got: {err}");
    }

    #[test]
    fn mcp_cert_and_key_must_pair() {
        let err = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir=/tmp/satd-mcp-halftls",
                "--mcpcert=/etc/satd/mcp.crt",
            ])
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("must be set together"), "got: {err}");
    }

    #[test]
    fn mcp_mtls_requires_cert_and_ca() {
        let err = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--datadir=/tmp/satd-mcp-mtls",
                "--mcpmtls=1",
            ])
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("--mcpmtls=1 requires --mcpcert"), "got: {err}");
    }

    #[test]
    fn rpcauthbearer_with_authfile_is_accepted() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-bearer-test3",
            "--authfile=/etc/satd/auth.toml",
            "--rpcauthbearer=1",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(cfg.rpc_auth_bearer);
        assert!(cfg.authfile.is_some());
    }

    // ---- PR-2: --chain / [signet] / --blocksdir / --signetseednode ----

    #[test]
    fn chain_selector_parses_core_names() {
        assert_eq!(parse_chain_name("main").unwrap(), Chain::Main);
        assert_eq!(parse_chain_name("mainnet").unwrap(), Chain::Main);
        assert_eq!(parse_chain_name("bitcoin").unwrap(), Chain::Main);
        assert_eq!(parse_chain_name("test").unwrap(), Chain::Testnet3);
        assert_eq!(parse_chain_name("testnet").unwrap(), Chain::Testnet3);
        assert_eq!(parse_chain_name("testnet3").unwrap(), Chain::Testnet3);
        assert_eq!(parse_chain_name("signet").unwrap(), Chain::Signet);
        assert_eq!(parse_chain_name("regtest").unwrap(), Chain::Regtest);
        // Case-insensitive.
        assert_eq!(parse_chain_name("REGTEST").unwrap(), Chain::Regtest);
        assert_eq!(parse_chain_name("Signet").unwrap(), Chain::Signet);
    }

    #[test]
    fn chain_selector_rejects_garbage() {
        let err = parse_chain_name("mainnett").unwrap_err();
        assert!(err.contains("unknown network"), "got: {err}");
    }

    #[test]
    fn chain_flag_routes_to_network() {
        let cli =
            parse_cli(["satd", "--chain=regtest", "--datadir=/tmp/satd-chain-test1"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.chain, Chain::Regtest);
    }

    #[test]
    fn chain_flag_conflicts_with_old_form() {
        let cli = parse_cli([
            "satd",
            "--chain=regtest",
            "--signet",
            "--datadir=/tmp/satd-chain-test2",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("--chain conflicts"),
            "expected conflict error, got: {err}"
        );
    }

    #[test]
    fn chain_single_dash_alias() {
        let args = vec![
            "satd".to_string(),
            "-chain=signet".to_string(),
            "-blocksdir=/data/blocks".to_string(),
            "-signetseednode=seed.example.com".to_string(),
        ];
        let n = normalize_args(args);
        assert_eq!(n[1], "--chain=signet");
        assert_eq!(n[2], "--blocksdir=/data/blocks");
        assert_eq!(n[3], "--signetseednode=seed.example.com");
    }

    #[test]
    fn blocksdir_must_be_absolute() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-chain-test3",
            "--blocksdir=relative/blocks",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("absolute path"),
            "expected absolute-path error, got: {err}"
        );
    }

    #[test]
    fn blocksdir_absolute_is_accepted() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-chain-test4",
            "--blocksdir=/var/lib/satd-blocks",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(
            cfg.blocksdir.as_ref().unwrap().display().to_string(),
            "/var/lib/satd-blocks"
        );
    }

    #[test]
    fn blocksdir_defaults_to_none() {
        let cli = parse_cli(["satd", "--regtest", "--datadir=/tmp/satd-chain-test5"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(cfg.blocksdir.is_none());
    }

    #[test]
    fn signetseednode_collects_repeated_values() {
        let cli = parse_cli([
            "satd",
            "--signet",
            "--datadir=/tmp/satd-chain-test6",
            "--signetseednode=seed-a.example",
            "--signetseednode=seed-b.example:39333",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.signet_seed_nodes.len(), 2);
        assert_eq!(cfg.signet_seed_nodes[0], "seed-a.example");
        assert_eq!(cfg.signet_seed_nodes[1], "seed-b.example:39333");
    }

    #[test]
    fn signet_section_takes_priority_for_signet() {
        // Before this PR Signet fell through to [main]; verify the
        // [signet] section now routes to Signet correctly. We use
        // rpcport as the marker since it's a simple integer.
        let content = "\
[main]
rpcport=8332
[signet]
rpcport=39999
";
        let tmpdir = tempfile::tempdir().unwrap();
        let conf_path = tmpdir.path().join("bitcoin.conf");
        std::fs::write(&conf_path, content).unwrap();
        let cli = parse_cli([
            "satd",
            "--signet",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--conf",
            conf_path.to_str().unwrap(),
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.rpcport, 39999, "signet section should win on signet");
    }

    #[test]
    fn chain_from_config_file_global() {
        let content = "chain=regtest\nrpcport=18443\n";
        let tmpdir = tempfile::tempdir().unwrap();
        let conf_path = tmpdir.path().join("bitcoin.conf");
        std::fs::write(&conf_path, content).unwrap();
        let cli = parse_cli([
            "satd",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--conf",
            conf_path.to_str().unwrap(),
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.chain, Chain::Regtest);
    }

    /// `-stopatheight=0` is Core's default, and off, whether it comes from
    /// the config file or the command line. Taken as a target, it stopped
    /// the node at the first block it connected.
    #[test]
    fn stopatheight_zero_is_off() {
        let (_d, cfg) = load_with_files("stopatheight=0\n", &[]);
        assert_eq!(cfg.unwrap().stopatheight, None);
        let (_d, cfg) = load_with_files("stopatheight=7\n", &[]);
        assert_eq!(cfg.unwrap().stopatheight, Some(7));

        let tmpdir = tempfile::tempdir().unwrap();
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--stopatheight=0",
        ])
        .unwrap();
        assert_eq!(Config::from_cli(cli).unwrap().stopatheight, None);
    }

    // ---- includeconf: chained config files ----

    /// Build a datadir with a main `bitcoin.conf` plus named included
    /// files, then load via `from_cli` on regtest. Returns the loaded
    /// Config (or the load error) for assertions.
    fn load_with_files(
        main: &str,
        included: &[(&str, &str)],
    ) -> (tempfile::TempDir, Result<Config, String>) {
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::write(tmpdir.path().join("bitcoin.conf"), main).unwrap();
        for (name, body) in included {
            std::fs::write(tmpdir.path().join(name), body).unwrap();
        }
        let conf_path = tmpdir.path().join("bitcoin.conf");
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--conf",
            conf_path.to_str().unwrap(),
        ])
        .unwrap();
        let cfg = Config::from_cli(cli);
        (tmpdir, cfg)
    }

    #[test]
    fn includeconf_merges_included_file() {
        // The classic use: secrets live in a separate, tighter-perms
        // file pulled in via includeconf. The key set only there must
        // take effect.
        let (_d, cfg) = load_with_files(
            "includeconf=secrets.conf\n",
            &[("secrets.conf", "rpcuser=alice\nrpcpassword=topsecret\n")],
        );
        let cfg = cfg.unwrap();
        assert_eq!(cfg.rpcuser.as_deref(), Some("alice"));
        assert_eq!(cfg.rpcpassword.as_deref(), Some("topsecret"));
    }

    #[test]
    fn includeconf_main_value_beats_included() {
        // Bitcoin Core reads the whole main file, then appends included
        // files, and resolves single-valued config keys first-wins
        // (`reverse_precedence`). So a key set in both the main file and an
        // included file resolves to the MAIN file's value.
        let (_d, cfg) = load_with_files(
            "rpcport=18443\nincludeconf=override.conf\n",
            &[("override.conf", "rpcport=19999\n")],
        );
        assert_eq!(cfg.unwrap().rpcport, 18443);
    }

    #[test]
    fn includeconf_main_wins_regardless_of_directive_position() {
        // Core does NOT splice the include at the directive's position —
        // it appends after the entire main file. So the main value wins
        // whether `includeconf=` precedes or follows the setting.
        let (_d, before) = load_with_files(
            "includeconf=override.conf\nrpcport=18443\n",
            &[("override.conf", "rpcport=19999\n")],
        );
        assert_eq!(
            before.unwrap().rpcport,
            18443,
            "includeconf before the setting"
        );

        let (_d2, after) = load_with_files(
            "rpcport=18443\nincludeconf=override.conf\n",
            &[("override.conf", "rpcport=19999\n")],
        );
        assert_eq!(
            after.unwrap().rpcport,
            18443,
            "includeconf after the setting"
        );
    }

    #[test]
    fn includeconf_multiple_files_in_order() {
        let (_d, cfg) = load_with_files(
            "includeconf=a.conf\nincludeconf=b.conf\n",
            &[
                ("a.conf", "rpcuser=from_a\n"),
                ("b.conf", "rpcpassword=from_b\n"),
            ],
        );
        let cfg = cfg.unwrap();
        assert_eq!(cfg.rpcuser.as_deref(), Some("from_a"));
        assert_eq!(cfg.rpcpassword.as_deref(), Some("from_b"));
    }

    #[test]
    fn includeconf_nested_is_ignored_with_warning() {
        // An includeconf inside an included file must NOT be followed
        // (Core's recursion guard). deep.conf would set maxconnections,
        // but it's never read; instead a warning is queued.
        let (_d, cfg) = load_with_files(
            "includeconf=mid.conf\n",
            &[
                ("mid.conf", "maxconnections=42\nincludeconf=deep.conf\n"),
                ("deep.conf", "maxconnections=999\n"),
            ],
        );
        let cfg = cfg.unwrap();
        assert_eq!(cfg.maxconnections, 42, "mid.conf value should apply");
        assert_ne!(
            cfg.maxconnections, 999,
            "nested include must not be followed"
        );
        assert!(
            cfg.pending_notes
                .iter()
                .any(|n| n.message.contains("nested includes are not processed")),
            "expected a warning about the ignored nested include"
        );
    }

    #[test]
    fn includeconf_missing_file_hard_errors() {
        let (_d, cfg) = load_with_files("includeconf=nope.conf\n", &[]);
        let err = cfg.unwrap_err();
        assert!(
            err.contains("includeconf"),
            "error should name includeconf: {err}"
        );
        assert!(
            err.contains("nope.conf"),
            "error should name the missing file: {err}"
        );
    }

    #[test]
    fn includeconf_bad_key_in_included_file_hard_errors() {
        // The included file is held to the same strict allowlist.
        let (_d, cfg) =
            load_with_files("includeconf=bad.conf\n", &[("bad.conf", "rpusser=typo\n")]);
        let err = cfg.unwrap_err();
        assert!(
            err.contains("rpusser"),
            "should reject the typo'd key: {err}"
        );
    }

    #[test]
    fn includeconf_section_scoped_to_active_network() {
        // includeconf under [regtest] only fires on regtest. Loading on
        // regtest pulls it in; loading the same file on mainnet does not.
        let main = "[regtest]\nincludeconf=rt.conf\n";
        let inc = [("rt.conf", "rpcport=19999\n")];

        let (_d, cfg) = load_with_files(main, &inc);
        assert_eq!(
            cfg.unwrap().rpcport,
            19999,
            "regtest section include should apply"
        );

        // Same files, but loaded on mainnet → the [regtest] include is
        // never processed.
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::write(tmpdir.path().join("bitcoin.conf"), main).unwrap();
        std::fs::write(tmpdir.path().join("rt.conf"), inc[0].1).unwrap();
        let conf_path = tmpdir.path().join("bitcoin.conf");
        let cli = parse_cli([
            "satd",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--conf",
            conf_path.to_str().unwrap(),
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(
            cfg.rpcport, 8332,
            "mainnet must not process the [regtest] include"
        );
    }

    #[test]
    fn command_line_includeconf_is_rejected() {
        // Matches Core: -includeconf on the command line is rejected with
        // an error ("cannot be used from commandline"), not accepted and
        // ignored — so a config that fails fast under Core also fails fast
        // under satd instead of booting without the included settings.
        let tmpdir = tempfile::tempdir().unwrap();
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--includeconf",
            "would-be-ignored.conf",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(
            err.contains("includeconf cannot be used from commandline"),
            "expected a hard error rejecting command-line includeconf, got: {err}"
        );
    }

    // ---- comprehensive `-no` negation + value-accepting boolean flags ----

    /// Run `args` through the full CLI pipeline (normalize_args →
    /// clap → from_cli) the same way `main` does.
    /// Core reserves `-prune=1` for *manual* pruning: `blockmanager_args.cpp`
    /// maps it to `PRUNE_TARGET_MANUAL`, not a 1 MiB budget, and the node then
    /// prunes only when `pruneblockchain` is called.
    ///
    /// Read as a budget, `-prune=1` lands on the 288-block floor and deletes
    /// block data automatically -- the opposite of what the operator asked
    /// for, silently. It must set the manual mode and leave the budget at 0.
    #[test]
    fn prune_one_is_manual_pruning_not_a_one_mib_budget() {
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, "--prune=1"])
            .expect("-prune=1 starts a node in manual prune mode");
        assert!(cfg.prune_manual, "-prune=1 is manual pruning");
        assert_eq!(cfg.prune, 0, "manual pruning has no budget to prune to");

        // A real budget is automatic, and 0 keeps everything.
        for (arg, want_mb) in [("--prune=550", 550), ("--prune=0", 0)] {
            let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, arg])
                .unwrap_or_else(|e| panic!("{arg} must start: {e}"));
            assert!(!cfg.prune_manual, "{arg} is not manual");
            assert_eq!(cfg.prune, want_mb, "{arg}");
        }
    }

    fn parse_negation(args: &[&str]) -> Result<Config, String> {
        let normalized = normalize_args(args.iter().map(|s| s.to_string()).collect());
        let cli = parse_cli(normalized).map_err(|e| e.to_string())?;
        Config::from_cli(cli)
    }

    /// Core treats `-noconnect` exactly like a `-connect`: `IsArgNegated`
    /// gates the same branch in `InitParameterInteraction` and
    /// `AppInitMain`, with no address to dial. satd used to hard-error on it,
    /// which was defensible only while it had no way to express "no automatic
    /// outbound"; `-connect=0` is that expression, so the negation is
    /// rewritten to it.
    #[test]
    fn noconnect_is_honoured_like_core() {
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();

        for spelling in ["-noconnect", "--noconnect", "-noconnect=1"] {
            let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, spelling])
                .unwrap_or_else(|e| panic!("{spelling} must start a node: {e}"));
            assert!(
                !cfg.automatic_outbound,
                "{spelling} must stop automatic outbound connections"
            );
            assert!(cfg.connect.is_empty(), "{spelling} names no peer to dial");
            // ...and the same `-listen` interaction a `-connect` triggers.
            assert!(
                !cfg.listen,
                "{spelling} must soft-set listen=0 as Core does"
            );
        }

        // Core's double negation resolves to the address `1` and dials it.
        // Reproducing that is worse than refusing the spelling, so it stays
        // loud rather than being silently reinterpreted.
        assert!(
            parse_negation(&["satd", "--regtest", "--datadir", dd, "-noconnect=0"]).is_err(),
            "-noconnect=0 must not be silently reinterpreted"
        );
    }

    /// `-noconnect` rewrites to `--connect=0`, and `connect` is an appending
    /// list, so the sentinel can arrive beside real peers. Recognising `0`
    /// only as a *lone* value let it through to the dialler, where
    /// `getaddrinfo("0")` resolves to `0.0.0.0` — reopening #686 in the one
    /// configuration that most plainly means "connect to nothing".
    ///
    /// Core's `SettingsSpan::begin()` skips every value up to and including
    /// the last negation, so a negation discards what precedes it and keeps
    /// what follows.
    #[test]
    fn a_negation_discards_the_connect_values_before_it() {
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let connect_of = |extra: &[&str]| -> (Vec<String>, bool) {
            let mut args = vec!["satd", "--regtest", "--datadir", dd];
            args.extend_from_slice(extra);
            let cfg = parse_negation(&args)
                .unwrap_or_else(|e| panic!("{extra:?} must start a node: {e}"));
            (cfg.connect, cfg.automatic_outbound)
        };

        // The sentinel must never survive into the dial list, in any position.
        for extra in [
            vec!["-connect=1.2.3.4", "-noconnect"],
            vec!["-connect=1.2.3.4", "-connect=5.6.7.8", "-noconnect"],
        ] {
            let (connect, automatic) = connect_of(&extra);
            assert!(
                connect.is_empty(),
                "{extra:?} must dial nothing, got {connect:?}"
            );
            assert!(!automatic, "{extra:?} must not dial gossiped addresses");
        }

        // A value *after* the negation survives, as Core's span does.
        let (connect, automatic) = connect_of(&["-noconnect", "-connect=1.2.3.4"]);
        assert_eq!(connect, ["1.2.3.4"], "a value after the negation survives");
        assert!(!automatic);

        // And the sentinel is never treated as an address, whatever follows.
        for (extra, expected) in [
            (vec!["-connect=0"], Vec::<String>::new()),
            (vec!["-connect=0", "-connect=0"], Vec::new()),
            (vec!["-connect=1.2.3.4"], vec!["1.2.3.4".to_string()]),
        ] {
            assert_eq!(connect_of(&extra).0, expected, "{extra:?}");
        }
    }

    /// The literal `-connect=0` is not the negation, and conflating them cost
    /// the node its peers.
    ///
    /// Core stores `-noconnect` as a boolean `false` (`InterpretValue`), which
    /// `SettingsSpan` skips back to, and the literal `"0"` as a string, which
    /// it does not — the string takes a separate rule in `AppInitMain`:
    /// `if (connect.size() != 1 || connect[0] != "0") { …these are the
    /// outgoing peers… }`. So `-connect=1.2.3.4 -connect=0` connects to
    /// 1.2.3.4 in Core. Draining on the literal too made satd connect to
    /// nothing: a silently isolated node from a config Core starts fine.
    ///
    /// satd will not dial the `0` either — Core hands it to the resolver,
    /// which answers `0.0.0.0`, and the node dials that forever — so the
    /// mixed form is refused by name rather than reproduced or silently
    /// dropped.
    #[test]
    fn the_literal_connect_zero_is_not_the_negation() {
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let load = |extra: &[&str]| -> Result<Config, String> {
            let mut args = vec!["satd", "--regtest", "--datadir", dd];
            args.extend_from_slice(extra);
            parse_negation(&args)
        };

        // Mixed with a real peer: refused, naming the option.
        for extra in [
            vec!["-connect=1.2.3.4", "-connect=0"],
            vec!["-connect=0", "-connect=1.2.3.4"],
            vec!["-connect=1.2.3.4", "-connect=0", "-connect=5.6.7.8"],
        ] {
            let err = load(&extra).expect_err(&format!("{extra:?} must be refused"));
            assert!(err.contains("-connect=0"), "{extra:?}: {err}");
        }

        // A negation beside a peer still drains, because it *is* the negation.
        let cfg = load(&["-connect=1.2.3.4", "-noconnect"]).expect("starts");
        assert!(cfg.connect.is_empty());

        // And a lone `0` — or only `0`s — still means "no peers", which is
        // how every Core functional test starts a node.
        for extra in [vec!["-connect=0"], vec!["-connect=0", "-connect=0"]] {
            let cfg = load(&extra).unwrap_or_else(|e| panic!("{extra:?} must start: {e}"));
            assert!(cfg.connect.is_empty(), "{extra:?}");
            assert!(!cfg.automatic_outbound, "{extra:?}");
        }
    }

    /// Core's `-listen=0` soft-sets `-listenonion=0`
    /// (`InitParameterInteraction`), and it has to: a hidden service is an
    /// inbound surface like any other.
    ///
    /// satd resolved `listenonion` independently of `listen`, and defaults it
    /// on when `-torcontrol` is set — so `-connect=<peer> -torcontrol=<addr>`
    /// lowered `listen` by the `-connect` rule and *kept* the onion listener.
    /// The operator asked for a pinned node and got an anonymous inbound
    /// surface.
    #[test]
    fn listen_zero_soft_sets_listenonion_off() {
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let load = |extra: &[&str]| -> Config {
            let mut args = vec!["satd", "--regtest", "--datadir", dd];
            args.extend_from_slice(extra);
            parse_negation(&args).unwrap_or_else(|e| panic!("{extra:?} must start: {e}"))
        };

        // The reachable shape: a pinned node with Tor control configured.
        let cfg = load(&["-connect=1.2.3.4", "-torcontrol=127.0.0.1:9051"]);
        assert!(!cfg.listen, "a -connect node does not listen");
        assert!(
            !cfg.listenonion,
            "and must not publish a hidden service either"
        );

        // An explicit -listen=0 does the same.
        let cfg = load(&["-listen=0", "-torcontrol=127.0.0.1:9051"]);
        assert!(!cfg.listenonion);

        // Soft, as Core's `SoftSetBoolArg` is: a stated -listenonion wins.
        let cfg = load(&[
            "-connect=1.2.3.4",
            "-torcontrol=127.0.0.1:9051",
            "-listenonion=1",
        ]);
        assert!(!cfg.listen);
        assert!(
            cfg.listenonion,
            "an explicit -listenonion=1 is not overridden"
        );

        // And a listening node is untouched.
        let cfg = load(&["-torcontrol=127.0.0.1:9051"]);
        assert!(cfg.listen);
        assert!(cfg.listenonion);
    }

    /// A `listen=` value that is no number reads as Core's `atoi` does, as
    /// `0`, so `listen=on` is an explicit off. Before the file was read through
    /// [`conf_bool`] it counted as explicit while its value was discarded,
    /// leaving a pinned node reachable on the strength of a setting nothing
    /// could parse.
    #[test]
    fn an_unparseable_listen_value_is_not_explicit() {
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::write(tmpdir.path().join("bitcoin.conf"), "listen=on\n").unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, "-connect=1.2.3.4"])
            .expect("starts");
        assert!(
            !cfg.listen,
            "an uninterpretable listen= must not suppress the -connect interaction"
        );
    }

    /// `satd-init` writes one `mcpallowedhost=` line per name, so the
    /// conf-file path has to accumulate repeats rather than keep the last —
    /// and the key has to be in `KNOWN_CONFIG_KEYS`, or the file is rejected.
    #[test]
    fn mcpallowedhost_accumulates_from_the_conf_file() {
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::write(
            tmpdir.path().join("bitcoin.conf"),
            "mcpallowedhost=node.example
mcpallowedhost=node.local
",
        )
        .unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd]).expect("starts");
        assert_eq!(cfg.mcp_allowed_hosts, vec!["node.example", "node.local"]);
    }

    /// The single-dash spelling is how it appears in every operator-facing
    /// example, so `normalize_args` has to know the flag.
    #[test]
    fn mcpallowedhost_accepts_the_single_dash_spelling() {
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let cfg = parse_negation(&[
            "satd",
            "--regtest",
            "--datadir",
            dd,
            "-mcpallowedhost=node.example",
        ])
        .expect("starts");
        assert_eq!(cfg.mcp_allowed_hosts, vec!["node.example"]);
    }

    /// A command-line value replaces the file's list rather than adding to it,
    /// matching how `mcpmtlsclientallow` already behaves.
    #[test]
    fn mcpallowedhost_on_the_command_line_beats_the_file() {
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::write(
            tmpdir.path().join("bitcoin.conf"),
            "mcpallowedhost=from.file
",
        )
        .unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let cfg = parse_negation(&[
            "satd",
            "--regtest",
            "--datadir",
            dd,
            "-mcpallowedhost=from.cli",
        ])
        .expect("starts");
        assert_eq!(cfg.mcp_allowed_hosts, vec!["from.cli"]);
    }

    /// Core's condition is `maxconnections <= 0`. Parsing the file value as
    /// `usize` made a negative one fail outright and fall through to the
    /// default — so the node listened *and* took peers where Core takes
    /// none.
    #[test]
    fn a_negative_maxconnections_lands_on_cores_zero_branch() {
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::write(tmpdir.path().join("bitcoin.conf"), "maxconnections=-1\n").unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd]).expect("starts");
        assert_eq!(cfg.maxconnections, 0);
        assert!(!cfg.listen, "maxconnections <= 0 soft-sets listen=0");
    }

    /// Core v32.1 caps `-maxconnections` at 2000 (bitcoin/bitcoin#35919)
    /// with "Reducing -maxconnections from X to 2000.", from the command
    /// line or the file. An oversized value saturates to `int`'s maximum
    /// first, as Core's `GetArg<int>` does, so it reaches the cap instead of
    /// a parse error (command line) or the silent default (file).
    #[test]
    fn maxconnections_is_capped_at_cores_2000() {
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let warned = |cfg: &Config| -> Vec<String> {
            cfg.pending_notes
                .iter()
                .filter(|n| matches!(n.level, NoteLevel::Warn))
                .map(|n| n.message.clone())
                .filter(|m| m.starts_with("Reducing -maxconnections"))
                .collect()
        };
        for (arg, parsed) in [
            ("-maxconnections=2001", 2001u64),
            ("-maxconnections=18446744073709551616", 2147483647),
        ] {
            let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, arg]).expect("starts");
            assert_eq!(cfg.maxconnections, 2000, "{arg}");
            assert_eq!(
                warned(&cfg),
                vec![format!("Reducing -maxconnections from {parsed} to 2000.")],
                "{arg}"
            );
        }
        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, "-maxconnections=2000"])
            .expect("starts");
        assert_eq!(cfg.maxconnections, 2000);
        assert!(warned(&cfg).is_empty(), "2000 itself is taken as given");

        std::fs::write(
            tmpdir.path().join("bitcoin.conf"),
            "maxconnections=99999999999999999999\n",
        )
        .unwrap();
        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd]).expect("starts");
        assert_eq!(cfg.maxconnections, 2000);
        assert_eq!(
            warned(&cfg),
            vec!["Reducing -maxconnections from 2147483647 to 2000.".to_string()]
        );
    }

    /// Core v32's connection defaults: `-maxconnections` 200 and
    /// `-inboundrelaypercent` 50, the percentage clamped to 0..=100 from the
    /// command line or the file (`init.cpp`). The mining profile takes Core's
    /// default too.
    #[test]
    fn core_v32_connection_defaults() {
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd]).expect("starts");
        assert_eq!((cfg.maxconnections, cfg.inboundrelaypercent), (200, 50));
        assert_eq!(Profile::Mining.defaults().maxconnections, Some(200));
        for (arg, pct) in [
            ("-inboundrelaypercent=100", 100),
            ("-inboundrelaypercent=-5", 0),
            ("-inboundrelaypercent=250", 100),
        ] {
            let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, arg]).expect("starts");
            assert_eq!(cfg.inboundrelaypercent, pct, "{arg}");
        }
        std::fs::write(
            tmpdir.path().join("bitcoin.conf"),
            "inboundrelaypercent=30\n",
        )
        .unwrap();
        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd]).expect("starts");
        assert_eq!(cfg.inboundrelaypercent, 30);
    }

    /// Core's `InitParameterInteraction`: `-connect` (set or negated), or
    /// `-maxconnections=0`, soft-sets `-listen=0`; `-bind` / `-whitebind`
    /// soft-sets it back to 1; an explicit `-listen` beats both.
    #[test]
    fn connect_soft_sets_listen_off_like_core() {
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let listen_with = |extra: &[&str]| -> bool {
            let mut args = vec!["satd", "--regtest", "--datadir", dd];
            args.extend_from_slice(extra);
            parse_negation(&args)
                .unwrap_or_else(|e| panic!("{extra:?} must start a node: {e}"))
                .listen
        };

        // No -connect: Core's DEFAULT_LISTEN.
        assert!(listen_with(&[]), "an unpinned node listens");

        // -connect in any of its spellings lowers it.
        assert!(!listen_with(&["-connect=1.2.3.4"]), "-connect=<addr>");
        assert!(!listen_with(&["-connect=0"]), "-connect=0");
        assert!(!listen_with(&["-maxconnections=0"]), "-maxconnections=0");

        // An explicit -listen wins, from the command line...
        assert!(
            listen_with(&["-connect=1.2.3.4", "-listen=1"]),
            "explicit -listen=1"
        );
        // ...and -bind holds the default up, as Core's earlier SoftSet does.
        assert!(
            listen_with(&["-connect=1.2.3.4", "-bind=127.0.0.1"]),
            "-bind"
        );
        assert!(
            listen_with(&["-connect=1.2.3.4", "-whitebind=noban@127.0.0.1:19999"]),
            "-whitebind"
        );

        // -addnode is not -connect: it does not disable anything.
        assert!(
            listen_with(&["-addnode=1.2.3.4"]),
            "-addnode does not pin the node"
        );
    }

    /// An explicit `listen=1` in `bitcoin.conf` is as explicit as the flag:
    /// Core's `SoftSetBoolArg` reads one settings namespace, not just argv.
    #[test]
    fn connect_listen_interaction_respects_the_config_file() {
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::write(tmpdir.path().join("bitcoin.conf"), "listen=1\n").unwrap();
        let dd = tmpdir.path().to_str().unwrap();
        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, "-connect=1.2.3.4"])
            .expect("starts");
        assert!(
            cfg.listen,
            "a config-file listen=1 must beat the interaction"
        );
    }

    #[test]
    fn noserver_negates_former_settrue_flag_and_overrides_config() {
        // The key correctness test: `-noserver` (a flag that used to be
        // clap SetTrue and rejected a value) must both parse AND defeat
        // a config-file `server=1`.
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::write(tmpdir.path().join("bitcoin.conf"), "server=1\n").unwrap();
        let conf_path = tmpdir.path().join("bitcoin.conf");
        let cfg = parse_negation(&[
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--conf",
            conf_path.to_str().unwrap(),
            "-noserver",
        ])
        .unwrap();
        assert!(!cfg.server, "-noserver must override config server=1");
    }

    #[test]
    fn noregtest_resolves_to_mainnet() {
        // `-noregtest` on a former network-selector should disable the
        // regtest selection, leaving mainnet.
        let tmpdir = tempfile::tempdir().unwrap();
        let cfg = parse_negation(&[
            "satd",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "-noregtest",
        ])
        .unwrap();
        assert_eq!(cfg.chain, Chain::Main, "-noregtest should leave mainnet");
    }

    #[test]
    fn txindex_zero_overrides_config_one() {
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::write(tmpdir.path().join("bitcoin.conf"), "txindex=1\n").unwrap();
        let conf_path = tmpdir.path().join("bitcoin.conf");
        let cfg = parse_negation(&[
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--conf",
            conf_path.to_str().unwrap(),
            "--txindex=0",
            // esplora defaults on and refuses to start with txindex
            // explicitly disabled; disable it to isolate the assertion.
            "--esplora=0",
        ])
        .unwrap();
        assert!(!cfg.txindex, "--txindex=0 must override config txindex=1");
    }

    #[test]
    fn bare_former_settrue_flag_still_enables() {
        // A bare `-server` (no value) must still turn the flag on via
        // default_missing_value.
        let tmpdir = tempfile::tempdir().unwrap();
        let cfg = parse_negation(&[
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "-server",
        ])
        .unwrap();
        assert!(cfg.server, "bare -server should enable server");
    }

    #[test]
    fn listen_negation_and_value_forms() {
        // `listen` was already Option<bool>; verify both `-nolisten`
        // and `--listen=0` disable it now that it is value-accepting.
        let tmpdir = tempfile::tempdir().unwrap();
        let dd = tmpdir.path().to_str().unwrap();

        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, "-nolisten"]).unwrap();
        assert!(!cfg.listen, "-nolisten should disable listen");

        let cfg = parse_negation(&["satd", "--regtest", "--datadir", dd, "--listen=0"]).unwrap();
        assert!(!cfg.listen, "--listen=0 should disable listen");
    }

    #[test]
    fn nodnsseed_still_works_regression() {
        let tmpdir = tempfile::tempdir().unwrap();
        let cfg = parse_negation(&[
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "-nodnsseed",
        ])
        .unwrap();
        assert!(!cfg.dnsseed, "-nodnsseed should disable dnsseed");
    }

    // ---- testnet4 ----

    #[test]
    fn testnet4_via_chain_selector() {
        let cli = parse_cli(["satd", "--chain=testnet4"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.chain, Chain::Testnet4);
        assert_eq!(cfg.rpcport, 48332);
        assert_eq!(cfg.port, 48333);
    }

    #[test]
    fn testnet4_via_flag() {
        let cli = parse_cli(["satd", "--testnet4"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.chain, Chain::Testnet4);
    }

    #[test]
    fn testnet4_negation_resolves_to_mainnet() {
        let argv = normalize_args(vec!["satd".into(), "-notestnet4".into()]);
        let cli = parse_cli(argv).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.chain, Chain::Main);
    }

    #[test]
    fn testnet4_conflicts_with_chain() {
        let cli = parse_cli(["satd", "--chain=main", "--testnet4"]).unwrap();
        assert!(Config::from_cli(cli).is_err());
    }

    #[test]
    fn parse_chain_name_accepts_testnet4() {
        assert_eq!(parse_chain_name("testnet4").unwrap(), Chain::Testnet4);
    }

    // ---- testnet5 (BIP 95) ----

    #[test]
    fn testnet5_via_chain_selector_flag_and_negation() {
        let cfg = Config::from_cli(parse_cli(["satd", "--chain=testnet5"]).unwrap()).unwrap();
        assert_eq!(cfg.chain, Chain::Testnet5);
        assert_eq!(cfg.rpcport, 18352);
        assert_eq!(cfg.port, 18353);
        let argv = normalize_args(vec!["satd".into(), "-testnet5".into()]);
        let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
        assert_eq!(cfg.chain, Chain::Testnet5);
        let argv = normalize_args(vec!["satd".into(), "-notestnet5".into()]);
        let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
        assert_eq!(cfg.chain, Chain::Main);
        assert_eq!(parse_chain_name("testnet5").unwrap(), Chain::Testnet5);
    }

    #[test]
    fn testnet5_conflicts_like_the_other_selectors() {
        for argv in [
            ["satd", "--chain=main", "--testnet5"],
            ["satd", "--chain=testnet5", "--testnet4"],
        ] {
            assert!(
                Config::from_cli(parse_cli(argv).unwrap()).is_err(),
                "{argv:?}"
            );
        }
        assert_eq!(network_from_conf("testnet5=1\n").unwrap(), Chain::Testnet5);
        assert_eq!(
            network_from_conf("chain=testnet5\n").unwrap(),
            Chain::Testnet5
        );
        let err = network_from_conf("testnet4=1\ntestnet5=1\n").unwrap_err();
        assert!(err.contains("more than one network"), "got: {err}");
        let err = network_from_conf("chain=testnet4\ntestnet5=1\n").unwrap_err();
        assert!(err.contains("conflicting"), "got: {err}");
    }

    /// Testnet5 keeps its data in `testnet5/`, and its hidden service gets
    /// the next port up, 18354, as in Core #35861.
    #[test]
    fn testnet5_datadir_and_onion_port() {
        let cfg = Config::from_cli(parse_cli(["satd", "--testnet5", "--datadir=/data"]).unwrap())
            .unwrap();
        assert_eq!(cfg.network_datadir(), PathBuf::from("/data/testnet5"));
        assert_eq!(cfg.blocks_dir(), PathBuf::from("/data/testnet5/blocks"));
        assert_eq!(
            chain_subdir(Chain::Testnet5, None).as_deref(),
            Some("testnet5")
        );
        let cfg = Config::from_cli(
            parse_cli(["satd", "--testnet5", "--listenonion=1", "--listen=1"]).unwrap(),
        )
        .unwrap();
        assert!(
            cfg.binds.iter().any(|b| b.onion && b.addr.port() == 18354),
            "{:?}",
            cfg.binds
        );
    }

    // ---- bare network selectors in bitcoin.conf (Core drop-in compat) ----

    /// Resolve the active network from a config-file body with NO CLI
    /// network selector (datadir + --conf only). Returns the resolved
    /// network or the load error.
    fn network_from_conf(body: &str) -> Result<Chain, String> {
        let tmpdir = tempfile::tempdir().unwrap();
        let conf_path = tmpdir.path().join("bitcoin.conf");
        std::fs::write(&conf_path, body).unwrap();
        let cli = parse_cli([
            "satd",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--conf",
            conf_path.to_str().unwrap(),
        ])
        .unwrap();
        Config::from_cli(cli).map(|c| c.chain)
    }

    #[test]
    fn config_file_signet_selector_selects_signet() {
        // Core honours `signet=1` in bitcoin.conf; before this fix satd
        // silently treated it as mainnet.
        assert_eq!(network_from_conf("signet=1\n").unwrap(), Chain::Signet);
    }

    #[test]
    fn config_file_testnet4_selector_selects_testnet4() {
        assert_eq!(network_from_conf("testnet4=1\n").unwrap(), Chain::Testnet4);
    }

    #[test]
    fn config_file_testnet_selector_selects_testnet() {
        assert_eq!(network_from_conf("testnet=1\n").unwrap(), Chain::Testnet3);
    }

    #[test]
    fn config_file_regtest_selector_selects_regtest() {
        assert_eq!(network_from_conf("regtest=1\n").unwrap(), Chain::Regtest);
    }

    /// Core's `InterpretBool` reads an empty value as true and otherwise the
    /// leading integer, so `regtest=` selects regtest. It used to select
    /// nothing, and a conf meant for regtest or signet started mainnet.
    #[test]
    fn config_file_empty_or_integer_selector_selects() {
        assert_eq!(network_from_conf("regtest=\n").unwrap(), Chain::Regtest);
        assert_eq!(network_from_conf("signet=\n").unwrap(), Chain::Signet);
        assert_eq!(network_from_conf("testnet4=2\n").unwrap(), Chain::Testnet4);
        assert_eq!(network_from_conf("regtest=00\n").unwrap(), Chain::Main);
        let err = network_from_conf("regtest=\nsignet=\n").unwrap_err();
        assert!(err.contains("more than one network"), "got: {err}");
    }

    /// [`conf_bool`] is Core's `InterpretBool` plus satd's `true` / `yes`.
    #[test]
    fn conf_bool_reads_like_core_interpret_bool() {
        for v in ["", "1", "2", "-1", "+3", " 4", "2x", "true", "yes"] {
            assert!(conf_bool(v), "{v:?} is true");
        }
        for v in ["0", "00", "-0", "abc", "on", "false", "no", "True", "x1"] {
            assert!(!conf_bool(v), "{v:?} is false");
        }
        assert_eq!(conf_bool_strict(""), Some(true));
        assert_eq!(conf_bool_strict("2"), Some(true));
        assert_eq!(conf_bool_strict("no"), Some(false));
        assert_eq!(conf_bool_strict("-0"), Some(false));
        assert_eq!(conf_bool_strict("on"), None);
    }

    /// Every config-file boolean reads through [`conf_bool`]: `k=` and `k=2`
    /// are true rather than the default, and the network section still beats
    /// the default scope.
    #[test]
    fn config_file_booleans_read_like_core() {
        let load = |body: &str| {
            let dir = tempfile::tempdir().expect("tempdir");
            let conf = dir.path().join("bitcoin.conf");
            std::fs::write(&conf, body).unwrap();
            parse_negation(&[
                "satd",
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                conf.to_str().unwrap(),
            ])
            .unwrap()
        };
        assert!(load("regtest=1\ntxindex=\n").txindex, "txindex= enables");
        assert!(!load("regtest=1\ntxindex=0\nesplora=0\n").txindex);
        assert!(load("regtest=1\nlisten=2\nconnect=127.0.0.1\n").listen);
        assert!(load("regtest=1\nlisten=\nconnect=127.0.0.1\n").listen);
        assert!(!load("regtest=1\nlisten=0\n").listen);
        assert!(load("regtest=1\nblocksonly=\n").blocksonly);
        assert!(!load("regtest=1\ndnsseed=0\n").dnsseed);
        assert!(load("regtest=\nserver=\n").server);
        // The network section beats the default scope, either way round.
        assert!(!load("regtest=1\nlisten=\n[regtest]\nlisten=0\n").listen);
        assert!(load("regtest=1\nlisten=0\nconnect=127.0.0.1\n[regtest]\nlisten=\n").listen);
        // Another network's section is not read.
        assert!(load("regtest=1\n[main]\nlisten=0\n").listen);
        // The command line still beats the file.
        let dir = tempfile::tempdir().expect("tempdir");
        let conf = dir.path().join("bitcoin.conf");
        std::fs::write(&conf, "regtest=\nlisten=\n").unwrap();
        let cfg = parse_negation(&[
            "satd",
            "--datadir",
            dir.path().to_str().unwrap(),
            "--conf",
            conf.to_str().unwrap(),
            "-nolisten",
        ])
        .unwrap();
        assert_eq!(cfg.chain, Chain::Regtest);
        assert!(!cfg.listen, "-nolisten beats listen=");
    }

    #[test]
    fn config_file_false_selector_resolves_to_mainnet() {
        // An explicit `signet=0` selects nothing → mainnet.
        assert_eq!(network_from_conf("signet=0\n").unwrap(), Chain::Main);
    }

    #[test]
    fn config_file_conflicting_bare_selectors_error() {
        let err = network_from_conf("signet=1\ntestnet4=1\n").unwrap_err();
        assert!(err.contains("more than one network"), "got: {err}");
    }

    #[test]
    fn config_file_chain_and_conflicting_selector_error() {
        let err = network_from_conf("chain=signet\ntestnet4=1\n").unwrap_err();
        assert!(err.contains("conflicting network selector"), "got: {err}");
    }

    #[test]
    fn config_file_chain_and_matching_selector_ok() {
        // chain= and a bare selector that agree are not a conflict.
        assert_eq!(
            network_from_conf("chain=signet\nsignet=1\n").unwrap(),
            Chain::Signet
        );
    }

    #[test]
    fn cli_selector_overrides_config_file_bare_selector() {
        // File selects signet, CLI passes --regtest → CLI wins.
        let tmpdir = tempfile::tempdir().unwrap();
        let conf_path = tmpdir.path().join("bitcoin.conf");
        std::fs::write(&conf_path, "signet=1\n").unwrap();
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--conf",
            conf_path.to_str().unwrap(),
        ])
        .unwrap();
        assert_eq!(Config::from_cli(cli).unwrap().chain, Chain::Regtest);
    }

    #[test]
    fn config_file_selector_overrides_network_setting_profile() {
        // Regression guard: an explicit file selector must beat a profile that
        // sets a default network (explicit settings override the profile).
        // `regtest-dev` sets network_regtest=true; the file says signet → signet.
        let tmpdir = tempfile::tempdir().unwrap();
        let conf_path = tmpdir.path().join("bitcoin.conf");
        std::fs::write(&conf_path, "chain=signet\n").unwrap();
        let cli = parse_cli([
            "satd",
            "--profile=regtest-dev",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--conf",
            conf_path.to_str().unwrap(),
        ])
        .unwrap();
        assert_eq!(Config::from_cli(cli).unwrap().chain, Chain::Signet);
    }

    #[test]
    fn network_setting_profile_still_applies_with_no_selector() {
        // Without any CLI/file selector, the profile's default network applies.
        let tmpdir = tempfile::tempdir().unwrap();
        let cli = parse_cli([
            "satd",
            "--profile=regtest-dev",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
        ])
        .unwrap();
        assert_eq!(Config::from_cli(cli).unwrap().chain, Chain::Regtest);
    }

    // ---- forcednsseed / fixedseeds ----

    #[test]
    fn forcednsseed_fixedseeds_defaults() {
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
        assert!(!cfg.forcednsseed, "forcednsseed defaults off");
        assert!(cfg.fixedseeds, "fixedseeds defaults on");
    }

    #[test]
    fn forcednsseed_and_fixedseeds_flags() {
        let cfg = Config::from_cli(
            parse_cli(["satd", "--regtest", "--forcednsseed", "--fixedseeds=0"]).unwrap(),
        )
        .unwrap();
        assert!(cfg.forcednsseed);
        assert!(!cfg.fixedseeds);
    }

    #[test]
    fn forcednsseed_fixedseeds_negation() {
        let argv = normalize_args(
            ["satd", "--regtest", "-nofixedseeds"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
        assert!(!cfg.fixedseeds);
    }

    #[test]
    fn forcednsseed_fixedseeds_recognised() {
        assert_eq!(classify_unsupported_key("forcednsseed"), None);
        assert_eq!(classify_unsupported_key("fixedseeds"), None);
        assert!(is_known_config_key("forcednsseed") && is_known_config_key("fixedseeds"));
    }

    // ---- discover ----

    /// `-discover` is off unless asked for (Core's is on), and Core's
    /// spellings turn it on and off.
    #[test]
    fn discover_is_off_by_default() {
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
        assert!(!cfg.discover, "discover defaults off");
        for argv in [
            vec!["satd", "--regtest", "-discover"],
            vec!["satd", "--regtest", "-discover=1"],
        ] {
            let argv = normalize_args(argv.iter().map(|s| s.to_string()).collect());
            assert!(Config::from_cli(parse_cli(argv).unwrap()).unwrap().discover);
        }
        let argv = normalize_args(
            ["satd", "--regtest", "-discover", "-nodiscover"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        assert!(!Config::from_cli(parse_cli(argv).unwrap()).unwrap().discover);
        assert!(is_known_config_key("discover"));
        assert_eq!(classify_unsupported_key("discover"), None);
    }

    // ---- asmap ----

    #[test]
    fn asmap_resolves_relative_to_datadir_and_requires_file() {
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::write(tmpdir.path().join("ip_asn.map"), b"\x00\x00").unwrap();
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--asmap",
            "ip_asn.map",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.asmap, Some(tmpdir.path().join("ip_asn.map")));
    }

    #[test]
    fn asmap_missing_file_errors() {
        let tmpdir = tempfile::tempdir().unwrap();
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--asmap",
            "nope.map",
        ])
        .unwrap();
        assert!(
            Config::from_cli(cli)
                .unwrap_err()
                .contains("asmap file not found")
        );
    }

    #[test]
    fn asmap_now_recognised() {
        assert_eq!(classify_unsupported_key("asmap"), None);
        assert!(is_known_config_key("asmap"));
    }

    // ---- countryfile ----

    /// `-countryfile` is resolved against the data directory (the base one,
    /// as `-asmap` is), from the command line or `bitcoin.conf`; an absolute
    /// path is kept; a missing file or an empty path fails the config; unset
    /// it is none. The file's contents are read at startup, not here.
    #[test]
    fn countryfile_resolves_relative_to_datadir_and_requires_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("country.mmdb"), b"not read here").unwrap();
        let load = |extra: &[&str]| {
            let mut args = vec![
                "satd",
                "--regtest",
                "--datadir",
                dir.path().to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            Config::from_cli(
                parse_cli(normalize_args(args.iter().map(|a| a.to_string()).collect())).unwrap(),
            )
        };
        assert_eq!(load(&[]).unwrap().countryfile, None, "off by default");
        let want = Some(dir.path().join("country.mmdb"));
        assert_eq!(
            load(&["--countryfile", "country.mmdb"])
                .unwrap()
                .countryfile,
            want
        );
        assert_eq!(
            load(&["-countryfile=country.mmdb"]).unwrap().countryfile,
            want
        );
        let abs = dir.path().join("country.mmdb");
        assert_eq!(
            load(&[&format!("-countryfile={}", abs.display())])
                .unwrap()
                .countryfile,
            Some(abs)
        );
        assert!(
            load(&["-countryfile=nope.mmdb"])
                .unwrap_err()
                .contains("country file not found")
        );
        assert!(load(&["-countryfile="]).unwrap_err().contains("empty path"));
        std::fs::write(
            dir.path().join("bitcoin.conf"),
            "countryfile=country.mmdb\n",
        )
        .unwrap();
        let c = load(&[]).unwrap();
        assert_eq!(c.countryfile, want, "from bitcoin.conf");
        assert_eq!(
            c.effective_view()["p2p"]["countryfile"],
            serde_json::json!(dir.path().join("country.mmdb").display().to_string())
        );
        assert_eq!(classify_unsupported_key("countryfile"), None);
        assert!(is_known_config_key("countryfile"));
    }

    // ---- maxuploadtarget ----

    #[test]
    fn maxuploadtarget_size_parsing() {
        // bare number = MiB
        assert_eq!(parse_maxuploadtarget("500").unwrap(), 500 * 1024 * 1024);
        assert_eq!(parse_maxuploadtarget("1G").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_maxuploadtarget("10mib").unwrap(), 10 * 1024 * 1024);
        assert_eq!(parse_maxuploadtarget("2048k").unwrap(), 2048 * 1024);
        assert_eq!(parse_maxuploadtarget("0").unwrap(), 0); // unlimited
        assert!(parse_maxuploadtarget("5Z").is_err());
        assert!(parse_maxuploadtarget("abc").is_err());
    }

    #[test]
    fn maxuploadtarget_flows_to_config() {
        let cli = parse_cli(["satd", "--regtest", "--maxuploadtarget", "250M"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.max_upload_target, 250 * 1024 * 1024);
        // default off
        let cli2 = parse_cli(["satd", "--regtest"]).unwrap();
        assert_eq!(Config::from_cli(cli2).unwrap().max_upload_target, 0);
    }

    // ---- whitelist / whitebind ----

    #[test]
    fn whitelist_parses_perms_and_subnet() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--whitelist",
            "noban,relay@10.0.0.0/8",
            "--whitelist",
            "192.168.1.5",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.whitelist.len(), 2);
        assert!(cfg.whitelist[0].perms.noban && cfg.whitelist[0].perms.relay);
        // bare subnet → implicit perms
        assert_eq!(
            cfg.whitelist[1].perms,
            node::net::permissions::NetPermissions::implicit()
        );
    }

    #[test]
    fn whitebind_parses_addr_and_perms() {
        let cli = parse_cli(["satd", "--regtest", "--whitebind", "noban@127.0.0.1:19999"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.whitebind.len(), 1);
        assert_eq!(cfg.whitebind[0].0.to_string(), "127.0.0.1:19999");
        assert!(cfg.whitebind[0].1.noban);
    }

    #[test]
    fn whitelist_invalid_subnet_errors() {
        let cli = parse_cli(["satd", "--regtest", "--whitelist", "relay@not-an-ip"]).unwrap();
        assert!(Config::from_cli(cli).unwrap_err().contains("whitelist"));
    }

    #[test]
    fn whitelist_whitebind_now_recognised() {
        assert_eq!(classify_unsupported_key("whitelist"), None);
        assert_eq!(classify_unsupported_key("whitebind"), None);
        assert!(is_known_config_key("whitelist") && is_known_config_key("whitebind"));
    }

    // ---- externalip ----

    #[test]
    fn externalip_parses_ip_and_ip_port() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--externalip",
            "203.0.113.7",
            "--externalip",
            "198.51.100.9:12345",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.externalip.len(), 2);
        // bare IP inherits the regtest default P2P port (18444)
        assert_eq!(cfg.externalip[0].to_string(), "203.0.113.7:18444");
        assert_eq!(cfg.externalip[1].to_string(), "198.51.100.9:12345");
    }

    #[test]
    fn externalip_rejects_hostname() {
        let cli = parse_cli(["satd", "--regtest", "--externalip", "node.example.com"]).unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(err.contains("externalip"), "got: {err}");
    }

    // ---- blocksonly ----

    #[test]
    fn blocksonly_defaults_false() {
        let cli = parse_cli(["satd", "--regtest"]).unwrap();
        assert!(!Config::from_cli(cli).unwrap().blocksonly);
    }

    #[test]
    fn blocksonly_flag_and_negation() {
        let cli = parse_cli(["satd", "--regtest", "--blocksonly"]).unwrap();
        assert!(Config::from_cli(cli).unwrap().blocksonly);

        let argv = normalize_args(
            ["satd", "--regtest", "-noblocksonly"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        let cli = parse_cli(argv).unwrap();
        assert!(!Config::from_cli(cli).unwrap().blocksonly);
    }

    // ---- blockreconstructionextratxn ----

    #[test]
    fn blockreconstructionextratxn_defaults_to_cores_100_and_clamps_negative_to_zero() {
        let parse = |argv: &[&str]| {
            let argv = normalize_args(argv.iter().map(|s| s.to_string()).collect());
            Config::from_cli(parse_cli(argv).unwrap())
                .unwrap()
                .blockreconstructionextratxn
        };
        assert_eq!(parse(&["satd", "--regtest"]), 100);
        assert_eq!(
            parse(&["satd", "--regtest", "-blockreconstructionextratxn=7"]),
            7
        );
        assert_eq!(
            parse(&["satd", "--regtest", "--blockreconstructionextratxn=0"]),
            0
        );
        // Core: `std::max(GetIntArg(...), 0)`.
        assert_eq!(
            parse(&["satd", "--regtest", "--blockreconstructionextratxn=-5"]),
            0
        );
    }

    // ---- cmpctblockprefill ----

    #[test]
    fn cmpctblockprefill_is_off_with_an_8192_byte_budget_by_default() {
        let parse = |argv: &[&str]| {
            let argv = normalize_args(argv.iter().map(|s| s.to_string()).collect());
            let c = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
            (c.cmpctblockprefill, c.cmpctblockprefillbytes)
        };
        assert_eq!(parse(&["satd", "--regtest"]), (false, 8192));
        assert_eq!(
            parse(&["satd", "--regtest", "-cmpctblockprefill"]),
            (true, 8192)
        );
        assert_eq!(
            parse(&[
                "satd",
                "--regtest",
                "-cmpctblockprefill=1",
                "-cmpctblockprefillbytes=4096"
            ]),
            (true, 4096)
        );
        assert_eq!(
            parse(&[
                "satd",
                "--regtest",
                "-cmpctblockprefill",
                "-nocmpctblockprefill"
            ]),
            (false, 8192)
        );
    }

    // ---- logging format knobs ----

    #[test]
    fn log_format_knob_defaults() {
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
        assert!(cfg.log_timestamps, "timestamps default on (Core parity)");
        assert!(!cfg.log_thread_names);
        assert!(!cfg.log_source_locations);
    }

    #[test]
    fn log_format_knobs_via_cli_and_negation() {
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--logthreadnames",
                "--logsourcelocations",
            ])
            .unwrap(),
        )
        .unwrap();
        assert!(cfg.log_thread_names);
        assert!(cfg.log_source_locations);
        assert!(cfg.log_timestamps);

        // Core-style `-nologtimestamps` disables the timestamp column.
        let argv = normalize_args(
            ["satd", "--regtest", "-nologtimestamps"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
        assert!(!cfg.log_timestamps);
    }

    #[test]
    fn log_format_knobs_via_config_file() {
        let cf = ConfigFile::parse("logthreadnames=1\nlogtimestamps=0\n").unwrap();
        assert_eq!(
            cf.global.get("logthreadnames").map(|v| v.as_slice()),
            Some(&["1".to_string()][..])
        );
        assert!(is_known_config_key("logtimestamps"));
        assert!(is_known_config_key("logthreadnames"));
        assert!(is_known_config_key("logsourcelocations"));
    }

    #[test]
    fn loglevel_honored_via_cli_and_file() {
        // Default: no explicit level.
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
        assert!(cfg.log_level.is_empty());
        assert!(is_known_config_key("loglevel"));

        // CLI bare level.
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest", "--loglevel=debug"]).unwrap())
            .unwrap();
        assert_eq!(cfg.log_level, vec!["debug".to_string()]);

        // Config-file per-category form is recognized + stored.
        let cf = ConfigFile::parse("loglevel=net:trace\n").unwrap();
        assert_eq!(
            cf.global.get("loglevel").map(|v| v.as_slice()),
            Some(&["net:trace".to_string()][..])
        );
    }

    #[test]
    fn loglevel_is_repeatable_like_core() {
        // Core reads -loglevel with GetArgs (plural): multiple per-category
        // entries must all be retained, not collapsed to one.
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--loglevel=net:debug",
                "--loglevel=mempool:trace",
            ])
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg.log_level,
            vec!["net:debug".to_string(), "mempool:trace".to_string()]
        );
        let rendered = format!("{}", build_env_filter(&cfg));
        assert!(
            rendered.contains("node::net") && rendered.contains("node::mempool"),
            "both per-category levels should reach the filter, got: {rendered}"
        );

        // Repeated config-file lines are likewise all retained.
        let cf = ConfigFile::parse("loglevel=net:debug\nloglevel=rpc:trace\n").unwrap();
        assert_eq!(
            cf.global.get("loglevel").map(|v| v.as_slice()),
            Some(&["net:debug".to_string(), "rpc:trace".to_string()][..])
        );
    }

    #[test]
    fn loglevel_builds_env_filter_directives() {
        // A bare global level and a per-category override both reach the
        // EnvFilter (build succeeds — invalid tokens would warn, not panic).
        let cfg =
            Config::from_cli(parse_cli(["satd", "--regtest", "--loglevel=net:debug"]).unwrap())
                .unwrap();
        let rendered = format!("{}", build_env_filter(&cfg));
        assert!(
            rendered.contains("node::net"),
            "per-category loglevel should add a node::net directive, got: {rendered}"
        );
        // "warning" is accepted as an alias for tracing's "warn".
        assert_eq!(normalize_log_level("warning"), Some("warn"));
        assert_eq!(normalize_log_level("bogus"), None);
    }

    #[test]
    fn checkpoints_default_on_and_disablable() {
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
        assert!(cfg.enforce_checkpoints, "checkpoints enforced by default");
        assert!(is_known_config_key("checkpoints"));

        let cfg =
            Config::from_cli(parse_cli(["satd", "--regtest", "--checkpoints=0"]).unwrap()).unwrap();
        assert!(!cfg.enforce_checkpoints);

        // Core-style `-nocheckpoints` negation.
        let argv = normalize_args(
            ["satd", "--regtest", "-nocheckpoints"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
        assert!(!cfg.enforce_checkpoints);
    }

    #[test]
    fn acceptnonstdtxn_defaults_off_and_is_honored() {
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
        assert!(
            !cfg.acceptnonstdtxn,
            "standard relay by default (Core parity)"
        );
        assert!(is_known_config_key("acceptnonstdtxn"));

        let cfg =
            Config::from_cli(parse_cli(["satd", "--regtest", "--acceptnonstdtxn=1"]).unwrap())
                .unwrap();
        assert!(cfg.acceptnonstdtxn);

        let cf = ConfigFile::parse("acceptnonstdtxn=1\n").unwrap();
        assert!(cf.global.contains_key("acceptnonstdtxn"));
    }

    #[test]
    fn networkactive_defaults_on_and_disablable() {
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
        assert!(cfg.networkactive, "networking enabled by default");
        assert!(is_known_config_key("networkactive"));

        let cfg = Config::from_cli(parse_cli(["satd", "--regtest", "--networkactive=0"]).unwrap())
            .unwrap();
        assert!(!cfg.networkactive);

        // Core-style `-nonetworkactive` negation.
        let argv = normalize_args(
            ["satd", "--regtest", "-nonetworkactive"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
        assert!(!cfg.networkactive);
    }

    /// `blocksxor` is honored, not skipped: it is a known key with Core's
    /// three-state semantics — unset (`None`) honors an existing
    /// `blocks/xor.dat`, explicit `1`/`0` map to Core's enable/disable.
    #[test]
    fn blocksxor_is_known_and_three_state() {
        assert!(is_known_config_key("blocksxor"));
        assert_eq!(classify_unsupported_key("blocksxor"), None);
        // Honored keys must not also sit in the recognized-but-ignored
        // Core list, or the skip-warning path would shadow real support.
        assert!(!is_core_v30_key("blocksxor"));

        // Unset stays None — "honor whatever the blocks dir carries" must
        // be distinguishable from an explicit blocksxor=0.
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
        assert_eq!(cfg.blocksxor, None);

        let cfg =
            Config::from_cli(parse_cli(["satd", "--regtest", "--blocksxor=1"]).unwrap()).unwrap();
        assert_eq!(cfg.blocksxor, Some(true));

        // Core-style `-noblocksxor` negation and single-dash form.
        let argv = normalize_args(
            ["satd", "--regtest", "-noblocksxor"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
        assert_eq!(cfg.blocksxor, Some(false));

        // Config-file value resolves; explicit CLI wins over the file.
        let tmpdir = tempfile::tempdir().unwrap();
        let conf_path = tmpdir.path().join("bitcoin.conf");
        std::fs::write(&conf_path, "blocksxor=1\n").unwrap();
        let base = [
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--conf",
            conf_path.to_str().unwrap(),
        ];
        let cfg = Config::from_cli(parse_cli(base).unwrap()).unwrap();
        assert_eq!(cfg.blocksxor, Some(true));
        let mut with_cli = base.to_vec();
        with_cli.push("--blocksxor=0");
        let cfg = Config::from_cli(parse_cli(with_cli).unwrap()).unwrap();
        assert_eq!(cfg.blocksxor, Some(false));
    }

    #[test]
    fn allowignoredconf_default_off_and_honored() {
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
        assert!(!cfg.allow_ignored_conf);
        assert!(is_known_config_key("allowignoredconf"));

        let cfg = Config::from_cli(parse_cli(["satd", "--regtest", "--allowignoredconf"]).unwrap())
            .unwrap();
        assert!(cfg.allow_ignored_conf);
    }

    #[test]
    fn whitelistrelay_modifies_implicit_entry_perms() {
        // Default: implicit whitelist entry keeps relay, no forcerelay.
        let cfg =
            Config::from_cli(parse_cli(["satd", "--regtest", "--whitelist=127.0.0.1"]).unwrap())
                .unwrap();
        assert!(cfg.whitelist_relay && !cfg.whitelist_force_relay);
        assert!(cfg.whitelist[0].perms.relay);
        assert!(!cfg.whitelist[0].perms.force_relay);

        // -whitelistrelay=0 strips relay from the implicit entry.
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--whitelist=127.0.0.1",
                "--whitelistrelay=0",
            ])
            .unwrap(),
        )
        .unwrap();
        assert!(!cfg.whitelist[0].perms.relay);

        // -whitelistforcerelay=1 grants forcerelay (and relay).
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--whitelist=10.0.0.0/8",
                "--whitelistforcerelay=1",
            ])
            .unwrap(),
        )
        .unwrap();
        assert!(cfg.whitelist[0].perms.force_relay);
        assert!(cfg.whitelist[0].perms.relay);
    }

    #[test]
    fn whitelist_explicit_perms_ignore_global_relay_defaults() {
        // An entry with an explicit perms@ prefix is NOT touched by the
        // global -whitelistrelay default (Core only modifies implicit ones).
        let cfg = Config::from_cli(
            parse_cli([
                "satd",
                "--regtest",
                "--whitelist=noban@127.0.0.1",
                "--whitelistrelay=0",
            ])
            .unwrap(),
        )
        .unwrap();
        // Explicit "noban" only: relay was never granted, and the global
        // default doesn't force it off any differently — it's left as parsed.
        assert!(cfg.whitelist[0].perms.noban);
        assert!(!cfg.whitelist[0].perms.relay);
        assert!(!cfg.whitelist[0].implicit);
    }

    #[test]
    fn blocknotify_honored_via_cli_and_file() {
        let cfg = Config::from_cli(parse_cli(["satd", "--regtest"]).unwrap()).unwrap();
        assert_eq!(cfg.block_notify, None);
        assert!(is_known_config_key("blocknotify"));

        // CLI: the %s placeholder is preserved verbatim for runtime substitution.
        let cfg = Config::from_cli(
            parse_cli(["satd", "--regtest", "--blocknotify=/usr/bin/notify %s"]).unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.block_notify.as_deref(), Some("/usr/bin/notify %s"));

        // Config-file form.
        let cf = ConfigFile::parse("blocknotify=echo %s >> /tmp/blocks\n").unwrap();
        assert_eq!(
            cf.global.get("blocknotify").map(|v| v.as_slice()),
            Some(&["echo %s >> /tmp/blocks".to_string()][..])
        );
    }

    #[test]
    fn notify_hooks_honored_via_cli_and_file() {
        // -alertnotify / -startupnotify / -shutdownnotify are honored for Core
        // drop-in convenience (alongside -blocknotify) and parse into Config.
        let cf = ConfigFile::parse(
            "alertnotify=mail %s\nstartupnotify=up.sh\nshutdownnotify=down.sh\nserver=1\n",
        )
        .unwrap();
        for k in ["alertnotify", "startupnotify", "shutdownnotify"] {
            assert!(is_known_config_key(k), "{k} should be a known config key");
            assert!(
                cf.global.contains_key(k),
                "{k} should be honored, not skipped"
            );
            assert!(
                !cf.ignored.iter().any(|m| m.contains(k)),
                "{k} should not warn-and-skip"
            );
        }

        let cli = parse_cli([
            "satd",
            "--regtest",
            "--alertnotify=mail %s",
            "--startupnotify=/usr/bin/up",
            "--shutdownnotify=/usr/bin/down",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.alert_notify.as_deref(), Some("mail %s"));
        assert_eq!(cfg.startup_notify.as_deref(), Some("/usr/bin/up"));
        assert_eq!(cfg.shutdown_notify.as_deref(), Some("/usr/bin/down"));
    }

    #[test]
    fn walletnotify_steers_to_streaming_api() {
        // satd is keyless, so -walletnotify warns-and-skips with a pointer to
        // the supported integration path — never a hard error on drop-in.
        let cf = ConfigFile::parse("walletnotify=x\nserver=1\n").unwrap();
        assert!(cf.global.contains_key("server"));
        assert!(!cf.global.contains_key("walletnotify"));
        assert!(cf.ignored.iter().any(|m| m.contains("walletnotify")));
        assert!(
            skip_guidance("walletnotify")
                .unwrap()
                .contains("Streaming Consumption API")
        );
    }

    #[test]
    fn reindex_chainstate_hyphenated_conf_key_is_accepted() {
        // Bitcoin Core's conf-file key is hyphenated; satd normalises it to
        // its canonical `reindexchainstate` so a migrated bitcoin.conf works.
        let cf = ConfigFile::parse("reindex-chainstate=1\n").unwrap();
        assert_eq!(
            cf.global.get("reindexchainstate").map(|v| v.as_slice()),
            Some(&["1".to_string()][..]),
            "hyphenated key should normalise to reindexchainstate"
        );
        assert!(!cf.global.contains_key("reindex-chainstate"));
    }

    // ---- v2transport / v2only ----

    #[test]
    fn v2transport_defaults_true_v2only_false() {
        let cli = parse_cli(["satd", "--regtest"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(
            cfg.v2transport,
            "v2transport should default on (Core parity)"
        );
        assert!(!cfg.v2only);
    }

    #[test]
    fn v2transport_negation_and_v2only_flag() {
        let argv = normalize_args(
            ["satd", "--regtest", "-nov2transport"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        let cli = parse_cli(argv).unwrap();
        assert!(!Config::from_cli(cli).unwrap().v2transport);

        let cli = parse_cli(["satd", "--regtest", "--v2only"]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(cfg.v2only);
    }

    // ---- signetchallenge: custom signet (BIP 325) ----

    #[test]
    fn signetchallenge_parses_hex_on_signet() {
        let hex = "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae";
        let cli = parse_cli(["satd", "--signet", "--signetchallenge", hex]).unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.chain, Chain::Signet);
        let ch = cfg.signet_challenge.expect("challenge should be set");
        use bitcoin::hashes::hex::DisplayHex;
        assert_eq!(ch.as_hex().to_string(), hex);
    }

    #[test]
    fn signetchallenge_rejected_off_signet() {
        // On mainnet the flag is meaningless — must hard-error, not be
        // silently accepted-and-ignored.
        let cli = parse_cli(["satd", "--signetchallenge", "5187"]).unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert!(err.contains("signetchallenge"), "got: {err}");
        assert!(err.contains("signet"), "error should mention signet: {err}");
    }

    #[test]
    fn signetchallenge_invalid_hex_errors() {
        let cli = parse_cli(["satd", "--signet", "--signetchallenge", "zzzz"]).unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        // Core's `ReadSigNetArgs` wording; feature_signet.py matches it.
        assert_eq!(err, "-signetchallenge must be hex, not 'zzzz'.");
    }

    #[test]
    fn signetchallenge_refuses_multiple_values() {
        let cli = parse_cli([
            "satd",
            "--signet",
            "--signetchallenge",
            "51",
            "--signetchallenge",
            "51",
        ])
        .unwrap();
        let err = Config::from_cli(cli).unwrap_err();
        assert_eq!(err, "-signetchallenge cannot be multiple values.");
    }

    /// #1271: a custom signet's datadir and blocks dir are
    /// `signet_<message start>`, as in Core's `GetSignetDataDir`; the default
    /// challenge given explicitly keeps `signet`. An empty challenge is a
    /// custom signet, as in Core's `ReadSigNetArgs`.
    #[test]
    fn a_custom_signet_has_a_datadir_of_its_own() {
        let dirs = |args: &[&str]| {
            let mut argv = vec!["satd", "--signet", "--datadir=/data"];
            argv.extend_from_slice(args);
            let cfg = Config::from_cli(parse_cli(argv).unwrap()).unwrap();
            (cfg.network_datadir(), cfg.blocks_dir())
        };
        assert_eq!(
            dirs(&[]),
            (
                PathBuf::from("/data/signet"),
                PathBuf::from("/data/signet/blocks")
            )
        );
        let default = "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae";
        assert_eq!(
            dirs(&["--signetchallenge", default]),
            (
                PathBuf::from("/data/signet"),
                PathBuf::from("/data/signet/blocks")
            )
        );
        assert_eq!(
            dirs(&["--signetchallenge", "51"]),
            (
                PathBuf::from("/data/signet_54d26fbd"),
                PathBuf::from("/data/signet_54d26fbd/blocks")
            )
        );
        assert_eq!(
            dirs(&["--signetchallenge", "51", "--blocksdir=/mnt"]),
            (
                PathBuf::from("/data/signet_54d26fbd"),
                PathBuf::from("/mnt/signet_54d26fbd/blocks")
            )
        );
        assert_eq!(
            dirs(&["--signetchallenge="]).0,
            PathBuf::from("/data/signet_1406e058")
        );
    }

    #[test]
    fn signetchallenge_is_now_recognised() {
        assert_eq!(classify_unsupported_key("signetchallenge"), None);
        assert!(is_known_config_key("signetchallenge"));
    }

    // ---- PR-3: hard-error on unknown keys + --timeout unit fix ----

    #[test]
    fn unknown_config_key_hard_errors() {
        // Typo in rpcuser → rpusser. This is exactly the silent-
        // misconfiguration scenario this PR exists to prevent. The
        // operator's config file should fail to load, citing the
        // specific line number.
        let content = "\
rpcuser=alice
rpusser=oops
rpcpassword=secret
";
        let err = ConfigFile::parse(content).unwrap_err();
        assert!(
            err.contains("line 2"),
            "expected line 2 in error, got: {err}"
        );
        assert!(
            err.contains("rpusser"),
            "expected the bad key in the error, got: {err}"
        );
        assert!(
            err.contains("Error reading configuration file"),
            "expected Core-style prefix, got: {err}"
        );
    }

    #[test]
    fn unknown_key_in_section_hard_errors() {
        let content = "\
[regtest]
notarealkey=1
";
        let err = ConfigFile::parse(content).unwrap_err();
        assert!(err.contains("notarealkey"));
        assert!(err.contains("line 2"));
    }

    #[test]
    fn wallet_keys_skipped_with_warning_not_fatal() {
        // satd is keyless (no wallet), but a Core operator's bitcoin.conf
        // commonly carries `wallet=` lines. For drop-in compatibility these
        // are recognized Core keys → skipped with a warning, NOT fatal, so the
        // node still starts. (They are not auth/exposure/privacy keys.)
        let cf = ConfigFile::parse("wallet=mywallet.dat\nserver=1\n").unwrap();
        assert!(
            !cf.global.contains_key("wallet"),
            "wallet should be skipped"
        );
        assert!(cf.global.contains_key("server"));
        assert!(
            cf.ignored.iter().any(|m| m.contains("wallet")),
            "expected a skip warning naming the wallet key, got: {:?}",
            cf.ignored
        );
    }

    /// Core v32.1's own test framework writes `prevoutfetchthreads=1` into
    /// every node's `bitcoin.conf`, so a Core v31/v32.1 key must load (warned
    /// and skipped), not be refused as a typo. `privatebroadcast` is
    /// implemented: it loads and is honoured, not skipped.
    #[test]
    fn core_v32_keys_load_with_a_warning() {
        for k in ["prevoutfetchthreads", "rpcmaxconnections", "txsendrate"] {
            let cf = ConfigFile::parse(&format!("{k}=1\nserver=1\n"))
                .unwrap_or_else(|e| panic!("{k} must load: {e}"));
            assert!(
                cf.ignored.iter().any(|m| m.contains(k)),
                "{k}: {:?}",
                cf.ignored
            );
        }
        let cf = ConfigFile::parse("privatebroadcast=1\n").expect("privatebroadcast loads");
        assert_eq!(
            cf.global
                .get("privatebroadcast")
                .and_then(|v| v.last())
                .map(String::as_str),
            Some("1")
        );
        assert!(
            !cf.ignored.iter().any(|m| m.contains("privatebroadcast")),
            "honoured, not skipped: {:?}",
            cf.ignored
        );
    }

    #[test]
    fn all_known_keys_round_trip() {
        // Every entry in KNOWN_CONFIG_KEYS must round-trip through
        // ConfigFile::parse. This catches the case where someone
        // adds a key to the allowlist without making it actually
        // parseable (e.g. accidentally introducing whitespace in
        // the constant).
        for key in KNOWN_CONFIG_KEYS {
            let content = format!("{key}=1\n");
            let cf = ConfigFile::parse(&content)
                .unwrap_or_else(|e| panic!("known key {key:?} failed to parse: {e}"));
            assert!(
                cf.global.contains_key(*key),
                "key {key:?} parsed but didn't land in global map"
            );
        }
    }

    #[test]
    fn pr1_and_pr2_keys_are_known() {
        // Cross-PR guard: PR-1's keys (rpcbind family, rpcauth,
        // cookie controls) and PR-2's IMPLEMENTED keys (chain,
        // blocksdir, signetseednode) MUST be in the allowlist even
        // though those clap bindings live on other branches. This way
        // PR-3's hard-error doesn't immediately break an operator
        // running PR-1+PR-2+PR-3 post-merge.
        let pr1_keys = [
            "rpcbind",
            "rpcallowip",
            "rpcauth",
            "rpccookiefile",
            "rpccookieperms",
        ];
        let pr2_keys = ["chain", "blocksdir", "signetseednode"];
        for k in pr1_keys.iter().chain(pr2_keys.iter()) {
            assert!(
                is_known_config_key(k),
                "{k:?} should be in KNOWN_CONFIG_KEYS"
            );
        }
    }

    #[test]
    fn fatal_unsupported_keys_hard_error_with_guidance() {
        // The small set where silently skipping would mislead the operator
        // about security / exposure / privacy. These stay fatal with an
        // actionable, per-key message.
        for (k, _) in FATAL_UNSUPPORTED_KEYS {
            assert!(
                classify_unsupported_key(k).is_some(),
                "{k:?} should be fatal"
            );
            assert!(!is_known_config_key(k), "{k:?} must not be honored");
            let err = ConfigFile::parse(&format!("{k}=1")).unwrap_err();
            assert!(
                err.contains("does not support")
                    && err.contains("Remove this line")
                    && err.contains(k),
                "expected a fatal error for {k:?}, got: {err}"
            );
        }
    }

    #[test]
    fn skip_guidance_entries_are_reachable() {
        // Invariant: every key with prepared SKIP_GUIDANCE must actually reach
        // the warn-and-skip path. If a key is not a recognized Core v30 key it
        // is typo-rejected before guidance is consulted; if it is honored the
        // guidance is dead; if it is fatal the guidance is also unreachable.
        // This guards against guidance silently rotting (e.g. a key that Core
        // later removes, or one that satd starts honoring).
        for (k, _) in SKIP_GUIDANCE {
            assert!(
                is_core_v30_key(k),
                "{k:?} has skip guidance but isn't a Core v30 key — it would be \
                 rejected as a typo before the guidance is ever shown"
            );
            assert!(
                !is_known_config_key(k),
                "{k:?} has skip guidance but is honored — the guidance is dead code"
            );
            assert!(
                classify_unsupported_key(k).is_none(),
                "{k:?} has skip guidance but is also fatal — guidance unreachable"
            );
            // And it must genuinely be reachable end-to-end.
            let cf = ConfigFile::parse(&format!("{k}=1\n"))
                .unwrap_or_else(|e| panic!("{k:?} should warn-and-skip, not error: {e}"));
            assert!(
                cf.ignored.iter().any(|m| m.contains(*k)),
                "{k:?} produced no warn-and-skip notice"
            );
        }
    }

    #[test]
    fn logging_file_keys_are_dropin_skipped_not_typos() {
        // Core's debug.log knobs are real v30 options satd has no analogue for
        // (it logs to stdout/journald). A dropped-in Core config carrying them
        // — `printtoconsole` is near-ubiquitous in containerized setups — must
        // boot, not hard-error as a typo.
        for k in ["printtoconsole", "debuglogfile", "shrinkdebugfile"] {
            let cf = ConfigFile::parse(&format!("{k}=1\nserver=1\n"))
                .unwrap_or_else(|e| panic!("{k:?} should be skipped, not rejected: {e}"));
            assert!(!cf.global.contains_key(k), "{k:?} should not be honored");
            assert!(
                cf.ignored
                    .iter()
                    .any(|m| m.contains(k) && m.contains("debug.log")),
                "{k:?} warning should explain the no-debug.log behavior, got: {:?}",
                cf.ignored
            );
        }
    }

    #[test]
    fn unsupported_core_keys_warn_and_skip_for_dropin() {
        // Drop-in goal: a recognized-but-unsupported Core v30 key does NOT
        // stop the node — it is skipped with a warning and the rest of the
        // config still loads.
        let cf =
            ConfigFile::parse("maxorphantx=100\nnatpmp=1\nprintpriority=1\nserver=1\n").unwrap();
        // The supported key is stored; the skipped ones are not.
        assert!(cf.global.contains_key("server"));
        assert!(!cf.global.contains_key("maxorphantx"));
        assert!(!cf.global.contains_key("natpmp"));
        // Each skipped key produced a warning naming it.
        assert_eq!(cf.ignored.len(), 3, "got: {:?}", cf.ignored);
        assert!(cf.ignored.iter().any(|m| m.contains("maxorphantx")));
        assert!(cf.ignored.iter().any(|m| m.contains("natpmp")));
    }

    #[test]
    fn skipped_key_warnings_name_the_satd_equivalent() {
        // Where a skipped key has a satd replacement, the warning points to it.
        let cases = [
            ("rest", "-esplora"),
            ("peerbloomfilters", "-blockfilterindex"),
            ("maxorphantx", "removed in Bitcoin Core v30"),
        ];
        for (k, needle) in cases {
            let cf = ConfigFile::parse(&format!("{k}=1\n")).unwrap();
            assert!(
                cf.ignored
                    .iter()
                    .any(|m| m.contains(needle) && m.contains(k)),
                "expected {k:?} warning to mention {needle:?}, got: {:?}",
                cf.ignored
            );
        }
    }

    #[test]
    fn typo_keys_still_hard_error() {
        // A key that is neither a satd option nor a known Core v30 option is
        // treated as a typo and rejected — this protects a fat-fingered
        // security option (e.g. `rpcusser=`) from silently disabling auth.
        for typo in ["rpcusser", "rpcpasword", "totallymadeup"] {
            let err = ConfigFile::parse(&format!("{typo}=x")).unwrap_err();
            assert!(
                err.contains("unrecognized key") && err.contains("typo"),
                "expected a typo error for {typo:?}, got: {err}"
            );
        }
    }

    /// #1466: a line without `=` is refused as Core's GetConfigOptions
    /// refuses it, with Core's hint on a `no…` line. It used to read as
    /// `key=1`, so a bare `maxmempool` meant a 1 MB mempool.
    #[test]
    fn a_line_without_equals_is_a_parse_error() {
        assert_eq!(
            ConfigFile::parse("server=1\nmaxmempool\n").unwrap_err(),
            "Error reading configuration file: parse error on line 2: maxmempool"
        );
        assert_eq!(
            ConfigFile::parse("  nolisten  # off\n").unwrap_err(),
            "Error reading configuration file: parse error on line 1: nolisten, if you \
             intended to specify a negated option, use listen=0 instead"
        );
        // `n` alone is too short for the hint, as in Core.
        assert_eq!(
            ConfigFile::parse("[regtest]\nn\n").unwrap_err(),
            "Error reading configuration file: parse error on line 2: n"
        );
        // An empty value is still a value.
        assert!(ConfigFile::parse("server=\n").is_ok());
    }

    /// #1465: `regtest.rpcport=` outside a section is `rpcport=` in
    /// `[regtest]`, as Core's `InterpretKey` reads it; the key checks apply
    /// to the key without its prefix; a key qualified for another network is
    /// not read on this one; inside a section the prefix is not split off.
    #[test]
    fn network_qualified_keys_are_read_as_core_reads_them() {
        let cf = ConfigFile::parse("regtest.rpcport=19000\nmain.rpcport=19001\n").unwrap();
        assert_eq!(cf.sections["regtest"]["rpcport"], ["19000"]);
        assert_eq!(cf.sections["main"]["rpcport"], ["19001"]);
        assert!(cf.global.is_empty());

        let (_d, cfg) = load_with_files(
            "main.rpcport=19001\nregtest.rpcport=19000\ntest.maxmempool=garbage\n",
            &[],
        );
        assert_eq!(cfg.unwrap().rpcport, 19000);
        // Inside a section the prefix stays on the key, which is unknown.
        let (_d, cfg) = load_with_files("[regtest]\nrpcport=19002\n[main]\nregtest.x=1\n", &[]);
        let err = cfg.unwrap_err();
        assert!(err.contains("unrecognized key 'regtest.x'"), "{err}");

        let err = ConfigFile::parse("regtest.rpcusser=alice\n").unwrap_err();
        assert!(err.contains("unrecognized key 'rpcusser'"), "{err}");
        let err = ConfigFile::parse("signet.i2psam=127.0.0.1:7656\n").unwrap_err();
        assert!(err.contains("'i2psam' is a Bitcoin Core option"), "{err}");
        let cf = ConfigFile::parse("testnet4.reindex-chainstate=1\n").unwrap();
        assert_eq!(cf.sections["testnet4"]["reindexchainstate"], ["1"]);
        // A prefix that names no network is not split off: a typo'd network
        // is refused rather than leaving the key silently unread.
        let err = ConfigFile::parse("regetst.rpcport=8332\n").unwrap_err();
        assert!(err.contains("unrecognized key 'regetst.rpcport'"), "{err}");
        // A leading `.` names the default section, as in Core.
        let cf = ConfigFile::parse(".server=1\n").unwrap();
        assert_eq!(cf.global["server"], ["1"]);
    }

    /// #1464: every typed setting refuses a value it cannot parse, naming
    /// the key and the value, instead of starting on the default.
    #[test]
    fn an_unparsable_typed_value_refuses_to_start() {
        let mut failures = Vec::new();
        for key in [
            "addrindexmaxhistory",
            "addrindexsubscriptions",
            "alertdiskfreemb",
            "alertmempoolfullpct",
            "alertpeerfloor",
            "alertreorgdepth",
            "alerttipstallseconds",
            "apithreads",
            "assumevalidage",
            "bantime",
            "broadcastconfirmpeers",
            "broadcastratelimit",
            "broadcastratelimittotal",
            "compactiondiagintervalsecs",
            "compactionintervalsecs",
            "compactionl0at",
            "datacarriersize",
            "electrumfeehistogramttl",
            "electrumidletimeout",
            "electrummaxbatchrequests",
            "electrummaxbroadcastpackagetxs",
            "electrummaxconns",
            "electrummaxconnsperip",
            "electrummaxreplybytes",
            "electrummaxsubsperclient",
            "electrummaxsubsperconn",
            "electrumratelimit",
            "electrumrequesttimeout",
            "esploramaxconns",
            "esploramaxinflightperclient",
            "esploramaxsockets",
            "esploramaxsseperclient",
            "esploraratelimit",
            "esplorarequesttimeout",
            "esplorasseconns",
            "eventsgrpcmaxconns",
            "eventsgrpcmaxsubscriptions",
            "eventsgrpctlshandshaketimeout",
            "ibdl0pauseat",
            "inboundrelaypercent",
            "limitancestorcount",
            "limitclustercount",
            "limitdescendantcount",
            "maxinboundperip",
            "maxmempool",
            "maxopenfiles",
            "maxshutdownsecs",
            "mcpport",
            "mempoolexpiry",
            "metricsport",
            "mocktime",
            "par",
            "port",
            "prefetchworkers",
            "prune",
            "quarantinemempool",
            "rebroadcastinterval",
            "rocksdbbackgroundjobs",
            "rocksdbsubcompactions",
            "rocksdbwalmb",
            "rpcport",
            "rpcreadonlyport",
            "rpcreadonlythreads",
            "rpcreadonlyworkqueue",
            "rpcservertimeout",
            "rpcthreads",
            "rpctlshandshaketimeout",
            "rpcworkqueue",
            "shadowqueuemb",
            "shadowqueuesize",
            "shadowworkers",
            "stallabortsecs",
            "stallwatchdogsecs",
            "stopatheight",
            "stratummaxconns",
            "stratumv2maxchannels",
            "streammaxresyncblocks",
            "streamprefixmaxbits",
            "streamprefixminbits",
            "streamwsmaxconns",
            "streamwsmaxmessagebytes",
            "streamwsmaxsockets",
            "streamwsmaxsubscriptions",
            "maxconnections",
        ] {
            let (_d, cfg) = load_with_files(&format!("{key}=300MB\n"), &[]);
            match cfg {
                Err(err) if err.contains(key) && err.contains("\"300MB\"") => {}
                other => failures.push(format!("{key}: {:?}", other.err())),
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
        for (key, value) in [
            ("dbcache", "lots"),
            ("maxahead", "x%"),
            ("maxahead", "many"),
        ] {
            let (_d, cfg) = load_with_files(&format!("{key}={value}\n"), &[]);
            let err = cfg.expect_err(key);
            assert!(err.contains(key) && err.contains(value), "{key}: {err}");
        }
        // A parsable value still loads.
        let (_d, cfg) = load_with_files("maxmempool=300\ndbcache=auto\nmaxahead=50%\n", &[]);
        let cfg = cfg.unwrap();
        assert_eq!(cfg.maxmempool, 300);
    }

    /// #1464: the command-line `-dbcache` and `-maxahead`, read through the
    /// same path as the file, refuse an unparsable value too.
    #[test]
    fn an_unparsable_dbcache_or_maxahead_on_the_command_line_is_refused() {
        let tmpdir = tempfile::tempdir().unwrap();
        // A bad file value is refused even when the command line sets the
        // key, as for every other typed setting.
        for (key, arg) in [("dbcache", "--dbcache=100"), ("maxahead", "--maxahead=10")] {
            std::fs::write(tmpdir.path().join("bitcoin.conf"), format!("{key}=lots\n")).unwrap();
            let cli = parse_cli([
                "satd",
                "--regtest",
                "--datadir",
                tmpdir.path().to_str().unwrap(),
                arg,
            ])
            .unwrap();
            assert!(Config::from_cli(cli).is_err(), "{key}");
        }
        std::fs::remove_file(tmpdir.path().join("bitcoin.conf")).unwrap();
        for arg in ["--dbcache=lots", "--maxahead=many"] {
            let cli = parse_cli([
                "satd",
                "--regtest",
                "--datadir",
                tmpdir.path().to_str().unwrap(),
                arg,
            ])
            .unwrap();
            assert!(Config::from_cli(cli).is_err(), "{arg}");
        }
    }

    /// #1500: a `-storageprofile` or `-consensus` value that names no
    /// profile or engine refuses startup, from the file or the command line,
    /// instead of warning and starting on the default.
    #[test]
    fn an_unknown_storageprofile_or_consensus_refuses_to_start() {
        for (key, value) in [("storageprofile", "nvme2"), ("consensus", "rust-only")] {
            let (_d, cfg) = load_with_files(&format!("{key}={value}\n"), &[]);
            let err = cfg.expect_err(key);
            assert_eq!(
                err.split(':').take(2).collect::<Vec<_>>().join(":"),
                format!("Error reading configuration file: invalid value \"{value}\" for {key}"),
            );
        }
        let tmpdir = tempfile::tempdir().unwrap();
        for (key, arg) in [
            ("storageprofile", "--storageprofile=nvme2"),
            ("consensus", "--consensus=rust-only"),
        ] {
            let cli = parse_cli([
                "satd",
                "--regtest",
                "--datadir",
                tmpdir.path().to_str().unwrap(),
                arg,
            ])
            .unwrap();
            let err = Config::from_cli(cli).expect_err(arg);
            assert!(
                err.starts_with("invalid value") && err.contains(key),
                "{err}"
            );
        }
        // A good value still loads, from either place.
        let (_d, cfg) = load_with_files("storageprofile=hdd\nconsensus=rust\n", &[]);
        let cfg = cfg.unwrap();
        assert_eq!(
            cfg.storage_profile,
            node::storage::profile::StorageProfile::Hdd
        );
        assert_eq!(cfg.consensus, ConsensusEngine::Rust);
    }

    /// #1500: `blockversion` in `bitcoin.conf` is read, not skipped as a
    /// recognised but unsupported Core key.
    #[test]
    fn blockversion_is_read_from_the_file() {
        let (_d, cfg) = load_with_files("blockversion=536870913\n", &[]);
        assert_eq!(cfg.unwrap().blockversion, Some(536_870_913));
        let (_d, cfg) = load_with_files("blockversion=high\n", &[]);
        assert!(cfg.unwrap_err().contains("for blockversion"));
        // Out of `int` range saturates, as Core's `GetIntArg<int>` does.
        let (_d, cfg) = load_with_files("blockversion=4294967296\n", &[]);
        assert_eq!(cfg.unwrap().blockversion, Some(i64::from(i32::MAX)));
        let (_d, cfg) = load_with_files("blockversion=-99999999999999999999\n", &[]);
        assert_eq!(cfg.unwrap().blockversion, Some(i64::from(i32::MIN)));
        let tmpdir = tempfile::tempdir().unwrap();
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--blockversion=4294967296",
        ])
        .unwrap();
        assert_eq!(
            Config::from_cli(cli).unwrap().blockversion,
            Some(i64::from(i32::MAX))
        );
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--blockversion=-99999999999999999999",
        ])
        .unwrap();
        assert_eq!(
            Config::from_cli(cli).unwrap().blockversion,
            Some(i64::from(i32::MIN))
        );
        // A bad file value is refused even when the command line sets it.
        std::fs::write(tmpdir.path().join("bitcoin.conf"), "blockversion=abc\n").unwrap();
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            tmpdir.path().to_str().unwrap(),
            "--blockversion=4",
        ])
        .unwrap();
        assert!(Config::from_cli(cli).is_err());
    }

    #[test]
    fn includeconf_is_now_a_recognised_key() {
        // includeconf used to hard-error (not-yet-implemented). It is
        // now honoured, so the bare parse stores it rather than
        // rejecting it; resolution happens later against the datadir.
        let cf = ConfigFile::parse("includeconf=secrets.conf\nserver=1\n").unwrap();
        assert_eq!(
            cf.global.get("includeconf").map(|v| v.as_slice()),
            Some(&["secrets.conf".to_string()][..])
        );
        assert_eq!(classify_unsupported_key("includeconf"), None);
        assert!(is_known_config_key("includeconf"));
    }

    #[test]
    fn timeout_bare_integer_is_milliseconds() {
        // Bare integer ≥ 1000 = clearly intentional ms; no warning.
        assert_eq!(parse_timeout_value("5000").unwrap(), 5000);
        assert_eq!(parse_timeout_value("60000").unwrap(), 60000);
    }

    #[test]
    fn timeout_explicit_seconds_suffix() {
        assert_eq!(parse_timeout_value("5s").unwrap(), 5000);
        assert_eq!(parse_timeout_value("60s").unwrap(), 60_000);
        // Whitespace-tolerant.
        assert_eq!(parse_timeout_value("  10s  ").unwrap(), 10_000);
    }

    #[test]
    fn timeout_explicit_milliseconds_suffix() {
        assert_eq!(parse_timeout_value("5000ms").unwrap(), 5000);
        assert_eq!(parse_timeout_value("250ms").unwrap(), 250);
    }

    #[test]
    fn timeout_small_bare_integer_still_works() {
        // The legacy seconds-style value (e.g. `10` from satd-of-the-
        // past) is interpreted as 10 ms. Operator gets a stderr
        // warning (not asserted here — captured warnings need a
        // separate harness) but the value passes through.
        assert_eq!(parse_timeout_value("10").unwrap(), 10);
    }

    #[test]
    fn timeout_garbage_errors() {
        assert!(parse_timeout_value("").is_err());
        assert!(parse_timeout_value("abc").is_err());
        assert!(parse_timeout_value("5seconds").is_err());
        assert!(parse_timeout_value("5x").is_err());
        // Suffix-stripping path: `abcs` strips trailing `s` → "abc"
        // → fails to parse as integer via the seconds-path error.
        let err = parse_timeout_value("abcs").unwrap_err();
        assert!(err.contains("seconds"), "got: {err}");
        // Suffix-stripping path: `xms` strips trailing `ms` → "x"
        // → fails the ms-path int parse.
        let err = parse_timeout_value("xms").unwrap_err();
        assert!(err.contains("ms value"), "got: {err}");
    }

    #[test]
    fn unknown_key_error_flags_a_typo() {
        // A key that is neither a satd option nor a known Core v30 option is
        // rejected as a likely typo (it is not a real Core key we could skip).
        let err = ConfigFile::parse("garbagekey=1\n").unwrap_err();
        assert!(
            err.contains("unrecognized key") && err.contains("typo"),
            "expected a typo rejection, got: {err}"
        );
    }

    // ---- config-migration completeness: listenonion / seeds / debug /
    //      persistmempool ----

    /// `-privatebroadcast` loads only where it can work: onion reachable
    /// through a proxy (`-proxy`, or `-onion`), and no `-connect`. Refused,
    /// in Core's words, without a proxy, with `-listenonion` alone (satd
    /// cannot take the proxy from the control port), with `-onion=0`, with
    /// `-onlynet` excluding onion, and with `-connect`. `-proxyrandomize=0`
    /// is accepted without a warning: isolation is forced for these
    /// connections.
    #[test]
    fn privatebroadcast_needs_tor_and_no_connect() {
        let load = |extra: &[&str]| {
            let mut args = vec!["satd", "--regtest", "--datadir=/tmp/satd-pb-cfg"];
            args.extend_from_slice(extra);
            Config::from_cli(parse_cli(args).unwrap())
        };
        assert!(!load(&[]).unwrap().privatebroadcast, "off by default");
        for ok in [
            &["--privatebroadcast", "--proxy=127.0.0.1:9050"][..],
            &["--privatebroadcast=1", "--onion=127.0.0.1:9050"],
            &[
                "--privatebroadcast",
                "--proxy=127.0.0.1:9050",
                "--onlynet=onion",
            ],
            &[
                "--privatebroadcast",
                "--proxy=127.0.0.1:9050",
                "--proxyrandomize=0",
            ],
        ] {
            let c = load(ok).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
            assert!(c.privatebroadcast, "{ok:?}");
        }
        let unreachable = "Private broadcast of own transactions requested (-privatebroadcast), but none of Tor or I2P networks is reachable";
        for bad in [
            &["--privatebroadcast"][..],
            &["--privatebroadcast", "--listenonion=1"],
            &["--privatebroadcast", "--proxy=127.0.0.1:9050", "--onion=0"],
            &[
                "--privatebroadcast",
                "--proxy=127.0.0.1:9050",
                "--onlynet=ipv4",
            ],
        ] {
            let e = load(bad).map(|_| ()).unwrap_err();
            assert_eq!(e, unreachable, "{bad:?}");
        }
        let e = load(&[
            "--privatebroadcast",
            "--proxy=127.0.0.1:9050",
            "--connect=127.0.0.1:18444",
        ])
        .map(|_| ())
        .unwrap_err();
        assert!(
            e.starts_with(
                "Private broadcast of own transactions requested (-privatebroadcast), but -connect is also configured."
            ),
            "{e}"
        );
        // Off, none of it is checked.
        assert!(load(&["--privatebroadcast=0", "--connect=127.0.0.1:18444"]).is_ok());
    }

    #[test]
    fn listenonion_defaults_off() {
        let cli = parse_cli(["satd", "--regtest", "--datadir=/tmp/satd-lo-1"]).unwrap();
        assert!(!Config::from_cli(cli).unwrap().listenonion);
    }

    #[test]
    fn listenonion_torcontrol_implies_on() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-lo-2",
            "--torcontrol=127.0.0.1:9051",
        ])
        .unwrap();
        assert!(Config::from_cli(cli).unwrap().listenonion);
    }

    #[test]
    fn listenonion_explicit_off_overrides_torcontrol() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-lo-3",
            "--torcontrol=127.0.0.1:9051",
            "--listenonion=0",
        ])
        .unwrap();
        assert!(!Config::from_cli(cli).unwrap().listenonion);
    }

    #[test]
    fn listenonion_explicit_on_without_torcontrol() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-lo-4",
            "--listenonion=1",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert!(cfg.listenonion);
        assert!(cfg.torcontrol.is_none());
    }

    #[test]
    fn dnsseed_defaults_true_and_parses_false() {
        let cli = parse_cli(["satd", "--regtest", "--datadir=/tmp/satd-ds-1"]).unwrap();
        assert!(Config::from_cli(cli).unwrap().dnsseed);
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-ds-2",
            "--dnsseed=0",
        ])
        .unwrap();
        assert!(!Config::from_cli(cli).unwrap().dnsseed);
    }

    #[test]
    fn seednode_collects_repeated_values() {
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-sn-1",
            "--seednode=1.2.3.4:8333",
            "--seednode=5.6.7.8",
        ])
        .unwrap();
        let cfg = Config::from_cli(cli).unwrap();
        assert_eq!(cfg.seednode, vec!["1.2.3.4:8333", "5.6.7.8"]);
    }

    #[test]
    fn persistmempool_defaults_on_and_parses_off() {
        let cli = parse_cli(["satd", "--regtest", "--datadir=/tmp/satd-pm-1"]).unwrap();
        assert!(Config::from_cli(cli).unwrap().persistmempool);
        let cli = parse_cli([
            "satd",
            "--regtest",
            "--datadir=/tmp/satd-pm-2",
            "--persistmempool=0",
        ])
        .unwrap();
        assert!(!Config::from_cli(cli).unwrap().persistmempool);
    }

    #[test]
    fn debug_directives_disregards_categories_before_the_last_zero() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(debug_directives(&v(&["net", "0"]), &[]), (false, vec![]));
        assert_eq!(debug_directives(&v(&["all", "none"]), &[]), (false, vec![]));
        // After it, categories apply again: `-debug=0` on the command line
        // and `debug=all` in bitcoin.conf merge to this, and Core enables
        // everything for it.
        assert!(debug_directives(&v(&["0", "all"]), &[]).0);
        let (all, dirs) = debug_directives(&v(&["mempool", "0", "net"]), &[]);
        assert!(!all);
        assert_eq!(dirs, vec!["node::net=debug".to_string()]);
    }

    #[test]
    fn debug_directives_maps_known_categories() {
        let (all, dirs) = debug_directives(&["net".to_string(), "mempool".to_string()], &[]);
        assert!(!all);
        assert!(dirs.contains(&"node::net=debug".to_string()));
        assert!(dirs.contains(&"node::mempool=debug".to_string()));
    }

    /// `-debug=stratum` turns on the Stratum server's per-miner lines and
    /// nothing else; `-debugexclude=stratum` keeps them out of `-debug=all`.
    #[test]
    fn debug_directives_stratum_category() {
        let (all, dirs) = debug_directives(&["stratum".to_string()], &[]);
        assert!(!all);
        assert_eq!(dirs, vec!["node::stratum=debug".to_string()]);
        let (all, dirs) = debug_directives(&["all".to_string()], &["stratum".to_string()]);
        assert!(all);
        assert_eq!(dirs, vec!["node::stratum=info".to_string()]);
    }

    #[test]
    fn debug_directives_all_enables_and_exclude_claws_back() {
        let (all, dirs) = debug_directives(&["all".to_string()], &["net".to_string()]);
        assert!(all);
        assert!(dirs.contains(&"node::net=info".to_string()));
    }

    #[test]
    fn debug_directives_unknown_category_is_noop() {
        let (all, dirs) = debug_directives(&["qt".to_string(), "walletdb".to_string()], &[]);
        assert!(!all);
        assert!(dirs.is_empty());
    }

    #[test]
    fn debug_directives_exclude_removes_included_target() {
        let (_all, dirs) = debug_directives(&["net".to_string()], &["net".to_string()]);
        assert!(dirs.is_empty());
    }

    // ---- H1: raw Core-style single-dash + bare + -no invocations ----

    fn parse_raw(args: &[&str]) -> Config {
        let argv = normalize_args(args.iter().map(|s| s.to_string()).collect());
        let cli = parse_cli(argv).expect("clap parse");
        Config::from_cli(cli).expect("config build")
    }

    /// A config built from `args` (Core spelling allowed) and, if given, a
    /// `bitcoin.conf` with `conf` as its content.
    fn zmq_config(args: &[&str], conf: Option<&str>) -> Result<Config, String> {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut argv: Vec<String> =
            vec!["satd".into(), format!("-datadir={}", dir.path().display())];
        if let Some(conf) = conf {
            let path = dir.path().join("bitcoin.conf");
            std::fs::write(&path, conf).unwrap();
            argv.push(format!("-conf={}", path.display()));
        } else {
            argv.push("-regtest".into());
        }
        argv.extend(args.iter().map(|s| s.to_string()));
        let (argv, _) = filter_unsupported_core_cli_args(normalize_args(argv))?;
        let cli = parse_cli(argv).map_err(|e| e.to_string())?;
        Config::from_cli(cli)
    }

    fn notifier_table(cfg: &Config) -> Vec<(&'static str, String, i64)> {
        cfg.zmq_notifiers()
            .into_iter()
            .map(|n| (n.topic.notifier_type(), n.address, n.hwm))
            .collect()
    }

    /// Core's notifier order (topics alphabetically, then each topic's values
    /// in option order: command line, the network section, the default
    /// section), `unix:` rewritten to `ipc://`, and each topic's HWM.
    #[test]
    fn zmqpub_options_resolve_in_cores_notifier_order() {
        let conf = "regtest=1\nzmqpubrawtx=tcp://127.0.0.1:3\nzmqpubrawtxhwm=7\n\
                    [regtest]\nzmqpubrawtx=tcp://127.0.0.1:2\nzmqpubhashblock=unix:/tmp/h.sock\n";
        let cfg = zmq_config(
            &[
                "-zmqpubsequence=tcp://127.0.0.1:9",
                "-zmqpubrawtx=tcp://127.0.0.1:1",
            ],
            Some(conf),
        )
        .unwrap();
        assert_eq!(
            notifier_table(&cfg),
            vec![
                ("pubhashblock", "ipc:///tmp/h.sock".to_string(), 1000),
                ("pubrawtx", "tcp://127.0.0.1:1".to_string(), 7),
                ("pubrawtx", "tcp://127.0.0.1:2".to_string(), 7),
                ("pubrawtx", "tcp://127.0.0.1:3".to_string(), 7),
                ("pubsequence", "tcp://127.0.0.1:9".to_string(), 1000),
            ]
        );
        // No option, no notifier.
        assert!(zmq_config(&[], None).unwrap().zmq_pub.is_empty());
    }

    /// The HWM is single-valued: the command line's last value wins, then
    /// the config file's first, the network section ahead of the default
    /// one.
    #[test]
    fn zmqpub_hwm_precedence_is_cores() {
        let conf =
            "regtest=1\nzmqpubhashtxhwm=11\n[regtest]\nzmqpubhashtxhwm=22\nzmqpubhashtxhwm=33\n";
        let cfg = zmq_config(&["-zmqpubhashtx=tcp://127.0.0.1:1"], Some(conf)).unwrap();
        assert_eq!(cfg.zmq_hwm[CoreZmqTopic::HashTx.index()], 22);
        let cfg = zmq_config(
            &[
                "-zmqpubhashtx=tcp://127.0.0.1:1",
                "-zmqpubhashtxhwm=5",
                "-zmqpubhashtxhwm=6",
            ],
            Some(conf),
        )
        .unwrap();
        assert_eq!(cfg.zmq_hwm[CoreZmqTopic::HashTx.index()], 6);
    }

    /// Core reads the HWM with `GetIntArg` and narrows it to an `int`: a value
    /// that is not a number is 0 (no limit), trailing junk is ignored, and a
    /// negative result keeps the default. Every one of these starts the node.
    #[test]
    fn zmqpub_hwm_values_read_as_core_reads_them() {
        for (value, want, noted) in [
            ("0", 0, false),
            ("250", 250, false),
            ("+12", 12, false),
            ("12abc", 12, true),
            ("abc", 0, true),
            ("-5", 1000, true),
            ("4294967296", 0, true),
            ("2147483648", 1000, true),
        ] {
            let cfg = zmq_config(
                &[
                    "-zmqpubrawblock=tcp://127.0.0.1:1",
                    &format!("-zmqpubrawblockhwm={value}"),
                ],
                None,
            )
            .unwrap_or_else(|e| panic!("{value}: {e}"));
            assert_eq!(cfg.zmq_hwm[CoreZmqTopic::RawBlock.index()], want, "{value}");
            let note = cfg
                .pending_notes
                .iter()
                .any(|n| n.message.contains("zmqpubrawblockhwm"));
            assert_eq!(note, noted, "{value}: {:?}", cfg.pending_notes);
        }
        assert_eq!(core_atoi_i64("99999999999999999999"), i64::MAX);
        assert_eq!(core_atoi_i64("-99999999999999999999"), i64::MIN);
        assert_eq!(core_atoi_i64(" 42 "), 42);
        assert_eq!(core_atoi_i64("+-1"), 0);
    }

    /// Core's `CheckHostPortOptions`: one colon and a port that is not
    /// 1-65535 refuses to start, with Core's message. Several colons, none,
    /// `unix:` and (a satd extension) `ipc://` pass, and binding decides.
    #[test]
    fn zmqpub_port_validation_matches_core() {
        for bad in ["127.0.0.1:abc", "localhost:0", "[::1]:70000", ":x"] {
            let err = zmq_config(&[&format!("-zmqpubrawtx={bad}")], None).expect_err(bad);
            assert_eq!(
                err,
                format!("Invalid port specified in -zmqpubrawtx: '{bad}'")
            );
        }
        let conf = "regtest=1\nzmqpubsequence=host:notaport\n";
        let err = zmq_config(&[], Some(conf)).expect_err("config file values are checked too");
        assert_eq!(
            err,
            "Invalid port specified in -zmqpubsequence: 'host:notaport'"
        );
        for ok in [
            "tcp://127.0.0.1:28332",
            "tcp://[::1]:28332",
            "tcp://*:28332",
            "foo",
            "unix:/tmp/a.sock",
            "ipc:///tmp/a.sock",
            "localhost:28332",
        ] {
            zmq_config(&[&format!("-zmqpubrawtx={ok}")], None)
                .unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
    }

    /// The ten keys are honoured now, so neither the config file nor the
    /// command line may skip them as unsupported Core options.
    #[test]
    fn zmqpub_keys_are_honoured_not_skipped() {
        for topic in CoreZmqTopic::ALL {
            for key in [topic.option(), topic.hwm_option()] {
                assert!(is_known_config_key(key), "{key}");
                let cf = ConfigFile::parse(&format!("{key}=1\n")).unwrap();
                assert!(cf.ignored.is_empty(), "{key}: {:?}", cf.ignored);
                let args = normalize_args(vec!["satd".into(), format!("-{key}=1")]);
                let (kept, warnings) = filter_unsupported_core_cli_args(args).unwrap();
                assert_eq!(kept.len(), 2, "{key} was dropped");
                assert!(warnings.is_empty(), "{key}: {warnings:?}");
            }
        }
    }

    #[test]
    fn bare_single_dash_listenonion_parses_true() {
        // `satd -listenonion` (Core-style bare boolean) must enable it,
        // not error with "a value is required".
        let cfg = parse_raw(&[
            "satd",
            "-regtest",
            "-listenonion",
            "-datadir=/tmp/satd-h1-1",
        ]);
        assert!(cfg.listenonion);
    }

    #[test]
    fn bare_single_dash_dnsseed_and_persistmempool_parse_true() {
        let cfg = parse_raw(&[
            "satd",
            "-regtest",
            "-dnsseed",
            "-persistmempool",
            "-datadir=/tmp/satd-h1-2",
        ]);
        assert!(cfg.dnsseed);
        assert!(cfg.persistmempool);
    }

    #[test]
    fn bare_single_dash_debug_means_all() {
        let cfg = parse_raw(&["satd", "-regtest", "-debug", "-datadir=/tmp/satd-h1-3"]);
        let (enable_all, _) = debug_directives(&cfg.debug, &cfg.debugexclude);
        assert!(enable_all, "bare -debug should enable all categories");
    }

    #[test]
    fn no_prefix_negates_boolean_flags() {
        // `-nolistenonion` / `-nodnsseed` / `-nopersistmempool` map to
        // `--flag=0`. -nolistenonion must even override the
        // torcontrol-implies-on rule.
        let cfg = parse_raw(&[
            "satd",
            "-regtest",
            "-torcontrol=127.0.0.1:9051",
            "-nolistenonion",
            "-nodnsseed",
            "-nopersistmempool",
            "-datadir=/tmp/satd-h1-4",
        ]);
        assert!(!cfg.listenonion);
        assert!(!cfg.dnsseed);
        assert!(!cfg.persistmempool);
    }

    #[test]
    fn valued_single_dash_forms_still_work() {
        let cfg = parse_raw(&[
            "satd",
            "-regtest",
            "-listenonion=1",
            "-dnsseed=0",
            "-datadir=/tmp/satd-h1-5",
        ]);
        assert!(cfg.listenonion);
        assert!(!cfg.dnsseed);
    }

    /// Core's `-connect` semantics (`init.cpp`, `AppInitMain`): setting it at
    /// all disables automatic outbound connections, and the single value `0`
    /// additionally means "and no peers either". satd parsed that `0` as an
    /// address and dialled `0.0.0.0:8333` at every startup.
    ///
    /// This is asserted here, not only in the integration test, because the
    /// integration test's peer-id assertion is environment-dependent: satd
    /// allocates a peer id only after a dial *succeeds*, so on a host with
    /// nothing listening on port 8333 the phantom dial is refused, burns no
    /// id, and the test passes with the defect present.
    #[test]
    fn connect_zero_means_no_peers_and_no_automatic_outbound() {
        let cfg = parse_raw(&["satd", "-regtest", "-connect=0", "-datadir=/tmp/satd-h1-6"]);
        assert!(
            cfg.connect.is_empty(),
            "`0` is not an address to dial: {:?}",
            cfg.connect
        );
        assert!(
            !cfg.automatic_outbound,
            "-connect=0 must stop gossip dialling"
        );

        // Any other `-connect` keeps its peers and still disables gossip.
        let cfg = parse_raw(&[
            "satd",
            "-regtest",
            "-connect=1.2.3.4",
            "-datadir=/tmp/satd-h1-7",
        ]);
        assert_eq!(cfg.connect, vec!["1.2.3.4".to_string()]);
        assert!(!cfg.automatic_outbound);

        // No `-connect` at all: the node dials what it learns, as before.
        let cfg = parse_raw(&["satd", "-regtest", "-datadir=/tmp/satd-h1-8"]);
        assert!(cfg.connect.is_empty());
        assert!(cfg.automatic_outbound);
    }

    /// The `alertpeerfloor` default reads the `-connect` count. Clearing the
    /// list for `-connect=0` before computing it moved a deliberately
    /// isolated node's floor from 1 to the 3-peer default, so it would alert
    /// for exactly the condition it was configured to have.
    #[test]
    fn connect_zero_does_not_raise_the_peer_floor() {
        let isolated = parse_raw(&["satd", "-signet", "-connect=0", "-datadir=/tmp/satd-h1-9"]);
        assert_eq!(
            isolated.alert_peer_floor, 0,
            "a node told to have no peers must not alert"
        );

        let pinned = parse_raw(&[
            "satd",
            "-signet",
            "-connect=1.2.3.4",
            "-datadir=/tmp/satd-h1-10",
        ]);
        assert_eq!(
            pinned.alert_peer_floor, 1,
            "one named peer, one expected peer"
        );

        let normal = parse_raw(&["satd", "-signet", "-datadir=/tmp/satd-h1-11"]);
        assert_eq!(normal.alert_peer_floor, 3, "the default is unchanged");
    }
}

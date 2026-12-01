//! Which implementation a peer runs, judged from what it sent during and
//! just after its handshake.
//!
//! [`classify`] judges a node connection (a survey connection, or any
//! connected peer): it compares the peer's handshake transcript
//! ([`crate::net::behavior::HandshakeCapture`]) and `version` fields against
//! [`TABLE`], whose rows name the traits ([`Trait`]) that set each family
//! apart. Every row is checked against captures committed under
//! `contrib/peer-fingerprint/fixtures`, inbound and outbound, of several
//! releases of its client, and names them; the fixture replay test checks
//! that each capture classifies as its own family and no other. No row is
//! written from documentation.
//!
//! Crawl sessions are judged by [`classify_crawl`] against
//! [`CRAWL_TABLE`], whose rows hold the same traits plus what a crawl
//! session sees besides. Under either table, a session no row matches
//! reports the family its user agent names at [`Confidence::Claimed`],
//! which is never an observed family ([`Fingerprint::observed`]); a user
//! agent that names no family is [`Fingerprint::Unknown`], never a guess.
//!
//! Knots and the other Core forks share Core's networking code and are the
//! [`Family::Core`] family.

use std::fmt;

use crate::net::behavior::{HandshakeCapture, VersionFields, is_handshake_announcement};
use crate::net::survey::{Probe, ProbeOutcome, ProbeResults};
use crate::net::v2transport::V2Greeting;

/// An implementation family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// Bitcoin Core, and the forks that share its networking code (Knots).
    Core,
    Btcd,
    Bcoin,
    Libbitcoin,
    Floresta,
    Rbitcoin,
    Satd,
    /// hashhog/nimrod, a full node in Nim. Seen only on the live network.
    Nimrod,
    /// A client that names itself `bridge`, not identified. Seen only on
    /// the live network.
    Bridge,
    /// Bitcoin Classic (2016-2017). Seen only on the live network.
    Classic,
    /// The `bitcoin-seeder` DNS seed crawler.
    BitcoinSeeder,
    /// The bitnodes.io crawler.
    Bitnodes,
}

impl Family {
    /// Every family, in the order metrics and the manual list them.
    pub const ALL: [Family; 12] = [
        Family::Core,
        Family::Btcd,
        Family::Bcoin,
        Family::Libbitcoin,
        Family::Floresta,
        Family::Rbitcoin,
        Family::Satd,
        Family::Nimrod,
        Family::Bridge,
        Family::Classic,
        Family::BitcoinSeeder,
        Family::Bitnodes,
    ];

    /// The name used in RPC output and metric labels.
    pub fn name(self) -> &'static str {
        match self {
            Family::Core => "core",
            Family::Btcd => "btcd",
            Family::Bcoin => "bcoin",
            Family::Libbitcoin => "libbitcoin",
            Family::Floresta => "floresta",
            Family::Rbitcoin => "rbitcoin",
            Family::Satd => "satd",
            Family::Nimrod => "nimrod",
            Family::Bridge => "bridge",
            Family::Classic => "classic",
            Family::BitcoinSeeder => "bitcoin-seeder",
            Family::Bitnodes => "bitnodes",
        }
    }

    /// A crawler rather than a node.
    pub fn is_crawler(self) -> bool {
        matches!(self, Family::BitcoinSeeder | Family::Bitnodes)
    }

    /// The family a user agent names, from the client names the captures
    /// carry: the first BIP 14 component whose name is one of them. Knots
    /// sends `/Satoshi:…/Knots:…/`, btcd `/btcwire:…/btcd:…/`.
    pub fn claimed_by(user_agent: &str) -> Option<Family> {
        user_agent.split('/').find_map(|component| {
            let name = component.split([':', '(']).next().unwrap_or("");
            match name {
                "Satoshi" | "Knots" => Some(Family::Core),
                "btcwire" | "btcd" => Some(Family::Btcd),
                "bcoin" => Some(Family::Bcoin),
                "libbitcoin" => Some(Family::Libbitcoin),
                "Floresta" => Some(Family::Floresta),
                "rbitcoin" => Some(Family::Rbitcoin),
                "satd" => Some(Family::Satd),
                "nimrod" => Some(Family::Nimrod),
                "bridge" => Some(Family::Bridge),
                "Classic" => Some(Family::Classic),
                "bitcoin-seeder" => Some(Family::BitcoinSeeder),
                "bitnodes.io" => Some(Family::Bitnodes),
                _ => None,
            }
        })
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How sure a [`Fingerprint::Known`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    /// The commands alone match only this family's rows.
    High,
    /// Another family's row has the same commands; the `version` fields
    /// told them apart.
    Low,
    /// No row matched: the family is the one the user agent names, and
    /// nothing the peer did confirmed it ([`classify`], [`classify_crawl`]).
    /// A claimed family is never an observed one
    /// ([`Fingerprint::observed`]), and never a mismatch.
    Claimed,
}

impl Confidence {
    pub fn name(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Low => "low",
            Confidence::Claimed => "claimed",
        }
    }
}

/// What [`classify`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Fingerprint {
    /// The transcript matches this family's row, and the user agent names
    /// it or no family at all; or, at [`Confidence::Claimed`], no row
    /// matches and the user agent names this family.
    Known(Family, Confidence),
    /// No row matches and the user agent names no family, or the
    /// transcript is not settled yet.
    #[default]
    Unknown,
    /// The user agent names one family, the transcript matches another's
    /// row, and the named family has rows none of which admits what the
    /// peer did (its `version` fields aside, which it states as it states
    /// its user agent). A claim no row can check, or one whose family's row
    /// also admits the session, is [`Confidence::Claimed`] instead: a
    /// mismatch accuses the peer, so it needs behaviour the claimed client
    /// does not show.
    Mismatch { claimed: Family, observed: Family },
}

impl Fingerprint {
    /// The family the transcript matched, whatever the user agent says.
    /// `None` for [`Confidence::Claimed`]: a user agent is not an
    /// observation.
    pub fn observed(&self) -> Option<Family> {
        match *self {
            Fingerprint::Known(_, Confidence::Claimed) => None,
            Fingerprint::Known(f, _) => Some(f),
            Fingerprint::Mismatch { observed, .. } => Some(observed),
            Fingerprint::Unknown => None,
        }
    }

    /// The family of a [`Confidence::Claimed`] result: no row matched, and
    /// the user agent names it. `None` for every other result.
    pub fn claimed_only(&self) -> Option<Family> {
        match *self {
            Fingerprint::Known(f, Confidence::Claimed) => Some(f),
            _ => None,
        }
    }
}

impl fmt::Display for Fingerprint {
    /// `core/high`, `core/claimed`, `unknown`, or
    /// `mismatch(claimed=core,observed=btcd)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fingerprint::Known(family, confidence) => write!(f, "{family}/{}", confidence.name()),
            Fingerprint::Unknown => f.write_str("unknown"),
            Fingerprint::Mismatch { claimed, observed } => {
                write!(f, "mismatch(claimed={claimed},observed={observed})")
            }
        }
    }
}

/// Which direction a row was captured in, as satd sees the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowDirection {
    /// The peer dialed us (a fixture's `inbound`).
    Inbound,
    /// We dialed the peer (a fixture's `outbound`).
    Outbound,
    /// Both directions were captured with the same shape.
    Either,
}

impl RowDirection {
    fn admits(self, inbound: bool) -> bool {
        match self {
            RowDirection::Inbound => inbound,
            RowDirection::Outbound => !inbound,
            RowDirection::Either => true,
        }
    }
}

/// One family's shape on a node connection (a survey connection, or any
/// connected peer), in one direction: the traits that set it apart from
/// every other family's, checked against inbound and outbound captures of
/// several releases of it, rather than the whole transcript of one. What no
/// trait names (the order of the negotiation messages, an announcement
/// another release adds, the first message after the announcements where
/// no trait pins it) is left open, so other releases match.
///
/// The traits are [`Trait`]s, as the crawl rows' are: the transcript is
/// the same record ([`HandshakeCapture`]) cut the same way. A node
/// connection sends no crawl probes before it is judged, so a row states
/// no probe answer, BIP 324 greeting or `getaddr` answer. The direction is
/// not a trait of the peer but the row's scope: a family's shape depends on
/// which side dialled (Core asks a node that dialled it for nothing, and
/// asks the node it dialled for addresses), and a row covers only the
/// directions its captures were taken in.
#[derive(Debug)]
pub struct Row {
    /// The captures it was checked against, as fixture names without
    /// `.json`.
    pub captures: &'static [&'static str],
    pub family: Family,
    pub direction: RowDirection,
    /// Every one must hold.
    pub traits: &'static [Trait],
}

impl Row {
    fn matches_version(&self, p: &Phases, v: &VersionFields) -> bool {
        self.traits
            .iter()
            .filter(|t| t.of_version())
            .all(|t| t.holds(p, v))
    }

    /// The direction, and every trait but the `version` fields'.
    fn admits_session(&self, inbound: bool, p: &Phases, v: &VersionFields) -> bool {
        self.direction.admits(inbound)
            && self
                .traits
                .iter()
                .filter(|t| !t.of_version())
                .all(|t| t.holds(p, v))
    }
}

/// The families' shapes on node connections, in no particular order: every
/// capture under `contrib/peer-fingerprint/fixtures` with a `version`
/// matches its own family's row and no other (the fixture replay test).
/// Captures with no row: those in which the implementation sent no
/// `version` (a v2 dial to a v1-only node, rbitcoin refusing v1), and
/// rbitcoin's first, catch-up connection, which ends at `verack` as any
/// client's feeler connection does; a session no row matches is judged by
/// the family its user agent names, at [`Confidence::Claimed`].
#[rustfmt::skip]
pub const TABLE: &[Row] = &[
    Row {
        // Core and Knots since 0.21 dialing us: both negotiation messages,
        // then `getaddr` before any announcement. btcd, Floresta and bitnodes
        // send no `wtxidrelay`.
        captures: &[
            "core-0.21.2-inbound-s2", "core-0.21.2-inbound-v2-s2", "core-0.21.2-inbound-v2", "core-0.21.2-inbound",
            "core-22.1-inbound-s2", "core-22.1-inbound-v2-s2", "core-22.1-inbound-v2", "core-22.1-inbound",
            "core-23.2-inbound-s2", "core-23.2-inbound-v2-s2", "core-23.2-inbound-v2", "core-23.2-inbound",
            "core-24.2-inbound-s2", "core-24.2-inbound-v2-s2", "core-24.2-inbound-v2", "core-24.2-inbound",
            "core-25.2-inbound-s2", "core-25.2-inbound-v2-s2", "core-25.2-inbound-v2", "core-25.2-inbound",
            "core-28.1-inbound-s2", "core-28.1-inbound-v2-s2", "core-28.1-inbound-v2", "core-28.1-inbound",
            "core-31.2-inbound-s2", "core-31.2-inbound-v2-s2", "core-31.2-inbound-v2", "core-31.2-inbound",
            "core-32.1-inbound-s2", "core-32.1-inbound-v2-s2", "core-32.1-inbound-v2", "core-32.1-inbound",
            "knots-28.1.knots20250305-inbound-s2", "knots-28.1.knots20250305-inbound-v2-s2",
            "knots-28.1.knots20250305-inbound-v2", "knots-28.1.knots20250305-inbound",
            "knots-29.4.3.knots20260508-inbound-s2", "knots-29.4.3.knots20260508-inbound-v2-s2",
            "knots-29.4.3.knots20260508-inbound-v2", "knots-29.4.3.knots20260508-inbound",
        ],
        family: Family::Core,
        direction: RowDirection::Inbound,
        traits: &[Trait::Negotiates("wtxidrelay"), Trait::Negotiates("sendaddrv2"), Trait::Then("getaddr")],
    },
    Row {
        // Core before 0.21 (protocol 70015) dialing us: nothing to negotiate,
        // then `getaddr`, as the seeder sends it: its protocol version tells
        // them apart, so it is `low`.
        captures: &[
            "core-0.20.2-inbound-s2", "core-0.20.2-inbound-v2-s2", "core-0.20.2-inbound-v2", "core-0.20.2-inbound",
        ],
        family: Family::Core,
        direction: RowDirection::Inbound,
        traits: &[
            Trait::NeverNegotiates("wtxidrelay"), Trait::NeverNegotiates("sendaddrv2"),
            Trait::Then("getaddr"), Trait::Protocol(70015),
        ],
    },
    Row {
        // Core and Knots since 24 dialed by us, by a node or by the survey: both
        // negotiation messages, then `sendcmpct` alone before its next message
        // (`ping` in every capture). No `sendheaders` sets it apart from
        // rbitcoin and older Core, no `feefilter` from satd.
        captures: &[
            "core-24.2-outbound-survey", "core-24.2-outbound",
            "core-25.2-outbound-survey", "core-25.2-outbound",
            "core-28.1-outbound-survey-v2", "core-28.1-outbound-survey", "core-28.1-outbound-v2",
            "core-28.1-outbound",
            "core-31.2-outbound-v2", "core-31.2-outbound",
            "core-32.1-outbound-survey-v2", "core-32.1-outbound-survey", "core-32.1-outbound-v2",
            "core-32.1-outbound",
            "knots-28.1.knots20250305-outbound-survey-v2", "knots-28.1.knots20250305-outbound-survey",
            "knots-28.1.knots20250305-outbound-v2", "knots-28.1.knots20250305-outbound",
            "knots-29.4.3.knots20260508-outbound-v2", "knots-29.4.3.knots20260508-outbound",
        ],
        family: Family::Core,
        direction: RowDirection::Outbound,
        traits: &[
            Trait::Negotiates("wtxidrelay"), Trait::Negotiates("sendaddrv2"),
            Trait::Announces("sendcmpct"), Trait::NeverAnnounces("sendheaders"), Trait::NeverAnnounces("feefilter"),
        ],
    },
    Row {
        // Core before 24 dialed by us: `sendheaders` straight after `verack`,
        // then `sendcmpct` twice (compact block versions 2 and 1), where
        // rbitcoin sends it once. 0.20 negotiates nothing (70015), 0.21 to 23
        // both messages: the negotiation is left open.
        captures: &[
            "core-0.20.2-outbound-survey", "core-0.20.2-outbound",
            "core-0.21.2-outbound-survey", "core-0.21.2-outbound",
            "core-22.1-outbound-survey", "core-22.1-outbound",
            "core-23.2-outbound-survey", "core-23.2-outbound",
        ],
        family: Family::Core,
        direction: RowDirection::Outbound,
        traits: &[
            Trait::Announces("sendheaders"), Trait::AnnouncesTimes("sendcmpct", 2), Trait::NeverAnnounces("feefilter"),
        ],
    },
    Row {
        // satd 0.7 and the 0.8 tree, either direction: `getheaders` before any
        // `sendcmpct` (dialing us, after its `sendheaders`). No other family
        // asks for headers first.
        captures: &[
            "satd-0.7.0-inbound-s2", "satd-0.7.0-inbound-v2-s2", "satd-0.7.0-inbound-v2", "satd-0.7.0-inbound",
            "satd-0.7.0-outbound-v2", "satd-0.7.0-outbound",
            "satd-0.7.2-inbound-s2", "satd-0.7.2-inbound-v2-s2", "satd-0.7.2-inbound-v2", "satd-0.7.2-inbound",
            "satd-0.7.2-outbound-survey-v2", "satd-0.7.2-outbound-survey", "satd-0.7.2-outbound-v2",
            "satd-0.7.2-outbound",
            "satd-0.8.0-pre-inbound-s2", "satd-0.8.0-pre-inbound-v2-s2", "satd-0.8.0-pre-inbound-v2",
            "satd-0.8.0-pre-inbound", "satd-0.8.0-pre-outbound-survey-v2", "satd-0.8.0-pre-outbound-survey",
            "satd-0.8.0-pre-outbound-v2", "satd-0.8.0-pre-outbound",
        ],
        family: Family::Satd,
        direction: RowDirection::Either,
        traits: &[
            Trait::Negotiates("wtxidrelay"), Trait::Negotiates("sendaddrv2"),
            Trait::NeverAnnounces("sendcmpct"), Trait::Then("getheaders"),
        ],
    },
    Row {
        // rbitcoin, BIP 324 only, either direction: `sendheaders` and one
        // `sendcmpct` straight after `verack`. Core before 24 sends
        // `sendcmpct` twice; satd sends none before `getheaders`.
        captures: &[
            "rbitcoin-0.8.0-inbound-v2-s2", "rbitcoin-0.8.0-outbound-v2",
            "rbitcoin-0.8.99-inbound-v2-s2", "rbitcoin-0.8.99-inbound-v2", "rbitcoin-0.8.99-outbound-survey-v2",
            "rbitcoin-0.8.99-outbound-v2",
            "rbitcoin-0.9.99-inbound-v2-s2", "rbitcoin-0.9.99-inbound-v2", "rbitcoin-0.9.99-outbound-survey-v2",
            "rbitcoin-0.9.99-outbound-v2",
        ],
        family: Family::Rbitcoin,
        direction: RowDirection::Either,
        traits: &[
            Trait::Negotiates("wtxidrelay"), Trait::Negotiates("sendaddrv2"),
            Trait::Announces("sendheaders"), Trait::AnnouncesTimes("sendcmpct", 1),
        ],
    },
    Row {
        // btcd, either direction: `sendaddrv2` with no `wtxidrelay` (it relays
        // by txid), relay on. Dialing us it shares its traits with Floresta and
        // bitnodes, which its `version` tells apart (`low`). 0.24.2 asks for
        // blocks after `verack`; later releases send nothing more to us.
        captures: &[
            "btcd-0.24.2-inbound-v2", "btcd-0.24.2-inbound", "btcd-0.24.2-outbound-survey", "btcd-0.24.2-outbound",
            "btcd-0.25.0-inbound-v2", "btcd-0.25.0-inbound", "btcd-0.25.0-outbound-survey", "btcd-0.25.0-outbound",
            "btcd-0.27.0-inbound-v2", "btcd-0.27.0-inbound", "btcd-0.27.0-outbound",
        ],
        family: Family::Btcd,
        direction: RowDirection::Either,
        traits: &[
            Trait::Negotiates("sendaddrv2"), Trait::NeverNegotiates("wtxidrelay"),
            Trait::Relay(true), Trait::ServicesZero(false),
        ],
    },
    Row {
        // bcoin, either direction: protocol 70015, so nothing negotiated, and
        // its own `addr` straight after `verack`.
        captures: &[
            "bcoin-2.0.0-inbound-v2", "bcoin-2.0.0-inbound", "bcoin-2.0.0-outbound-survey", "bcoin-2.0.0-outbound",
            "bcoin-2.1.2-inbound-v2", "bcoin-2.1.2-inbound", "bcoin-2.1.2-outbound-survey", "bcoin-2.1.2-outbound",
            "bcoin-2.2.0-inbound-v2", "bcoin-2.2.0-inbound", "bcoin-2.2.0-outbound",
        ],
        family: Family::Bcoin,
        direction: RowDirection::Either,
        traits: &[Trait::Then("addr"), Trait::Protocol(70015)],
    },
    Row {
        // libbitcoin-server, either direction: protocol 70013, relay off; it
        // closes on the `wtxidrelay` we send, before anything after `verack`.
        captures: &[
            "libbitcoin-3.8.0-inbound-s2", "libbitcoin-3.8.0-inbound-v2-s2", "libbitcoin-3.8.0-inbound-v2",
            "libbitcoin-3.8.0-inbound", "libbitcoin-3.8.0-outbound",
        ],
        family: Family::Libbitcoin,
        direction: RowDirection::Either,
        traits: &[
            Trait::NeverNegotiates("wtxidrelay"), Trait::NeverNegotiates("sendaddrv2"),
            Trait::Protocol(70013), Trait::Relay(false),
        ],
    },
    Row {
        // Floresta, which only dials: `sendaddrv2` with no `wtxidrelay`, relay
        // off, services set.
        captures: &[
            "floresta-0.9.1-inbound-s2", "floresta-0.9.1-inbound-v2", "floresta-0.9.1-inbound",
        ],
        family: Family::Floresta,
        direction: RowDirection::Inbound,
        traits: &[
            Trait::Negotiates("sendaddrv2"), Trait::NeverNegotiates("wtxidrelay"),
            Trait::Relay(false), Trait::ServicesZero(false),
        ],
    },
    Row {
        // The bitcoin-seeder crawler: protocol 60000, so nothing negotiated,
        // no services, `getaddr`. Core before 0.21 shares its other traits
        // (`low` for both).
        captures: &[
            "bitcoin-seeder-92d2b46-inbound-v2", "bitcoin-seeder-92d2b46-inbound",
        ],
        family: Family::BitcoinSeeder,
        direction: RowDirection::Inbound,
        traits: &[
            Trait::NeverNegotiates("wtxidrelay"), Trait::NeverNegotiates("sendaddrv2"),
            Trait::Then("getaddr"), Trait::Protocol(60000), Trait::ServicesZero(true),
        ],
    },
    Row {
        // The bitnodes crawler: `sendaddrv2` with no `wtxidrelay`, relay off,
        // no services.
        captures: &[
            "bitnodes-036dc5c-inbound-v2", "bitnodes-036dc5c-inbound",
        ],
        family: Family::Bitnodes,
        direction: RowDirection::Inbound,
        traits: &[
            Trait::Negotiates("sendaddrv2"), Trait::NeverNegotiates("wtxidrelay"),
            Trait::Relay(false), Trait::ServicesZero(true),
        ],
    },
];

/// How long after it connects a peer's transcript counts as settled though
/// still open: the capture's own wait before its first probe. A peer that
/// has sent nothing beyond `verack` by then (btcd when we dial it) has shown
/// its whole shape.
pub const SETTLE_SECS: u64 = 10;

/// The row a transcript matches, if any.
pub fn matching_row(
    inbound: bool,
    capture: &HandshakeCapture,
    version: &VersionFields,
) -> Option<&'static Row> {
    matching_row_in(TABLE, inbound, capture, version)
}

fn matching_row_in<'t>(
    table: &'t [Row],
    inbound: bool,
    capture: &HandshakeCapture,
    version: &VersionFields,
) -> Option<&'t Row> {
    let phases = Phases::of(capture)?;
    table.iter().find(|row| {
        row.admits_session(inbound, &phases, version) && row.matches_version(&phases, version)
    })
}

/// Judge a peer. `settled` is whether its transcript is final though still
/// open: it has been connected [`SETTLE_SECS`], or the connection ended. An
/// open, unsettled transcript is [`Fingerprint::Unknown`] for now.
///
/// A row's match is `high` when no other family's row admits the session's
/// direction and traits, `low` when only the `version` fields told them
/// apart. With no row matching, a user agent that names a family gives
/// that family at [`Confidence::Claimed`], never counted as observed and
/// never a mismatch; one that names none is [`Fingerprint::Unknown`].
pub fn classify(
    inbound: bool,
    capture: &HandshakeCapture,
    version: Option<&VersionFields>,
    settled: bool,
) -> Fingerprint {
    classify_in(TABLE, inbound, capture, version, settled)
}

fn classify_in(
    table: &[Row],
    inbound: bool,
    capture: &HandshakeCapture,
    version: Option<&VersionFields>,
    settled: bool,
) -> Fingerprint {
    let Some(version) = version else {
        return Fingerprint::Unknown;
    };
    if capture.is_open() && !settled {
        return Fingerprint::Unknown;
    }
    let claimed = Family::claimed_by(&version.user_agent);
    let Some(row) = matching_row_in(table, inbound, capture, version) else {
        return claimed.map_or(Fingerprint::Unknown, |f| {
            Fingerprint::Known(f, Confidence::Claimed)
        });
    };
    let observed = row.family;
    let phases = Phases::of(capture).expect("a row matched");
    match claimed {
        Some(claimed) if claimed != observed => {
            // Only rows that apply to this direction: a row's direction is
            // the scope of its captures, not something the peer did.
            let mut own = table
                .iter()
                .filter(|r| r.family == claimed && r.direction.admits(inbound))
                .peekable();
            let contradicted =
                own.peek().is_some() && !own.any(|r| r.admits_session(inbound, &phases, version));
            if contradicted {
                Fingerprint::Mismatch { claimed, observed }
            } else {
                Fingerprint::Known(claimed, Confidence::Claimed)
            }
        }
        _ => {
            let only_version_tells = table.iter().any(|other| {
                other.family != observed && other.admits_session(inbound, &phases, version)
            });
            Fingerprint::Known(
                observed,
                if only_version_tells {
                    Confidence::Low
                } else {
                    Confidence::High
                },
            )
        }
    }
}

// ---- Crawl sessions ----
//
// A crawl session's `version` is not a node's (services 0, relay off, a
// crawler's user agent), and peers answer it differently: none sends
// `getheaders` to services 0, and Core leaves a `getdata` unanswered on a
// connection that set relay off. So crawl sessions are judged against rows
// of their own, from captures of each implementation greeted as a crawl
// greets it (`contrib/peer-fingerprint/fixtures/crawl`). A crawl row
// names the traits that set its family apart, checked against captures of
// two or more releases, so another release with the same traits matches
// too. A crawl session also sees more than the survey's transcript: the
// BIP 324 greeting, the probes' answers and the `getaddr` answer, and its
// rows hold what no capture contradicted of them. A session no row
// matches reports the family its user agent names at
// [`Confidence::Claimed`], never counted as observed.

/// The message a `getaddr` answer came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrKind {
    Addr,
    AddrV2,
}

impl AddrKind {
    pub fn name(self) -> &'static str {
        match self {
            AddrKind::Addr => "addr",
            AddrKind::AddrV2 => "addrv2",
        }
    }
}

/// What a crawl session saw beyond the transcript and the `version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CrawlFeatures {
    /// What the peer sent inside BIP 324 before its first message; `None`
    /// over v1.
    pub v2: Option<V2Greeting>,
    /// The probes' outcomes; a probe not sent is `None`.
    pub probes: ProbeResults,
    /// The message the `getaddr` answer came in; `None` when no `getaddr`
    /// was sent or no answer came.
    pub getaddr: Option<AddrKind>,
}

/// The transports a crawl row's implementation completed the handshake on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transports {
    /// v1 and BIP 324, with the same shape.
    Both,
    /// BIP 324 only: every capture completed over it (rbitcoin closes our
    /// v1 connection before its `version`).
    V2Only,
    /// v1 only: it failed our BIP 324 attempt, and the v1 redial completed.
    V1Only,
    /// BIP 324 is the only transport seen, and v1 was never tried (the
    /// crawl redials over v1 only when a BIP 324 attempt gets nothing
    /// back): a row of live captures alone. It admits BIP 324 sessions as
    /// [`Transports::V2Only`] does, but unlike every other variant it is
    /// scope, not behaviour, so a v1 session's claim of its family is not
    /// ruled out by it ([`Transports::can_rule_out`]).
    V2Seen,
}

impl Transports {
    fn admits(self, v2: bool) -> bool {
        match self {
            Transports::Both => true,
            Transports::V2Only | Transports::V2Seen => v2,
            Transports::V1Only => !v2,
        }
    }

    /// Whether a row with these transports can speak to a session over
    /// this transport when judging a claim: a transport the row's family
    /// refused is evidence against the claim; one never tried is not.
    fn can_rule_out(self, v2: bool) -> bool {
        match self {
            Transports::V2Seen => v2,
            _ => true,
        }
    }
}

/// How a probe was answered in a crawl row's captures. A disconnect
/// matches only a row that pins it ([`Answer::Disconnects`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Answered,
    Silent,
    /// The peer closes the connection on it (nimrod, on the unknown
    /// message).
    Disconnects,
    /// Not pinned: whether an answer comes depends on the peer's state or
    /// on timing (`getheaders` from a node in initial block download, a
    /// `pong` over a slow path), not on its implementation.
    Either,
}

impl Answer {
    fn admits(self, outcome: ProbeOutcome) -> bool {
        matches!(
            (self, outcome),
            (Answer::Answered, ProbeOutcome::Answered(_))
                | (Answer::Silent, ProbeOutcome::Silent)
                | (Answer::Disconnects, ProbeOutcome::Disconnected)
                | (
                    Answer::Either,
                    ProbeOutcome::Answered(_) | ProbeOutcome::Silent
                )
        )
    }
}

/// A session's transcript cut at its `verack`: what the peer sent
/// between its `version` and its `verack` (the feature negotiation), the
/// announcements it sent after `verack`, and the first other message after
/// them.
#[derive(Debug)]
struct Phases {
    negotiation: Vec<String>,
    announcements: Vec<String>,
    /// The first message after the announcements; `None` when none came
    /// before the session ended, so the announcements may be incomplete.
    then: Option<String>,
}

impl Phases {
    /// `None` for a transcript with no `verack` (a session judged before
    /// its handshake completed matches no row).
    fn of(capture: &HandshakeCapture) -> Option<Phases> {
        let commands: Vec<String> = capture.commands().collect();
        if commands.first().map(String::as_str) != Some("version") {
            return None;
        }
        let verack = commands.iter().position(|c| c == "verack")?;
        let rest = &commands[verack + 1..];
        let end = rest
            .iter()
            .position(|c| !is_handshake_announcement(c))
            .unwrap_or(rest.len());
        Some(Phases {
            negotiation: commands[1..verack].to_vec(),
            announcements: rest[..end].to_vec(),
            then: rest.get(end).cloned(),
        })
    }
}

/// One trait a row requires of a session: a crawl row ([`CrawlRow`]) or a
/// node connection's ([`Row`]).
///
/// A crawl session records what the node sends unprompted: the handshake
/// and the passive wait after it. Answers to the crawl's own `getaddr` and
/// probes are not recorded, so an answer can never stand in for an
/// unprompted message (a node answering `getaddr` with `addr` must not pass
/// for bcoin's `Then("addr")`). A node whose first message after its
/// announcements comes only after the passive wait has no `then`: a row
/// that requires `Then` or `NeverAnnounces` cannot match it, though a row
/// that pins neither still can. With no row matching, the session is
/// `Claimed` if its user agent names a family, `Unknown` if not.
///
/// A node connection (the survey's, or a connected peer's) has no passive
/// window: its transcript closes at the first message after the
/// announcements, whenever that comes, and that message may be an answer
/// to our own `getaddr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trait {
    /// Sends this message between its `version` and its `verack`.
    Negotiates(&'static str),
    /// Sends no such message between its `version` and its `verack`.
    NeverNegotiates(&'static str),
    /// Sends this announcement after `verack`, before any other message.
    Announces(&'static str),
    /// Sends no such announcement before its first other message after
    /// `verack`. Holds only once that message came: until then the
    /// announcements may not be complete.
    NeverAnnounces(&'static str),
    /// Sends this announcement exactly this many times before its first
    /// other message after `verack` (Core before 24 sends `sendcmpct`
    /// twice, for compact block versions 2 and 1). Holds only once that
    /// message came, as [`Trait::NeverAnnounces`] does.
    AnnouncesTimes(&'static str, usize),
    /// Its first message after `verack` and its announcements: within the
    /// passive wait for a crawl session, whenever it comes for a node
    /// connection.
    Then(&'static str),
    /// The protocol version of its `version`.
    Protocol(u32),
    /// The `relay` flag of its `version`.
    Relay(bool),
    /// Whether its `version` states no service at all (a crawler's).
    ServicesZero(bool),
}

impl Trait {
    /// A trait of the `version` fields, which alone make a match `low`.
    fn of_version(self) -> bool {
        matches!(
            self,
            Trait::Protocol(_) | Trait::Relay(_) | Trait::ServicesZero(_)
        )
    }

    fn holds(self, p: &Phases, v: &VersionFields) -> bool {
        let has = |list: &[String], cmd: &str| list.iter().any(|c| c == cmd);
        match self {
            Trait::Negotiates(cmd) => has(&p.negotiation, cmd),
            Trait::NeverNegotiates(cmd) => !has(&p.negotiation, cmd),
            Trait::Announces(cmd) => has(&p.announcements, cmd),
            Trait::NeverAnnounces(cmd) => p.then.is_some() && !has(&p.announcements, cmd),
            Trait::AnnouncesTimes(cmd, n) => {
                p.then.is_some() && p.announcements.iter().filter(|c| *c == cmd).count() == n
            }
            Trait::Then(cmd) => p.then.as_deref() == Some(cmd),
            Trait::Protocol(n) => v.protocol_version == n,
            Trait::Relay(r) => v.relay == r,
            Trait::ServicesZero(z) => (v.services == 0) == z,
        }
    }
}

/// One family's shape as greeted by the crawl's `version`: the traits that
/// set it apart from every other family's, checked against captures of
/// two or three releases of it, rather than the whole transcript of one.
/// A message, field or answer no trait names (`ping` timing, whether
/// `feefilter` comes, a `getblocks`) is left open, so other releases match.
///
/// Besides its traits a row states what no capture of it contradicted: the
/// transports it completed a handshake on, its BIP 324 greeting, its probe
/// answers and the message of its `getaddr` answer. A feature the session
/// did not measure (no probes on a liveness session, no BIP 324 greeting
/// over v1, no `getaddr` answer) is not held against a row.
#[derive(Debug)]
pub struct CrawlRow {
    /// The captures it was checked against, as names under
    /// `fixtures/crawl` without `.json`.
    pub captures: &'static [&'static str],
    pub family: Family,
    /// Every one must hold.
    pub traits: &'static [Trait],
    pub transports: Transports,
    /// Inside BIP 324: decoy packets before the version packet.
    pub v2_decoys: bool,
    /// Inside BIP 324: a version packet with contents.
    pub v2_version_contents: bool,
    /// The probes' answers, in [`Probe::ALL`]'s order.
    pub probes: [Answer; 4],
    /// The message the `getaddr` answer comes in; `None` when no capture
    /// got an answer (btcd, bcoin, libbitcoin: nothing seeds their address
    /// books over RPC, so they had nothing to give), and so it is not
    /// pinned.
    pub getaddr: Option<AddrKind>,
}

impl CrawlRow {
    fn matches_version(&self, p: &Phases, v: &VersionFields) -> bool {
        self.traits
            .iter()
            .filter(|t| t.of_version())
            .all(|t| t.holds(p, v))
    }

    /// Every trait but the `version` fields' holds, and the features agree.
    fn admits_session(&self, p: &Phases, v: &VersionFields, f: &CrawlFeatures) -> bool {
        self.traits
            .iter()
            .filter(|t| !t.of_version())
            .all(|t| t.holds(p, v))
            && self.admits_features(f)
    }

    /// The BIP 324 greeting, the probes and the `getaddr` answer agree.
    fn admits_features(&self, f: &CrawlFeatures) -> bool {
        self.transports.admits(f.v2.is_some())
            && f.v2.is_none_or(|g| {
                (g.decoys > 0) == self.v2_decoys && (g.version_len > 0) == self.v2_version_contents
            })
            && Probe::ALL
                .iter()
                .zip(self.probes)
                .all(|(p, answer)| f.probes.get(*p).is_none_or(|o| answer.admits(o)))
            && f.getaddr
                .is_none_or(|k| self.getaddr.is_none_or(|g| g == k))
    }
}

/// The families' shapes against the crawl's `version`, one row each:
/// every capture matches its own family's row and no other (the fixture
/// replay test). The first row a session matches wins, so where a row's
/// only difference from an earlier one is a feature a session may not
/// measure (a probe, the `getaddr` answer), the row that holds a trait of
/// the transcript comes first (nimrod before rbitcoin). Captures with no row: those in which
/// the implementation sent no `version` (rbitcoin closing our v1
/// connection, bcoin refusing the v1 redial after banning us for the v2
/// attempt). Knots shares Core's row, as it shares Core's networking code.
#[rustfmt::skip]
pub const CRAWL_TABLE: &[CrawlRow] = &[
    CrawlRow {
        captures: &[
            "core-24.0.1-outbound-crawl", "core-24.0.1-outbound-crawl-v2",
            "core-28.1-outbound-crawl", "core-28.1-outbound-crawl-v2",
            "core-31.1-outbound-crawl", "core-31.1-outbound-crawl-v2",
            "core-32.1-outbound-crawl", "core-32.1-outbound-crawl-v2",
            "knots-28.1.knots20250305-outbound-crawl", "knots-28.1.knots20250305-outbound-crawl-v2",
            "knots-29.5.1.knots20260508-outbound-crawl", "knots-29.5.1.knots20260508-outbound-crawl-v2",
        ],
        family: Family::Core,
        // Both negotiation messages, then `sendcmpct` alone before its
        // first other message (`ping` in every capture): no `feefilter`
        // before it, which sets satd apart, and no `sendheaders`, which
        // sets rbitcoin apart.
        traits: &[
            Trait::Negotiates("wtxidrelay"), Trait::Negotiates("sendaddrv2"),
            Trait::Announces("sendcmpct"), Trait::NeverAnnounces("feefilter"), Trait::NeverAnnounces("sendheaders"),
        ],
        transports: Transports::Both,
        v2_decoys: false, v2_version_contents: false,
        // Core leaves the unknown transaction unanswered when we set relay
        // off, as the Core captures show, but not when its operator grants
        // us relay (`-whitelist` with the relay permission): live Core
        // nodes of 30.x to 32.1 answered it, and Knots 28.1 answers it
        // anyway. So it is not pinned.
        probes: [Answer::Either, Answer::Either, Answer::Either, Answer::Silent],
        getaddr: Some(AddrKind::AddrV2),
    },
    CrawlRow {
        // satd since 0.8: no `getheaders` to services 0, and `feefilter`
        // before its first other message (`ping`), where Core sends it
        // after. No release has this shape yet: both captures are of the
        // development tree.
        captures: &["satd-0.8.0-pre-outbound-crawl", "satd-0.8.0-pre-outbound-crawl-v2"],
        family: Family::Satd,
        traits: &[
            Trait::Negotiates("wtxidrelay"), Trait::Negotiates("sendaddrv2"),
            Trait::Announces("sendcmpct"), Trait::Announces("feefilter"), Trait::NeverAnnounces("sendheaders"),
        ],
        transports: Transports::Both,
        v2_decoys: false, v2_version_contents: false,
        probes: [Answer::Either, Answer::Either, Answer::Answered, Answer::Silent],
        getaddr: Some(AddrKind::AddrV2),
    },
    CrawlRow {
        // satd 0.6 and 0.7 ask for headers straight after `verack`, before
        // any announcement, though the crawl's `version` has services 0:
        // no other family's capture does. (0.6.3 gave no `getaddr` answer:
        // its address book took none of the seeded addresses.)
        captures: &[
            "satd-0.6.3-outbound-crawl", "satd-0.6.3-outbound-crawl-v2",
            "satd-0.7.2-outbound-crawl", "satd-0.7.2-outbound-crawl-v2",
        ],
        family: Family::Satd,
        traits: &[Trait::Negotiates("wtxidrelay"), Trait::Negotiates("sendaddrv2"), Trait::Then("getheaders")],
        transports: Transports::Both,
        v2_decoys: false, v2_version_contents: false,
        probes: [Answer::Either, Answer::Either, Answer::Answered, Answer::Silent],
        getaddr: Some(AddrKind::AddrV2),
    },
    CrawlRow {
        // `/nimrod:0.1.0/` (hashhog/nimrod), one node, from live captures
        // alone (see the rows at the end). Before rbitcoin's row, which
        // admits a nimrod session whose `getaddr` answer and probes went
        // unmeasured: this row's `Then("addrv2")` is in every transcript,
        // and no rbitcoin session holds it. Only a nimrod session whose
        // `addrv2` also missed the passive wait (it came 0.5 to 0.6 s in,
        // in each capture, of a 10 s wait) still falls to rbitcoin's row.
        captures: &["nimrod-0.1.0-live1-outbound-crawl-v2", "nimrod-0.1.0-live2-outbound-crawl-v2"],
        family: Family::Nimrod,
        // rbitcoin's negotiation and `sendheaders`, but its own `addrv2`
        // straight after `sendcmpct`, where rbitcoin sends `ping`.
        traits: &[
            Trait::Negotiates("wtxidrelay"), Trait::Negotiates("sendaddrv2"),
            Trait::Announces("sendheaders"), Trait::Announces("sendcmpct"), Trait::Then("addrv2"),
        ],
        transports: Transports::V2Seen,
        v2_decoys: false, v2_version_contents: false,
        // It closes the connection on the unknown message, which no other
        // capture does; the probes after it in the session's order never
        // ran, so `getdata` is not pinned.
        probes: [Answer::Either, Answer::Either, Answer::Either, Answer::Disconnects],
        // `addr`, though it negotiated `sendaddrv2`.
        getaddr: Some(AddrKind::Addr),
    },
    CrawlRow {
        // Every v1 capture shows rbitcoin closing the connection before
        // its `version`: hence v2 only.
        captures: &[
            "rbitcoin-0.8.0-outbound-crawl-v2", "rbitcoin-0.8.99-outbound-crawl-v2", "rbitcoin-0.9.2-outbound-crawl-v2",
        ],
        family: Family::Rbitcoin,
        // `sendheaders` among its announcements: no other family's capture
        // sends it to the crawl.
        traits: &[Trait::Negotiates("wtxidrelay"), Trait::Negotiates("sendaddrv2"), Trait::Announces("sendheaders")],
        transports: Transports::V2Only,
        v2_decoys: false, v2_version_contents: false,
        probes: [Answer::Either, Answer::Either, Answer::Answered, Answer::Silent],
        getaddr: Some(AddrKind::AddrV2),
    },
        CrawlRow {
        // btcd resets our BIP 324 attempt with nothing sent, and the v1
        // redial completes: hence v1 only. 0.24.2 asks for blocks
        // (`getblocks`) after `verack`, and closes 30 s in when none come,
        // before any probe; 0.25.0 and 0.27.0 send nothing after it.
        captures: &[
            "btcd-0.24.2-outbound-crawl", "btcd-0.24.2-outbound-crawl-v2",
            "btcd-0.25.0-outbound-crawl", "btcd-0.25.0-outbound-crawl-v2",
            "btcd-0.27.0-outbound-crawl", "btcd-0.27.0-outbound-crawl-v2",
        ],
        family: Family::Btcd,
        // `sendaddrv2` with no `wtxidrelay`: btcd negotiates addrv2 but
        // relays transactions by txid.
        traits: &[Trait::Negotiates("sendaddrv2"), Trait::NeverNegotiates("wtxidrelay")],
        transports: Transports::V1Only,
        v2_decoys: false, v2_version_contents: false,
        probes: [Answer::Either, Answer::Either, Answer::Answered, Answer::Silent],
        getaddr: None,
    },
    CrawlRow {
        // bcoin reads our BIP 324 attempt as v1 messages with a bad magic
        // and bans us, so only the v1 captures have its shape.
        captures: &["bcoin-2.0.0-outbound-crawl", "bcoin-2.1.2-outbound-crawl", "bcoin-2.2.0-outbound-crawl"],
        family: Family::Bcoin,
        // It speaks 70015, so negotiates nothing, and announces its own
        // address straight after `verack`.
        traits: &[Trait::Then("addr"), Trait::Protocol(70015)],
        transports: Transports::V1Only,
        v2_decoys: false, v2_version_contents: false,
        probes: [Answer::Either, Answer::Either, Answer::Answered, Answer::Silent],
        getaddr: None,
    },
    CrawlRow {
        // libbitcoin answers our BIP 324 attempt with its v1 `version`
        // and closes; the v1 redial completes. With an empty address book
        // (the 3.6.0 captures) it gives no `getaddr` answer and closes the
        // session 60 s in, before any probe; seeded through its hosts file
        // (3.8.0) it answers in `addr` and closes on the unknown message, as
        // libbitcoin-network's `proxy` stops a channel on any command it
        // cannot load. That disconnect is what tells it from Classic, which
        // shares every other trait but the `version` fields.
        captures: &[
            "libbitcoin-3.6.0-outbound-crawl", "libbitcoin-3.6.0-outbound-crawl-v2",
            "libbitcoin-3.8.0-outbound-crawl", "libbitcoin-3.8.0-outbound-crawl-v2",
        ],
        family: Family::Libbitcoin,
        // 70013 with relay off, so nothing negotiated, and its own `ping`
        // straight after `verack`.
        traits: &[
            Trait::NeverNegotiates("wtxidrelay"), Trait::NeverNegotiates("sendaddrv2"), Trait::Then("ping"),
            Trait::Protocol(70013), Trait::Relay(false),
        ],
        transports: Transports::V1Only,
        v2_decoys: false, v2_version_contents: false,
        probes: [Answer::Either, Answer::Either, Answer::Either, Answer::Disconnects],
        getaddr: Some(AddrKind::Addr),
    },    // The rows below, and nimrod's above, rest on live captures alone
    // (`fingerprintnode`, D24) of the one release seen on the network, from
    // two or more sessions
    // (D19 as amended 2026-12-01). Each is pinned to the one transport its
    // sessions completed on: nimrod and bridge never had a v1 session to
    // complete, and left open, bridge's row (which sets it apart by its
    // `version` alone) would admit every v1 family's session with nothing
    // negotiated, making bcoin and libbitcoin `low`.
    CrawlRow {
        // `/bridge:0.1.3/`, not identified, three nodes. It never answers
        // `getaddr`, so the session ends before any probe.
        captures: &[
            "bridge-0.1.3-live1-outbound-crawl-v2", "bridge-0.1.3-live2-outbound-crawl-v2",
            "bridge-0.1.3-live3-outbound-crawl-v2",
        ],
        family: Family::Bridge,
        // 70016 with relay off, yet nothing negotiated, and nothing
        // announced after `verack`. Only those `version` fields and the
        // transport set it apart, so any other BIP 324 client of that shape
        // is counted as bridge (a mismatch if it names another family). No
        // captured client has it: every other family that speaks 70016
        // negotiates both, so a claim of one with this shape is itself
        // contradicted.
        traits: &[
            Trait::NeverNegotiates("wtxidrelay"), Trait::NeverNegotiates("sendaddrv2"),
            Trait::Protocol(70016), Trait::Relay(false), Trait::ServicesZero(false),
        ],
        transports: Transports::V2Seen,
        v2_decoys: false, v2_version_contents: false,
        probes: [Answer::Either, Answer::Either, Answer::Either, Answer::Either],
        getaddr: None,
    },
    CrawlRow {
        // `/Classic:1.2.0(EB3.7)/` (Bitcoin Classic), one node. Our BIP 324
        // attempt failed and the v1 redial completed.
        captures: &[
            "classic-1.2.0-live1-outbound-crawl", "classic-1.2.0-live2-outbound-crawl",
            "classic-1.2.0-live3-outbound-crawl",
        ],
        family: Family::Classic,
        // Nothing negotiated and its own `ping` straight after `verack`,
        // as libbitcoin; but it stays silent on the unknown message, where
        // libbitcoin disconnects. A session whose unknown-message probe did
        // not run is told from libbitcoin's by the `version` fields alone
        // (70012, relay on), so `low`.
        traits: &[
            Trait::NeverNegotiates("wtxidrelay"), Trait::NeverNegotiates("sendaddrv2"), Trait::Then("ping"),
            Trait::Protocol(70012), Trait::Relay(true),
        ],
        transports: Transports::V1Only,
        v2_decoys: false, v2_version_contents: false,
        probes: [Answer::Either, Answer::Either, Answer::Answered, Answer::Silent],
        getaddr: Some(AddrKind::Addr),
    },
];

/// The crawl row a session matches, if any.
pub fn matching_crawl_row(
    capture: &HandshakeCapture,
    version: &VersionFields,
    features: &CrawlFeatures,
) -> Option<&'static CrawlRow> {
    matching_crawl_row_in(CRAWL_TABLE, capture, version, features)
}

fn matching_crawl_row_in<'t>(
    table: &'t [CrawlRow],
    capture: &HandshakeCapture,
    version: &VersionFields,
    features: &CrawlFeatures,
) -> Option<&'t CrawlRow> {
    let phases = Phases::of(capture)?;
    table.iter().find(|row| {
        row.admits_session(&phases, version, features) && row.matches_version(&phases, version)
    })
}

/// What of `row` a session does not show: each trait that does not hold,
/// by its `Debug` form (`Negotiates("wtxidrelay")`), then each feature
/// that disagrees (`transport`, `v2_decoys`, `v2_version_contents`,
/// `probe:<name>`, `getaddr`). Empty when the row matches. `None` for a
/// transcript with no `verack`, which no row can match.
pub fn crawl_row_misses(
    row: &CrawlRow,
    capture: &HandshakeCapture,
    version: &VersionFields,
    features: &CrawlFeatures,
) -> Option<Vec<String>> {
    let phases = Phases::of(capture)?;
    let mut misses: Vec<String> = row
        .traits
        .iter()
        .filter(|t| !t.holds(&phases, version))
        .map(|t| format!("{t:?}"))
        .collect();
    if !row.transports.admits(features.v2.is_some()) {
        misses.push("transport".into());
    }
    if let Some(g) = features.v2 {
        if (g.decoys > 0) != row.v2_decoys {
            misses.push("v2_decoys".into());
        }
        if (g.version_len > 0) != row.v2_version_contents {
            misses.push("v2_version_contents".into());
        }
    }
    for (probe, answer) in Probe::ALL.iter().zip(row.probes) {
        if features
            .probes
            .get(*probe)
            .is_some_and(|o| !answer.admits(o))
        {
            misses.push(format!("probe:{}", probe.name()));
        }
    }
    if features
        .getaddr
        .is_some_and(|k| row.getaddr.is_some_and(|g| g != k))
    {
        misses.push("getaddr".into());
    }
    Some(misses)
}

/// The crawl row a session comes closest to, with what of it the session
/// does not show ([`crawl_row_misses`]): the row with the fewest misses,
/// the first in [`CRAWL_TABLE`] on a tie. A matching row has none.
pub fn nearest_crawl_row(
    capture: &HandshakeCapture,
    version: &VersionFields,
    features: &CrawlFeatures,
) -> Option<(&'static CrawlRow, Vec<String>)> {
    CRAWL_TABLE
        .iter()
        .filter_map(|row| crawl_row_misses(row, capture, version, features).map(|m| (row, m)))
        .min_by_key(|(_, m)| m.len())
}

/// Judge a crawl session, once it has ended, against [`CRAWL_TABLE`]. A
/// row's match is read as [`classify`]'s is, except that `high` also covers
/// a session another family's row shares the traits of when its BIP 324
/// greeting, probes or `getaddr` answer ruled that row out; `low` is left
/// for the sessions only the `version` fields told apart.
///
/// With no row matching, a user agent that names a family gives that
/// family at [`Confidence::Claimed`]; one that names none is
/// [`Fingerprint::Unknown`]. A claimed result is never a mismatch: nothing
/// was observed to contradict the claim.
///
/// The session's [`Verdict`](crate::net::survey::Verdict) is judged apart
/// ([`crate::net::survey::session_verdict`], as for a survey session): a
/// session whose peer closed before its transcript settled is not judged
/// here at all and has no fingerprint, and a fake one keeps what this
/// returns but is counted under no family.
pub fn classify_crawl(
    capture: &HandshakeCapture,
    version: Option<&VersionFields>,
    features: &CrawlFeatures,
) -> Fingerprint {
    classify_crawl_in(CRAWL_TABLE, capture, version, features)
}

fn classify_crawl_in(
    table: &[CrawlRow],
    capture: &HandshakeCapture,
    version: Option<&VersionFields>,
    features: &CrawlFeatures,
) -> Fingerprint {
    let Some(version) = version else {
        return Fingerprint::Unknown;
    };
    let claimed = Family::claimed_by(&version.user_agent);
    let Some(row) = matching_crawl_row_in(table, capture, version, features) else {
        return claimed.map_or(Fingerprint::Unknown, |f| {
            Fingerprint::Known(f, Confidence::Claimed)
        });
    };
    let observed = row.family;
    let phases = Phases::of(capture).expect("a row matched");
    match claimed {
        Some(claimed) if claimed != observed => {
            // Only rows that can speak to this transport: a row pinned to
            // BIP 324 because v1 was never tried says nothing of a v1
            // session.
            let v2 = features.v2.is_some();
            let mut own = table
                .iter()
                .filter(|r| r.family == claimed && r.transports.can_rule_out(v2))
                .peekable();
            let contradicted =
                own.peek().is_some() && !own.any(|r| r.admits_session(&phases, version, features));
            if contradicted {
                Fingerprint::Mismatch { claimed, observed }
            } else {
                Fingerprint::Known(claimed, Confidence::Claimed)
            }
        }
        _ => {
            let only_version_tells = table.iter().any(|other| {
                other.family != observed && other.admits_session(&phases, version, features)
            });
            Fingerprint::Known(
                observed,
                if only_version_tells {
                    Confidence::Low
                } else {
                    Confidence::High
                },
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::behavior::replay_fixture;

    /// Node-connection fixture replay: every capture with a `version` that
    /// a row names is named by exactly one row and classifies as that
    /// row's family, `high` or `low`, and no other family's row admits it.
    /// A capture with no `version` (the node refused us) is named by none
    /// and is unknown; one with a `version` no row names (rbitcoin's
    /// catch-up connection) is claimed by its user agent. Every name a row
    /// lists is a capture.
    #[test]
    fn every_capture_classifies_as_its_own_family_and_no_other() {
        let names = crate::net::behavior::fixture_names();
        assert!(names.len() >= 150, "the captures: {}", names.len());
        for row in TABLE {
            for capture in row.captures {
                assert!(
                    names.iter().any(|n| n == capture),
                    "row names {capture}, which is not a capture"
                );
            }
        }
        for name in &names {
            let r = replay_fixture(name);
            let got = classify(r.inbound, &r.capture, r.version.as_ref(), true);
            let own: Vec<&Row> = TABLE
                .iter()
                .filter(|row| row.captures.contains(&name.as_str()))
                .collect();
            let Some(v) = r.version.as_ref() else {
                assert!(own.is_empty(), "{name} has no version, so no row");
                assert_eq!(got, Fingerprint::Unknown, "{name}");
                continue;
            };
            let Some(row) = own.first() else {
                assert_eq!(
                    got,
                    Family::claimed_by(&v.user_agent).map_or(Fingerprint::Unknown, |f| {
                        Fingerprint::Known(f, Confidence::Claimed)
                    }),
                    "{name} has no row"
                );
                continue;
            };
            assert_eq!(own.len(), 1, "{name} is named by {} rows", own.len());
            assert!(
                matches!(got, Fingerprint::Known(f, Confidence::High | Confidence::Low) if f == row.family),
                "{name}: {got}"
            );
            let phases = Phases::of(&r.capture).unwrap();
            let hits: Vec<Family> = TABLE
                .iter()
                .filter(|other| {
                    other.admits_session(r.inbound, &phases, v) && other.matches_version(&phases, v)
                })
                .map(|other| other.family)
                .collect();
            assert!(
                hits.iter().all(|f| *f == row.family),
                "{name} matches these rows: {hits:?}"
            );
        }
    }

    /// A node-connection capture's release: its name less the direction,
    /// shape, transport and session suffixes.
    fn release_of(capture: &str) -> &str {
        let base = capture.strip_suffix("-s2").unwrap_or(capture);
        let base = base.strip_suffix("-v2").unwrap_or(base);
        let base = base.strip_suffix("-survey").unwrap_or(base);
        base.strip_suffix("-inbound")
            .or_else(|| base.strip_suffix("-outbound"))
            .unwrap()
    }

    /// Each family's rows were checked against captures of more than one
    /// release of its client, except the families only one release of
    /// which could be run (named here, with why).
    #[test]
    fn every_family_was_checked_against_more_than_one_release() {
        let single: &[(Family, &str)] = &[
            (Family::Floresta, "one release captured; it dials only"),
            (
                Family::Libbitcoin,
                "one release captured on node connections",
            ),
            (Family::BitcoinSeeder, "a crawler, one commit captured"),
            (Family::Bitnodes, "a crawler, one commit captured"),
        ];
        let families: std::collections::BTreeSet<Family> = TABLE.iter().map(|r| r.family).collect();
        for family in families {
            let releases: std::collections::BTreeSet<&str> = TABLE
                .iter()
                .filter(|r| r.family == family)
                .flat_map(|r| r.captures.iter())
                .map(|c| release_of(c))
                .collect();
            if single.iter().any(|(f, _)| *f == family) {
                assert!(!releases.is_empty(), "{family}");
                continue;
            }
            assert!(releases.len() >= 2, "{family}: {releases:?}");
        }
    }

    /// The families the captures could not tell apart by their traits
    /// alone (btcd, Floresta and bitnodes dialing us) are told apart by
    /// their `version` fields, and say so with a low confidence.
    #[test]
    fn a_shape_shared_by_families_is_known_with_low_confidence() {
        for (name, family) in [
            ("btcd-0.27.0-inbound", Family::Btcd),
            ("floresta-0.9.1-inbound", Family::Floresta),
            ("bitnodes-036dc5c-inbound", Family::Bitnodes),
        ] {
            let r = replay_fixture(name);
            assert_eq!(
                classify(true, &r.capture, r.version.as_ref(), true),
                Fingerprint::Known(family, Confidence::Low)
            );
        }
        let r = replay_fixture("core-31.2-inbound");
        assert_eq!(
            classify(true, &r.capture, r.version.as_ref(), true),
            Fingerprint::Known(Family::Core, Confidence::High)
        );
    }

    /// A Core user agent on btcd's handshake is a mismatch; Knots is Core.
    #[test]
    fn a_user_agent_naming_another_family_is_a_mismatch() {
        let r = replay_fixture("btcd-0.27.0-inbound");
        let mut v = r.version.clone().unwrap();
        v.user_agent = "/Satoshi:31.2.0/".into();
        assert_eq!(
            classify(true, &r.capture, Some(&v), true),
            Fingerprint::Mismatch {
                claimed: Family::Core,
                observed: Family::Btcd
            }
        );
        // A user agent naming no family is not a claim.
        v.user_agent = "/whatever:1.0/".into();
        assert_eq!(
            classify(true, &r.capture, Some(&v), true),
            Fingerprint::Known(Family::Btcd, Confidence::Low)
        );

        let r = replay_fixture("knots-29.4.3.knots20260508-outbound");
        assert_eq!(
            classify(false, &r.capture, r.version.as_ref(), true),
            Fingerprint::Known(Family::Core, Confidence::High)
        );
    }

    /// A row covers only the directions its captures were taken in: Core
    /// dialed by us and Core dialing us send different transcripts, and
    /// neither matches the other's row. With no row, the user agent's
    /// family is claimed.
    #[test]
    fn a_shape_from_the_other_direction_is_only_claimed() {
        let r = replay_fixture("core-31.2-outbound");
        assert_eq!(
            classify(true, &r.capture, r.version.as_ref(), true),
            Fingerprint::Known(Family::Core, Confidence::Claimed)
        );
        let r = replay_fixture("core-31.2-inbound");
        assert_eq!(
            classify(false, &r.capture, r.version.as_ref(), true),
            Fingerprint::Known(Family::Core, Confidence::Claimed)
        );
        // Floresta only dials: a node we dialed with its shape is not it.
        let r = replay_fixture("floresta-0.9.1-inbound");
        assert_eq!(
            classify(false, &r.capture, r.version.as_ref(), true),
            Fingerprint::Known(Family::Floresta, Confidence::Claimed)
        );
    }

    /// An open transcript is judged only once settled.
    #[test]
    fn an_open_transcript_waits_until_settled() {
        let r = replay_fixture("btcd-0.27.0-outbound");
        assert!(r.capture.is_open(), "btcd sends nothing past verack");
        assert_eq!(
            classify(false, &r.capture, r.version.as_ref(), false),
            Fingerprint::Unknown
        );
        assert_eq!(
            classify(false, &r.capture, r.version.as_ref(), true),
            Fingerprint::Known(Family::Btcd, Confidence::High)
        );
        // A closed one needs no wait.
        let r = replay_fixture("core-31.2-inbound");
        assert!(!r.capture.is_open());
        assert_eq!(
            classify(true, &r.capture, r.version.as_ref(), false).observed(),
            Some(Family::Core)
        );
    }

    /// A shape with no feature negotiation pins its protocol version: the
    /// seeder and Core before 0.21 dialing us both send `version verack
    /// getaddr`, and only the protocol version tells them apart (`low`). At
    /// a version neither row pins, or at the other's, the user agent's
    /// family is only claimed.
    #[test]
    fn a_shape_without_negotiation_pins_its_protocol_version() {
        let r = replay_fixture("bitcoin-seeder-92d2b46-inbound");
        let mut v = r.version.clone().unwrap();
        assert_eq!(
            classify(true, &r.capture, Some(&v), true),
            Fingerprint::Known(Family::BitcoinSeeder, Confidence::Low)
        );
        let core = replay_fixture("core-0.20.2-inbound");
        assert_eq!(
            classify(true, &core.capture, core.version.as_ref(), true),
            Fingerprint::Known(Family::Core, Confidence::Low)
        );
        // The seeder's agent at Core 0.20's version matches Core's row, but
        // the seeder's row admits the same messages: only the `version`
        // fields, which the peer states as it states its user agent, chose
        // Core, so the claim is not contradicted.
        v.protocol_version = 70015;
        v.services = 1;
        assert_eq!(
            classify(true, &r.capture, Some(&v), true),
            Fingerprint::Known(Family::BitcoinSeeder, Confidence::Claimed)
        );
        v.protocol_version = 70014;
        assert_eq!(
            classify(true, &r.capture, Some(&v), true),
            Fingerprint::Known(Family::BitcoinSeeder, Confidence::Claimed)
        );
        v.user_agent = "/Satoshi:0.19.1/".into();
        assert_eq!(
            classify(true, &r.capture, Some(&v), true),
            Fingerprint::Known(Family::Core, Confidence::Claimed)
        );
    }

    /// A node-connection shape no capture shows, but with its family's
    /// traits, still matches by them: what no trait names (the order of the
    /// negotiation messages, Core's `sendtxrcncl` under
    /// `-txreconciliation`, a later first message, a newer protocol version,
    /// another release's user agent) is left open.
    #[test]
    fn a_perturbed_node_transcript_still_matches_by_its_traits() {
        type Edit = fn(&mut Vec<String>, &mut VersionFields);
        let cases: &[(&str, &str, Edit)] = &[
            (
                "core-32.1-outbound-survey",
                "erlay, the other order, 70018",
                |c, v| {
                    c.swap(1, 2);
                    c.insert(3, "sendtxrcncl".into());
                    v.protocol_version = 70018;
                    v.user_agent = "/Satoshi:33.0.0/".into();
                },
            ),
            (
                "core-25.2-outbound",
                "a getheaders first, relay off (-blocksonly)",
                |c, v| {
                    let ping = c.iter().position(|x| x == "ping").unwrap();
                    c[ping] = "getheaders".into();
                    v.relay = false;
                    v.user_agent = "/Satoshi:26.0.0/".into();
                },
            ),
            ("core-22.1-outbound", "a later first message", |c, v| {
                let ping = c.iter().position(|x| x == "ping").unwrap();
                c[ping] = "inv".into();
                v.user_agent = "/Satoshi:0.19.1/".into();
            }),
            ("core-28.1-inbound", "the other order, 70017", |c, v| {
                c.swap(1, 2);
                v.protocol_version = 70017;
                v.user_agent = "/Satoshi:30.0.0/Knots:20251010/".into();
            }),
            (
                "satd-0.8.0-pre-inbound",
                "feefilter before getheaders, 70017",
                |c, v| {
                    c.insert(5, "feefilter".into());
                    v.protocol_version = 70017;
                    v.user_agent = "/satd:0.9.0/".into();
                },
            ),
            (
                "rbitcoin-0.9.99-outbound-v2",
                "sendcmpct before sendheaders, a feefilter",
                |c, v| {
                    c.splice(
                        4..6,
                        [
                            "sendcmpct".to_string(),
                            "feefilter".into(),
                            "sendheaders".into(),
                        ],
                    );
                    v.user_agent = "/rbitcoin:0.10.0/".into();
                },
            ),
            (
                "btcd-0.25.0-outbound",
                "a getblocks after verack, 70017",
                |c, v| {
                    c.push("getblocks".into());
                    v.protocol_version = 70017;
                    v.user_agent = "/btcwire:0.5.0/btcd:0.28.0/".into();
                },
            ),
            ("bcoin-2.1.2-inbound", "other services", |_, v| {
                v.services = 1;
                v.user_agent = "/bcoin:2.3.0/".into();
            }),
            (
                "libbitcoin-3.8.0-outbound",
                "other services and height",
                |_, v| {
                    v.services = 1;
                    v.start_height = 900_000;
                    v.user_agent = "/libbitcoin:4.0.0/".into();
                },
            ),
            (
                "floresta-0.9.1-inbound-v2",
                "a getheaders for its first message",
                |c, v| {
                    *c.last_mut().unwrap() = "getheaders".into();
                    v.user_agent = "/Floresta:0.10.0/".into();
                },
            ),
        ];
        for (name, what, edit) in cases {
            let r = replay_fixture(name);
            let mut commands: Vec<String> = r.capture.commands().collect();
            let mut v = r.version.clone().unwrap();
            edit(&mut commands, &mut v);
            let own = TABLE
                .iter()
                .find(|row| row.captures.contains(name))
                .expect("a named capture")
                .family;
            let got = classify(r.inbound, &transcript(&commands), Some(&v), true);
            assert!(
                matches!(got, Fingerprint::Known(fam, Confidence::High | Confidence::Low) if fam == own),
                "{name} with {what}: {got}"
            );
        }
    }

    /// The traits that tell the families apart where their transcripts are
    /// closest: rbitcoin's single `sendcmpct` against older Core's two,
    /// satd's `getheaders` before any `sendcmpct`, and newer Core's lack of
    /// `feefilter`. Each shape moved across that line is the other family,
    /// or only claimed.
    #[test]
    fn the_closest_families_are_told_apart_by_their_traits() {
        let v = |name: &str| replay_fixture(name).version.unwrap();
        // Core 23 with one `sendcmpct` is rbitcoin's shape: under Core's
        // user agent, a mismatch.
        let rb = transcript(&[
            "version",
            "wtxidrelay",
            "sendaddrv2",
            "verack",
            "sendheaders",
            "sendcmpct",
            "ping",
        ]);
        assert_eq!(
            classify(false, &rb, Some(&v("core-23.2-outbound")), true),
            Fingerprint::Mismatch {
                claimed: Family::Core,
                observed: Family::Rbitcoin
            }
        );
        // rbitcoin with two is older Core's.
        let two = transcript(&[
            "version",
            "wtxidrelay",
            "sendaddrv2",
            "verack",
            "sendheaders",
            "sendcmpct",
            "sendcmpct",
            "ping",
        ]);
        assert_eq!(
            classify(false, &two, Some(&v("rbitcoin-0.9.99-outbound-v2")), true),
            Fingerprint::Mismatch {
                claimed: Family::Rbitcoin,
                observed: Family::Core
            }
        );
        // Three is no one's.
        let three = transcript(&[
            "version",
            "wtxidrelay",
            "sendaddrv2",
            "verack",
            "sendheaders",
            "sendcmpct",
            "sendcmpct",
            "sendcmpct",
            "ping",
        ]);
        assert_eq!(
            classify(false, &three, Some(&v("core-23.2-outbound")), true),
            Fingerprint::Known(Family::Core, Confidence::Claimed)
        );
        // satd sending `sendcmpct` before its `getheaders` has Core's
        // traits, which leave Core's first message open: under satd's user
        // agent, a mismatch.
        let s = transcript(&[
            "version",
            "wtxidrelay",
            "sendaddrv2",
            "verack",
            "sendcmpct",
            "getheaders",
        ]);
        assert_eq!(
            classify(false, &s, Some(&v("satd-0.7.2-outbound")), true),
            Fingerprint::Mismatch {
                claimed: Family::Satd,
                observed: Family::Core
            }
        );
        // Core since 24 announcing `feefilter` before its next message is
        // no capture's either.
        let f = transcript(&[
            "version",
            "wtxidrelay",
            "sendaddrv2",
            "verack",
            "sendcmpct",
            "feefilter",
            "ping",
        ]);
        assert_eq!(
            classify(false, &f, Some(&v("core-25.2-outbound")), true),
            Fingerprint::Known(Family::Core, Confidence::Claimed)
        );
        // `AnnouncesTimes` waits for the announcements to end.
        let open = Phases::of(&transcript(&[
            "version",
            "verack",
            "sendheaders",
            "sendcmpct",
            "sendcmpct",
        ]))
        .unwrap();
        assert!(!Trait::AnnouncesTimes("sendcmpct", 2).holds(&open, &v("core-23.2-outbound")));
    }

    /// With no row matching, the family is the one the user agent names,
    /// at `claimed`: never observed, never a mismatch, whichever family it
    /// names, uncaptured releases included. A user agent that names none is
    /// unknown, and so is a session with no `version`.
    #[test]
    fn a_node_shape_no_row_matches_is_claimed_by_its_user_agent() {
        // A peer that sends nothing after `verack` and closes: Core's
        // feeler, rbitcoin's catch-up connection.
        let early = transcript(&["version", "wtxidrelay", "sendaddrv2", "verack"]);
        let v = replay_fixture("core-31.2-outbound").version.unwrap();
        for (ua, want) in [
            (
                "/Satoshi:25.1.0/",
                Fingerprint::Known(Family::Core, Confidence::Claimed),
            ),
            (
                "/Satoshi:99.0.0/",
                Fingerprint::Known(Family::Core, Confidence::Claimed),
            ),
            (
                "/btcwire:0.5.0/btcd:0.99.0/",
                Fingerprint::Known(Family::Btcd, Confidence::Claimed),
            ),
            (
                "/satd:0.9.0/",
                Fingerprint::Known(Family::Satd, Confidence::Claimed),
            ),
            ("/bitcoin-lisp:0.1.0/", Fingerprint::Unknown),
            ("", Fingerprint::Unknown),
        ] {
            let v = VersionFields {
                user_agent: ua.into(),
                ..v.clone()
            };
            for inbound in [false, true] {
                let got = classify(inbound, &early, Some(&v), true);
                assert_eq!(got, want, "{ua}");
                assert_eq!(got.observed(), None, "{ua}: a claim is never observed");
                assert!(!matches!(got, Fingerprint::Mismatch { .. }));
            }
        }
        assert_eq!(classify(false, &early, None, true), Fingerprint::Unknown);
        // Not settled yet: no claim either.
        let open = transcript(&["version", "wtxidrelay", "sendaddrv2", "verack", "sendcmpct"]);
        assert_eq!(
            classify(false, &open, Some(&v), false),
            Fingerprint::Unknown
        );
    }

    // ---- Crawl rows ----

    use crate::net::behavior::{crawl_fixture_names, replay_crawl_fixture};

    /// `fingerprintnode`'s diagnosis: every crawl capture a row names is
    /// nearest its own row, which it misses nothing of.
    #[test]
    fn every_crawl_capture_is_nearest_its_own_row_and_misses_nothing() {
        for name in crawl_fixture_names() {
            let (r, f) = replay_crawl_fixture(&name);
            let (Some(v), Some(own)) = (
                r.version.as_ref(),
                CRAWL_TABLE
                    .iter()
                    .find(|row| row.captures.contains(&name.as_str())),
            ) else {
                continue;
            };
            let (row, misses) = nearest_crawl_row(&r.capture, v, &f).expect("a settled capture");
            assert_eq!(row.family, own.family, "{name}");
            assert!(misses.is_empty(), "{name}: {misses:?}");
        }
    }

    /// A session off its row by one feature names that feature, and by a
    /// trait names the trait: Core answering the unknown message (its row
    /// pins silence) and answering `getaddr` in `addr` (its row pins
    /// `addrv2`).
    #[test]
    fn a_session_off_its_row_names_what_it_misses() {
        let core = CRAWL_TABLE
            .iter()
            .find(|row| row.family == Family::Core)
            .unwrap();
        let (r, mut f) = replay_crawl_fixture("core-32.1-outbound-crawl");
        let v = r.version.clone().unwrap();
        assert_eq!(crawl_row_misses(core, &r.capture, &v, &f), Some(Vec::new()));
        f.probes.set(Probe::Unknown, ProbeOutcome::Answered(1));
        f.getaddr = Some(AddrKind::Addr);
        assert_eq!(
            crawl_row_misses(core, &r.capture, &v, &f).unwrap(),
            ["probe:unknown", "getaddr"]
        );
        // satd's own crawl capture against Core's row: `feefilter` before
        // its first other message.
        let (s, sf) = replay_crawl_fixture("satd-0.8.0-pre-outbound-crawl");
        let misses = crawl_row_misses(core, &s.capture, s.version.as_ref().unwrap(), &sf).unwrap();
        assert!(
            misses.iter().any(|m| m == "NeverAnnounces(\"feefilter\")"),
            "{misses:?}"
        );
        // No `verack`: no row can match, so no diagnosis.
        let mut cut = crate::net::behavior::HandshakeCapture::default();
        cut.observe("version", false);
        assert_eq!(crawl_row_misses(core, &cut, &v, &f), None);
        assert!(nearest_crawl_row(&cut, &v, &f).is_none());
    }

    fn crawl(name: &str) -> Fingerprint {
        let (r, f) = replay_crawl_fixture(name);
        classify_crawl(&r.capture, r.version.as_ref(), &f)
    }

    /// A transcript of these commands, as the node would take them.
    fn transcript<S: AsRef<str>>(commands: &[S]) -> HandshakeCapture {
        let mut c = HandshakeCapture::default();
        for cmd in commands {
            c.observe(cmd.as_ref(), false);
        }
        c
    }

    /// The family a crawl capture's own row names.
    fn own_family(name: &str) -> Family {
        let own: Vec<&CrawlRow> = CRAWL_TABLE
            .iter()
            .filter(|row| row.captures.contains(&name))
            .collect();
        assert_eq!(own.len(), 1, "{name} is named by {} crawl rows", own.len());
        own[0].family
    }

    /// Crawl fixture replay: every crawl-shape capture with a `version` is
    /// named by exactly one crawl row and classifies as that row's family,
    /// `high` or `low`, and no other row admits it; a capture with no
    /// `version` (the node refused us) is named by none and is unknown.
    /// Every name a row lists is a crawl capture.
    #[test]
    fn every_crawl_capture_classifies_as_its_own_family_and_no_other() {
        let names = crawl_fixture_names();
        assert!(names.len() >= 38, "the crawl captures: {names:?}");
        for row in CRAWL_TABLE {
            for capture in row.captures {
                assert!(
                    names.iter().any(|n| n == capture),
                    "crawl row names {capture}, which is not a crawl capture"
                );
            }
        }
        for name in &names {
            let (r, f) = replay_crawl_fixture(name);
            let got = classify_crawl(&r.capture, r.version.as_ref(), &f);
            let own: Vec<&CrawlRow> = CRAWL_TABLE
                .iter()
                .filter(|row| row.captures.contains(&name.as_str()))
                .collect();
            let Some(v) = r.version.as_ref() else {
                assert!(own.is_empty(), "{name} has no version, so no row");
                assert_eq!(got, Fingerprint::Unknown, "{name}");
                continue;
            };
            assert_eq!(own.len(), 1, "{name} is named by {} crawl rows", own.len());
            assert!(
                matches!(got, Fingerprint::Known(f, Confidence::High | Confidence::Low) if f == own[0].family),
                "{name}: {got}"
            );
            let phases = Phases::of(&r.capture).unwrap();
            let hits: Vec<Family> = CRAWL_TABLE
                .iter()
                .filter(|row| row.admits_session(&phases, v, &f) && row.matches_version(&phases, v))
                .map(|row| row.family)
                .collect();
            assert_eq!(hits, [own[0].family], "{name} matches these rows");
        }
    }

    /// Each family's rows were checked against captures of more than one
    /// release of its client: a capture's release is its name less the
    /// direction suffix and any `-live<n>`. (satd has two rows, one per
    /// greeting it has sent; the newer has only the development tree's
    /// captures.) A family captured only on the live network may rest on
    /// one release, checked against two or more live sessions of it (D19
    /// as amended 2026-12-01).
    #[test]
    fn every_crawl_family_was_checked_against_more_than_one_release() {
        use crate::net::behavior::crawl_fixture_is_live;
        let families: std::collections::BTreeSet<Family> =
            CRAWL_TABLE.iter().map(|r| r.family).collect();
        for family in families {
            let captures: Vec<&str> = CRAWL_TABLE
                .iter()
                .filter(|r| r.family == family)
                .flat_map(|r| r.captures.iter().copied())
                .collect();
            let releases: std::collections::BTreeSet<&str> = captures
                .iter()
                .map(|c| {
                    let release = c
                        .strip_suffix("-v2")
                        .unwrap_or(c)
                        .strip_suffix("-outbound-crawl")
                        .unwrap();
                    release
                        .rsplit_once("-live")
                        .filter(|(_, n)| n.parse::<u32>().is_ok())
                        .map_or(release, |(r, _)| r)
                })
                .collect();
            if captures.iter().all(|c| crawl_fixture_is_live(c)) {
                assert!(
                    captures.len() >= 2,
                    "{family}: one live session is not enough: {captures:?}"
                );
            } else {
                assert!(releases.len() >= 2, "{family}: {releases:?}");
            }
        }
    }

    /// A shape no capture shows, but with its family's traits, still
    /// matches by them: what no trait names (the order of the negotiation
    /// messages, an extra one such as Core's `sendtxrcncl` under
    /// `-txreconciliation`, `feefilter` after the first other message, a
    /// newer protocol version, another release's user agent) is left open.
    #[test]
    fn a_perturbed_transcript_still_matches_by_its_traits() {
        type Edit = fn(&mut Vec<String>, &mut VersionFields);
        let cases: &[(&str, &str, Edit)] = &[
            (
                "core-32.1-outbound-crawl",
                "erlay, the other order, 70018",
                |c, v| {
                    c.swap(1, 2);
                    c.insert(3, "sendtxrcncl".into());
                    v.protocol_version = 70018;
                    v.user_agent = "/Satoshi:33.0.0/".into();
                },
            ),
            (
                "knots-29.5.1.knots20260508-outbound-crawl-v2",
                "a later first message",
                |c, v| {
                    let ping = c.iter().position(|x| x == "ping").unwrap();
                    c[ping] = "getheaders".into();
                    v.user_agent = "/Satoshi:30.2.0/Knots:20261201/".into();
                },
            ),
            (
                "satd-0.8.0-pre-outbound-crawl",
                "feefilter before sendcmpct, 70017",
                |c, v| {
                    c.swap(4, 5);
                    v.protocol_version = 70017;
                    v.user_agent = "/satd:0.9.0/".into();
                },
            ),
            (
                "satd-0.7.2-outbound-crawl-v2",
                "the other negotiation order",
                |c, v| {
                    c.swap(1, 2);
                    v.user_agent = "/satd:0.7.3/".into();
                },
            ),
            (
                "rbitcoin-0.9.2-outbound-crawl-v2",
                "sendheaders last, a feefilter",
                |c, v| {
                    c.splice(
                        4..6,
                        [
                            "sendcmpct".to_string(),
                            "feefilter".into(),
                            "sendheaders".into(),
                        ],
                    );
                    v.user_agent = "/rbitcoin:0.10.0/".into();
                },
            ),
            (
                "btcd-0.27.0-outbound-crawl",
                "a getblocks after verack, 70017",
                |c, v| {
                    c.push("getblocks".into());
                    v.protocol_version = 70017;
                    v.user_agent = "/btcwire:0.5.0/btcd:0.28.0/".into();
                },
            ),
            (
                "bcoin-2.2.0-outbound-crawl",
                "relay off, other services",
                |_, v| {
                    v.relay = false;
                    v.services = 1;
                    v.user_agent = "/bcoin:2.3.0/".into();
                },
            ),
            (
                "libbitcoin-3.8.0-outbound-crawl",
                "other services and height",
                |_, v| {
                    v.services = 1;
                    v.start_height = 900_000;
                    v.user_agent = "/libbitcoin:4.0.0/".into();
                },
            ),
        ];
        for (name, what, edit) in cases {
            let (r, f) = replay_crawl_fixture(name);
            let mut commands: Vec<String> = r.capture.commands().collect();
            let mut v = r.version.clone().unwrap();
            edit(&mut commands, &mut v);
            let got = classify_crawl(&transcript(&commands), Some(&v), &f);
            assert!(
                matches!(got, Fingerprint::Known(fam, Confidence::High | Confidence::Low) if fam == own_family(name)),
                "{name} with {what}: {got}"
            );
        }
    }

    /// With no row matching, the family is the one the user agent names,
    /// at `claimed`: never observed, never a mismatch, whichever family it
    /// names. A user agent that names none is unknown. The session here is
    /// a Core node closing just after `verack`, as one live Core 28.1 node
    /// did: no row can tell it from satd's or rbitcoin's.
    #[test]
    fn a_shape_no_row_matches_is_claimed_by_its_user_agent() {
        let (r, f) = replay_crawl_fixture("core-28.1-outbound-crawl");
        let early = transcript(&["version", "wtxidrelay", "sendaddrv2", "verack"]);
        let v = r.version.clone().unwrap();
        let got = classify_crawl(&early, Some(&v), &f);
        assert_eq!(got, Fingerprint::Known(Family::Core, Confidence::Claimed));
        assert_eq!(got.observed(), None);
        assert_eq!(got.claimed_only(), Some(Family::Core));
        assert_eq!(got.to_string(), "core/claimed");
        for (ua, want) in [
            (
                "/btcwire:0.5.0/btcd:0.27.0/",
                Fingerprint::Known(Family::Btcd, Confidence::Claimed),
            ),
            (
                "/satd:0.9.0/",
                Fingerprint::Known(Family::Satd, Confidence::Claimed),
            ),
            ("/bitcoin-lisp:0.1.0/", Fingerprint::Unknown),
            ("", Fingerprint::Unknown),
        ] {
            let v = VersionFields {
                user_agent: ua.into(),
                ..v.clone()
            };
            assert_eq!(classify_crawl(&early, Some(&v), &f), want, "{ua}");
        }
        // A matched row still settles it: the claim plays no part then.
        assert_eq!(
            crawl("core-28.1-outbound-crawl"),
            Fingerprint::Known(Family::Core, Confidence::High)
        );
        assert_eq!(
            Fingerprint::Known(Family::Core, Confidence::High).claimed_only(),
            None
        );
        // No version, no user agent: unknown.
        assert_eq!(classify_crawl(&early, None, &f), Fingerprint::Unknown);
    }

    /// `NeverAnnounces` holds only once a message other than an
    /// announcement came: before it, the announcements may be incomplete.
    #[test]
    fn an_absent_announcement_counts_only_once_the_announcements_ended() {
        let v = replay_crawl_fixture("core-32.1-outbound-crawl")
            .0
            .version
            .unwrap();
        let open = Phases::of(&transcript(&[
            "version",
            "wtxidrelay",
            "sendaddrv2",
            "verack",
            "sendcmpct",
        ]))
        .unwrap();
        assert!(open.then.is_none());
        assert!(!Trait::NeverAnnounces("feefilter").holds(&open, &v));
        assert!(Trait::Announces("sendcmpct").holds(&open, &v));
        let ended = Phases::of(&transcript(&[
            "version",
            "wtxidrelay",
            "sendaddrv2",
            "verack",
            "sendcmpct",
            "ping",
        ]))
        .unwrap();
        assert!(Trait::NeverAnnounces("feefilter").holds(&ended, &v));
        assert!(Trait::Then("ping").holds(&ended, &v));
        assert!(
            Phases::of(&transcript(&["version", "wtxidrelay"])).is_none(),
            "no verack, no phases"
        );
    }

    /// The crawl rows are the crawl's: the node table does not know satd
    /// greeted as a crawler (no `getheaders` to services 0), so it can only
    /// take the user agent's word for it. The
    /// crawl's traits are not tied to the crawl's greeting, though: satd
    /// 0.7.0 dialled as a node shows the traits of its crawl row too.
    #[test]
    fn crawl_shapes_and_node_shapes_are_judged_by_their_own_tables() {
        let (r, _) = replay_crawl_fixture("satd-0.8.0-pre-outbound-crawl");
        assert_eq!(
            classify(false, &r.capture, r.version.as_ref(), true),
            Fingerprint::Known(Family::Satd, Confidence::Claimed)
        );
        assert_eq!(
            crawl("satd-0.8.0-pre-outbound-crawl"),
            Fingerprint::Known(Family::Satd, Confidence::High)
        );
        let r = replay_fixture("satd-0.7.0-outbound");
        assert_eq!(
            classify_crawl(&r.capture, r.version.as_ref(), &CrawlFeatures::default()),
            Fingerprint::Known(Family::Satd, Confidence::High)
        );
        // The node classifier claims as the crawl's does: no row, the user
        // agent's family at `claimed`.
        let v = VersionFields {
            user_agent: "/satd:0.7.0/".into(),
            ..r.version.clone().unwrap()
        };
        assert_eq!(
            classify(
                false,
                &transcript(&["version", "verack", "inv"]),
                Some(&v),
                true
            ),
            Fingerprint::Known(Family::Satd, Confidence::Claimed)
        );
    }

    /// The `getdata` probe pins the satd, rbitcoin, btcd and bcoin rows,
    /// which send `notfound`: silence is no capture of theirs. Core's row
    /// leaves it open: Core is silent on a connection that set relay off
    /// unless its operator grants relay, and Knots 28.1 answers. A
    /// contradicted row leaves only the user agent's claim.
    #[test]
    fn a_crawl_shape_with_a_probe_answer_its_captures_never_gave_is_only_claimed() {
        for name in ["core-32.1-outbound-crawl", "core-24.0.1-outbound-crawl-v2"] {
            let (r, mut f) = replay_crawl_fixture(name);
            f.probes.set(Probe::GetData, ProbeOutcome::Answered(1));
            assert_eq!(
                classify_crawl(&r.capture, r.version.as_ref(), &f),
                Fingerprint::Known(Family::Core, Confidence::High),
                "{name}"
            );
        }
        let claimed = |f: Family| Fingerprint::Known(f, Confidence::Claimed);
        for (name, family) in [
            ("satd-0.8.0-pre-outbound-crawl", Family::Satd),
            ("rbitcoin-0.8.99-outbound-crawl-v2", Family::Rbitcoin),
            ("btcd-0.27.0-outbound-crawl", Family::Btcd),
        ] {
            let (r, mut f) = replay_crawl_fixture(name);
            f.probes.set(Probe::GetData, ProbeOutcome::Silent);
            assert_eq!(
                classify_crawl(&r.capture, r.version.as_ref(), &f),
                claimed(family),
                "{name}"
            );
        }
        // The unknown message: every capture leaves it unanswered.
        let (r, mut f) = replay_crawl_fixture("core-32.1-outbound-crawl-v2");
        f.probes.set(Probe::Unknown, ProbeOutcome::Answered(0));
        assert_eq!(
            classify_crawl(&r.capture, r.version.as_ref(), &f),
            claimed(Family::Core)
        );
        // A disconnect on any probe matches no row of Core's (nimrod's alone
        // pins one, on the unknown message).
        for p in Probe::ALL {
            let (r, mut f) = replay_crawl_fixture("core-32.1-outbound-crawl-v2");
            f.probes.set(p, ProbeOutcome::Disconnected);
            assert_eq!(
                classify_crawl(&r.capture, r.version.as_ref(), &f),
                claimed(Family::Core),
                "{}",
                p.name()
            );
        }
        // `ping` and `getheaders` are not pinned: a slow pong or a node in
        // initial block download keeping quiet is no other implementation.
        let (r, mut f) = replay_crawl_fixture("core-32.1-outbound-crawl-v2");
        f.probes.set(Probe::Ping, ProbeOutcome::Silent);
        f.probes.set(Probe::GetHeaders, ProbeOutcome::Silent);
        assert_eq!(
            classify_crawl(&r.capture, r.version.as_ref(), &f),
            Fingerprint::Known(Family::Core, Confidence::High)
        );
        // A session that sent no probe is judged on the rest.
        let (r, mut f) = replay_crawl_fixture("satd-0.8.0-pre-outbound-crawl-v2");
        f.probes = ProbeResults::default();
        assert_eq!(
            classify_crawl(&r.capture, r.version.as_ref(), &f),
            Fingerprint::Known(Family::Satd, Confidence::High)
        );
    }

    /// No capture shows a decoy packet or a version packet with contents;
    /// the garbage length is random per connection and is not pinned.
    #[test]
    fn a_v2_greeting_its_captures_never_showed_is_only_claimed() {
        for name in [
            "core-32.1-outbound-crawl-v2",
            "satd-0.8.0-pre-outbound-crawl-v2",
            "rbitcoin-0.8.99-outbound-crawl-v2",
        ] {
            let claimed = Fingerprint::Known(own_family(name), Confidence::Claimed);
            let (r, f) = replay_crawl_fixture(name);
            let mut g = f.v2.expect("a v2 capture");
            g.decoys = 1;
            let decoy = CrawlFeatures { v2: Some(g), ..f };
            assert_eq!(
                classify_crawl(&r.capture, r.version.as_ref(), &decoy),
                claimed,
                "{name}"
            );
            let mut g = f.v2.unwrap();
            g.version_len = 4;
            let contents = CrawlFeatures { v2: Some(g), ..f };
            assert_eq!(
                classify_crawl(&r.capture, r.version.as_ref(), &contents),
                claimed,
                "{name}"
            );
            for garbage_len in [0, 4095] {
                let mut g = f.v2.unwrap();
                g.garbage_len = garbage_len;
                let any = CrawlFeatures { v2: Some(g), ..f };
                assert_eq!(
                    classify_crawl(&r.capture, r.version.as_ref(), &any).observed(),
                    Some(own_family(name)),
                    "{name}"
                );
            }
        }
    }

    /// rbitcoin closes a v1 connection before its `version`, so its shape
    /// over v1 is no capture's; Core's and satd's are the same over both.
    #[test]
    fn a_v2_only_shape_over_v1_is_only_claimed() {
        let (r, f) = replay_crawl_fixture("rbitcoin-0.8.99-outbound-crawl-v2");
        let v1 = CrawlFeatures { v2: None, ..f };
        assert_eq!(
            classify_crawl(&r.capture, r.version.as_ref(), &v1),
            Fingerprint::Known(Family::Rbitcoin, Confidence::Claimed)
        );
        let (r, f) = replay_crawl_fixture("core-32.1-outbound-crawl-v2");
        let v1 = CrawlFeatures { v2: None, ..f };
        assert_eq!(
            classify_crawl(&r.capture, r.version.as_ref(), &v1),
            Fingerprint::Known(Family::Core, Confidence::High)
        );
    }

    /// Every capture answered `getaddr` in `addrv2`, as it was asked to;
    /// a legacy `addr` answer is no capture's.
    #[test]
    fn a_legacy_addr_answer_is_only_claimed() {
        for name in [
            "core-24.0.1-outbound-crawl",
            "satd-0.8.0-pre-outbound-crawl",
            "rbitcoin-0.8.99-outbound-crawl-v2",
        ] {
            let (r, f) = replay_crawl_fixture(name);
            let addr = CrawlFeatures {
                getaddr: Some(AddrKind::Addr),
                ..f
            };
            assert_eq!(
                classify_crawl(&r.capture, r.version.as_ref(), &addr),
                Fingerprint::Known(own_family(name), Confidence::Claimed),
                "{name}"
            );
            let none = CrawlFeatures { getaddr: None, ..f };
            assert_eq!(
                classify_crawl(&r.capture, r.version.as_ref(), &none).observed(),
                Some(own_family(name)),
                "{name}"
            );
        }
    }

    /// A user agent naming another family on a crawl shape a row matched
    /// is a mismatch.
    #[test]
    fn a_crawl_shape_under_another_familys_user_agent_is_a_mismatch() {
        let (r, f) = replay_crawl_fixture("core-32.1-outbound-crawl-v2");
        let mut v = r.version.clone().unwrap();
        v.user_agent = "/satd:0.8.0/".into();
        assert_eq!(
            classify_crawl(&r.capture, Some(&v), &f),
            Fingerprint::Mismatch {
                claimed: Family::Satd,
                observed: Family::Core
            }
        );
        v.user_agent = "/Satoshi:29.4.3/Knots:20260508/".into();
        assert_eq!(
            classify_crawl(&r.capture, Some(&v), &f),
            Fingerprint::Known(Family::Core, Confidence::High)
        );
    }

    /// A mismatch needs behaviour the claimed client does not show: a claim
    /// whose own family's row admits the session (only the `version`
    /// fields, which the peer states as it states its user agent, chose the
    /// other row), or whose family has no row to check, is `claimed`. A
    /// claim the session's behaviour rules out is still a mismatch.
    #[test]
    fn a_mismatch_needs_a_row_of_the_claimed_family_to_rule_the_session_out() {
        let with_ua = |name: &str, ua: &str| {
            let (r, f) = replay_crawl_fixture(name);
            let mut v = r.version.clone().unwrap();
            v.user_agent = ua.into();
            classify_crawl(&r.capture, Some(&v), &f)
        };
        // libbitcoin and Classic share every trait but the `version` fields
        // and the unknown message. Where that probe did not run (libbitcoin
        // 3.6.0's captures), libbitcoin's shape under Classic's user agent
        // is no contradiction; where it ran, the disconnect or the silence
        // rules the claimed family out.
        assert_eq!(
            with_ua("libbitcoin-3.6.0-outbound-crawl", "/Classic:1.2.0(EB3.7)/"),
            Fingerprint::Known(Family::Classic, Confidence::Claimed)
        );
        assert_eq!(
            with_ua("libbitcoin-3.8.0-outbound-crawl", "/Classic:1.2.0(EB3.7)/"),
            Fingerprint::Mismatch {
                claimed: Family::Classic,
                observed: Family::Libbitcoin
            }
        );
        assert_eq!(
            with_ua("classic-1.2.0-live1-outbound-crawl", "/libbitcoin:3.8.0/"),
            Fingerprint::Mismatch {
                claimed: Family::Libbitcoin,
                observed: Family::Classic
            }
        );
        // Floresta accepts no connection, so it has no crawl row to check.
        assert_eq!(
            with_ua("core-32.1-outbound-crawl-v2", "/Floresta:0.9.1/"),
            Fingerprint::Known(Family::Floresta, Confidence::Claimed)
        );
        // btcd's row needs no `wtxidrelay`; Core's shape sends it.
        assert_eq!(
            with_ua("core-32.1-outbound-crawl-v2", "/btcwire:0.5.0/btcd:0.27.0/"),
            Fingerprint::Mismatch {
                claimed: Family::Btcd,
                observed: Family::Core
            }
        );
        // The same on node connections: btcd's inbound shape is `low`
        // (Floresta's and bitnodes' rows share it), but no Core row admits
        // it, so a Core user agent on it is still a mismatch.
        let r = replay_fixture("btcd-0.27.0-inbound");
        let mut v = r.version.clone().unwrap();
        v.user_agent = "/Satoshi:31.2.0/".into();
        assert_eq!(
            classify(true, &r.capture, Some(&v), true),
            Fingerprint::Mismatch {
                claimed: Family::Core,
                observed: Family::Btcd
            }
        );
    }

    /// Only the claimed family's rows that apply to the session can rule it
    /// out: a row's direction (node connections) or transport (crawl) is
    /// the scope of its captures, not something the peer did. bitnodes'
    /// only row is inbound, so an outbound session (every survey
    /// connection) cannot contradict a bitnodes claim; nimrod's crawl row
    /// is BIP 324 only, as no v1 session of it was seen, so a v1 session
    /// cannot contradict a nimrod claim. Over BIP 324 it can.
    #[test]
    fn only_the_claimed_familys_rows_that_apply_can_rule_the_session_out() {
        let r = replay_fixture("btcd-0.27.0-outbound");
        let mut v = r.version.clone().unwrap();
        v.user_agent = "/bitnodes.io:0.3/".into();
        assert_eq!(
            classify(false, &r.capture, Some(&v), true),
            Fingerprint::Known(Family::Bitnodes, Confidence::Claimed)
        );
        v.user_agent = "/Satoshi:31.2.0/".into();
        assert_eq!(
            classify(false, &r.capture, Some(&v), true),
            Fingerprint::Mismatch {
                claimed: Family::Core,
                observed: Family::Btcd
            }
        );
        for (name, want) in [
            (
                "core-32.1-outbound-crawl",
                Fingerprint::Known(Family::Nimrod, Confidence::Claimed),
            ),
            (
                "core-32.1-outbound-crawl-v2",
                Fingerprint::Mismatch {
                    claimed: Family::Nimrod,
                    observed: Family::Core,
                },
            ),
        ] {
            let (r, f) = replay_crawl_fixture(name);
            let mut v = r.version.clone().unwrap();
            v.user_agent = "/nimrod:0.1.0/".into();
            assert_eq!(classify_crawl(&r.capture, Some(&v), &f), want, "{name}");
        }
    }

    /// nimrod shares rbitcoin's traits but for its `Then("addrv2")`; the
    /// rest that sets them apart (its `addr` answer, its disconnect on the
    /// unknown message) is a feature a session may not measure. A nimrod
    /// session with no `getaddr` answer and no probe is still nimrod, never
    /// rbitcoin (which would make it a mismatch, and flag it): its row,
    /// whose own trait rbitcoin's sessions can never hold, comes first.
    #[test]
    fn a_nimrod_session_with_nothing_but_its_transcript_is_still_nimrod() {
        let (r, f) = replay_crawl_fixture("nimrod-0.1.0-live2-outbound-crawl-v2");
        let bare = CrawlFeatures {
            probes: ProbeResults::default(),
            getaddr: None,
            ..f
        };
        // `low`: with nothing measured but the transcript, rbitcoin's row
        // admits the session too.
        assert_eq!(
            classify_crawl(&r.capture, r.version.as_ref(), &bare),
            Fingerprint::Known(Family::Nimrod, Confidence::Low)
        );
        for name in [
            "rbitcoin-0.8.0-outbound-crawl-v2",
            "rbitcoin-0.9.2-outbound-crawl-v2",
        ] {
            let (r, f) = replay_crawl_fixture(name);
            assert_eq!(
                classify_crawl(&r.capture, r.version.as_ref(), &f),
                Fingerprint::Known(Family::Rbitcoin, Confidence::High),
                "{name}"
            );
        }
    }

    /// The v1-only rows admit no BIP 324 session: btcd, bcoin and
    /// libbitcoin never completed one, so the same shape inside BIP 324 is
    /// some other implementation. bcoin's and libbitcoin's rows pin their
    /// protocol versions, and libbitcoin's its relay flag. libbitcoin and
    /// Classic share every trait but those of the `version`; the unknown
    /// message, on which libbitcoin disconnects and Classic is silent, makes
    /// each `high`, and without that probe each is `low` (libbitcoin 3.6.0,
    /// captured with an empty address book, never reached it).
    #[test]
    fn the_v1_only_crawl_rows_pin_their_transport_and_version() {
        for (name, family, confidence) in [
            ("btcd-0.27.0-outbound-crawl", Family::Btcd, Confidence::High),
            (
                "bcoin-2.2.0-outbound-crawl",
                Family::Bcoin,
                Confidence::High,
            ),
            (
                "libbitcoin-3.8.0-outbound-crawl",
                Family::Libbitcoin,
                Confidence::High,
            ),
            (
                "libbitcoin-3.6.0-outbound-crawl",
                Family::Libbitcoin,
                Confidence::Low,
            ),
            (
                "classic-1.2.0-live1-outbound-crawl",
                Family::Classic,
                Confidence::High,
            ),
        ] {
            let (r, f) = replay_crawl_fixture(name);
            assert_eq!(
                classify_crawl(&r.capture, r.version.as_ref(), &f),
                Fingerprint::Known(family, confidence),
                "{name}"
            );
            let inside_v2 = CrawlFeatures {
                v2: Some(V2Greeting {
                    garbage_len: 0,
                    decoys: 0,
                    version_len: 0,
                }),
                ..f
            };
            assert_eq!(
                classify_crawl(&r.capture, r.version.as_ref(), &inside_v2),
                Fingerprint::Known(family, Confidence::Claimed),
                "{name} over v2"
            );
        }
        for (name, protocol_version) in [
            ("bcoin-2.2.0-outbound-crawl", 70016),
            ("libbitcoin-3.8.0-outbound-crawl", 70015),
            ("classic-1.2.0-live1-outbound-crawl", 70015),
        ] {
            let (r, f) = replay_crawl_fixture(name);
            let mut v = r.version.clone().unwrap();
            v.protocol_version = protocol_version;
            assert_eq!(
                classify_crawl(&r.capture, Some(&v), &f).observed(),
                None,
                "{name} at {protocol_version}"
            );
        }
        let (r, f) = replay_crawl_fixture("libbitcoin-3.8.0-outbound-crawl");
        let mut v = r.version.clone().unwrap();
        v.relay = true;
        assert_eq!(
            classify_crawl(&r.capture, Some(&v), &f).observed(),
            None,
            "libbitcoin with relay on"
        );
    }

    /// Where two families' rows share the traits, a session whose probe
    /// answers rule one out is `high`: the survey, which sends no probe
    /// before it judges, can only be `low` there. Only the `version`
    /// fields telling them apart is `low`. (A table built for the test: of
    /// the captured families only libbitcoin and Classic share their
    /// traits, and the unknown message tells them apart only once it runs;
    /// Knots is Core.)
    #[test]
    fn a_probe_answer_that_tells_families_apart_is_high_confidence() {
        let base = CRAWL_TABLE
            .iter()
            .find(|r| r.family == Family::Satd)
            .unwrap();
        let table = [
            CrawlRow {
                captures: &[],
                family: Family::Satd,
                ..*base
            },
            CrawlRow {
                captures: &[],
                family: Family::Btcd,
                probes: [
                    Answer::Either,
                    Answer::Either,
                    Answer::Silent,
                    Answer::Silent,
                ],
                ..*base
            },
            CrawlRow {
                captures: &[],
                family: Family::Bcoin,
                traits: &[Trait::Protocol(1)],
                ..*base
            },
        ];
        let (r, f) = replay_crawl_fixture("satd-0.8.0-pre-outbound-crawl");
        // btcd's row is ruled out by the notfound, bcoin's only by the protocol version.
        assert_eq!(
            classify_crawl_in(&table, &r.capture, r.version.as_ref(), &f),
            Fingerprint::Known(Family::Satd, Confidence::Low)
        );
        assert_eq!(
            classify_crawl_in(&table[..2], &r.capture, r.version.as_ref(), &f),
            Fingerprint::Known(Family::Satd, Confidence::High)
        );
        // Without the probe nothing but the version could tell them apart.
        let unprobed = CrawlFeatures {
            probes: ProbeResults::default(),
            ..f
        };
        assert_eq!(
            classify_crawl_in(&table[..2], &r.capture, r.version.as_ref(), &unprobed),
            Fingerprint::Known(Family::Satd, Confidence::Low)
        );
    }

    #[test]
    fn user_agents_name_their_family() {
        for (ua, family) in [
            ("/Satoshi:31.2.0/", Some(Family::Core)),
            ("/Satoshi:29.4.3/Knots:20260508/", Some(Family::Core)),
            ("/btcwire:0.5.0/btcd:0.27.0/", Some(Family::Btcd)),
            ("/bcoin:2.2.0/", Some(Family::Bcoin)),
            ("/libbitcoin:3.8.0/", Some(Family::Libbitcoin)),
            ("/Floresta:0.9.1/", Some(Family::Floresta)),
            ("/rbitcoin:0.8.0/", Some(Family::Rbitcoin)),
            ("/satd:0.7.0/", Some(Family::Satd)),
            ("/bitcoin-seeder:0.01/", Some(Family::BitcoinSeeder)),
            ("/bitnodes.io:0.3/", Some(Family::Bitnodes)),
            ("/nimrod:0.1.0/", Some(Family::Nimrod)),
            ("/bridge:0.1.3/", Some(Family::Bridge)),
            ("/Classic:1.2.0(EB3.7)/", Some(Family::Classic)),
            ("/therealbitcoin.org:0.9.99.99/", None),
            ("/Satoshi:31.2.0(comment)/", Some(Family::Core)),
            ("/other:1/", None),
            ("", None),
        ] {
            assert_eq!(Family::claimed_by(ua), family, "{ua}");
        }
    }
}

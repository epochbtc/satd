//! `CrawlBook`: admission, timers, the snapshot, the bound and the file.

use super::*;
use crate::chain::Chain;
use crate::net::fingerprint::{AddrKind, Confidence, Family};
use crate::net::v2transport::V2Greeting;
use std::net::{Ipv4Addr, SocketAddr};

const MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];
const NOW: u64 = 1_790_000_000;
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

/// Public IPv4 address number `i`, one per `/24` (`1.x.y.1`).
fn v4(i: u32) -> PeerAddr {
    PeerAddr::Socket(SocketAddr::from((
        Ipv4Addr::from(0x0100_0001 + (i << 8)),
        8333,
    )))
}

fn entry(addr: AddrV2, port: u16, time: u64) -> AddrV2Message {
    AddrV2Message {
        time: time as u32,
        services: ServiceFlags::NETWORK,
        addr,
        port,
    }
}

fn ip_entry(ip: &str, port: u16) -> AddrV2Message {
    let addr = match ip.parse::<IpAddr>().unwrap() {
        IpAddr::V4(v) => AddrV2::Ipv4(v),
        IpAddr::V6(v) => AddrV2::Ipv6(v),
    };
    entry(addr, port, NOW)
}

/// The answer's IPv4 entries, one per `/24`, from `from` on.
fn v4_answer(from: u32, n: u32) -> Vec<AddrV2Message> {
    (from..from + n)
        .map(|i| match v4(i) {
            PeerAddr::Socket(SocketAddr::V4(sa)) => entry(AddrV2::Ipv4(*sa.ip()), 8333, NOW),
            _ => unreachable!(),
        })
        .collect()
}

fn source(i: u32) -> PeerAddr {
    PeerAddr::Socket(SocketAddr::from((Ipv4Addr::new(2, 0, 0, i as u8), 8333)))
}

fn observation(at: u64) -> Observation {
    Observation {
        at,
        fingerprint: Fingerprint::Known(Family::Core, Confidence::High),
        user_agent: "/Satoshi:32.1.0/".to_string(),
        protocol_version: 70016,
        services: 0xc09,
        asn: Some(64496),
        probes: ProbeResults::default(),
        v2: true,
        height: 900_000,
        our_height: 900_002,
        chain_check: None,
        clock_offset_secs: Some(-3),
        handshake_rtt_ms: Some(120),
        getaddr: None,
        shape: None,
        verdict: Default::default(),
    }
}

/// An unknown shape, with an odd command and a BIP 324 greeting.
fn shape() -> UnknownShape {
    UnknownShape {
        commands: ["version", "verack", "addrv2", "zzzzzzzzzzzz"]
            .map(str::to_string)
            .to_vec(),
        relay: false,
        v2: Some(V2Greeting {
            garbage_len: 4095,
            decoys: 2,
            version_len: 7,
        }),
        getaddr: Some(AddrKind::Addr),
    }
}

fn v2_ok(at: u64) -> SessionResult {
    SessionResult {
        v2: Attempt::Ok,
        v1: Attempt::NotTried,
        observation: Some(observation(at)),
    }
}

fn down() -> SessionResult {
    SessionResult {
        v2: Attempt::Failed,
        v1: Attempt::Failed,
        observation: None,
    }
}

fn due_kind(book: &CrawlBook, addr: &PeerAddr, now: u64) -> Option<SessionKind> {
    book.next_due(now, usize::MAX)
        .into_iter()
        .find(|(a, _)| a == addr)
        .map(|(_, k)| k)
}

/// A book holding `addr`, reached over v2 on first contact at `at` (its
/// discovery) and v1-rechecked at once.
fn reached_book(addr: &PeerAddr, at: u64) -> CrawlBook {
    let mut book = CrawlBook::default();
    assert!(book.seed(addr.clone(), 0, at));
    book.record_result(addr, None, SessionKind::Discovery, v2_ok(at), at);
    book.record_result(
        addr,
        None,
        SessionKind::V1Recheck,
        SessionResult {
            v1: Attempt::Ok,
            ..Default::default()
        },
        at,
    );
    book
}

// ---- Admission ----

#[test]
fn an_answer_over_1000_entries_is_dropped_whole() {
    let mut book = CrawlBook::default();
    let r = book.admit(&source(1), &v4_answer(0, 1_001), NOW);
    assert!(r.dropped_whole);
    assert_eq!((r.entries, r.admitted), (1_001, 0));
    assert!(book.is_empty());
    let r = book.admit(&source(1), &v4_answer(0, 1_000), NOW);
    assert!(!r.dropped_whole, "exactly 1,000 is read");
    assert_eq!(r.admitted, MAX_ADMITTED_PER_ANSWER);
}

#[test]
fn at_most_500_new_addresses_are_admitted_per_answer() {
    let mut book = CrawlBook::default();
    let r = book.admit(&source(1), &v4_answer(0, 600), NOW);
    assert_eq!((r.admitted, r.over_source_cap), (500, 100));
    assert_eq!(book.len(), 500);
    // Addresses already known are named again without counting against it.
    let r = book.admit(&source(2), &v4_answer(0, 600), NOW);
    assert_eq!(
        (r.named_again, r.admitted, r.over_source_cap),
        (500, 100, 0)
    );
}

#[test]
fn entries_older_than_the_max_age_are_ignored() {
    let params = BookParams {
        max_age_secs: DAY,
        ..BookParams::default()
    };
    let mut book = CrawlBook::new(params);
    let mut answer = v4_answer(0, 2);
    answer[0].time = (NOW - DAY) as u32;
    answer[1].time = (NOW - DAY - 1) as u32;
    let r = book.admit(&source(1), &answer, NOW);
    assert_eq!(
        (r.admitted, r.too_old),
        (1, 1),
        "exactly the max age is kept"
    );
    assert_eq!(BookParams::default().max_age_secs, 5 * DAY);
}

#[test]
fn entries_more_than_ten_minutes_ahead_are_ignored() {
    let mut book = CrawlBook::default();
    let mut answer = v4_answer(0, 2);
    answer[0].time = (NOW + 600) as u32;
    answer[1].time = (NOW + 601) as u32;
    let r = book.admit(&source(1), &answer, NOW);
    assert_eq!((r.admitted, r.in_future), (1, 1));
}

/// The flood the frontier rules are for: 1,000 addresses from one IPv6
/// `/64` admit one, and later answers cannot add a second.
#[test]
fn an_addr_flood_from_one_ipv6_64_admits_one() {
    let mut book = CrawlBook::default();
    let flood: Vec<AddrV2Message> = (0..1_000u32)
        .map(|i| {
            entry(
                AddrV2::Ipv6(Ipv6Addr::new(
                    0x2a01,
                    0x4f8,
                    1,
                    2,
                    0,
                    0,
                    (i >> 16) as u16,
                    i as u16 + 1,
                )),
                8333,
                NOW,
            )
        })
        .collect();
    let r = book.admit(&source(1), &flood, NOW);
    assert_eq!((r.admitted, r.ipv6_prefix_full), (1, 999));
    let r = book.admit(&source(2), &flood[1..], NOW);
    assert_eq!(r.admitted, 0, "nor from another source");
    // The next /64 is its own prefix.
    let r = book.admit(&source(1), &[ip_entry("2a01:4f8:1:3::1", 8333)], NOW);
    assert_eq!(r.admitted, 1);
}

#[test]
fn ipv4_admits_a_bounded_number_per_24() {
    let mut book = CrawlBook::default();
    let answer: Vec<AddrV2Message> = (1..=20)
        .map(|i| ip_entry(&format!("5.6.7.{i}"), 8333))
        .collect();
    let r = book.admit(&source(1), &answer, NOW);
    assert_eq!(
        (r.admitted, r.ipv4_prefix_full),
        (8, 12),
        "default 8 per /24"
    );

    let mut book = CrawlBook::new(BookParams {
        ipv4_per_24: 3,
        ..BookParams::default()
    });
    let r = book.admit(&source(1), &answer, NOW);
    assert_eq!(r.admitted, 3, "the bound is a parameter");
    let r = book.admit(&source(1), &[ip_entry("5.6.8.1", 8333)], NOW);
    assert_eq!(r.admitted, 1, "the next /24 is its own prefix");
}

#[test]
fn bogon_private_reserved_and_multicast_addresses_are_refused() {
    let mut book = CrawlBook::default();
    let refused = [
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "127.0.0.1",
        "0.0.0.1",
        "100.64.0.1",
        "169.254.0.1",
        "192.0.2.1",
        "192.0.0.8",
        "198.18.0.1",
        "224.0.0.1",
        "239.1.1.1",
        "240.0.0.1",
        "255.255.255.255",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "64:ff9b::1.2.3.4",
        "::ffff:10.0.0.1",
    ];
    let answer: Vec<AddrV2Message> = refused.iter().map(|ip| ip_entry(ip, 8333)).collect();
    let r = book.admit(&source(1), &answer, NOW);
    assert_eq!((r.admitted, r.not_public), (0, refused.len()), "{r:?}");
    // A CJDNS entry outside fc00::/8 is not one.
    let r = book.admit(
        &source(1),
        &[entry(AddrV2::Cjdns("fd00::1".parse().unwrap()), 8333, NOW)],
        NOW,
    );
    assert_eq!(r.not_public, 1);
    let r = book.admit(
        &source(1),
        &[
            ip_entry("1.2.3.4", 8333),
            ip_entry("2a01:4f8::1", 8333),
            ip_entry("::ffff:1.2.3.5", 8333),
        ],
        NOW,
    );
    assert_eq!(
        r.admitted, 3,
        "public unicast is admitted, a mapped address as IPv4"
    );
    assert!(
        book.get(&CrawlAddr::Peer(PeerAddr::Socket(
            "1.2.3.5:8333".parse().unwrap()
        )))
        .is_some()
    );
}

#[test]
fn cores_bad_ports_are_skipped() {
    let mut book = CrawlBook::default();
    let r = book.admit(
        &source(1),
        &[
            ip_entry("1.2.3.4", 22),
            ip_entry("1.2.3.5", 25),
            ip_entry("1.2.3.6", 8333),
        ],
        NOW,
    );
    assert_eq!((r.admitted, r.bad_port), (1, 2));
    assert!(
        !book.seed(PeerAddr::Socket("1.2.3.7:22".parse().unwrap()), 0, NOW),
        "seeds too"
    );
}

/// Port 0 is refused as a bad port is: no node listens there, and a SOCKS
/// proxy may refuse the dial outright. An answer, a seed and an onion are
/// all refused, and a book file written before the rule loads without one.
/// Perturbation: let `dialable_port` take 0 and the admit, the seed and
/// the load each keep it.
#[test]
fn port_zero_is_never_admitted_and_an_old_book_drops_it() {
    let mut book = CrawlBook::default();
    let r = book.admit(
        &source(1),
        &[ip_entry("1.2.3.4", 0), ip_entry("1.2.3.6", 8333)],
        NOW,
    );
    assert_eq!((r.admitted, r.bad_port), (1, 1));
    assert!(!book.seed(PeerAddr::Socket("1.2.3.7:0".parse().unwrap()), 0, NOW));
    assert!(!book.seed(
        PeerAddr::Onion {
            host: format!("{}.onion", "a".repeat(56)),
            port: 0,
        },
        0,
        NOW
    ));

    // An old book: the kept entry under its own address and under port 0.
    let kept = CrawlAddr::Peer(PeerAddr::Socket("1.2.3.6:8333".parse().unwrap()));
    let zero = CrawlAddr::Peer(PeerAddr::Socket("1.2.3.6:0".parse().unwrap()));
    let entry = book.get(&kept).cloned().unwrap();
    assert!(book.insert(zero.clone(), entry, NOW));
    assert!(book.get(&zero).is_some());
    let back = CrawlBook::decode(&book.encode(MAGIC), MAGIC, NOW, BookParams::default()).unwrap();
    assert!(back.get(&zero).is_none(), "port 0 is dropped on load");
    assert!(back.get(&kept).is_some());
}

#[test]
fn torv2_and_unknown_networks_are_refused() {
    let mut book = CrawlBook::default();
    let r = book.admit(
        &source(1),
        &[
            entry(AddrV2::TorV2([1; 10]), 8333, NOW),
            entry(AddrV2::Unknown(9, vec![1, 2]), 8333, NOW),
        ],
        NOW,
    );
    assert_eq!((r.admitted, r.unsupported), (0, 2));
}

#[test]
fn onion_v3_has_no_prefix_cap() {
    let mut book = CrawlBook::default();
    let answer: Vec<AddrV2Message> = (0..50u8)
        .map(|i| {
            let mut key = [7u8; 32];
            key[31] = i;
            entry(AddrV2::TorV3(key), 8333, NOW)
        })
        .collect();
    let r = book.admit(&source(1), &answer, NOW);
    assert_eq!(r.admitted, 50);
    assert_eq!(book.counts().learned[2], 50, "onion");
    let (addr, _) = book.rows().next().unwrap();
    assert!(
        matches!(addr, CrawlAddr::Peer(PeerAddr::Onion { host, .. }) if host.ends_with(".onion"))
    );
    assert_eq!(book.next_due(NOW, usize::MAX).len(), 50, "and dialled");
}

#[test]
fn i2p_and_cjdns_are_counted_but_never_dialled() {
    let mut book = CrawlBook::default();
    let answer: Vec<AddrV2Message> = (0..5u8)
        .flat_map(|i| {
            [
                entry(AddrV2::I2p([i; 32]), 0, NOW),
                entry(
                    AddrV2::Cjdns(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, u16::from(i) + 1)),
                    8333,
                    NOW,
                ),
            ]
        })
        .collect();
    let r = book.admit(&source(1), &answer, NOW);
    assert_eq!(r.admitted, 10, "no prefix cap on either");
    let c = book.counts();
    assert_eq!((c.learned[3], c.learned[4]), (5, 5), "i2p, cjdns");
    assert!(
        book.next_due(NOW + 365 * DAY, usize::MAX).is_empty(),
        "never due"
    );
    assert!(book.rows().all(|(a, _)| !a.dialable()));
}

#[test]
fn distinct_sources_are_counted_and_single_source_addresses_go_last() {
    let mut book = CrawlBook::default();
    book.admit(&source(1), &v4_answer(0, 2), NOW);
    book.admit(&source(1), &v4_answer(0, 2), NOW);
    let key = |i| CrawlAddr::Peer(v4(i));
    assert_eq!(
        book.get(&key(0)).unwrap().source_count(),
        1,
        "the same source twice is one"
    );
    // A later-learned address that two sources named is dialled first.
    book.admit(&source(2), &v4_answer(1, 1), NOW + 10);
    assert_eq!(book.get(&key(1)).unwrap().source_count(), 2);
    let order: Vec<PeerAddr> = book
        .next_due(NOW + 20, usize::MAX)
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert_eq!(order, vec![v4(1), v4(0)]);
    // The count saturates.
    for s in 3..40 {
        book.admit(&source(s), &v4_answer(1, 1), NOW);
    }
    assert_eq!(book.get(&key(1)).unwrap().source_count(), MAX_SOURCES);
}

// ---- Timers ----

#[test]
fn first_contact_is_a_discovery_then_a_v1_recheck() {
    let a = v4(1);
    let mut book = CrawlBook::default();
    book.admit(&source(1), &v4_answer(1, 1), NOW);
    assert_eq!(due_kind(&book, &a, NOW), Some(SessionKind::Discovery));
    book.record_result(&a, None, SessionKind::Discovery, v2_ok(NOW), NOW);
    assert_eq!(
        due_kind(&book, &a, NOW),
        Some(SessionKind::V1Recheck),
        "v1 recheck on first contact"
    );
}

#[test]
fn liveness_is_due_every_interval() {
    let a = v4(1);
    let book = reached_book(&a, NOW);
    assert_eq!(due_kind(&book, &a, NOW + 2 * HOUR - 1), None);
    assert_eq!(
        due_kind(&book, &a, NOW + 2 * HOUR),
        Some(SessionKind::Liveness)
    );
    let mut book = book;
    book.record_result(
        &a,
        None,
        SessionKind::Liveness,
        v2_ok(NOW + 2 * HOUR),
        NOW + 2 * HOUR,
    );
    assert_eq!(due_kind(&book, &a, NOW + 4 * HOUR - 1), None);
    assert_eq!(
        due_kind(&book, &a, NOW + 4 * HOUR),
        Some(SessionKind::Liveness)
    );

    let mut fast = CrawlBook::new(BookParams {
        liveness_secs: HOUR,
        ..BookParams::default()
    });
    fast.seed(a.clone(), 0, NOW);
    fast.record_result(
        &a,
        None,
        SessionKind::Discovery,
        SessionResult {
            v1: Attempt::Ok,
            v2: Attempt::Failed,
            observation: None,
        },
        NOW,
    );
    assert_eq!(
        due_kind(&fast, &a, NOW + HOUR),
        Some(SessionKind::Liveness),
        "the interval is a parameter"
    );
}

#[test]
fn discovery_is_due_once_per_day() {
    let a = v4(1);
    let mut book = reached_book(&a, NOW);
    for t in (1..12).map(|i| NOW + i * 2 * HOUR) {
        assert_eq!(
            due_kind(&book, &a, t),
            Some(SessionKind::Liveness),
            "at +{}h",
            (t - NOW) / HOUR
        );
        book.record_result(&a, None, SessionKind::Liveness, v2_ok(t), t);
    }
    assert_eq!(due_kind(&book, &a, NOW + DAY), Some(SessionKind::Discovery));
    book.record_result(
        &a,
        None,
        SessionKind::Discovery,
        v2_ok(NOW + DAY),
        NOW + DAY,
    );
    assert_eq!(
        book.get(&CrawlAddr::Peer(a.clone()))
            .unwrap()
            .last_discovery,
        Some(NOW + DAY)
    );
    assert_eq!(
        due_kind(&book, &a, NOW + 2 * DAY - 1),
        Some(SessionKind::Liveness)
    );
}

#[test]
fn v1_recheck_is_on_first_contact_then_weekly_and_marks_v2_only() {
    let a = v4(1);
    let key = CrawlAddr::Peer(a.clone());
    let mut book = CrawlBook::default();
    book.seed(a.clone(), 0, NOW);
    book.record_result(&a, None, SessionKind::Discovery, v2_ok(NOW), NOW);
    assert_eq!(due_kind(&book, &a, NOW), Some(SessionKind::V1Recheck));
    let v1_fail = SessionResult {
        v1: Attempt::Failed,
        ..Default::default()
    };
    book.record_result(&a, None, SessionKind::V1Recheck, v1_fail.clone(), NOW + 5);
    let e = book.get(&key).unwrap();
    assert!(e.v2_only, "v1 failed next to a v2 success");
    assert_eq!(
        (e.failures, e.retry_at),
        (0, None),
        "a v1 refusal is not unreachability"
    );
    // Daily discoveries and liveness checks in between, no recheck until
    // a week has passed.
    let mut t = NOW;
    while t + 2 * HOUR < NOW + 5 + V1_RECHECK_INTERVAL_SECS {
        t += 2 * HOUR;
        let kind = due_kind(&book, &a, t).expect("something is due");
        assert_ne!(kind, SessionKind::V1Recheck, "at +{}h", (t - NOW) / HOUR);
        book.record_result(&a, None, kind, v2_ok(t), t);
    }
    t = NOW + 5 + V1_RECHECK_INTERVAL_SECS;
    assert_eq!(
        due_kind(&book, &a, t),
        Some(SessionKind::V1Recheck),
        "weekly"
    );
    // v1 works now: no longer v2-only.
    book.record_result(
        &a,
        None,
        SessionKind::V1Recheck,
        SessionResult {
            v1: Attempt::Ok,
            ..Default::default()
        },
        t,
    );
    assert!(!book.get(&key).unwrap().v2_only);

    // A target reached over v1 after v2 failed never gets a recheck.
    let b = v4(2);
    book.seed(b.clone(), 0, NOW);
    book.record_result(
        &b,
        None,
        SessionKind::Discovery,
        SessionResult {
            v2: Attempt::Failed,
            v1: Attempt::Ok,
            observation: None,
        },
        NOW,
    );
    for t in [NOW, NOW + 2 * HOUR, NOW + 8 * DAY] {
        assert_ne!(due_kind(&book, &b, t), Some(SessionKind::V1Recheck));
    }
    assert!(!book.get(&CrawlAddr::Peer(b)).unwrap().v2_only);
}

#[test]
fn a_node_down_on_both_transports_is_not_v2_only() {
    let a = v4(1);
    let mut book = reached_book(&a, NOW);
    book.record_result(&a, None, SessionKind::Liveness, down(), NOW + 2 * HOUR);
    let e = book.get(&CrawlAddr::Peer(a)).unwrap();
    assert!(!e.v2_only);
    assert_eq!(e.failures, 1);
}

#[test]
fn unreachable_backs_off_one_four_and_24_hours_then_daily() {
    let a = v4(1);
    let mut book = CrawlBook::default();
    book.seed(a.clone(), 0, NOW);
    let mut t = NOW;
    for wait in [HOUR, 4 * HOUR, DAY, DAY, DAY] {
        assert!(due_kind(&book, &a, t).is_some());
        book.record_result(&a, None, SessionKind::Discovery, down(), t);
        assert_eq!(
            due_kind(&book, &a, t + wait - 1),
            None,
            "waits {}h",
            wait / HOUR
        );
        assert_eq!(due_kind(&book, &a, t + wait), Some(SessionKind::Discovery));
        t += wait;
    }
    // A success resets it.
    book.record_result(&a, None, SessionKind::Discovery, v2_ok(t), t);
    book.record_result(&a, None, SessionKind::Liveness, down(), t + 2 * HOUR);
    assert_eq!(
        book.get(&CrawlAddr::Peer(a.clone())).unwrap().retry_at,
        Some(t + 3 * HOUR)
    );
}

#[test]
fn an_address_failing_for_30_days_that_no_source_names_is_dropped() {
    let a = v4(1);
    let b = v4(2);
    let mut book = CrawlBook::default();
    book.admit(&source(1), &v4_answer(1, 2), NOW);
    let mut t = NOW;
    while t < NOW + 31 * DAY {
        for x in [&a, &b] {
            if due_kind(&book, x, t).is_some() {
                book.record_result(x, None, SessionKind::Discovery, down(), t);
            }
        }
        // b keeps being named.
        if (NOW + 29 * DAY..NOW + 29 * DAY + HOUR).contains(&t) {
            let mut ans = v4_answer(2, 1);
            ans[0].time = t as u32;
            book.admit(&source(2), &ans, t);
        }
        t += HOUR;
    }
    assert!(book.get(&CrawlAddr::Peer(a)).is_none(), "dropped");
    assert!(
        book.get(&CrawlAddr::Peer(b)).is_some(),
        "named again within the 30 days"
    );
}

#[test]
fn never_dialled_entries_go_after_30_days_unnamed() {
    let mut book = CrawlBook::default();
    book.admit(&source(1), &[entry(AddrV2::I2p([1; 32]), 0, NOW)], NOW);
    book.expire(NOW + DROP_AFTER_SECS - 1);
    assert_eq!(book.len(), 1);
    book.expire(NOW + DROP_AFTER_SECS);
    assert!(book.is_empty());
}

#[test]
fn one_session_at_a_time() {
    let a = v4(1);
    let mut book = CrawlBook::default();
    book.seed(a.clone(), 0, NOW);
    let session = book.mark_dialling(&a, NOW);
    assert!(session.is_some());
    assert!(book.mark_dialling(&a, NOW).is_none(), "already open");
    assert_eq!(due_kind(&book, &a, NOW), None);
    assert!(book.record_result(&a, session, SessionKind::Discovery, v2_ok(NOW), NOW));
    assert!(
        !book
            .get(&CrawlAddr::Peer(a.clone()))
            .unwrap()
            .in_flight(NOW)
    );
    assert!(
        book.mark_dialling(&v4(99), NOW).is_none(),
        "not in the book"
    );
}

#[test]
fn liveness_sessions_keep_the_last_discoverys_findings() {
    let a = v4(1);
    let mut book = CrawlBook::default();
    book.seed(a.clone(), 0, NOW);
    let mut obs = observation(NOW);
    obs.getaddr = Some(GetaddrResult::Answered {
        entries: 812,
        delay_ms: 21_000,
    });
    obs.chain_check = Some(ChainCheck::OnChain);
    obs.probes.set(Probe::Ping, ProbeOutcome::Answered(40));
    book.record_result(
        &a,
        None,
        SessionKind::Discovery,
        SessionResult {
            v2: Attempt::Ok,
            v1: Attempt::NotTried,
            observation: Some(obs),
        },
        NOW,
    );
    book.record_result(
        &a,
        None,
        SessionKind::Liveness,
        v2_ok(NOW + 2 * HOUR),
        NOW + 2 * HOUR,
    );
    let o = book
        .get(&CrawlAddr::Peer(a))
        .unwrap()
        .observation
        .clone()
        .unwrap();
    assert_eq!(o.at, NOW + 2 * HOUR);
    assert_eq!(
        o.getaddr,
        Some(GetaddrResult::Answered {
            entries: 812,
            delay_ms: 21_000
        })
    );
    assert_eq!(o.chain_check, Some(ChainCheck::OnChain));
    assert_eq!(o.probes.get(Probe::Ping), Some(ProbeOutcome::Answered(40)));
    assert_eq!(o.height_gap(), 2);
}

#[test]
fn the_snapshot_is_the_handshakes_within_the_liveness_window() {
    let mut book = CrawlBook::default();
    for i in 0..3 {
        book.seed(v4(i), 0, NOW);
    }
    book.record_result(&v4(0), None, SessionKind::Discovery, v2_ok(NOW), NOW);
    book.record_result(
        &v4(1),
        None,
        SessionKind::Discovery,
        v2_ok(NOW + HOUR),
        NOW + HOUR,
    );
    book.record_result(&v4(2), None, SessionKind::Discovery, down(), NOW + HOUR);
    let at = |now| {
        let mut v: Vec<PeerAddr> = book.snapshot(now).map(|(a, _)| a.clone()).collect();
        v.sort();
        v
    };
    assert_eq!(at(NOW + HOUR), vec![v4(0), v4(1)]);
    assert_eq!(
        at(NOW + 2 * HOUR),
        vec![v4(0), v4(1)],
        "the window's edge is in"
    );
    assert_eq!(at(NOW + 2 * HOUR + 1), vec![v4(1)]);
}

#[test]
fn past_the_cap_the_least_recently_used_goes() {
    let mut book = CrawlBook::new(BookParams {
        max_entries: 3,
        ..BookParams::default()
    });
    for i in 0..3 {
        book.admit(&source(1), &v4_answer(i, 1), NOW + u64::from(i));
    }
    // Reaching the oldest makes it the most recent.
    book.record_result(
        &v4(0),
        None,
        SessionKind::Discovery,
        v2_ok(NOW + 10),
        NOW + 10,
    );
    book.admit(&source(1), &v4_answer(3, 1), NOW + 11);
    assert_eq!(book.len(), 3);
    assert!(
        book.get(&CrawlAddr::Peer(v4(1))).is_none(),
        "the least recently used went"
    );
    // Named again refreshes too.
    book.admit(&source(2), &v4_answer(2, 1), NOW + 12);
    book.admit(&source(1), &v4_answer(4, 1), NOW + 13);
    assert!(
        book.get(&CrawlAddr::Peer(v4(0))).is_none(),
        "v4(2) was named after v4(0) was reached"
    );
    assert!(
        book.get(&CrawlAddr::Peer(v4(2))).is_some() && book.get(&CrawlAddr::Peer(v4(3))).is_some()
    );
    // An evicted address frees its prefix.
    let mut small = CrawlBook::new(BookParams {
        max_entries: 1,
        ..BookParams::default()
    });
    small.admit(&source(1), &[ip_entry("2a01:4f8:1:2::1", 8333)], NOW);
    small.admit(&source(1), &v4_answer(0, 1), NOW + 1);
    let r = small.admit(&source(1), &[ip_entry("2a01:4f8:1:2::2", 8333)], NOW + 2);
    assert_eq!(r.admitted, 1);
    assert_eq!(BookParams::default().max_entries, 250_000);
}

// ---- The file ----

fn full_book() -> CrawlBook {
    let mut book = CrawlBook::default();
    let mut answer = v4_answer(0, 3);
    answer.push(ip_entry("2a01:4f8:1:2::1", 18333));
    answer.push(entry(AddrV2::TorV3([9; 32]), 8333, NOW));
    answer.push(entry(AddrV2::I2p([3; 32]), 0, NOW));
    answer.push(entry(AddrV2::Cjdns("fc00::5".parse().unwrap()), 8333, NOW));
    answer[0].services = ServiceFlags::NETWORK | ServiceFlags::P2P_V2;
    book.admit(&source(1), &answer, NOW);
    book.admit(&source(2), &answer[..1], NOW + 1);
    let mut obs = observation(NOW + 2);
    obs.getaddr = Some(GetaddrResult::Answered {
        entries: 1000,
        delay_ms: 70_000,
    });
    obs.chain_check = Some(ChainCheck::Fork);
    obs.asn = None;
    obs.clock_offset_secs = None;
    obs.probes.set(Probe::Unknown, ProbeOutcome::Disconnected);
    obs.probes.set(Probe::GetData, ProbeOutcome::Silent);
    book.record_result(
        &v4(0),
        None,
        SessionKind::Discovery,
        SessionResult {
            v2: Attempt::Ok,
            v1: Attempt::NotTried,
            observation: Some(obs),
        },
        NOW + 2,
    );
    book.record_result(
        &v4(0),
        None,
        SessionKind::V1Recheck,
        SessionResult {
            v1: Attempt::Failed,
            ..Default::default()
        },
        NOW + 3,
    );
    book.record_result(&v4(1), None, SessionKind::Discovery, down(), NOW + 4);
    let mut nogetaddr = observation(NOW + 5);
    nogetaddr.getaddr = Some(GetaddrResult::NoAnswer);
    nogetaddr.height = -1;
    nogetaddr.fingerprint = Fingerprint::Unknown;
    nogetaddr.shape = Some(shape());
    book.record_result(
        &v4(2),
        None,
        SessionKind::Discovery,
        SessionResult {
            v2: Attempt::Failed,
            v1: Attempt::Ok,
            observation: Some(nogetaddr),
        },
        NOW + 5,
    );
    book
}

/// A session dials BIP 324 first only to a node known to advertise
/// `NODE_P2P_V2`: before a handshake by what its address was advertised
/// with, after one by its own `version`. A seed carries no services and
/// does not wipe what an answer advertised.
#[test]
fn v2_first_follows_the_advertised_then_the_version_services() {
    let v2 = (ServiceFlags::NETWORK | ServiceFlags::P2P_V2).to_u64();
    let mut book = CrawlBook::new(BookParams::for_network(Chain::Main));
    let a = v4(1);
    let key = CrawlAddr::Peer(a.clone());
    assert!(book.seed(a.clone(), 0, NOW));
    assert!(
        !book.get(&key).unwrap().dials_v2_first(),
        "a seed advertises nothing"
    );
    let mut named = v4_answer(1, 1);
    named[0].services = ServiceFlags::from(v2);
    book.admit(&source(1), &named, NOW);
    assert!(
        book.get(&key).unwrap().dials_v2_first(),
        "an answer advertised v2"
    );
    assert!(book.seed(a.clone(), 0, NOW + 1));
    assert!(
        book.get(&key).unwrap().dials_v2_first(),
        "a seed again leaves the advertisement"
    );
    assert!(book.get(&key).unwrap().v2_advertised());
    // The node's own version, without NODE_P2P_V2, now decides.
    let mut obs = observation(NOW + 2);
    obs.services = ServiceFlags::NETWORK.to_u64();
    book.record_result(
        &a,
        None,
        SessionKind::Discovery,
        SessionResult {
            v2: Attempt::Ok,
            v1: Attempt::NotTried,
            observation: Some(obs),
        },
        NOW + 2,
    );
    assert!(
        !book.get(&key).unwrap().dials_v2_first(),
        "its version said no v2"
    );
    let mut obs = observation(NOW + 3);
    obs.services = v2;
    book.record_result(
        &a,
        None,
        SessionKind::Liveness,
        SessionResult {
            v2: Attempt::NotTried,
            v1: Attempt::Ok,
            observation: Some(obs),
        },
        NOW + 3,
    );
    assert!(
        book.get(&key).unwrap().dials_v2_first(),
        "its version said v2"
    );
}

#[test]
fn the_book_round_trips_through_the_file() {
    let book = full_book();
    assert_eq!(book.len(), 7);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(CRAWL_FILE);
    book.save(&path, MAGIC).unwrap();
    let back = CrawlBook::load(&path, MAGIC, NOW + 6, BookParams::default()).unwrap();
    assert_eq!(back.len(), book.len());
    for (addr, e) in book.rows() {
        assert_eq!(back.get(addr), Some(e), "{addr:?}");
    }
    let e = back.get(&CrawlAddr::Peer(v4(0))).unwrap();
    assert!(e.v2_only && e.v2_advertised() && e.source_count() == 2);
    // The timers survive: the same addresses are due, for the same reasons.
    for t in [NOW + 6, NOW + 3 * HOUR, NOW + 2 * DAY] {
        assert_eq!(back.next_due(t, usize::MAX), book.next_due(t, usize::MAX));
    }
    assert_eq!(
        back.encode(MAGIC),
        book.encode(MAGIC),
        "written the same again"
    );
    // An absent file is an empty book.
    assert!(
        CrawlBook::load(
            &dir.path().join("absent.dat"),
            MAGIC,
            NOW,
            BookParams::default()
        )
        .unwrap()
        .is_empty()
    );
}

/// Replace the checksum after editing a file's body.
fn reseal(mut body: Vec<u8>) -> Vec<u8> {
    let sum = sha256d::Hash::hash(&body);
    body.extend_from_slice(sum.as_byte_array());
    body
}

#[test]
fn a_bad_file_is_refused() {
    let bytes = full_book().encode(MAGIC);
    let p = BookParams::default();
    assert!(CrawlBook::decode(&bytes, MAGIC, NOW, p).is_ok());
    let err = |b: &[u8]| CrawlBook::decode(b, MAGIC, NOW, p).unwrap_err();
    assert!(
        CrawlBook::decode(&bytes, [0, 1, 2, 3], NOW, p)
            .unwrap_err()
            .contains("another network")
    );
    let mut flipped = bytes.clone();
    flipped[40] ^= 1;
    assert!(err(&flipped).contains("checksum"));
    let body = bytes[..bytes.len() - 32].to_vec();
    let mut wrong_magic = body.clone();
    wrong_magic[..8].copy_from_slice(b"satdsrv1");
    assert!(err(&reseal(wrong_magic)).contains("not a crawl book"));
    let mut wrong_version = body.clone();
    // Version 1 had no shapes: set aside, not misread.
    wrong_version[8..12].copy_from_slice(&1u32.to_le_bytes());
    assert!(err(&reseal(wrong_version)).contains("version 1"));
    let mut v6 = body.clone();
    v6[8..12].copy_from_slice(&6u32.to_le_bytes());
    assert!(err(&reseal(v6)).contains("version 6"));
    assert!(err(&reseal(body[..body.len() - 3].to_vec())).contains("truncated"));
    let mut trailing = body.clone();
    trailing.push(0);
    assert!(err(&reseal(trailing)).contains("trailing"));
    assert!(err(&bytes[..10]).contains("too short"));
    // A survey file is not a crawl book.
    let mut survey = crate::net::survey::SurveyStore::default();
    survey.insert(
        v4(0),
        crate::net::survey::SurveyRecord {
            fingerprint: Fingerprint::Unknown,
            user_agent: String::new(),
            protocol_version: 70016,
            services: 0,
            v2: false,
            asn: None,
            first_seen: NOW,
            last_seen: NOW,
            probes: ProbeResults::default(),
            shape: None,
            verdict: Default::default(),
            retry: Default::default(),
        },
        NOW,
    );
    assert!(CrawlBook::decode(&survey.encode(MAGIC), MAGIC, NOW, p).is_err());
}

/// An unknown shape is bounded on the way in: more commands than a
/// transcript holds, or a command longer than the wire's field, is a bad
/// file; and on the way out, a longer one is cut to the bound.
#[test]
fn an_unknown_shape_is_bounded() {
    let mut buf = Vec::new();
    encode_shape(&mut buf, &shape());
    assert_eq!(decode_shape(&mut Reader(&buf)).unwrap(), shape());
    let mut many = vec![17u8];
    many.extend(std::iter::repeat_n([1u8, b'a'], 17).flatten());
    assert!(
        decode_shape(&mut Reader(&many))
            .unwrap_err()
            .contains("17 commands")
    );
    let mut long = vec![1u8, 13];
    long.extend([b'a'; 13]);
    assert!(
        decode_shape(&mut Reader(&long))
            .unwrap_err()
            .contains("13 bytes")
    );
    let big = UnknownShape {
        commands: vec!["x".repeat(40); 40],
        ..shape()
    };
    let mut buf = Vec::new();
    encode_shape(&mut buf, &big);
    let back = decode_shape(&mut Reader(&buf)).unwrap();
    assert_eq!(
        back.commands,
        vec!["x".repeat(SHAPE_COMMAND_LEN); crate::net::behavior::HANDSHAKE_CAPTURE_MAX]
    );
}

/// A fake and a closed-early observation round-trip with their verdicts
/// and the retry schedule, and a later session that settles replaces a
/// closed-early verdict: the entry's reachability, transport and timers
/// are those of any session that completed a handshake.
#[test]
fn verdicts_round_trip_and_a_later_session_replaces_them() {
    let mut book = full_book();
    let mut early = observation(NOW + 6);
    early.fingerprint = Fingerprint::Unknown;
    early.verdict = Verdict::ClosedEarly;
    early.shape = Some(shape());
    let mut fake = observation(NOW + 6);
    fake.fingerprint = Fingerprint::Known(Family::Core, Confidence::Claimed);
    fake.user_agent = "/Satoshi:25.0.0/".to_string();
    fake.verdict = Verdict::Fake(Family::Core);
    let v1 = |o: Observation| SessionResult {
        v2: Attempt::NotTried,
        v1: Attempt::Ok,
        observation: Some(o),
    };
    // v4(1) has failed and has no observation; v4(0) a settled one.
    book.record_result(
        &v4(1),
        None,
        SessionKind::Liveness,
        v1(early.clone()),
        NOW + 6,
    );
    book.record_result(
        &v4(0),
        None,
        SessionKind::Discovery,
        v1(fake.clone()),
        NOW + 6,
    );
    let back =
        CrawlBook::decode(&book.encode(MAGIC), MAGIC, NOW + 6, BookParams::default()).unwrap();
    assert_eq!(back.dropped_old_observations(), 0);
    for (addr, e) in book.rows() {
        assert_eq!(back.get(addr), Some(e), "{addr:?}");
    }
    let e = back.get(&CrawlAddr::Peer(v4(1))).unwrap();
    assert_eq!(
        e.observation.as_ref().unwrap().verdict,
        Verdict::ClosedEarly
    );
    assert_eq!(e.last_success, Some(NOW + 6), "closed early is reached");
    assert_eq!((e.failures, e.retry_at), (0, None), "and no longer failing");
    assert_eq!(e.closed_early_retry.count, 1, "the retry survives the file");
    let fake_entry = back.get(&CrawlAddr::Peer(v4(0))).unwrap();
    assert_eq!(
        fake_entry.observation.as_ref().unwrap().verdict,
        Verdict::Fake(Family::Core)
    );
    assert_eq!(fake_entry.closed_early_retry, ClosedEarlyRetry::default());

    // A later session that settles replaces the verdict and clears the
    // schedule.
    let settled = observation(NOW + 7);
    book.record_result(
        &v4(1),
        None,
        SessionKind::Liveness,
        v1(settled.clone()),
        NOW + 7,
    );
    let e = book.get(&CrawlAddr::Peer(v4(1))).unwrap();
    let o = e.observation.clone().unwrap();
    assert_eq!(
        (o.verdict, o.fingerprint),
        (Verdict::Classified, settled.fingerprint)
    );
    assert_eq!(e.closed_early_retry, ClosedEarlyRetry::default());
}

/// A closed-early session never replaces a settled observation, classified
/// at any confidence or fake: the entry keeps it whole, its reachability,
/// transport and timers move on, and no retry is scheduled. A fake
/// session replaces a classified observation.
#[test]
fn a_closed_early_session_keeps_a_settled_observation() {
    let fingerprints = [
        (
            Fingerprint::Known(Family::Core, Confidence::High),
            Verdict::Classified,
        ),
        (
            Fingerprint::Known(Family::Btcd, Confidence::Low),
            Verdict::Classified,
        ),
        (
            Fingerprint::Known(Family::Core, Confidence::Claimed),
            Verdict::Classified,
        ),
        (
            Fingerprint::Mismatch {
                claimed: Family::Core,
                observed: Family::Btcd,
            },
            Verdict::Classified,
        ),
        (Fingerprint::Unknown, Verdict::Classified),
        (
            Fingerprint::Known(Family::Core, Confidence::Claimed),
            Verdict::Fake(Family::Core),
        ),
    ];
    for (fp, verdict) in fingerprints {
        let a = v4(1);
        let key = CrawlAddr::Peer(a.clone());
        let mut book = CrawlBook::default();
        assert!(book.seed(a.clone(), 0, NOW));
        let mut first = observation(NOW);
        first.fingerprint = fp;
        first.verdict = verdict;
        first.shape = Some(shape());
        first.getaddr = Some(GetaddrResult::Answered {
            entries: 5,
            delay_ms: 10,
        });
        let reached = SessionResult {
            v2: Attempt::Ok,
            v1: Attempt::NotTried,
            observation: Some(first.clone()),
        };
        book.record_result(&a, None, SessionKind::Discovery, reached, NOW);
        let mut early = observation(NOW + HOUR);
        early.fingerprint = Fingerprint::Unknown;
        early.verdict = Verdict::ClosedEarly;
        early.v2 = false;
        early.services = 0x409;
        let closed = SessionResult {
            v2: Attempt::NotTried,
            v1: Attempt::Ok,
            observation: Some(early),
        };
        book.record_result(&a, None, SessionKind::Liveness, closed, NOW + HOUR);
        let e = book.get(&key).unwrap();
        assert_eq!(
            e.observation.as_ref(),
            Some(&first),
            "{fp:?}/{verdict:?}: the settled observation is kept whole"
        );
        assert_eq!(
            e.closed_early_retry,
            ClosedEarlyRetry::default(),
            "{fp:?}: no retry"
        );
        assert_eq!(
            (e.last_success, e.reachable_count, e.v1_ok, e.v2_ok),
            (Some(NOW + HOUR), 2, Some(true), Some(true)),
            "{fp:?}: reachability and transport move on"
        );
    }
    // A fake session replaces a classified observation.
    let a = v4(2);
    let mut book = reached_book(&a, NOW);
    let mut fake = observation(NOW + 1);
    fake.verdict = Verdict::Fake(Family::Core);
    fake.fingerprint = Fingerprint::Known(Family::Core, Confidence::Claimed);
    let result = SessionResult {
        v1: Attempt::Ok,
        observation: Some(fake),
        ..Default::default()
    };
    book.record_result(&a, None, SessionKind::Liveness, result, NOW + 1);
    assert_eq!(
        book.get(&CrawlAddr::Peer(a))
            .unwrap()
            .observation
            .as_ref()
            .unwrap()
            .verdict,
        Verdict::Fake(Family::Core)
    );
}

fn closed_early(at: u64) -> SessionResult {
    let mut o = observation(at);
    o.fingerprint = Fingerprint::Unknown;
    o.verdict = Verdict::ClosedEarly;
    SessionResult {
        v2: Attempt::NotTried,
        v1: Attempt::Ok,
        observation: Some(o),
    }
}

fn no_row_has_a_retry(book: &CrawlBook, now: u64) -> bool {
    crate::net::crawlreport::nodes_json(book, now, true)
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r.get("retry").is_none())
}

/// An address whose sessions close early and that has no settled
/// observation is due a session at each retry's time, ahead of its next
/// liveness check (a liveness session, or a discovery once one is due):
/// ten retries, then none, and the address waits for its next ordinary
/// session. A settled session clears the schedule; a due retry that
/// completes no handshake is spent.
#[test]
fn a_closed_early_address_is_retried_ahead_of_its_liveness_check() {
    let a = v4(1);
    let key = CrawlAddr::Peer(a.clone());
    // A liveness window past every retry's wait, so only the retries and
    // the daily discovery fall due.
    let mut book = CrawlBook::new(BookParams {
        liveness_secs: 30 * DAY,
        ..BookParams::default()
    });
    assert!(book.seed(a.clone(), 0, NOW));
    book.record_result(&a, None, SessionKind::Discovery, closed_early(NOW), NOW);
    let mut now = NOW;
    for n in 1..=10u8 {
        let e = book.get(&key).unwrap();
        let r = e.closed_early_retry;
        assert_eq!(r.count, n);
        let due = r.next_due.unwrap();
        let wait = ClosedEarlyRetry::delay_secs(n);
        assert!(
            (now + wait * 4 / 5..=now + wait * 6 / 5).contains(&due),
            "retry {n}"
        );
        let discovery = e.last_discovery.unwrap() + DISCOVERY_INTERVAL_SECS;
        if due - 1 < discovery {
            assert_eq!(
                due_kind(&book, &a, due - 1),
                None,
                "retry {n}: not before its time"
            );
        }
        let kind = due_kind(&book, &a, due).expect("the retry is due");
        let want = if due >= discovery {
            SessionKind::Discovery
        } else {
            SessionKind::Liveness
        };
        assert_eq!(kind, want, "retry {n}");
        let agg = crate::net::crawlreport::aggregate(&book, due);
        assert_eq!((agg.retries_pending, agg.retries_exhausted), (1, 0));
        now = due;
        let token = book.mark_dialling(&a, now);
        assert!(token.is_some());
        assert_eq!(due_kind(&book, &a, now), None, "not due while in flight");
        book.record_result(&a, token, kind, closed_early(now), now);
    }
    let e = book.get(&key).unwrap();
    let r = e.closed_early_retry;
    assert_eq!(
        (r.count, r.next_due),
        (crate::net::survey::CLOSED_EARLY_RETRIES, None),
        "exhausted"
    );
    let agg = crate::net::crawlreport::aggregate(&book, now);
    assert_eq!((agg.retries_pending, agg.retries_exhausted), (0, 1));
    let json = crate::net::crawlreport::aggregate_json(&agg, 10);
    assert_eq!(
        json["retries"],
        serde_json::json!({ "pending": 0, "exhausted": 1 })
    );
    let rows = crate::net::crawlreport::nodes_json(&book, now, false);
    assert_eq!(
        rows[0]["retry"],
        serde_json::json!({ "count": 10, "next_due": null })
    );
    // Exhausted: due only at its next ordinary session, and a closed-early
    // session then schedules no retry.
    let next = e.last_discovery.unwrap() + DISCOVERY_INTERVAL_SECS;
    assert_eq!(due_kind(&book, &a, next - 1), None);
    assert_eq!(due_kind(&book, &a, next), Some(SessionKind::Discovery));
    book.record_result(&a, None, SessionKind::Discovery, closed_early(next), next);
    assert_eq!(
        book.get(&key).unwrap().closed_early_retry.next_due,
        None,
        "not restarted"
    );
    // A settled session clears it.
    book.record_result(&a, None, SessionKind::Liveness, v2_ok(next + 1), next + 1);
    assert_eq!(
        book.get(&key).unwrap().closed_early_retry,
        ClosedEarlyRetry::default()
    );
    assert!(no_row_has_a_retry(&book, next + 1));

    // A due retry that reaches nothing is spent: the next is scheduled,
    // and the failure backs the address off as any failure does.
    let b = v4(2);
    let key = CrawlAddr::Peer(b.clone());
    let mut book = CrawlBook::default();
    assert!(book.seed(b.clone(), 0, NOW));
    book.record_result(&b, None, SessionKind::Discovery, closed_early(NOW), NOW);
    let due = book.get(&key).unwrap().closed_early_retry.next_due.unwrap();
    book.record_result(&b, None, SessionKind::Liveness, down(), due);
    let e = book.get(&key).unwrap();
    assert_eq!(e.closed_early_retry.count, 2);
    assert!(e.closed_early_retry.next_due.unwrap() > due);
    assert_eq!(e.retry_at, Some(due + BACKOFF_SECS[0]));
    // A failure before a retry is due spends nothing.
    let before = e.closed_early_retry;
    book.record_result(&b, None, SessionKind::Liveness, down(), due + 1);
    assert_eq!(book.get(&key).unwrap().closed_early_retry, before);
}

/// A file in format 2 or 3, as earlier builds wrote it, stored no verdict:
/// a closed-early or fake observation cannot be told from the rest. Every
/// entry is kept, with its reachability, transport, sources and timers,
/// and every observation is dropped and counted. Each such file is still
/// read whole: a damaged one is refused, not read with its observations
/// dropped.
#[test]
fn an_older_file_keeps_its_entries_and_drops_their_observations() {
    let book = full_book();
    let with_obs = book.rows().filter(|(_, e)| e.observation.is_some()).count();
    assert_eq!(with_obs, 2, "fixture");
    let current = book.encode(MAGIC);
    for version in [3u32, 2] {
        let old = book.encode_as(MAGIC, version);
        assert_eq!(u32::from_le_bytes(old[8..12].try_into().unwrap()), version);
        assert_eq!(
            old.len() + 2 * with_obs + 10 * book.len(),
            current.len(),
            "the current format less two verdict bytes per observation and ten retry bytes per entry"
        );
        let back = CrawlBook::decode(&old, MAGIC, NOW + 6, BookParams::default()).unwrap();
        assert_eq!(back.len(), book.len(), "every entry kept");
        assert_eq!(back.dropped_old_observations(), with_obs);
        for (addr, e) in book.rows() {
            let b = back.get(addr).unwrap();
            assert!(b.observation.is_none(), "{addr:?}");
            let kept = CrawlEntry {
                observation: None,
                ..e.clone()
            };
            assert_eq!(b, &kept, "all but the observation: {addr:?}");
        }
        for t in [NOW + 6, NOW + 3 * HOUR, NOW + 2 * DAY] {
            assert_eq!(
                back.next_due(t, usize::MAX),
                book.next_due(t, usize::MAX),
                "the timers stand"
            );
        }
        assert_eq!(
            back.snapshot(NOW + 6).count(),
            book.snapshot(NOW + 6).count(),
            "the reachable set stands"
        );
        // Written again, it is in the current format, with no observation.
        let again = back.encode(MAGIC);
        assert_eq!(
            u32::from_le_bytes(again[8..12].try_into().unwrap()),
            FILE_VERSION
        );
        assert_eq!(
            CrawlBook::decode(&again, MAGIC, NOW + 6, BookParams::default())
                .unwrap()
                .dropped_old_observations(),
            0
        );
        // Cut short, or damaged in its body: refused.
        let body = &old[..old.len() - 32];
        assert!(
            CrawlBook::decode(
                &reseal(body[..body.len() - 1].to_vec()),
                MAGIC,
                NOW,
                BookParams::default()
            )
            .is_err()
        );
        let mut flipped = old.clone();
        flipped[40] ^= 1;
        assert!(
            CrawlBook::decode(&flipped, MAGIC, NOW, BookParams::default())
                .unwrap_err()
                .contains("checksum")
        );
    }
}

/// A version 4 file, as the previous build wrote it, keeps every entry
/// and every observation with its verdict, each with no retry scheduled:
/// the current format less the ten retry bytes per entry, still read
/// whole.
#[test]
fn a_version_4_file_keeps_its_observations_with_no_retry() {
    let mut book = full_book();
    book.record_result(
        &v4(1),
        None,
        SessionKind::Liveness,
        closed_early(NOW + 6),
        NOW + 6,
    );
    assert!(
        book.get(&CrawlAddr::Peer(v4(1)))
            .unwrap()
            .closed_early_retry
            .pending(),
        "fixture"
    );
    let old = book.encode_as(MAGIC, 4);
    assert_eq!(u32::from_le_bytes(old[8..12].try_into().unwrap()), 4);
    assert_eq!(old.len() + 10 * book.len(), book.encode(MAGIC).len());
    let back = CrawlBook::decode(&old, MAGIC, NOW + 6, BookParams::default()).unwrap();
    assert_eq!(
        (back.len(), back.dropped_old_observations()),
        (book.len(), 0)
    );
    for (addr, e) in book.rows() {
        let kept = CrawlEntry {
            closed_early_retry: ClosedEarlyRetry::default(),
            ..e.clone()
        };
        assert_eq!(back.get(addr), Some(&kept), "{addr:?}");
    }
    assert_eq!(
        back.get(&CrawlAddr::Peer(v4(1)))
            .unwrap()
            .observation
            .as_ref()
            .unwrap()
            .verdict,
        Verdict::ClosedEarly
    );
    let mut flipped = old.clone();
    flipped[40] ^= 1;
    assert!(
        CrawlBook::decode(&flipped, MAGIC, NOW, BookParams::default())
            .unwrap_err()
            .contains("checksum")
    );
    let body = &old[..old.len() - 32];
    assert!(
        CrawlBook::decode(
            &reseal(body[..body.len() - 1].to_vec()),
            MAGIC,
            NOW,
            BookParams::default()
        )
        .is_err()
    );
}

/// A retry schedule out of its range is refused, as a damaged file, and
/// so is one on an entry whose observation is not closed early.
#[test]
fn a_bad_retry_schedule_is_refused() {
    let a = v4(1);
    let mut book = CrawlBook::default();
    assert!(book.seed(a.clone(), 0, NOW));
    book.record_result(&a, None, SessionKind::Discovery, closed_early(NOW), NOW);
    let bytes = book.encode(MAGIC);
    let body = &bytes[..bytes.len() - 32];
    let n = body.len();
    // The only entry ends: verdict (2), count, presence, time (8).
    assert_eq!(body[n - 12], 2, "fixture: closed early");
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = body.to_vec();
        f(&mut b);
        reseal(b)
    };
    assert!(CrawlBook::decode(&with(&|_| {}), MAGIC, NOW, BookParams::default()).is_ok());
    type Damage<'a> = &'a dyn Fn(&mut Vec<u8>);
    let cases: [(&str, Damage); 4] = [
        ("count 11", &|b| b[n - 10] = 11),
        ("presence 2", &|b| b[n - 9] = 2),
        ("due with no count", &|b| b[n - 10] = 0),
        ("on a classified observation", &|b| b[n - 12] = 0),
    ];
    for (what, f) in cases {
        let err = CrawlBook::decode(&with(f), MAGIC, NOW, BookParams::default()).unwrap_err();
        assert!(err.contains("retry"), "{what}: {err}");
    }
}

/// A verdict out of its range is refused, as a damaged file.
#[test]
fn a_bad_verdict_is_refused() {
    let mut book = CrawlBook::default();
    let a = v4(1);
    assert!(book.seed(a.clone(), 0, NOW));
    book.record_result(&a, None, SessionKind::Discovery, v2_ok(NOW), NOW);
    let bytes = book.encode(MAGIC);
    // The verdict ends the only observation, and the file's body but for
    // the entry's ten retry bytes.
    let body = &bytes[..bytes.len() - 32];
    let with = |tag: u8, family: u8| {
        let mut b = body.to_vec();
        let n = b.len() - 10;
        b[n - 2] = tag;
        b[n - 1] = family;
        reseal(b)
    };
    assert_eq!(
        CrawlBook::decode(&with(0, 0xff), MAGIC, NOW, BookParams::default())
            .unwrap()
            .len(),
        1
    );
    let fake = CrawlBook::decode(&with(1, 0), MAGIC, NOW, BookParams::default()).unwrap();
    assert_eq!(
        fake.get(&CrawlAddr::Peer(a.clone()))
            .unwrap()
            .observation
            .as_ref()
            .unwrap()
            .verdict,
        Verdict::Fake(Family::Core)
    );
    for (tag, family) in [(3, 0xff), (1, 0xff), (0, 0), (2, 1)] {
        let err =
            CrawlBook::decode(&with(tag, family), MAGIC, NOW, BookParams::default()).unwrap_err();
        assert!(
            err.contains("verdict") || err.contains("family"),
            "{tag}/{family}: {err}"
        );
    }
}

/// A claimed fingerprint (no row matched; the user agent names the
/// family) round-trips, with the shape it keeps, and stays apart from an
/// observed one.
#[test]
fn a_claimed_fingerprint_round_trips() {
    let mut book = full_book();
    let mut claimed = observation(NOW + 6);
    claimed.fingerprint = Fingerprint::Known(Family::Btcd, Confidence::Claimed);
    claimed.user_agent = "/btcwire:0.5.0/btcd:0.29.0/".to_string();
    claimed.shape = Some(shape());
    book.record_result(
        &v4(2),
        None,
        SessionKind::Discovery,
        SessionResult {
            v2: Attempt::Failed,
            v1: Attempt::Ok,
            observation: Some(claimed.clone()),
        },
        NOW + 6,
    );
    let kept = book
        .get(&CrawlAddr::Peer(v4(2)))
        .unwrap()
        .observation
        .clone()
        .unwrap();
    assert_eq!(kept.fingerprint, claimed.fingerprint);
    let back =
        CrawlBook::decode(&book.encode(MAGIC), MAGIC, NOW + 6, BookParams::default()).unwrap();
    let o = back
        .get(&CrawlAddr::Peer(v4(2)))
        .unwrap()
        .observation
        .as_ref()
        .unwrap();
    assert_eq!(o, &kept);
    assert_eq!(o.shape, claimed.shape);
    assert_eq!(o.fingerprint.observed(), None);
    assert_eq!(o.fingerprint.claimed_only(), Some(Family::Btcd));
}

#[test]
fn reading_the_file_obeys_the_bound_and_expiry() {
    let bytes = full_book().encode(MAGIC);
    let small = CrawlBook::decode(
        &bytes,
        MAGIC,
        NOW + 6,
        BookParams {
            max_entries: 2,
            ..BookParams::default()
        },
    )
    .unwrap();
    assert_eq!(small.len(), 2);
    assert!(
        small.get(&CrawlAddr::Peer(v4(0))).is_some()
            && small.get(&CrawlAddr::Peer(v4(2))).is_some(),
        "the most recently used stay"
    );
    let later = CrawlBook::decode(
        &bytes,
        MAGIC,
        NOW + DROP_AFTER_SECS + 5,
        BookParams::default(),
    )
    .unwrap();
    // The failing address and the never-dialled ones go; the dialable
    // ones that are not failing stay.
    assert!(later.get(&CrawlAddr::Peer(v4(1))).is_none());
    assert!(later.rows().all(|(a, _)| a.dialable()));
}

#[cfg(unix)]
#[test]
fn the_file_takes_the_directorys_permissions() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(CRAWL_FILE);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    full_book().save(&path, MAGIC).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[test]
fn seeds_skip_the_answer_rules_but_not_the_address_rules() {
    let mut book = CrawlBook::default();
    for i in 1..=20 {
        assert!(book.seed(
            PeerAddr::Socket(format!("5.6.7.{i}:8333").parse().unwrap()),
            0,
            NOW
        ));
    }
    assert_eq!(book.len(), 20, "no /24 bound on seeds");
    assert!(!book.seed(PeerAddr::Socket("10.0.0.1:8333".parse().unwrap()), 0, NOW));
    let e = book
        .get(&CrawlAddr::Peer(PeerAddr::Socket(
            "5.6.7.1:8333".parse().unwrap(),
        )))
        .unwrap();
    assert_eq!(e.source_count(), 1);
}

#[test]
fn a_mapped_seed_is_the_entry_its_gossip_names() {
    let mut book = CrawlBook::default();
    assert!(book.seed(
        PeerAddr::Socket("[::ffff:5.6.7.1]:8333".parse().unwrap()),
        0,
        NOW
    ));
    let r = book.admit(&source(1), &[ip_entry("5.6.7.1", 8333)], NOW);
    assert_eq!((r.admitted, r.named_again), (0, 1));
    assert_eq!(book.len(), 1);
    let e = book
        .get(&CrawlAddr::Peer(PeerAddr::Socket(
            "5.6.7.1:8333".parse().unwrap(),
        )))
        .unwrap();
    assert_eq!(e.source_count(), 2);
}

#[test]
fn a_session_open_is_never_evicted_or_expired() {
    // Eviction: the least recently used entry has a session open.
    let a = v4(0);
    let mut book = CrawlBook::new(BookParams {
        max_entries: 2,
        ..BookParams::default()
    });
    book.seed(a.clone(), 0, NOW);
    let session = book.mark_dialling(&a, NOW);
    book.admit(&source(1), &v4_answer(1, 1), NOW + 1);
    book.admit(&source(1), &v4_answer(2, 1), NOW + 2);
    assert_eq!(book.len(), 2);
    assert!(
        book.get(&CrawlAddr::Peer(v4(1))).is_none(),
        "the oldest without a session went"
    );
    book.record_result(&a, session, SessionKind::Discovery, v2_ok(NOW + 3), NOW + 3);
    assert_eq!(
        book.get(&CrawlAddr::Peer(a.clone()))
            .unwrap()
            .last_reachable(),
        Some(NOW + 3),
        "its result counts"
    );

    // Expiry: failing and unnamed for 30 days, with a session open.
    let mut book = CrawlBook::default();
    book.seed(a.clone(), 0, NOW);
    book.record_result(&a, None, SessionKind::Discovery, down(), NOW);
    let later = NOW + DROP_AFTER_SECS + DAY;
    let session = book.mark_dialling(&a, later);
    book.expire(later);
    assert!(
        book.get(&CrawlAddr::Peer(a.clone())).is_some(),
        "not expired mid-session"
    );
    book.record_result(&a, session, SessionKind::Discovery, v2_ok(later), later);
    assert_eq!(
        book.get(&CrawlAddr::Peer(a)).unwrap().last_reachable(),
        Some(later)
    );
}

#[test]
fn the_prefix_caps_count_ips_not_ports() {
    let mut book = CrawlBook::default();
    let ports: Vec<AddrV2Message> = (0..8).map(|p| ip_entry("5.6.7.1", 8333 + p)).collect();
    assert_eq!(book.admit(&source(1), &ports, NOW).admitted, 8);
    let others: Vec<AddrV2Message> = (2..=8)
        .map(|i| ip_entry(&format!("5.6.7.{i}"), 8333))
        .collect();
    let r = book.admit(&source(1), &others, NOW);
    assert_eq!(
        (r.admitted, r.ipv4_prefix_full),
        (7, 0),
        "one host on eight ports takes one slot"
    );
    assert_eq!(
        book.admit(&source(1), &[ip_entry("5.6.7.9", 8333)], NOW)
            .ipv4_prefix_full,
        1
    );

    let r = book.admit(
        &source(1),
        &[
            ip_entry("2a01:4f8:1:2::1", 8333),
            ip_entry("2a01:4f8:1:2::1", 8334),
        ],
        NOW,
    );
    assert_eq!(r.admitted, 2, "another port of the /64's one IP");
    assert_eq!(
        book.admit(&source(1), &[ip_entry("2a01:4f8:1:2::2", 8333)], NOW)
            .ipv6_prefix_full,
        1
    );

    // The slot frees when the IP's last entry goes.
    let mut book = CrawlBook::new(BookParams {
        max_entries: 2,
        ipv4_per_24: 1,
        ..BookParams::default()
    });
    book.admit(&source(1), &[ip_entry("5.6.7.1", 8333)], NOW);
    book.admit(&source(1), &[ip_entry("5.6.7.1", 8334)], NOW + 1);
    book.admit(&source(1), &[ip_entry("9.9.9.1", 8333)], NOW + 2);
    assert_eq!(book.len(), 2);
    assert_eq!(
        book.admit(&source(1), &[ip_entry("5.6.7.2", 8333)], NOW + 3)
            .ipv4_prefix_full,
        1,
        "5.6.7.1:8334 holds it"
    );
    book.admit(&source(1), &[ip_entry("9.9.10.1", 8333)], NOW + 4);
    assert!(
        book.get(&CrawlAddr::Peer(PeerAddr::Socket(
            "5.6.7.1:8334".parse().unwrap()
        )))
        .is_none()
    );
    assert_eq!(
        book.admit(&source(1), &[ip_entry("5.6.7.2", 8333)], NOW + 5)
            .admitted,
        1
    );
}

#[test]
fn seeding_again_does_not_hold_off_the_drop() {
    let a = v4(1);
    let mut book = CrawlBook::default();
    book.seed(a.clone(), 0, NOW);
    let mut t = NOW;
    while t < NOW + 31 * DAY {
        // Seeded again every day until day 29: no source names it.
        if t < NOW + 29 * DAY && (t - NOW).is_multiple_of(DAY) {
            book.seed(a.clone(), 0, t);
        }
        if due_kind(&book, &a, t).is_some() {
            book.record_result(&a, None, SessionKind::Discovery, down(), t);
        }
        t += HOUR;
    }
    assert!(
        book.get(&CrawlAddr::Peer(a)).is_none(),
        "dropped after 30 days of failures"
    );
}

#[test]
fn an_abandoned_session_ages_out() {
    // A session that never reports (its task cancelled) does not pin the
    // address: after ABANDONED_AFTER_SECS it is due, evictable and
    // droppable again.
    let a = v4(1);
    let mut book = CrawlBook::default();
    book.seed(a.clone(), 0, NOW);
    assert!(book.mark_dialling(&a, NOW).is_some());
    let gone = NOW + ABANDONED_AFTER_SECS;
    assert_eq!(due_kind(&book, &a, gone - 1), None);
    assert!(book.mark_dialling(&a, gone - 1).is_none(), "still open");
    assert!(due_kind(&book, &a, gone).is_some(), "abandoned: due again");
    assert!(
        book.mark_dialling(&a, gone).is_some(),
        "and can be dialled again"
    );

    // Eviction no longer skips it.
    let mut book = CrawlBook::new(BookParams {
        max_entries: 1,
        ..BookParams::default()
    });
    book.seed(a.clone(), 0, NOW);
    assert!(book.mark_dialling(&a, NOW).is_some());
    let r = book.admit(&source(1), &v4_answer(2, 1), gone);
    assert_eq!(r.admitted, 1, "{r:?}");
    assert!(
        book.get(&CrawlAddr::Peer(a)).is_none(),
        "the abandoned entry went"
    );
}

#[test]
fn an_entry_evicted_at_once_is_not_reported_kept() {
    // Full, and every older entry has a session open: the new entry is the
    // one that goes, and neither admit nor seed says it was kept.
    let a = v4(0);
    let mut book = CrawlBook::new(BookParams {
        max_entries: 1,
        ..BookParams::default()
    });
    book.seed(a.clone(), 0, NOW);
    assert!(book.mark_dialling(&a, NOW).is_some());
    let r = book.admit(&source(1), &v4_answer(1, 1), NOW + 1);
    assert_eq!((r.admitted, r.not_kept), (0, 1));
    assert!(!book.seed(v4(2), 0, NOW + 1));
    assert_eq!(book.len(), 1);
    assert!(book.get(&CrawlAddr::Peer(a)).is_some());
}

#[test]
fn a_late_result_from_an_abandoned_session_is_ignored() {
    // Session A is abandoned, B opens; A reporting late neither clears
    // B's marker (a third session could open) nor counts as the outcome.
    let a = v4(1);
    let mut book = CrawlBook::default();
    book.seed(a.clone(), 0, NOW);
    let first = book.mark_dialling(&a, NOW);
    let later = NOW + ABANDONED_AFTER_SECS;
    let second = book.mark_dialling(&a, later);
    assert!(second.is_some() && second != first);
    assert!(
        !book.record_result(&a, first, SessionKind::Discovery, down(), later + 1),
        "stale"
    );
    assert!(
        book.mark_dialling(&a, later + 1).is_none(),
        "B is still open"
    );
    assert_eq!(
        book.get(&CrawlAddr::Peer(a.clone()))
            .unwrap()
            .last_reachable(),
        None
    );
    assert!(book.record_result(
        &a,
        second,
        SessionKind::Discovery,
        v2_ok(later + 2),
        later + 2
    ));
    assert_eq!(
        book.get(&CrawlAddr::Peer(a.clone()))
            .unwrap()
            .last_reachable(),
        Some(later + 2)
    );
    // And once B has reported, A's result is stale too.
    assert!(!book.record_result(&a, first, SessionKind::Discovery, down(), later + 3));
    assert_eq!(
        book.get(&CrawlAddr::Peer(a)).unwrap().last_reachable(),
        Some(later + 2)
    );
}

#[test]
fn two_sessions_in_one_second_have_different_tokens() {
    // Discovery then a v1 recheck in the same second is the normal flow: a
    // duplicated report of the first must not match the second.
    let a = v4(1);
    let mut book = CrawlBook::default();
    book.seed(a.clone(), 0, NOW);
    let first = book.mark_dialling(&a, NOW);
    assert!(book.record_result(&a, first, SessionKind::Discovery, v2_ok(NOW), NOW));
    let second = book.mark_dialling(&a, NOW);
    assert!(second.is_some() && second != first);
    assert!(
        !book.record_result(&a, first, SessionKind::Discovery, v2_ok(NOW), NOW),
        "duplicate"
    );
    assert!(
        book.mark_dialling(&a, NOW).is_none(),
        "the second is still open"
    );
}

/// On regtest the book admits loopback and private addresses, so a crawl
/// can walk nodes on one host; on every other network it refuses them, as
/// [`BookParams::default`] does.
#[test]
fn local_addresses_are_admitted_on_regtest_only() {
    use crate::chain::Chain;
    let local = ["127.0.0.1", "10.0.0.1", "192.168.1.1", "::1"];
    let answer: Vec<AddrV2Message> = local.iter().map(|ip| ip_entry(ip, 18444)).collect();
    for network in [Chain::Main, Chain::Testnet4, Chain::Signet] {
        let params = BookParams::for_network(network);
        assert!(!params.allow_local, "{network:?}");
        let mut book = CrawlBook::new(params);
        let r = book.admit(&source(1), &answer, NOW);
        assert_eq!(
            (r.admitted, r.not_public),
            (0, local.len()),
            "{network:?}: {r:?}"
        );
        assert!(
            !book.seed(PeerAddr::Socket("127.0.0.1:18444".parse().unwrap()), 0, NOW),
            "{network:?}"
        );
        assert!(book.is_empty(), "{network:?}");
    }
    let mut book = CrawlBook::new(BookParams::for_network(Chain::Regtest));
    let r = book.admit(&source(1), &answer, NOW);
    assert_eq!(r.admitted, local.len(), "{r:?}");
    assert!(book.seed(PeerAddr::Socket("127.0.0.2:18444".parse().unwrap()), 0, NOW));
    // An address that names no host stays out even there.
    let r = book.admit(
        &source(1),
        &[ip_entry("0.0.0.0", 18444), ip_entry("::", 18444)],
        NOW,
    );
    assert_eq!((r.admitted, r.not_public), (0, 2), "{r:?}");
}

/// The engine's filter leaves the addresses it cannot dial out of the
/// list before the limit is applied, so they cannot crowd out the rest.
#[test]
fn next_due_where_applies_the_filter_before_the_limit() {
    let mut book = CrawlBook::default();
    for i in 0..10 {
        assert!(book.seed(v4(i), 0, NOW));
    }
    let onion = PeerAddr::Onion {
        host: "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion".into(),
        port: 8333,
    };
    assert!(book.seed(onion.clone(), 0, NOW + 1));
    assert!(
        !book.next_due(NOW + 2, 3).iter().any(|(a, _)| *a == onion),
        "the onion is due last"
    );
    let due = book.next_due_where(NOW + 2, 3, PeerAddr::is_onion);
    assert_eq!(due, vec![(onion, SessionKind::Discovery)]);
}

/// Each kind of network takes its own share of the list: a backlog of
/// onions due first does not crowd the clearnet addresses out, and a kind
/// with a share of 0 contributes nothing.
/// Perturbation: one shared limit (`next_due_where` with the sum) and the
/// clearnet addresses are left out behind the onions.
#[test]
fn next_due_per_network_gives_each_kind_its_share() {
    let mut book = CrawlBook::default();
    let onion = |i: u8| {
        let mut key = [0u8; 32];
        key[0] = i;
        PeerAddr::Onion {
            host: crate::net::peer::torv3_to_onion_host(&key),
            port: 8333,
        }
    };
    for i in 0..20 {
        assert!(book.seed(onion(i), 0, NOW));
    }
    for i in 0..3 {
        assert!(book.seed(v4(i), 0, NOW + 1));
    }
    let shared = book.next_due_where(NOW + 2, 5, |_| true);
    assert!(
        shared.iter().all(|(a, _)| a.is_onion()),
        "the fixture's onions come first"
    );

    let due = book.next_due_per_network(NOW + 2, 3, 2, |_| true);
    assert_eq!(due.iter().filter(|(a, _)| a.is_onion()).count(), 2);
    assert_eq!(due.iter().filter(|(a, _)| !a.is_onion()).count(), 3);
    assert_eq!(
        due[..2],
        book.next_due(NOW + 2, 2)[..],
        "each kind in order"
    );

    let clear_only = book.next_due_per_network(NOW + 2, 10, 0, |_| true);
    assert_eq!(clear_only.len(), 3);
    assert!(clear_only.iter().all(|(a, _)| !a.is_onion()));
    assert!(
        book.next_due_per_network(NOW + 2, 10, 10, |a| !a.is_onion())
            .iter()
            .all(|(a, _)| !a.is_onion()),
        "the filter still applies"
    );
}

// ---- A session ended at the crawl proxy ----

/// A session released (its dial failed at `-crawlproxy`) leaves the entry
/// exactly as it was before the session opened, its open-session token
/// aside: no attempt, failure, back-off or reachability, and the address
/// is due again with the same kind. A stale token releases nothing.
/// Perturbation: record a `down()` result instead and the failures, the
/// back-off and the due time move.
#[test]
fn a_released_session_changes_nothing_but_the_marker() {
    let a = v4(7);
    let at = 1_790_000_000;
    let mut book = reached_book(&a, at);
    let now = at + DEFAULT_LIVENESS_SECS + 1;
    let kind = due_kind(&book, &a, now).expect("due for liveness");
    let before = book.get(&CrawlAddr::Peer(a.clone())).unwrap().clone();
    let token = book.mark_dialling(&a, now).expect("dialling");
    assert_eq!(due_kind(&book, &a, now), None, "not due while open");
    assert!(!book.release(&a, Some(token + 1)), "a stale token");
    assert!(book.release(&a, Some(token)));
    let after = book.get(&CrawlAddr::Peer(a.clone())).unwrap().clone();
    assert!(!after.in_flight(now));
    let public = |e: &CrawlEntry| {
        (
            (e.attempts, e.last_attempt, e.last_success),
            (e.failures, e.failing_since, e.retry_at),
            (e.v2_ok, e.v1_ok, e.v2_only, e.reachable_count),
            e.observation.clone(),
            e.closed_early_retry,
            (e.last_discovery, e.last_v1_check),
        )
    };
    assert_eq!(public(&after), public(&before));
    assert_eq!(due_kind(&book, &a, now), Some(kind), "due again, as before");
}

// ---- Census passes (D27) ----

fn reached_set(book: &CrawlBook, pass: u32) -> Vec<PeerAddr> {
    book.reached_in_pass(pass).map(|(p, _)| p.clone()).collect()
}

/// A pass starts with the book's addresses. One in failure back-off is
/// settled from the start; the rest settle when a session to them starts
/// or they leave the book. An address learned during the pass does not
/// hold it up but counts as reached in it, and a pass's reached set is its
/// own.
/// Perturbation: drop the settle in `mark_dialling` and the pass never
/// completes.
#[test]
fn a_pass_settles_by_session_back_off_and_leaving() {
    let mut book = CrawlBook::default();
    let (a, b, c, late) = (v4(1), v4(2), v4(3), v4(4));
    for x in [&a, &b, &c] {
        assert!(book.seed(x.clone(), 0, NOW));
    }
    let t = book.mark_dialling(&c, NOW).unwrap();
    book.record_result(&c, Some(t), SessionKind::Discovery, down(), NOW);
    assert!(
        book.get(&CrawlAddr::Peer(c.clone()))
            .unwrap()
            .backing_off(NOW + 1),
        "fixture: c is in back-off"
    );
    assert_eq!(book.pass(), None);

    let p = book.start_pass(NOW + 1, |_| true);
    assert_eq!(
        (p.id, p.total, p.pending),
        (1, 3, 2),
        "c settled at the start"
    );
    assert!(book.seed(late.clone(), 0, NOW + 2));
    assert_eq!(
        book.pass().unwrap().pending,
        2,
        "a late address is not pending"
    );

    let ta = book.mark_dialling(&a, NOW + 2).unwrap();
    assert_eq!(book.pass().unwrap().pending, 1, "a session settles a");
    book.record_result(
        &a,
        Some(ta),
        SessionKind::Discovery,
        v2_ok(NOW + 3),
        NOW + 3,
    );
    let tl = book.mark_dialling(&late, NOW + 3).unwrap();
    book.record_result(
        &late,
        Some(tl),
        SessionKind::Discovery,
        v2_ok(NOW + 3),
        NOW + 3,
    );
    assert!(!book.pass().unwrap().complete(), "b is still pending");
    book.remove(&CrawlAddr::Peer(b.clone()));
    let p = book.pass().unwrap();
    assert!(p.complete(), "leaving the book settles b: {p:?}");

    let reached = reached_set(&book, 1);
    assert_eq!(reached.len(), 2, "{reached:?}");
    assert!(
        reached.contains(&a) && reached.contains(&late),
        "{reached:?}"
    );

    let p2 = book.start_pass(NOW + 4, |_| true);
    assert_eq!((p2.id, p2.total), (2, 3));
    assert!(reached_set(&book, 2).is_empty(), "a new pass starts empty");
    assert_eq!(reached_set(&book, 1).len(), 2, "pass 1's set is unchanged");
}

/// Only the addresses `member` accepts are in a pass, and a sweep settles
/// the pending ones it no longer accepts (their network is no longer
/// crawled), so the pass does not wait on them.
#[test]
fn a_pass_counts_members_and_a_sweep_settles_the_rest() {
    let mut book = CrawlBook::default();
    let onion = PeerAddr::Onion {
        host: "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion".into(),
        port: 8333,
    };
    for x in [v4(1), v4(2), onion.clone()] {
        assert!(book.seed(x, 0, NOW));
    }
    let p = book.start_pass(NOW, |a| *a != v4(2));
    assert_eq!((p.total, p.pending), (2, 2), "v4(2) is not a member");
    assert_eq!(book.settle_non_members(|a| !a.is_onion()), 1);
    assert_eq!(book.pass().unwrap().pending, 1);
    assert_eq!(
        book.settle_non_members(|a| !a.is_onion()),
        0,
        "settled once"
    );
    let t = book.mark_dialling(&v4(2), NOW).unwrap();
    assert_eq!(
        book.pass().unwrap().pending,
        1,
        "a non-member's session settles nothing"
    );
    book.release(&v4(2), Some(t));
    book.mark_dialling(&v4(1), NOW).unwrap();
    assert!(book.pass().unwrap().complete());
}

/// A pass is not written: a book read back has none, and no address is
/// marked reached in any pass.
#[test]
fn a_pass_is_not_written() {
    let mut book = CrawlBook::default();
    assert!(book.seed(v4(1), 0, NOW));
    book.start_pass(NOW, |_| true);
    let t = book.mark_dialling(&v4(1), NOW).unwrap();
    book.record_result(&v4(1), Some(t), SessionKind::Discovery, v2_ok(NOW), NOW);
    assert_eq!(reached_set(&book, 1).len(), 1);
    let back = CrawlBook::decode(&book.encode(MAGIC), MAGIC, NOW, *book.params()).unwrap();
    assert_eq!(back.pass(), None);
    assert!(reached_set(&back, 1).is_empty());
    assert_eq!(back.len(), 1);
}

// ---- Rechecks apart from discoveries ----

/// A backlog of never-reached addresses, due since they were learned, fills
/// the one list ahead of every recheck; listed by class, the rechecks are
/// there, in order, each list within its limits.
/// Perturbation: one count for both classes in `next_due_by_class` and the
/// rechecks are left out behind the backlog.
#[test]
fn next_due_by_class_lists_rechecks_apart_from_a_discovery_backlog() {
    let mut book = CrawlBook::default();
    for i in 0..200 {
        assert!(book.seed(v4(i), 0, NOW - 5 * DAY));
    }
    let reached: Vec<PeerAddr> = (1000..1005).map(v4).collect();
    for a in &reached {
        assert!(book.seed(a.clone(), 0, NOW));
        book.record_result(a, None, SessionKind::Discovery, v2_ok(NOW), NOW);
    }
    let now = NOW + 3 * HOUR;
    assert!(
        book.next_due(now, 50)
            .iter()
            .all(|(a, _)| !reached.contains(a)),
        "fixture: the backlog fills the one list"
    );
    let (rechecks, discoveries) = book.next_due_by_class(now, 50, 50, |_| true);
    let mut listed: Vec<PeerAddr> = rechecks.iter().map(|(a, _)| a.clone()).collect();
    listed.sort();
    assert_eq!(listed, reached);
    assert!(
        rechecks.iter().all(|(_, k)| *k != SessionKind::Discovery),
        "due their rechecks"
    );
    assert_eq!(discoveries.len(), 50);
    assert!(
        discoveries
            .iter()
            .all(|(a, k)| *k == SessionKind::Discovery && !reached.contains(a))
    );
    assert_eq!(
        discoveries[..],
        book.next_due(now, 50)[..],
        "discoveries in the one list's order"
    );
    let (rechecks, discoveries) = book.next_due_by_class(now, 2, 0, |_| true);
    assert_eq!((rechecks.len(), discoveries.len()), (2, 2));
}

/// `-crawlreachablefor`: an address stays in the reachable set until its
/// window ends, past the liveness interval, and leaves after; its recheck
/// still falls due at the liveness interval.
#[test]
fn the_reachable_set_keeps_an_address_for_the_reachable_window() {
    let mut book = CrawlBook::new(BookParams {
        liveness_secs: 2 * HOUR,
        reachable_for_secs: Some(8 * HOUR),
        ..BookParams::default()
    });
    let a = v4(1);
    assert!(book.seed(a.clone(), 0, NOW));
    book.record_result(
        &a,
        None,
        SessionKind::Discovery,
        SessionResult {
            v1: Attempt::Ok,
            ..Default::default()
        },
        NOW,
    );
    assert_eq!(book.params().reachable_window(), 8 * HOUR);
    let in_set = |now| book.snapshot(now).any(|(p, _)| *p == a);
    assert_eq!(
        due_kind(&book, &a, NOW + 2 * HOUR),
        Some(SessionKind::Liveness)
    );
    assert!(in_set(NOW + 3 * HOUR), "past the liveness interval");
    assert!(in_set(NOW + 8 * HOUR), "the window's edge is in");
    assert!(!in_set(NOW + 8 * HOUR + 1));
    let row = |now| crate::net::crawlreport::nodes_json(&book, now, false)[0]["reachable"].clone();
    assert_eq!(row(NOW + 8 * HOUR), serde_json::json!(true));
    assert_eq!(row(NOW + 8 * HOUR + 1), serde_json::json!(false));
    // Unset, the window is the liveness interval.
    let default = BookParams::default();
    assert_eq!(default.reachable_window(), default.liveness_secs);
}

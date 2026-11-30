use super::*;

const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

fn sock(s: &str) -> PeerAddr {
    PeerAddr::Socket(s.parse().unwrap())
}

/// Only a clearnet address whose IP is the requester's is the requester's
/// own, IPv4-mapped IPv6 matching IPv4 either way round; no requester, a
/// different IP or an onion is never own.
#[test]
fn own_is_the_requesters_ip_and_never_an_onion() {
    let v4 = sock("192.0.2.7:8333");
    assert!(is_own(&v4, Some("192.0.2.7".parse().unwrap())));
    assert!(is_own(&v4, Some("::ffff:192.0.2.7".parse().unwrap())));
    let mapped = sock("[::ffff:192.0.2.7]:8333");
    assert!(is_own(&mapped, Some("192.0.2.7".parse().unwrap())));
    // Any port of the requester's IP: the port is the node's, not the
    // visitor's.
    assert!(is_own(
        &sock("192.0.2.7:18444"),
        Some("192.0.2.7".parse().unwrap())
    ));
    assert!(!is_own(&v4, None));
    assert!(!is_own(&v4, Some("192.0.2.8".parse().unwrap())));
    let v6 = sock("[2001:db8::7]:8333");
    assert!(is_own(&v6, Some("2001:db8::7".parse().unwrap())));
    assert!(!is_own(&v6, Some("2001:db8::8".parse().unwrap())));
    let onion = parse_target(ONION, 8333).unwrap();
    for r in ["192.0.2.7", "2001:db8::7", "127.0.0.1"] {
        assert!(!is_own(&onion, Some(r.parse().unwrap())), "{r}");
    }
}

/// The forms a check takes, each canonical: a bare IP gets the network's
/// port, a mapped address is IPv4, an onion is lower case with the
/// network's port unless it names one. Names and malformed onions are
/// refused.
#[test]
fn targets_parse_to_their_canonical_form() {
    assert_eq!(
        parse_target("192.0.2.7", 8333).unwrap(),
        sock("192.0.2.7:8333")
    );
    assert_eq!(
        parse_target(" 192.0.2.7:18444 ", 8333).unwrap(),
        sock("192.0.2.7:18444")
    );
    assert_eq!(
        parse_target("[::ffff:192.0.2.7]:8333", 8333).unwrap(),
        sock("192.0.2.7:8333")
    );
    assert_eq!(
        parse_target("2001:db8::7", 8333).unwrap(),
        sock("[2001:db8::7]:8333")
    );
    assert_eq!(
        parse_target("[2001:db8::7]", 8333).unwrap(),
        sock("[2001:db8::7]:8333")
    );
    assert_eq!(
        parse_target(&ONION.to_ascii_uppercase(), 8333).unwrap(),
        PeerAddr::Onion {
            host: ONION.into(),
            port: 8333
        }
    );
    assert_eq!(
        parse_target(&format!("{ONION}:9333"), 8333).unwrap(),
        PeerAddr::Onion {
            host: ONION.into(),
            port: 9333
        }
    );
    for bad in [
        "",
        "example.com",
        "example.com:8333",
        "abc.onion",
        "abc.onion:8333",
        &format!("{ONION}:x"),
        "192.0.2.7:99999",
    ] {
        assert!(parse_target(bad, 8333).is_err(), "{bad}");
    }
}

/// At most [`MAX_IN_FLIGHT`] checks at once: the next is busy until one
/// finishes.
#[test]
fn at_most_four_checks_dial_at_once() {
    let mut l = Limits::default();
    let now = Instant::now();
    for i in 0..MAX_IN_FLIGHT {
        l.try_start(&sock(&format!("192.0.2.{i}:8333")), now)
            .unwrap();
    }
    assert_eq!(
        l.try_start(&sock("192.0.2.100:8333"), now),
        Err(Refusal::Busy)
    );
    l.finish();
    assert_eq!(l.in_flight(), MAX_IN_FLIGHT - 1);
    l.try_start(&sock("192.0.2.100:8333"), now).unwrap();
    // A busy refusal took no turn: the address refused while busy is
    // checked once a slot frees, not ten minutes later.
    let mut l = Limits::default();
    for i in 0..MAX_IN_FLIGHT {
        l.try_start(&sock(&format!("192.0.2.{i}:8333")), now)
            .unwrap();
    }
    assert_eq!(
        l.try_start(&sock("192.0.2.99:8333"), now),
        Err(Refusal::Busy)
    );
    l.finish();
    l.try_start(&sock("192.0.2.99:8333"), now).unwrap();
}

/// One check of an IP per [`PER_TARGET_SECS`], whatever the port, an
/// IPv4-mapped address counting as its IPv4 address and an onion by its
/// host; the seconds left are rounded up.
#[test]
fn one_check_per_ip_per_ten_minutes() {
    let mut l = Limits::default();
    let t0 = Instant::now();
    let a = sock("192.0.2.7:8333");
    l.try_start(&a, t0).unwrap();
    l.finish();
    assert_eq!(
        l.try_start(&a, t0 + Duration::from_millis(500)),
        Err(Refusal::TooSoon {
            retry_after_secs: PER_TARGET_SECS
        })
    );
    assert_eq!(
        l.try_start(&a, t0 + Duration::from_secs(PER_TARGET_SECS - 1)),
        Err(Refusal::TooSoon {
            retry_after_secs: 1
        })
    );
    // Another port of the same IP, in either form, is the same target: no
    // sweep of a host's ports.
    for same in ["192.0.2.7:8334", "192.0.2.7:22", "[::ffff:192.0.2.7]:8335"] {
        assert!(
            matches!(l.try_start(&sock(same), t0), Err(Refusal::TooSoon { .. })),
            "{same}"
        );
    }
    // Another IP is not.
    l.try_start(&sock("192.0.2.8:8333"), t0).unwrap();
    l.finish();
    l.try_start(
        &sock("192.0.2.7:8334"),
        t0 + Duration::from_secs(PER_TARGET_SECS),
    )
    .unwrap();
    l.finish();
    // An onion by its host, whatever the port.
    let onion = |port| PeerAddr::Onion {
        host: ONION.into(),
        port,
    };
    l.try_start(&onion(8333), t0).unwrap();
    l.finish();
    assert!(matches!(
        l.try_start(&onion(9333), t0),
        Err(Refusal::TooSoon { .. })
    ));
    // The same limit holds while the first check still dials, and a
    // forgotten target has its turn back.
    let mut l = Limits::default();
    l.try_start(&a, t0).unwrap();
    assert!(matches!(l.try_start(&a, t0), Err(Refusal::TooSoon { .. })));
    l.finish();
    l.forget(&sock("192.0.2.7:9999"));
    l.try_start(&a, t0).unwrap();
}

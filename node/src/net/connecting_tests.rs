use super::*;
use bitcoin::hashes::Hash as _;

fn hash(n: u8) -> BlockHash {
    BlockHash::from_byte_array([n; 32])
}

#[test]
fn a_peer_waits_only_for_the_block_being_connected() {
    let c = Connecting::default();
    assert_eq!(c.defer(1, &hash(1)), Defer::Ended, "none is");
    c.begin(hash(1));
    assert!(c.is(&hash(1)) && !c.is(&hash(2)));
    assert_eq!(c.defer(1, &hash(2)), Defer::Ended, "another block");
    assert_eq!(c.defer(1, &hash(1)), Defer::Waiting);
    assert!(c.take_ready().is_empty(), "nobody is ready before the end");
    assert!(!c.end(&hash(2)), "the end of another block is not its end");
    assert!(c.is(&hash(1)));
    assert!(c.end(&hash(1)));
    assert!(!c.is(&hash(1)));
    assert_eq!(c.take_ready(), HashSet::from([1]));
    assert!(c.take_ready().is_empty(), "taken once");
}

#[test]
fn the_waiting_peers_are_bounded() {
    let c = Connecting::default();
    c.begin(hash(1));
    for id in 0..MAX_WAITING as PeerId {
        assert_eq!(c.defer(id, &hash(1)), Defer::Waiting);
    }
    assert_eq!(c.defer(MAX_WAITING as PeerId, &hash(1)), Defer::Full);
    assert_eq!(c.defer(0, &hash(1)), Defer::Waiting, "waiting already");
    assert_eq!(c.waiting(), MAX_WAITING);
}

#[test]
fn a_peer_that_is_gone_is_not_resumed() {
    let c = Connecting::default();
    c.begin(hash(1));
    c.defer(1, &hash(1));
    c.defer(2, &hash(1));
    c.forget(1);
    assert_eq!(c.waiting(), 1);
    c.end(&hash(1));
    c.forget(2);
    assert!(c.take_ready().is_empty());
    c.begin(hash(2));
    c.defer(3, &hash(2));
    c.forget_all();
    assert!(!c.end(&hash(2)));
}

/// A block taken up with peers still waiting for another: they are resumed.
#[test]
fn the_next_block_does_not_lose_the_peers_waiting() {
    let c = Connecting::default();
    c.begin(hash(1));
    c.defer(1, &hash(1));
    c.begin(hash(2));
    assert_eq!(c.waiting(), 0);
    assert_eq!(c.take_ready(), HashSet::from([1]));
}

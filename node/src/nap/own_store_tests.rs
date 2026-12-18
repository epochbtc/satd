//! A node that both publishes and aggregates: the aggregator takes what its
//! own publisher's store holds ([`Collector::sync_own`]).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use super::aggregate::*;
use super::collect::*;
use super::publisher::encode_signature;
use super::tests::*;
use super::validity::Coin;
use super::*;

const PEER: &str = "203.0.113.5:8333";

/// A chain holding coins `1..=coins` for `signer`.
fn chain_with(signer: &Signer, coins: u8) -> Chain {
    let mut chain = Chain::new();
    for n in 1..=coins {
        chain.coins.insert(
            outpoint(n),
            Coin {
                value: VALUE,
                script_pubkey: signer.spk.clone(),
                height: COIN_HEIGHT,
                coinbase: false,
            },
        );
    }
    chain
}

/// A node's NAP files in a fresh directory, which the test keeps alive.
struct Node {
    _dir: tempfile::TempDir,
    store: PathBuf,
    aggregate: PathBuf,
}

impl Node {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let nap = dir.path().join("nap");
        Node {
            store: nap.join("attestations.dat"),
            aggregate: nap.join("aggregate").join("aggregate.dat"),
            _dir: dir,
        }
    }

    /// Start both roles, as the daemon does: the publisher, then the
    /// aggregator with its store, brought in line before anything else.
    fn start(&self, chain: &Chain) -> (Arc<Publisher>, Collector) {
        self.start_with(chain, DEFAULT_MAX_ATTESTATIONS, Limits::default())
    }

    fn start_with(&self, chain: &Chain, max: usize, limits: Limits) -> (Arc<Publisher>, Collector) {
        let p = Arc::new(Publisher::open(self.store.clone(), chain).unwrap());
        let agg = Aggregate::open_with_max(self.aggregate.clone(), chain, max).unwrap();
        let c = Collector::with_limits(agg, limits).with_own_store(p.clone());
        c.sync_own(chain);
        (p, c)
    }
}

/// `submitnapattestation`, with the aggregator told as the RPC tells it.
fn submit(p: &Publisher, c: &Collector, chain: &Chain, att: &Attestation) -> OwnSync {
    p.submit(chain, &att.message(), &encode_signature(att.signature()))
        .unwrap();
    c.sync_own_key(chain, att.outpoint(), att.key())
}

/// `removenapattestation`, likewise.
fn remove(p: &Publisher, c: &Collector, chain: &Chain, att: &Attestation) -> OwnSync {
    p.remove(att.outpoint(), att.key()).unwrap();
    c.sync_own_key(chain, att.outpoint(), att.key())
}

fn pull(c: &Collector, chain: &Chain, page: Vec<Attestation>) -> Intake {
    c.intake(chain, PEER, page, &mut c.pull_budget(), Instant::now())
}

/// What counts: key, value and source.
fn counting(c: &Collector) -> Vec<(String, String, String)> {
    c.aggregate()
        .counting()
        .into_iter()
        .map(|h| {
            (
                h.attestation.key().to_owned(),
                h.attestation.value().to_owned(),
                h.source,
            )
        })
        .collect()
}

fn row(key: &str, value: &str, source: &str) -> (String, String, String) {
    (key.into(), value.into(), source.into())
}

#[test]
fn a_submitted_attestation_counts_in_the_nodes_own_aggregate() {
    let s = p2wpkh();
    let chain = chain_with(&s, 1);
    let node = Node::new();
    let (p, c) = node.start(&chain);
    let att = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR);
    assert_eq!(
        submit(&p, &c, &chain, &att),
        OwnSync {
            added: 1,
            removed: 0
        }
    );
    assert_eq!(counting(&c), vec![row("k", "yes", OWN_SOURCE)]);
    assert_eq!(c.aggregate().counting()[0].status, Ok(VALUE));
}

#[test]
fn an_attestation_held_locally_and_pulled_counts_once() {
    let s = p2wpkh();
    let chain = chain_with(&s, 2);
    let node = Node::new();
    let (p, c) = node.start(&chain);
    let own_first = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR);
    let peer_first = attest(&chain, &s, outpoint(2), "k", "yes", ANCHOR);

    submit(&p, &c, &chain, &own_first);
    let pulled = pull(&c, &chain, vec![own_first.clone(), peer_first.clone()]);
    assert_eq!((pulled.added, pulled.known), (1, 1));
    assert_eq!(submit(&p, &c, &chain, &peer_first), OwnSync::default());
    assert_eq!(c.sync_own(&chain), OwnSync::default());

    assert_eq!(c.aggregate().len(), 2);
    assert_eq!(
        counting(&c),
        vec![row("k", "yes", OWN_SOURCE), row("k", "yes", PEER)],
        "each keeps the source it was first taken from"
    );
}

#[test]
fn a_removed_attestation_leaves_the_aggregate_unless_a_peer_served_it() {
    let s = p2wpkh();
    let chain = chain_with(&s, 2);
    let node = Node::new();
    let (p, c) = node.start(&chain);
    let own = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR);
    let pulled = attest(&chain, &s, outpoint(2), "k", "yes", ANCHOR);
    pull(&c, &chain, vec![pulled.clone()]);
    submit(&p, &c, &chain, &own);
    submit(&p, &c, &chain, &pulled);
    let before = c.aggregate().changes();

    assert_eq!(
        remove(&p, &c, &chain, &own),
        OwnSync {
            added: 0,
            removed: 1
        }
    );
    assert_eq!(remove(&p, &c, &chain, &pulled), OwnSync::default());
    assert_eq!(
        counting(&c),
        vec![row("k", "yes", PEER)],
        "a copy a peer served is as any collected attestation"
    );
    assert!(
        c.aggregate().changes() > before,
        "a report on the set is computed again"
    );
}

#[test]
fn a_replacement_supersedes_and_a_removal_does_not_bring_the_older_one_back() {
    let s = p2wpkh();
    let chain = chain_with(&s, 1);
    let node = Node::new();
    let (p, c) = node.start(&chain);
    let old = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR - 10);
    let new = attest(&chain, &s, outpoint(1), "k", "no", ANCHOR);
    submit(&p, &c, &chain, &old);
    assert_eq!(submit(&p, &c, &chain, &new).added, 1);
    assert_eq!(counting(&c), vec![row("k", "no", OWN_SOURCE)]);
    assert_eq!(
        c.aggregate().len(),
        2,
        "the predecessor is kept while the anchor is shallow, as for any"
    );

    assert_eq!(remove(&p, &c, &chain, &new).removed, 2);
    assert!(c.aggregate().is_empty());
}

#[test]
fn the_tip_pass_brings_the_set_in_line_with_the_store() {
    let s = p2wpkh();
    let chain = chain_with(&s, 2);
    let node = Node::new();
    let (p, c) = node.start(&chain);
    let kept = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR);
    let gone = attest(&chain, &s, outpoint(2), "k", "yes", ANCHOR);
    // Changes the aggregator was not told of, as when the chain would not
    // hold still for it.
    for att in [&kept, &gone] {
        p.submit(&chain, &att.message(), &encode_signature(att.signature()))
            .unwrap();
    }
    assert!(c.aggregate().is_empty());
    assert_eq!(c.sync_own(&chain).added, 2);
    p.remove(gone.outpoint(), gone.key()).unwrap();
    assert_eq!(
        c.sync_own(&chain),
        OwnSync {
            added: 0,
            removed: 1
        }
    );
    assert_eq!(c.aggregate().all().len(), 1);
    assert_eq!(c.aggregate().all()[0].attestation, kept);
}

#[test]
fn a_restart_neither_counts_twice_nor_brings_back_what_was_removed() {
    let s = p2wpkh();
    let chain = chain_with(&s, 2);
    let node = Node::new();
    let kept = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR);
    let gone = attest(&chain, &s, outpoint(2), "k", "yes", ANCHOR);
    {
        let (p, c) = node.start(&chain);
        submit(&p, &c, &chain, &kept);
        submit(&p, &c, &chain, &gone);
        c.aggregate().save_if_dirty().unwrap();
        // Removed from the store, and the node stops before the aggregate
        // is written again.
        p.remove(gone.outpoint(), gone.key()).unwrap();
    }
    let (_p, c) = node.start(&chain);
    assert_eq!(c.aggregate().len(), 1);
    assert_eq!(counting(&c), vec![row("k", "yes", OWN_SOURCE)]);
    assert_eq!(c.aggregate().all()[0].attestation, kept);

    // And without the aggregate's file, the store alone fills the set.
    c.aggregate().save_if_dirty().unwrap();
    drop(c);
    std::fs::remove_file(&node.aggregate).unwrap();
    let (_p, c) = node.start(&chain);
    assert_eq!(counting(&c), vec![row("k", "yes", OWN_SOURCE)]);
}

#[test]
fn a_removed_attestation_still_waiting_for_the_chain_is_dropped_too() {
    let s = p2wpkh();
    let chain = chain_with(&s, 1);
    let node = Node::new();
    let att = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR);
    {
        let (p, c) = node.start(&chain);
        submit(&p, &c, &chain, &att);
        c.aggregate().save_if_dirty().unwrap();
        p.remove(att.outpoint(), att.key()).unwrap();
    }
    // The node comes back behind the coin: the aggregate cannot judge what
    // its file holds yet.
    let mut behind = chain_with(&s, 0);
    behind.tip = COIN_HEIGHT - 1;
    let p = Arc::new(Publisher::open(node.store.clone(), &behind).unwrap());
    let agg = Aggregate::open(node.aggregate.clone(), &behind).unwrap();
    assert_eq!(pending_len(&agg), 1);
    let c = Collector::new(agg).with_own_store(p);
    assert_eq!(c.sync_own(&behind).removed, 1);
    assert_eq!(pending_len(c.aggregate()), 0);
    c.aggregate().on_tip(&chain);
    assert!(c.aggregate().is_empty());
}

#[test]
fn the_aggregators_limits_apply_to_the_own_store() {
    let s = p2wpkh();
    let chain = chain_with(&s, 2);
    let node = Node::new();
    let (p, c) = node.start_with(&chain, 1, Limits::default());
    let first = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR);
    let second = attest(&chain, &s, outpoint(2), "k", "yes", ANCHOR);
    assert_eq!(submit(&p, &c, &chain, &first).added, 1);
    assert_eq!(
        submit(&p, &c, &chain, &second).added,
        0,
        "the set is at its most attestations"
    );
    assert_eq!(c.aggregate().len(), 1);
    // Room made, the next tip's pass takes it.
    remove(&p, &c, &chain, &first);
    assert_eq!(c.sync_own(&chain).added, 1);
    assert_eq!(c.aggregate().all()[0].attestation, second);
}

#[test]
fn an_own_attestation_the_chain_refuses_is_not_taken() {
    let s = p2wpkh();
    let chain = chain_with(&s, 1);
    let node = Node::new();
    let (p, c) = node.start(&chain);
    let att = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR);
    p.submit(&chain, &att.message(), &encode_signature(att.signature()))
        .unwrap();
    // The aggregator judges at its own read of the chain: on a fork without
    // the anchor it passes the attestation over, as it would a pulled one,
    // and takes it once the anchor is back.
    let mut forked = chain_with(&s, 1);
    forked.fork_at = ANCHOR;
    assert_eq!(c.sync_own(&forked), OwnSync::default());
    assert!(c.aggregate().is_empty());
    assert_eq!(c.sync_own(&chain).added, 1);
}

#[test]
fn the_own_store_spends_no_verification_budget_and_is_never_deferred() {
    let s = p2wpkh();
    let chain = chain_with(&s, 2);
    let node = Node::new();
    let none = Limits {
        hourly_verifications: 0,
        ..Limits::default()
    };
    let (p, c) = node.start_with(&chain, DEFAULT_MAX_ATTESTATIONS, none);
    let own = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR);
    assert_eq!(
        submit(&p, &c, &chain, &own).added,
        1,
        "the publisher verified it"
    );
    let pulled = attest(&chain, &s, outpoint(2), "k", "yes", ANCHOR);
    assert_eq!(pull(&c, &chain, vec![pulled]).deferred, 1);
    assert_eq!(c.deferred_len(), 1, "only the pulled one waits");
}

#[test]
fn a_node_with_one_role_is_unchanged() {
    let s = p2wpkh();
    let chain = chain_with(&s, 1);
    let node = Node::new();
    let agg = Aggregate::open(node.aggregate.clone(), &chain).unwrap();
    let c = Collector::new(agg);
    let att = attest(&chain, &s, outpoint(1), "k", "yes", ANCHOR);
    // An entry another run left under the own source stays: there is no
    // store to hold it against.
    c.aggregate().insert(
        att.clone(),
        Default::default(),
        OWN_SOURCE.into(),
        Ok(VALUE),
    );
    assert_eq!(c.sync_own(&chain), OwnSync::default());
    assert_eq!(
        c.sync_own_key(&chain, att.outpoint(), att.key()),
        OwnSync::default()
    );
    assert_eq!(c.aggregate().len(), 1);
}

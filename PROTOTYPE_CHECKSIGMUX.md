# CHECKSIGMUX prototype (branch `prototype/checksigmux`)

This branch carries a prototype implementation of two draft proposals for
Bitcoin's move to new signature schemes:

- **P2MR**, BIP 360 (draft v0.13.0, `bitcoin/bips` commit
  `59520473c15be207f36155a0c83f0351de260436`): a SegWit version 2 output
  committing to a Merkle root of tapscript leaves, with no key path.
- **CHECKSIGMUX**, leaf version `0xc2` (pqc-workgroup draft v0.0.1,
  `pqc-workgroup/CHECKSIGMUX` commit
  `ae38afd094107eb123dd9c947f541d47a7c3be413029e9520d0975c62ff2df18`): a
  tapscript leaf version in which every public key starts with a flag byte
  naming its signature scheme, so one set of signature opcodes serves any
  number of schemes.

Behind CHECKSIGMUX's flag byte the branch puts signature schemes taken from
several independent proposals: BIP 340 Schnorr (flag `0x02`, as the draft
defines it), SHRINCS, P-521, reardencode's bk383 and bk511, and Finney-512.
The draft assigns only `0x02`. Every other flag this branch uses is a
placeholder in `0xE0`–`0xEF`, chosen here, and not a proposal for the
final value.

| Flag | Scheme | Key data | Signature data | Cost | Specification |
|---|---|---|---|---|---|
| `0x02` | BIP 340 Schnorr | 32 | 64 | 50 | `schnorr-bip340.mediawiki`, CHECKSIGMUX `ae38afd0` |
| `0xE0` (placeholder) | bk383 Schnorr | 48 | 96 | 147 | `bip-bk-schnorr`, `bip-bk-tapscript`, rbitcoin-org/bips `cd00adba` |
| `0xE1` (placeholder) | bk511 Schnorr | 64 | 128 | 195 | same |
| `0xE2` (placeholder) | Finney-512 Schnorr | 64 | 128 | 190 | "The Big Beautiful Curve" v0.4.1, shocknet-justin/bips `813866b6` |
| `0xE3` (placeholder) | P-521 ECDSA, SHA-512 | 67 (SEC1 compressed) | 132 (`r \|\| s`) | 204 (provisional) | No draft; choices below |
| `0xE4` (placeholder) | SHRINCS | 48 | 548–5,777 | 75 stateful, 750 stateless | SHRINCS v0.2.0 (bitcoin/bips#2407 `7bfbd444`) through `bip-checkshrincs` (rbitcoin-org/bips `cd00adba`) |

Sizes are bytes, after the flag and before the `hash_type` byte. Each cost
is the proposal's own per-check figure, except P-521's.

No draft specifies P-521 for a script. The 7 December design names the
curve only. This branch uses ECDSA with SHA-512, a compressed key, a
fixed-size `r || s` signature, and accepts either `s` (plain ECDSA, as
hardware produces it). Its cost of 204 is the most a check may charge
without an n-of-n script exhausting its own budget, the cap
`bip-bk-tapscript` applies to its weights. Measured the way that draft
measures (50 times the verification time relative to BIP 340), the RustCrypto
`p521` crate would need about 844, more than a one-key spend's whole budget.

SHRINCS under CHECKSIGMUX follows `bip-checkshrincs`, the only draft that
puts it in a script: the context `bitcoin/tapscript` and its costs. The
`key_version` is the flag, as CHECKSIGMUX requires. The pinned SHRINCS
specification ships no test vectors yet; the tests use the reference
implementation's vectors as the `shrincs` crate carries them. The three curves share one verifier,
`consensus/src/mux/weierstrass.rs`, which takes each curve as constants.

## What this is not

- **Not a proposal.** The branch implements other people's drafts as they
  stand at the commits above. It endorses none of the schemes, and none of
  the drafts' choices are changed. Where implementing a draft showed a
  problem, the problem is reported to its authors, not patched here.
- **Not audited cryptography.** The curve verifiers on this branch are
  written for the prototype and checked only against each proposal's
  published test vectors. Do not use them anywhere that matters.
- **Not for any network but regtest.** The rules are enforced only on
  regtest, from genesis, and only when the node is started with
  `-test=checksigmux`. There is no deployment, no version-bits signalling
  and no activation height.
- **Not in a satd release.** Whether any of it ever ships is undecided.

## Running it

```sh
satd -regtest -test=checksigmux -consensus=rust
```

`-test=checksigmux` requires `-consensus=rust`. The prototype's rules exist
only in satd's Rust script interpreter. Bitcoin Core's interpreter, which
satd runs as a shadow engine by default, treats a SegWit version 2 spend as
valid without checking it, so the two engines would disagree on every
invalid spend. The node refuses to start with the switch under any other
engine.

### Choosing the schemes a node relays

```sh
satd -regtest -test=checksigmux -consensus=rust -checksigmuxrelay=bip340,shrincs
```

`-checksigmuxrelay` names the signature schemes the node relays and mines:
`bip340`, `bk383`, `bk511`, `finney512`, `p521`, `shrincs`, or `none`. It
can be given more than once or as a comma-separated list. Without it the
node relays every defined scheme. A spend that checks a signature under
another scheme is refused from the mempool with
`CHECKSIGMUX signature scheme not relayed by this node`, so the node's
block templates never include it. A block that contains one is still valid.
This is the part of "each node chooses its schemes" that can work: the
choice is relay policy, not consensus. An empty signature is never refused,
since it checks nothing. A reserved flag stays non-standard on its own
rule.

Without the switch the branch behaves as satd's master does: version 2
outputs and leaf version `0xc2` are unknown upgrade hooks, valid unchecked
and non-standard to spend.

## Walkthrough

`sat-cli mux` builds and signs CHECKSIGMUX spends offline (regtest only).
Secrets are given as `SCHEME:HEX` on the command line, which is acceptable
only for throwaway regtest keys.

```sh
# CHECKSIGMUX keys (flag, then the scheme's key)
sat-cli -regtest mux key bip340:<32 bytes> p521:<66 bytes> shrincs:<48-byte seed>

# A P2MR output: one 0xc2 leaf per argument
sat-cli -regtest mux tree "pk(<KEY>)" "multi_a(2,<KEY1>,<KEY2>,<KEY3>)"
sat-cli -regtest generatetoaddress 1 <address>

# Sign a leaf spend; keys without a secret get an empty signature
sat-cli -regtest mux sign <unsigned tx hex> --prevout <scriptPubKey>:<sats> \
    --script <leaf script> --control <control block> \
    --secret p521:<...> --secret shrincs:<...> --shrincs-state 0
sat-cli -regtest sendrawtransaction <hex>
```

`satd/tests/checksigmux.rs` runs this end to end. One output carries a
leaf per scheme and a 2-of-3 over P-521, SHRINCS and bk383, and every leaf
is spent, relayed and mined.

## Vectors

- `consensus/test-data/checksigmux_spend_vectors.json`: 30 whole-transaction
  spends, each with this interpreter's result. Every scheme has a valid
  spend, a changed signature, hash type `0x00`, and a signature over
  `key_version` 0 in place of the flag; the 2-of-3 has two signers, then
  one. The test that writes the file (`consensus/tests/mux_export.rs`)
  checks it is current.
- The signature message matches the vectors proposed in
  pqc-workgroup/CHECKSIGMUX#25 (`consensus/tests/mux_sigmsg_vectors.rs`).

## Measurements

`consensus/tests/mux_measure.rs` (ignored; run it in release mode) measures:
- each scheme's verification time against BIP 340 through libsecp256k1;
- the slowest block each scheme's cost allows, with one signature checked
  again and again;
- the two denial-of-service cases the CHECKSIGMUX draft names for
  6,000-byte elements: repeated hashing, and duplication to the stack
  limit. This interpreter has neither the hash cache nor the copy-on-write
  stack the draft relies on.

The `checksigmux-measure` workflow runs it on a GitHub-hosted runner and
puts the tables in the job summary. Those are the published figures. The
bk and Finney-512 verifiers here are one generic short-Weierstrass
implementation, far slower than an optimised library. Their worst-case
blocks therefore overstate what those curves would cost in a real
implementation. They show what the costs assume.

## Layout

The prototype adds two script flags outside Bitcoin Core's set,
`VERIFY_P2MR` and `VERIFY_CHECKSIGMUX` (`consensus/src/flags.rs`), which
the node sets on regtest under the switch, and one policy flag,
`VERIFY_CHECKSIGMUX_RELAY`, which only the mempool's checks carry
(`node/src/validation/checksigmux.rs`). The rules themselves live in the
`consensus` crate, beside taproot's.

## Status

| Part | State |
|---|---|
| Switch, regtest and engine guards | done |
| P2MR outputs and spends | done |
| Leaf version `0xc2`, flag `0x02` | done |
| bk383, bk511, Finney-512 | done |
| P-521, SHRINCS | done |
| Relay and mining policy by flag | done |
| Regtest walkthrough tooling | done |
| Measurements | done |

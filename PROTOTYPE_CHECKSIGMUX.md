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

Sizes are bytes, after the flag and before the `hash_type` byte. Each cost
is the proposal's own per-check figure. The three curves share one verifier,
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

Without the switch the branch behaves as satd's master does: version 2
outputs and leaf version `0xc2` are unknown upgrade hooks, valid unchecked
and non-standard to spend.

## Layout

The prototype adds two script flags outside Bitcoin Core's set,
`VERIFY_P2MR` and `VERIFY_CHECKSIGMUX` (`consensus/src/flags.rs`), which
the node sets on regtest under the switch
(`node/src/validation/checksigmux.rs`). The rules themselves live in the
`consensus` crate, beside taproot's.

## Status

| Part | State |
|---|---|
| Switch, regtest and engine guards | done |
| P2MR outputs and spends | done |
| Leaf version `0xc2`, flag `0x02` | done |
| bk383, bk511, Finney-512 | done |
| P-521, SHRINCS | to do |
| Relay and mining policy by flag | to do |
| Regtest walkthrough tooling | to do |
| Measurements | to do |

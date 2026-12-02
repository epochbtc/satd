# BIP 54 test vectors

The four files here are BIP 54's test vectors, unchanged except for zstd
compression:

| File | Source |
|---|---|
| `coinbases.json.zst` | `bip-0054/test_vectors/coinbases.json` |
| `sigops.json.zst` | `bip-0054/test_vectors/sigops.json` |
| `timestamps.json.zst` | `bip-0054/test_vectors/timestamps.json` |
| `txsize.json.zst` | `bip-0054/test_vectors/txsize.json` |

Source: <https://github.com/bitcoin/bips/tree/b58f8ef865dfb0768a5582905e4718d0f9e03076/bip-0054/test_vectors>
(bitcoin/bips commit `b58f8ef865dfb0768a5582905e4718d0f9e03076`). The
format of each file is described in that directory's `README.md`.

The vectors are mainnet headers, blocks and transactions, meant to be
checked with BIP 54 enforced from genesis. `node/src/validation/bip54_vectors_tests.rs`
runs them on mainnet parameters with BIP 54 forced on, and again with it off;
`node/src/chain/connect_bip54_tests.rs` runs the transaction vectors through
`connect_block` on testnet5 (BIP 54) and regtest (no BIP 54).

To check a file against its source:

```sh
zstd -dc sigops.json.zst | git hash-object --stdin
# compare with the blob sha of the file at the commit above
```

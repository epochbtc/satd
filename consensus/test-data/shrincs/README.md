# Upstream SHRINCS fixtures

`signatures.csv` contains the `pubkey`, `message`, `ctx`, and `signature`
columns from `signatures_valid.csv`, with LF line endings and no private inputs.
The rows are in the original order. These fixtures are derived from the
CC0-1.0-or-MIT [Python reference] (used under CC0-1.0).

To regenerate, run `python3 gen_test_vectors.py` from a checkout of the pinned
revision, then select those four columns. Before selecting columns, check that
the SHA-256 of `test_vectors/signatures_valid.csv` matches the upstream tracked
`test_vectors/signatures_valid.csv.fp`:

```text
d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a
```

`stateful_deep.csv` is an additional fixture from that same reference. Use the
`00ff` structure row from `keygen.csv` and call `shrincs_sign` with message
`b"deep stateful path"`, context `b"fxmss"`, that row's secret key, state counter
`254`, and `opt_rand=None`. The Python verifier accepts the resulting depth-255
signature. Save only the same four public columns as above.

`keygen.csv` is the upstream `test_vectors/keygen.csv` with LF line endings.
All seeds and secret keys in it are public test data. Before line-ending
normalization, the file matches the tracked `keygen.csv.fp`:

```text
bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a
```

`keygen_depth_zero.csv` uses the same columns and the same pinned reference.
Call `shrincs_keygen(bytes(range(48)), bytes([shape, 0]))` for each shape (`0`
then `1`) and hex-encode the seed, structure, secret key, and public key.

`interop.csv` adds a balanced signature with a two-byte leaf index and a
255-byte context, plus stateful and stateless signatures over a binary message
and context. The stateless case exercises fallback after stateful exhaustion.
The generator verifies all three signatures in Python before emitting them:

```sh
python3 tests/data/gen_interop.py /path/to/pinned/shrincs-bip > tests/data/interop.csv
```

[Python reference]: https://github.com/SHRINCS/shrincs-bip/tree/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8

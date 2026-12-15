//! The CHECKSIGMUX prototype's curve schemes against each proposal's own
//! published vectors, copied unchanged:
//!
//! - `test-data/bk_schnorr_vectors.csv`: `bip-bk-schnorr/test-vectors.csv`,
//!   rbitcoin-org/bips at cd00adbae6267837f5cd4e0f5fc327e6d12e9c47
//!   (BSD-2-Clause), 16 vectors each for bk383 and bk511;
//! - `test-data/finney512_vectors.json`: `bip-big-beautiful-curve/vectors.json`,
//!   shocknet-justin/bips at 813866b65beaf336271f89a00cb0415ebe152268
//!   (BSD-2-Clause), 8 signature cases and 3 spends;
//! - `test-data/p521_ecdsa_sha512_fips186.json`: the 15 FIPS 186-4 SigGen
//!   vectors for P-521 with SHA-512, as the RustCrypto `p521` crate 0.14.1
//!   carries them;
//! - `test-data/shrincs/`: the `shrincs` crate 0.2.0's fixtures from the
//!   SHRINCS reference implementation (see its README).
//!
//! Verification must give each vector's result. Where a vector has the
//! secret key, the test-only signer must also reproduce the published
//! public key and signature byte for byte.

use consensus::mux::{bk, finney, p521, shrincs};

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

#[test]
fn bk_schnorr_vectors() {
    let data = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-data/bk_schnorr_vectors.csv"
    ))
    .unwrap();
    let mut checked = [0usize; 2];
    let mut signed = 0;
    for line in data.lines().skip(1) {
        // curve,index,secret key,public key,aux_rand,message,signature,
        // verification result,comment (only the comment may hold commas)
        let f: Vec<&str> = line.splitn(9, ',').collect();
        let (sk, pk, aux, msg, sig) = (hex(f[2]), hex(f[3]), hex(f[4]), hex(f[5]), hex(f[6]));
        let want = match f[7] {
            "TRUE" => true,
            "FALSE" => false,
            other => panic!("{other}"),
        };
        let name = format!("{} {} ({})", f[0], f[1], f[8]);
        let (got, pubkey, sig_again) = match f[0] {
            "BK383" => {
                checked[0] += 1;
                let c = bk::bk383();
                (
                    c.verify(&pk, &msg, &sig),
                    (!sk.is_empty()).then(|| c.public_key(&sk)),
                    (!sk.is_empty() && want).then(|| c.sign(&sk, &msg, &aux.try_into().unwrap())),
                )
            }
            "BK511" => {
                checked[1] += 1;
                let c = bk::bk511();
                (
                    c.verify(&pk, &msg, &sig),
                    (!sk.is_empty()).then(|| c.public_key(&sk)),
                    (!sk.is_empty() && want).then(|| c.sign(&sk, &msg, &aux.try_into().unwrap())),
                )
            }
            other => panic!("unknown curve {other}"),
        };
        assert_eq!(got, want, "{name}");
        if want {
            assert_eq!(pubkey, Some(Some(pk.clone())), "{name}: public key");
            assert_eq!(sig_again, Some(Some(sig.clone())), "{name}: signature");
            signed += 1;
        }
    }
    assert_eq!(checked, [16, 16]);
    assert_eq!(signed, 10);
}

#[test]
fn finney512_vectors() {
    let data: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-data/finney512_vectors.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let s = |v: &serde_json::Value| hex(v.as_str().unwrap());

    // The generator.
    let g = finney::curve().g();
    let gx = consensus::mux::weierstrass::to_be_bytes(&g.x);
    let gy = consensus::mux::weierstrass::to_be_bytes(&g.y);
    assert_eq!(
        (gx, gy),
        (s(&data["generator"]["x"]), s(&data["generator"]["y"]))
    );

    // Signature cases.
    let sigs = &data["signatures"];
    let sk: [u8; 64] = s(&sigs["secret"]).try_into().unwrap();
    let aux: [u8; 64] = s(&sigs["aux"]).try_into().unwrap();
    let cases = sigs["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let (pk, msg, sig) = (
            s(&case["pubkey"]),
            s(&case["message"]),
            s(&case["signature"]),
        );
        let want = case["valid"].as_bool().unwrap();
        let name = case["comment"].as_str().unwrap();
        assert_eq!(finney::verify(&pk, &msg, &sig), want, "{name}");
        if want {
            assert_eq!(
                finney::public_key(&sk),
                Some(pk.clone()),
                "{name}: public key"
            );
            assert_eq!(
                finney::sign(&sk, &msg, &aux),
                Some(sig),
                "{name}: signature"
            );
        }
    }

    // Spends: the witness signature over the published digest. (The
    // output type, SegWit v3, is not part of the prototype; only the
    // signature scheme is used, under CHECKSIGMUX.)
    let spends = data["spends"].as_array().unwrap();
    assert_eq!(spends.len(), 3);
    for spend in spends {
        let name = spend["comment"].as_str().unwrap();
        let pk = s(&spend["pubkey"]);
        let digest = s(&spend["sighash"]);
        let sig = hex(spend["witness"][0].as_str().unwrap());
        let sk: [u8; 64] = s(&spend["secret"]).try_into().unwrap();
        assert_eq!(finney::public_key(&sk), Some(pk.clone()), "{name}");
        assert!(finney::verify(&pk, &digest, &sig[..128]), "{name}");
        let mut other = digest.clone();
        other[0] ^= 1;
        assert!(!finney::verify(&pk, &other, &sig[..128]), "{name}");
    }
}

/// `a − b` for big-endian byte strings of one length, `a ≥ b`.
fn sub_be(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len()];
    let mut borrow = 0i16;
    for i in (0..a.len()).rev() {
        let d = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = i16::from(d < 0);
        out[i] = (d + 256 * borrow) as u8;
    }
    assert_eq!(borrow, 0);
    out
}

#[test]
fn p521_fips186_vectors() {
    let data: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-data/p521_ecdsa_sha512_fips186.json"
        ))
        .unwrap(),
    )
    .unwrap();
    // The group order n of P-521.
    let n = hex(
        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    );
    assert_eq!(n.len(), 66);
    let vectors = data["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 15);
    for (i, v) in vectors.iter().enumerate() {
        let f = |k: &str| hex(v[k].as_str().unwrap());
        let (z, qx, qy, r, s) = (f("m"), f("q_x"), f("q_y"), f("r"), f("s"));
        let parity = 0x02 | (qy[65] & 1);
        let pk = [&[parity][..], &qx].concat();
        let sig = [&r[..], &s].concat();
        assert!(p521::verify_prehash(&pk, &z, &sig), "vector {i}");

        // The other s, n − s, is valid too: plain ECDSA (user, 2026-12-14).
        let high = [&r[..], &sub_be(&n, &s)].concat();
        assert!(p521::verify_prehash(&pk, &z, &high), "vector {i}: n − s");

        // A changed digest, the wrong parity, an uncompressed key, DER-sized
        // or truncated signatures all fail.
        let mut z2 = z.clone();
        z2[0] ^= 1;
        assert!(!p521::verify_prehash(&pk, &z2, &sig), "vector {i}");
        let flipped = [&[parity ^ 1][..], &qx].concat();
        assert!(!p521::verify_prehash(&flipped, &z, &sig), "vector {i}");
        let uncompressed = [&[0x04][..], &qx, &qy].concat();
        assert!(!p521::verify_prehash(&uncompressed, &z, &sig), "vector {i}");
        assert!(!p521::verify_prehash(&pk, &z, &sig[..131]), "vector {i}");
        assert!(
            !p521::verify_prehash(&pk, &z, &[&sig[..], &[0]].concat()),
            "vector {i}"
        );
    }
}

fn shrincs_rows(name: &str) -> Vec<Vec<Vec<u8>>> {
    std::fs::read_to_string(format!(
        "{}/test-data/shrincs/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
    .lines()
    .skip(1)
    .map(|l| l.split(',').map(hex).collect())
    .collect()
}

#[test]
fn shrincs_reference_fixtures() {
    // pubkey, message, ctx, signature: the crate's `verify` must accept each,
    // and refuse it with one byte changed. These fixtures use their own
    // contexts; the prototype's wrapper fixes the context to
    // "bitcoin/tapscript", so they go to the crate directly.
    let mut count = 0;
    for file in ["signatures.csv", "interop.csv", "stateful_deep.csv"] {
        for row in shrincs_rows(file) {
            let (pk, msg, ctx, sig) = (&row[0], &row[1], &row[2], &row[3]);
            assert!(::shrincs::verify(msg, sig, ctx, pk), "{file}");
            let mut bad = sig.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(!::shrincs::verify(msg, &bad, ctx, pk), "{file}");
            count += 1;
            // The cost follows the indicator byte.
            let want = if sig[0] == 255 { 750 } else { 75 };
            assert_eq!(shrincs::cost(sig), want);
        }
    }
    assert_eq!(count, 10);
}

#[test]
fn shrincs_wrapper_binds_the_tapscript_context_and_the_key_size() {
    let kp = ::shrincs::keygen(
        &[0x25; 48],
        ::shrincs::TreeStructure::Unbalanced { depth: 2 },
    )
    .unwrap();
    let msg = [7u8; 32];
    let sig = ::shrincs::sign(&msg, shrincs::CONTEXT, &kp.secret, Some(0), None).unwrap();
    let sig = sig.as_bytes();
    assert_eq!(sig.len(), shrincs::SIG_MIN);
    assert!(shrincs::verify(&kp.public, &msg, sig));
    // Signed under another context: refused.
    let other = ::shrincs::sign(&msg, b"", &kp.secret, Some(1), None).unwrap();
    assert!(!shrincs::verify(&kp.public, &msg, other.as_bytes()));
    // A key of another size: refused.
    assert!(!shrincs::verify(
        &[&kp.public[..], &[0]].concat(),
        &msg,
        sig
    ));
}

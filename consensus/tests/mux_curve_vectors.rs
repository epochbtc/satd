//! The CHECKSIGMUX prototype's curve schemes against each proposal's own
//! published vectors, copied unchanged:
//!
//! - `test-data/bk_schnorr_vectors.csv`: `bip-bk-schnorr/test-vectors.csv`,
//!   rbitcoin-org/bips at cd00adbae6267837f5cd4e0f5fc327e6d12e9c47
//!   (BSD-2-Clause), 16 vectors each for bk383 and bk511;
//! - `test-data/finney512_vectors.json`: `bip-big-beautiful-curve/vectors.json`,
//!   shocknet-justin/bips at 813866b65beaf336271f89a00cb0415ebe152268
//!   (BSD-2-Clause), 8 signature cases and 3 spends.
//!
//! Verification must give each vector's result. Where a vector has the
//! secret key, the test-only signer must also reproduce the published
//! public key and signature byte for byte.

use consensus::mux::{bk, finney};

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

//! Verification time of each CHECKSIGMUX prototype scheme relative to
//! BIP 340 (libsecp256k1, through rust-secp256k1), key parsing included.
//! Ignored by default; run in release mode:
//!
//! ```sh
//! cargo test --release -p consensus --test mux_verify_times -- --ignored --nocapture
//! ```
//!
//! P-521's provisional cost is `ceil(50 × ratio)` from this measurement, the
//! method `bip-bk-tapscript` uses for its weights.

use std::hint::black_box;
use std::time::Instant;

use bitcoin::secp256k1::{Keypair, Message, Secp256k1, XOnlyPublicKey, schnorr};
use consensus::mux::{bk, finney, p521, shrincs};

const MSG: [u8; 32] = [0x5a; 32];

/// Mean nanoseconds per call over enough calls to take about half a second.
fn time(mut f: impl FnMut() -> bool) -> f64 {
    assert!(f(), "the signature must verify");
    let mut n = 1u32;
    loop {
        let start = Instant::now();
        for _ in 0..n {
            black_box(f());
        }
        let elapsed = start.elapsed();
        if elapsed.as_millis() >= 500 {
            return elapsed.as_nanos() as f64 / f64::from(n);
        }
        n *= 2;
    }
}

#[test]
#[ignore]
fn verify_times_relative_to_bip340() {
    let secp = Secp256k1::new();
    let kp = Keypair::from_seckey_slice(&secp, &[0x11; 32]).unwrap();
    let xonly = kp.x_only_public_key().0.serialize();
    let sig = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(MSG), &kp)
        .as_ref()
        .to_vec();
    let verifier = Secp256k1::verification_only();
    let base = time(|| {
        let key = XOnlyPublicKey::from_slice(&xonly).unwrap();
        let sig = schnorr::Signature::from_slice(&sig).unwrap();
        verifier
            .verify_schnorr(&sig, &Message::from_digest(MSG), &key)
            .is_ok()
    });

    let mut rows: Vec<(&str, f64)> = Vec::new();

    let sk383 = [0x21; 48];
    let (pk, sig) = (
        bk::bk383().public_key(&sk383).unwrap(),
        bk::bk383().sign(&sk383, &MSG, &[0; 32]).unwrap(),
    );
    rows.push(("bk383", time(|| bk::bk383().verify(&pk, &MSG, &sig))));

    let sk511 = [0x22; 64];
    let (pk, sig) = (
        bk::bk511().public_key(&sk511).unwrap(),
        bk::bk511().sign(&sk511, &MSG, &[0; 32]).unwrap(),
    );
    rows.push(("bk511", time(|| bk::bk511().verify(&pk, &MSG, &sig))));

    let skf = [0x23; 64];
    let (pk, sig) = (
        finney::public_key(&skf).unwrap(),
        finney::sign(&skf, &MSG, &[0; 64]).unwrap(),
    );
    rows.push(("finney512", time(|| finney::verify(&pk, &MSG, &sig))));

    {
        use ::p521::ecdsa::signature::Signer as _;
        let mut d = [0x24u8; 66];
        d[0] = 0x00;
        let sk = ::p521::ecdsa::SigningKey::from_slice(&d).unwrap();
        let pk = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
        let sig: ::p521::ecdsa::Signature = sk.sign(&MSG);
        let sig = sig.to_bytes().to_vec();
        rows.push(("p521", time(|| p521::verify(&pk, &MSG, &sig))));
    }

    {
        let kp = ::shrincs::keygen(
            &[0x25; 48],
            ::shrincs::TreeStructure::Unbalanced { depth: 4 },
        )
        .unwrap();
        let sk = &kp.secret;
        let pk = kp.public.to_vec();
        let stateful = ::shrincs::sign(&MSG, shrincs::CONTEXT, sk, Some(0), None).unwrap();
        let stateful = stateful.as_bytes().to_vec();
        rows.push((
            "shrincs stateful",
            time(|| shrincs::verify(&pk, &MSG, &stateful)),
        ));
        let stateless = ::shrincs::sign(&MSG, shrincs::CONTEXT, sk, None, None).unwrap();
        let stateless = stateless.as_bytes().to_vec();
        rows.push((
            "shrincs stateless",
            time(|| shrincs::verify(&pk, &MSG, &stateless)),
        ));
    }

    println!("bip340 (libsecp256k1): {base:.0} ns");
    for (name, ns) in rows {
        let ratio = ns / base;
        println!(
            "{name}: {ns:.0} ns, {ratio:.2}x, 50x ratio = {:.1}",
            50.0 * ratio
        );
    }
}

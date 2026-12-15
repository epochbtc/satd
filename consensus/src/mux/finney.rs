//! Finney-512 Schnorr signatures: "The Big Beautiful Curve" draft BIP,
//! version 0.4.1 (shocknet-justin/bips, branch bip-big-beautiful-curve, at
//! 813866b65beaf336271f89a00cb0415ebe152268, BSD-2-Clause), on the curve of
//! Roasbeef/finneycurves at 41a059df945280752bc9578a394bfcdfa5e3d534.
//!
//! BIP 340 with every size doubled and SHA-512 in the signature: 64-byte
//! x-only keys (even `y`), 128-byte signatures `x(R) || s`.

use std::sync::OnceLock;

use crypto_bigint::{U512, Uint};
use sha2::{Digest, Sha512};

use super::weierstrass::{Curve, to_be_bytes};

type C = Curve<{ U512::LIMBS }>;

/// `y² = x³ + 7`, `p = 2^512 − 314258493`, `G = lift_x(2)`.
pub fn curve() -> &'static C {
    static CURVE: OnceLock<C> = OnceLock::new();
    CURVE.get_or_init(|| {
        Curve::new(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed44cbc3",
            7,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedd2794cdfcf7475fffe2f922d0c8587e7602d68aa9a8c11986d52c874fa9b077",
            "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
            "53bc462c8af1c5d62098452ac975a06c798d8c3dd42a932a2d374c5aad56c4b98fa5d711260d7e512638b64251cf3b6fca419413c12543cbdcc79b77896b4de2",
        )
    })
}

/// `hash512_tag(x)` as an integer mod `n`.
fn hash_to_scalar(tag: &str, x: &[&[u8]]) -> Uint<{ U512::LIMBS }> {
    let t = Sha512::digest(tag.as_bytes());
    let mut h = Sha512::new();
    h.update(t);
    h.update(t);
    for part in x {
        h.update(part);
    }
    curve().reduce_once(&Uint::from_be_slice(&h.finalize()))
}

/// `Verify(P, m, sig)`.
pub fn verify(pk: &[u8], m: &[u8], sig: &[u8]) -> bool {
    let c = curve();
    // P is 64 bytes, sig 128.
    if pk.len() != 64 || sig.len() != 128 {
        return false;
    }
    // Q = lift_x(int(P)).
    let Some(q) = c.lift(&Uint::from_be_slice(pk), false) else {
        return false;
    };
    // r < p, s < n.
    let r = Uint::from_be_slice(&sig[..64]);
    let s = Uint::from_be_slice(&sig[64..]);
    if r >= *c.p() || s >= *c.n() {
        return false;
    }
    let e = hash_to_scalar("Finney512/challenge", &[&sig[..64], pk, m]);
    // R = s·G − e·Q: not infinity, even y, x(R) = r.
    match c.mul2(&s, &c.scalar_neg(&e), &q) {
        Some(rp) => !rp.y_is_odd() && rp.x == r,
        None => false,
    }
}

/// The x-only public key of a secret key, for tests and tooling.
pub fn public_key(sk: &[u8; 64]) -> Option<Vec<u8>> {
    let d = secret(sk)?;
    Some(to_be_bytes(&curve().mul_g(&d)?.x))
}

fn secret(sk: &[u8; 64]) -> Option<Uint<{ U512::LIMBS }>> {
    let d = Uint::from_be_slice(sk);
    (d != Uint::ZERO && d < *curve().n()).then_some(d)
}

/// Signing per the draft, for tests and tooling: variable time, never for a
/// real key.
pub fn sign(sk: &[u8; 64], m: &[u8], aux: &[u8; 64]) -> Option<Vec<u8>> {
    let c = curve();
    let d0 = secret(sk)?;
    let q = c.mul_g(&d0)?;
    let pk = to_be_bytes(&q.x);
    let d = if q.y_is_odd() { c.scalar_neg(&d0) } else { d0 };
    let mask = {
        let t = Sha512::digest(b"Finney512/aux");
        let mut h = Sha512::new();
        h.update(t);
        h.update(t);
        h.update(aux);
        h.finalize()
    };
    let t: Vec<u8> = to_be_bytes(&d)
        .iter()
        .zip(mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let k0 = hash_to_scalar("Finney512/nonce", &[&t, &pk, m]);
    if k0 == Uint::ZERO {
        return None;
    }
    let r = c.mul_g(&k0)?;
    let k = if r.y_is_odd() { c.scalar_neg(&k0) } else { k0 };
    let rx = to_be_bytes(&r.x);
    let e = hash_to_scalar("Finney512/challenge", &[&rx, &pk, m]);
    let s = c.scalar_mul_add(&k, &e, &d);
    let sig = [rx, to_be_bytes(&s)].concat();
    verify(&pk, m, &sig).then_some(sig)
}

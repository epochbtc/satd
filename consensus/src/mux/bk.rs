//! bk383 and bk511 Schnorr signatures (`bip-bk-curves`, `bip-bk-schnorr`;
//! rbitcoin-org/bips at cd00adbae6267837f5cd4e0f5fc327e6d12e9c47,
//! BSD-2-Clause).
//!
//! Public keys and `R` are full points: `L` bytes of `x` with the parity
//! of `y` in the top bit. Signatures are `r || s`, `2L` bytes. Hashes are
//! two SHA-256 tagged hashes per value, cut to `L` bytes.

use std::sync::OnceLock;

use crypto_bigint::{U384, U512, Uint};
use sha2::{Digest, Sha256};

use super::weierstrass::{Curve, Point, to_be_bytes};

/// One of the two curves, with the parameters its scheme needs.
pub struct Bk<const LIMBS: usize> {
    /// `BK383` or `BK511`, the tag prefix.
    name: &'static str,
    /// The encoding length `L` in bytes.
    len: usize,
    curve: Curve<LIMBS>,
}

/// bk383: `p = 2^383 − 1694677`, `b = 14`, `G = lift(3)`; `L = 48`.
pub fn bk383() -> &'static Bk<{ U384::LIMBS }> {
    static C: OnceLock<Bk<{ U384::LIMBS }>> = OnceLock::new();
    C.get_or_init(|| Bk {
        name: "BK383",
        len: 48,
        curve: Curve::new(
            "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe6242b",
            14,
            "7ffffffffffffffffffffffffffffffffffffffffffffffe9d3c5f38208f2de0d5b2dc052a6530781d50115218da2b2b",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
            "5d03d637b109e79873cc7854abd9d351fbcb19b042897d1f8837103e47e5db40163cea4797fde52cfe623d25f0a29458",
        ),
    })
}

/// bk511: `p = 2^511 − 66464101`, `b = 3`, `G = (1, 2)`; `L = 64`.
pub fn bk511() -> &'static Bk<{ U512::LIMBS }> {
    static C: OnceLock<Bk<{ U512::LIMBS }>> = OnceLock::new();
    C.get_or_init(|| Bk {
        name: "BK511",
        len: 64,
        curve: Curve::new(
            "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc09d69b",
            3,
            "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6a919040bbfbd74532bab8d8fb6d004d5407c095a8d60db430fabbba5bbd6c69",
            "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
        ),
    })
}

fn tagged_hash(tag: &str, x: &[&[u8]]) -> [u8; 32] {
    let t = Sha256::digest(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    for part in x {
        h.update(part);
    }
    h.finalize().into()
}

impl<const LIMBS: usize> Bk<LIMBS> {
    /// The encoding length `L`: public keys are `L` bytes, signatures `2L`.
    pub fn encoding_len(&self) -> usize {
        self.len
    }

    /// `decode_point`: `L` bytes, top bit the parity of `y`, the rest `x`.
    pub fn decode_point(&self, b: &[u8]) -> Option<Point<LIMBS>> {
        if b.len() != self.len {
            return None;
        }
        let odd = b[0] & 0x80 != 0;
        let mut xb = b.to_vec();
        xb[0] &= 0x7f;
        self.curve.lift(&Uint::from_be_slice(&xb), odd)
    }

    /// `encode_point`.
    pub fn encode_point(&self, pt: &Point<LIMBS>) -> Vec<u8> {
        let mut b = to_be_bytes(&pt.x);
        if pt.y_is_odd() {
            b[0] |= 0x80;
        }
        b
    }

    /// `hash_to_scalar(tag, x)`: the first `L` bytes of the two half
    /// hashes, the top bit cleared (`mod 2^bitlen(n)`), then `mod n`.
    fn hash_to_scalar(&self, tag: &str, x: &[&[u8]]) -> Uint<LIMBS> {
        let h0 = tagged_hash(&format!("{}/{}/0", self.name, tag), x);
        let h1 = tagged_hash(&format!("{}/{}/1", self.name, tag), x);
        let mut v = [h0, h1].concat();
        v.truncate(self.len);
        v[0] &= 0x7f;
        self.curve.reduce_once(&Uint::from_be_slice(&v))
    }

    /// `Verify(pk, m, sig)`.
    pub fn verify(&self, pk: &[u8], m: &[u8], sig: &[u8]) -> bool {
        let l = self.len;
        // 1. Lengths.
        if pk.len() != l || sig.len() != 2 * l {
            return false;
        }
        // 2. The public key decodes.
        let Some(p) = self.decode_point(pk) else {
            return false;
        };
        // 3. r decodes.
        let r = &sig[..l];
        if self.decode_point(r).is_none() {
            return false;
        }
        // 4. s < n.
        let s = Uint::from_be_slice(&sig[l..]);
        if s >= *self.curve.n() {
            return false;
        }
        // 5. e.
        let e = self.hash_to_scalar("challenge", &[r, pk, m]);
        // 6. R' = s·G − e·P, not infinity.
        let Some(rp) = self.curve.mul2(&s, &self.curve.scalar_neg(&e), &p) else {
            return false;
        };
        // 7. encode_point(R') = r.
        self.encode_point(&rp) == r
    }

    /// Public key generation, for tests and tooling.
    pub fn public_key(&self, sk: &[u8]) -> Option<Vec<u8>> {
        let d = self.secret(sk)?;
        Some(self.encode_point(&self.curve.mul_g(&d)?))
    }

    fn secret(&self, sk: &[u8]) -> Option<Uint<LIMBS>> {
        if sk.len() != self.len {
            return None;
        }
        let d = Uint::from_be_slice(sk);
        (d != Uint::ZERO && d < *self.curve.n()).then_some(d)
    }

    /// Default signing, for tests and tooling: variable time, never for a
    /// real key.
    pub fn sign(&self, sk: &[u8], m: &[u8], aux: &[u8; 32]) -> Option<Vec<u8>> {
        let d = self.secret(sk)?;
        let pk = self.encode_point(&self.curve.mul_g(&d)?);
        let mask = [
            tagged_hash(&format!("{}/aux/0", self.name), &[aux]),
            tagged_hash(&format!("{}/aux/1", self.name), &[aux]),
        ]
        .concat();
        let t: Vec<u8> = sk.iter().zip(mask).map(|(a, b)| a ^ b).collect();
        let k = self.hash_to_scalar("nonce", &[&t, &pk, m]);
        if k == Uint::ZERO {
            return None;
        }
        let r = self.encode_point(&self.curve.mul_g(&k)?);
        let e = self.hash_to_scalar("challenge", &[&r, &pk, m]);
        let s = self.curve.scalar_mul_add(&k, &e, &d);
        let sig = [r, to_be_bytes(&s)].concat();
        self.verify(&pk, m, &sig).then_some(sig)
    }
}

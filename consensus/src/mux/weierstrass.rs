//! One verifier for every curve `y² = x³ + b` over a prime field with
//! `p ≡ 3 (mod 4)` and a prime group order `n`: bk383, bk511 and
//! Finney-512 are instances, each given by its constants.
//!
//! Verification handles no secrets, so the arithmetic is variable time.
//! [`Curve::mul_g`] and the scalar helpers exist for signing in tests and
//! the regtest walkthrough; they are not constant time and must never hold
//! a real key.

use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Odd, Uint};

type Fe<const L: usize> = FixedMontyForm<L>;
type Params<const L: usize> = FixedMontyParams<L>;

fn params<const L: usize>(modulus: &Uint<L>) -> Params<L> {
    let odd = Option::<Odd<Uint<L>>>::from(Odd::new(*modulus)).expect("an odd modulus");
    FixedMontyParams::new_vartime(odd)
}

/// A curve `y² = x³ + b` with prime order `n`, generator `G`.
pub struct Curve<const L: usize> {
    fp: Params<L>,
    p: Uint<L>,
    n: Uint<L>,
    fq: Params<L>,
    b: Fe<L>,
    g: Point<L>,
    sqrt_exp: Uint<L>,
}

/// An affine point other than infinity, as integers `(x, y)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point<const L: usize> {
    pub x: Uint<L>,
    pub y: Uint<L>,
}

impl<const L: usize> Point<L> {
    pub fn y_is_odd(&self) -> bool {
        self.y.bit_vartime(0)
    }
}

/// Jacobian coordinates `(X, Y, Z)` for `(X/Z², Y/Z³)`; `Z = 0` is infinity.
#[derive(Clone, Copy)]
struct Jacobian<const L: usize> {
    x: Fe<L>,
    y: Fe<L>,
    z: Fe<L>,
}

/// An affine point in field form.
#[derive(Clone, Copy)]
struct Affine<const L: usize> {
    x: Fe<L>,
    y: Fe<L>,
}

fn is_zero<const L: usize>(a: &Fe<L>) -> bool {
    *a.as_montgomery() == Uint::ZERO
}

impl<const L: usize> Curve<L> {
    /// A curve from big-endian hex constants. Panics unless `p ≡ 3 (mod 4)`
    /// and `G` is on the curve: the constants are fixed in the source.
    pub fn new(p: &str, b: u64, n: &str, gx: &str, gy: &str) -> Self {
        let p = Uint::from_be_hex(p);
        let n = Uint::from_be_hex(n);
        assert!(p.as_words()[0] & 3 == 3, "p must be 3 mod 4");
        let fp = params(&p);
        let curve = Self {
            b: FixedMontyForm::new(&Uint::from_u64(b), &fp),
            fp,
            p,
            n,
            fq: params(&n),
            g: Point {
                x: Uint::from_be_hex(gx),
                y: Uint::from_be_hex(gy),
            },
            sqrt_exp: p.wrapping_add(&Uint::ONE).shr_vartime(2),
        };
        assert!(curve.is_on_curve(&curve.g), "G must be on the curve");
        curve
    }

    pub fn p(&self) -> &Uint<L> {
        &self.p
    }

    pub fn n(&self) -> &Uint<L> {
        &self.n
    }

    pub fn g(&self) -> &Point<L> {
        &self.g
    }

    fn fe(&self, x: &Uint<L>) -> Fe<L> {
        FixedMontyForm::new(x, &self.fp)
    }

    fn rhs(&self, x: &Fe<L>) -> Fe<L> {
        x.square() * x + self.b
    }

    fn is_on_curve(&self, pt: &Point<L>) -> bool {
        pt.x < self.p && pt.y < self.p && {
            let x = self.fe(&pt.x);
            let y = self.fe(&pt.y);
            y.square() == self.rhs(&x)
        }
    }

    /// The point with this `x` and the given `y` parity: fails unless
    /// `x < p` and `x³ + b` is a square mod `p`. With `p ≡ 3 (mod 4)` the
    /// root is one exponentiation, `(x³ + b)^((p+1)/4)`, and it is checked.
    pub fn lift(&self, x: &Uint<L>, y_odd: bool) -> Option<Point<L>> {
        if *x >= self.p {
            return None;
        }
        let c = self.rhs(&self.fe(x));
        let y = c.pow_vartime(&self.sqrt_exp);
        if y.square() != c {
            return None;
        }
        let y = if y.retrieve().bit_vartime(0) == y_odd {
            y
        } else {
            -y
        };
        Some(Point {
            x: *x,
            y: y.retrieve(),
        })
    }

    /// `a·G + b·P`, or `None` for the point at infinity. Scalars are
    /// taken as integers and need not be reduced. `P` must come from
    /// [`Curve::lift`] (or be `G`): it is not checked again.
    pub fn mul2(&self, a: &Uint<L>, b: &Uint<L>, pt: &Point<L>) -> Option<Point<L>> {
        let g = self.affine(&self.g);
        let q = self.affine(pt);
        let bits = a.bit_width_vartime().max(b.bit_width_vartime());
        let mut acc = self.infinity();
        for i in (0..bits).rev() {
            acc = self.double(&acc);
            if a.bit_vartime(i) {
                acc = self.add_affine(&acc, &g);
            }
            if b.bit_vartime(i) {
                acc = self.add_affine(&acc, &q);
            }
        }
        self.to_point(&acc)
    }

    /// `a·G`, or `None` for the point at infinity (test and tooling use).
    pub fn mul_g(&self, a: &Uint<L>) -> Option<Point<L>> {
        self.mul2(a, &Uint::ZERO, &self.g)
    }

    /// `(a + b·c) mod n`, for signing in tests and tooling.
    pub fn scalar_mul_add(&self, a: &Uint<L>, b: &Uint<L>, c: &Uint<L>) -> Uint<L> {
        let r = |v: &Uint<L>| FixedMontyForm::new(v, &self.fq);
        (r(a) + r(b) * r(c)).retrieve()
    }

    /// `n − a` for `0 < a < n`, and 0 for 0: the negation mod `n`.
    pub fn scalar_neg(&self, a: &Uint<L>) -> Uint<L> {
        if *a == Uint::ZERO {
            Uint::ZERO
        } else {
            self.n.wrapping_sub(a)
        }
    }

    /// `v mod n` for `v < 2n`, which holds for every hash-derived scalar of
    /// the three curves (`n > 2^(bits − 1)`).
    pub fn reduce_once(&self, v: &Uint<L>) -> Uint<L> {
        if *v >= self.n {
            v.wrapping_sub(&self.n)
        } else {
            *v
        }
    }

    fn affine(&self, pt: &Point<L>) -> Affine<L> {
        Affine {
            x: self.fe(&pt.x),
            y: self.fe(&pt.y),
        }
    }

    fn infinity(&self) -> Jacobian<L> {
        let one = FixedMontyForm::one(&self.fp);
        Jacobian {
            x: one,
            y: one,
            z: FixedMontyForm::zero(&self.fp),
        }
    }

    fn to_point(&self, j: &Jacobian<L>) -> Option<Point<L>> {
        if is_zero(&j.z) {
            return None;
        }
        let zi = Option::<Fe<L>>::from(j.z.invert_vartime())?;
        let zi2 = zi.square();
        Some(Point {
            x: (j.x * zi2).retrieve(),
            y: (j.y * zi2 * zi).retrieve(),
        })
    }

    /// Doubling for `a = 0` (dbl-2009-l).
    fn double(&self, p: &Jacobian<L>) -> Jacobian<L> {
        if is_zero(&p.z) || is_zero(&p.y) {
            return self.infinity();
        }
        let a = p.x.square();
        let b = p.y.square();
        let c = b.square();
        let t = (p.x + b).square() - a - c;
        let d = t + t;
        let e = a + a + a;
        let f = e.square();
        let x3 = f - d - d;
        let c8 = {
            let c2 = c + c;
            let c4 = c2 + c2;
            c4 + c4
        };
        let y3 = e * (d - x3) - c8;
        let yz = p.y * p.z;
        Jacobian {
            x: x3,
            y: y3,
            z: yz + yz,
        }
    }

    /// Mixed addition `P + Q` with `Q` affine (madd-2007-bl), covering
    /// `P = ∞`, `P = Q` and `P = −Q`.
    fn add_affine(&self, p: &Jacobian<L>, q: &Affine<L>) -> Jacobian<L> {
        if is_zero(&p.z) {
            return Jacobian {
                x: q.x,
                y: q.y,
                z: FixedMontyForm::one(&self.fp),
            };
        }
        let z1z1 = p.z.square();
        let u2 = q.x * z1z1;
        let s2 = q.y * p.z * z1z1;
        let h = u2 - p.x;
        let s = s2 - p.y;
        if is_zero(&h) {
            return if is_zero(&s) {
                self.double(p)
            } else {
                self.infinity()
            };
        }
        let hh = h.square();
        let i = {
            let h2 = hh + hh;
            h2 + h2
        };
        let j = h * i;
        let r = s + s;
        let v = p.x * i;
        let x3 = r.square() - j - v - v;
        let yj = p.y * j;
        let y3 = r * (v - x3) - yj - yj;
        let z3 = (p.z + h).square() - z1z1 - hh;
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        }
    }
}

/// Big-endian bytes of an integer, `L` limbs wide.
pub fn to_be_bytes<const L: usize>(v: &Uint<L>) -> Vec<u8> {
    v.to_words()
        .iter()
        .rev()
        .flat_map(|w| w.to_be_bytes())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_bigint::U256;

    /// secp256k1 is an instance too; its generator multiples are known.
    fn secp256k1() -> Curve<{ U256::LIMBS }> {
        Curve::new(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F",
            7,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798",
            "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8",
        )
    }

    #[test]
    fn secp256k1_multiples_match_known_values() {
        let c = secp256k1();
        // 2·G and 3·G.
        let two = c.mul_g(&Uint::from_u64(2)).unwrap();
        assert_eq!(
            two.x,
            U256::from_be_hex("C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5")
        );
        let three = c.mul_g(&Uint::from_u64(3)).unwrap();
        assert_eq!(
            three.x,
            U256::from_be_hex("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
        );
        // G + 2·G through mul2, and (n−1)·G = −G.
        assert_eq!(c.mul2(&Uint::ONE, &Uint::ONE, &two), Some(three));
        let minus_g = c.mul_g(&c.n().wrapping_sub(&Uint::ONE)).unwrap();
        assert_eq!(minus_g.x, c.g().x);
        assert_ne!(minus_g.y, c.g().y);
        // n·G and G − G are infinity.
        assert_eq!(c.mul_g(c.n()), None);
        assert_eq!(c.mul2(&Uint::ONE, &c.scalar_neg(&Uint::ONE), c.g()), None);
    }

    #[test]
    fn lift_finds_both_parities_and_refuses_non_points() {
        let c = secp256k1();
        let g = *c.g();
        assert_eq!(c.lift(&g.x, g.y_is_odd()), Some(g));
        let other = c.lift(&g.x, !g.y_is_odd()).unwrap();
        assert_eq!(other.y, c.p().wrapping_sub(&g.y));
        // x = 5: 125 + 7 is not a square mod p.
        assert_eq!(c.lift(&Uint::from_u64(5), false), None);
        assert_eq!(c.lift(c.p(), false), None);
    }
}

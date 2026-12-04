//! Core's `CRollingBloomFilter` (`src/common/bloom.cpp`): a bloom filter
//! that remembers about the last `n` entries in a fixed space, forgetting
//! the oldest a generation at a time.
//!
//! Each position holds two bits, one in each of a pair of words: both clear
//! is unset, `01`, `10` or `11` set in generation one, two or three. Three
//! generations of `n / 2` entries are kept; starting a fourth wipes the
//! oldest. The hash here is SipHash-2-4 under a per-filter random key in
//! place of Core's MurmurHash3 with a random tweak: the filter is local and
//! never sent, so only its behaviour has to match.

/// A rolling bloom filter (Core's `CRollingBloomFilter`).
#[derive(Clone)]
pub struct RollingBloom {
    entries_per_generation: u32,
    entries_this_generation: u32,
    generation: u32,
    hash_funcs: u32,
    k0: u64,
    k1: u64,
    data: Vec<u64>,
}

impl std::fmt::Debug for RollingBloom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RollingBloom")
            .field("words", &self.data.len())
            .field("generation", &self.generation)
            .finish()
    }
}

impl RollingBloom {
    /// A filter that remembers at least the last `elements` entries with a
    /// false-positive rate of at most `fp_rate`, sized as Core sizes it.
    pub fn new(elements: u32, fp_rate: f64) -> Self {
        let log_fp = fp_rate.ln();
        let hash_funcs = ((log_fp / 0.5f64.ln()).round() as i64).clamp(1, 50) as u32;
        let entries_per_generation = elements.div_ceil(2);
        let max_elements = f64::from(entries_per_generation * 3);
        let bits = (-f64::from(hash_funcs) * max_elements
            / (1.0 - (log_fp / f64::from(hash_funcs)).exp()).ln())
        .ceil() as u32;
        let words = (bits.div_ceil(64) as usize) << 1;
        Self {
            entries_per_generation,
            entries_this_generation: 0,
            generation: 1,
            hash_funcs,
            k0: rand::random(),
            k1: rand::random(),
            data: vec![0; words],
        }
    }

    fn hash(&self, n: u32, key: &[u8]) -> u32 {
        let h = bitcoin::hashes::siphash24::Hash::hash_to_u64_with_keys(
            self.k0 ^ u64::from(n).wrapping_mul(0xFBA4_C795),
            self.k1,
            key,
        );
        (h ^ (h >> 32)) as u32
    }

    /// Where hash `h` lands: the even word of its pair, and the bit.
    fn slot(&self, h: u32) -> (usize, u32) {
        // Core's `FastRange32`.
        let pos = ((u64::from(h) * self.data.len() as u64) >> 32) as usize;
        (pos & !1, h & 0x3F)
    }

    /// Add `key`.
    pub fn insert(&mut self, key: &[u8]) {
        if self.entries_this_generation == self.entries_per_generation {
            self.entries_this_generation = 0;
            self.generation += 1;
            if self.generation == 4 {
                self.generation = 1;
            }
            let mask1 = 0u64.wrapping_sub(u64::from(self.generation & 1));
            let mask2 = 0u64.wrapping_sub(u64::from(self.generation >> 1));
            // Wipe the entries of the generation that number now starts.
            for pair in self.data.chunks_exact_mut(2) {
                let mask = (pair[0] ^ mask1) | (pair[1] ^ mask2);
                pair[0] &= mask;
                pair[1] &= mask;
            }
        }
        self.entries_this_generation += 1;
        for n in 0..self.hash_funcs {
            let (pos, bit) = self.slot(self.hash(n, key));
            let one = 1u64 << bit;
            self.data[pos] = (self.data[pos] & !one) | (u64::from(self.generation & 1) << bit);
            self.data[pos + 1] =
                (self.data[pos + 1] & !one) | (u64::from(self.generation >> 1) << bit);
        }
    }

    /// Whether `key` was added (or, at the false-positive rate, looks it).
    pub fn contains(&self, key: &[u8]) -> bool {
        (0..self.hash_funcs).all(|n| {
            let (pos, bit) = self.slot(self.hash(n, key));
            ((self.data[pos] | self.data[pos + 1]) >> bit) & 1 == 1
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Core's `m_addr_known` filter, 5000 entries at 0.1%: what was added is
    /// found, the last 5000 survive 5000 more, and unrelated keys are rarely
    /// reported. Perturbation: skip the wipe and an old entry is still found
    /// after many generations.
    #[test]
    fn remembers_the_recent_and_forgets_the_old() {
        let mut f = RollingBloom::new(5000, 0.001);
        for i in 0u32..5000 {
            f.insert(&i.to_le_bytes());
        }
        assert!((0u32..5000).all(|i| f.contains(&i.to_le_bytes())));
        let false_hits = (1_000_000u32..1_010_000)
            .filter(|i| f.contains(&i.to_le_bytes()))
            .count();
        assert!(false_hits < 100, "{false_hits} false positives");
        for i in 5000u32..20_000 {
            f.insert(&i.to_le_bytes());
        }
        assert!((15_000u32..20_000).all(|i| f.contains(&i.to_le_bytes())));
        let old = (0u32..2500)
            .filter(|i| f.contains(&i.to_le_bytes()))
            .count();
        assert!(old < 50, "{old} of the oldest still found");
    }
}

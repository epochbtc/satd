//! Key encoding for the BIP 158 filter-index column families.
//!
//! Layout (per the implementation plan):
//!
//! ```text
//! cf_filter         key: filter_type[1] || height_be[4]    (5 bytes)
//!                   value: filter_bytes (variable; raw GCS-encoded blob)
//!
//! cf_filter_header  key: filter_type[1] || height_be[4]    (5 bytes)
//!                   value: filter_header[32]               (32 bytes)
//! ```
//!
//! `(type, height)` keying with big-endian heights so byte-order
//! iteration ascends by height for a fixed filter type. `getcfheaders`
//! and `getcfilters` resolve `stop_hash` to a height up front and then
//! iterate the height range as point lookups, so we do not need a
//! prefix extractor on the CF.

/// Encoded length of a filter / filter-header key (`type[1] || height_be[4]`).
pub const FILTER_KEY_LEN: usize = 5;

/// BIP 158 SCRIPT_FILTER (basic filter) type byte. The only filter type
/// the spec defines today; we accept this and reject every other
/// incoming filter-type byte at the P2P boundary with a silent drop
/// (per BIP 157).
pub const FILTER_TYPE_BASIC: u8 = 0x00;

const TYPE_LEN: usize = 1;
const HEIGHT_LEN: usize = 4;

/// First byte of a hash-keyed row, `HASH_KEY_TAG || filter_type[1] ||
/// block_hash[32]`, in the same column families as the height-keyed rows.
/// Core's `CopyHeightIndexToHashIndex` (`src/index/db_key.h`):
/// when a block is disconnected, its filter and header are copied to a row
/// keyed by the block's hash, so `getblockfilter` and BIP 157 requests can
/// still answer for any block that was once connected. A filter and its
/// header are fixed by the block and its ancestry, so a hash-keyed row never
/// goes stale and is never removed (Core keeps them too).
///
/// The tag is no filter type (BIP 158 defines `0x00` only), so the two key
/// shapes never interleave in byte order, and a height key is 5 bytes where
/// a hash key is 34.
pub const HASH_KEY_TAG: u8 = b'H';

/// Encoded length of a hash-keyed row's key.
pub const FILTER_HASH_KEY_LEN: usize = 2 + 32;

/// The key of `block_hash`'s hash-keyed row for `filter_type`.
#[inline]
pub fn encode_filter_hash_key(filter_type: u8, block_hash: &[u8; 32]) -> [u8; FILTER_HASH_KEY_LEN] {
    let mut out = [0u8; FILTER_HASH_KEY_LEN];
    out[0] = HASH_KEY_TAG;
    out[1] = filter_type;
    out[2..].copy_from_slice(block_hash);
    out
}

/// First byte of a filter-hash row, `DIGEST_KEY_TAG || filter_type[1] ||
/// block_hash[32]`, in `cf_filter_header`: the 32-byte double SHA-256 of
/// the block's filter, which is what `getcfheaders` sends for it. Core keeps
/// it next to the header (`DBVal{hash, header, pos}`,
/// `index/blockfilterindex.cpp`); here it has a row of its own, so the
/// 32-byte header rows older releases read are left as they are, and a
/// datadir that holds these rows opens and serves on any release.
///
/// Keyed by block hash, not height: a block's filter is fixed by the block
/// and its ancestry, so the row never goes stale, whatever a reorg or an
/// older release does to the height rows, and is never removed. Rows are
/// written as blocks connect, and for blocks indexed before they existed,
/// the first time a `getcfheaders` reads the filter.
///
/// Neither a filter type nor [`HASH_KEY_TAG`], so the key shapes never meet.
pub const DIGEST_KEY_TAG: u8 = b'D';

/// The key of `block_hash`'s filter-hash row for `filter_type`.
#[inline]
pub fn encode_filter_digest_key(
    filter_type: u8,
    block_hash: &[u8; 32],
) -> [u8; FILTER_HASH_KEY_LEN] {
    let mut out = [0u8; FILTER_HASH_KEY_LEN];
    out[0] = DIGEST_KEY_TAG;
    out[1] = filter_type;
    out[2..].copy_from_slice(block_hash);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FilterKey {
    pub filter_type: u8,
    pub height: u32,
}

#[inline]
pub fn encode_filter_key(key: &FilterKey) -> [u8; FILTER_KEY_LEN] {
    let mut out = [0u8; FILTER_KEY_LEN];
    out[0] = key.filter_type;
    out[TYPE_LEN..TYPE_LEN + HEIGHT_LEN].copy_from_slice(&key.height.to_be_bytes());
    out
}

#[inline]
pub fn decode_filter_key(buf: &[u8]) -> Option<FilterKey> {
    if buf.len() != FILTER_KEY_LEN {
        return None;
    }
    let height = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    Some(FilterKey {
        filter_type: buf[0],
        height,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filter_key_roundtrip() {
        for (ty, h) in [(0u8, 0u32), (0, 1), (0, 700_000), (0, u32::MAX), (1, 42)] {
            let key = FilterKey {
                filter_type: ty,
                height: h,
            };
            let buf = encode_filter_key(&key);
            assert_eq!(buf.len(), FILTER_KEY_LEN);
            let decoded = decode_filter_key(&buf).expect("decode");
            assert_eq!(decoded, key);
        }
    }

    #[test]
    fn test_filter_key_sort_order_height_ascending_for_fixed_type() {
        // Within a single filter_type, byte-order must mirror height-ascending.
        let heights = [10u32, 5, 7, 1_000_000, 1, u32::MAX];
        let mut encoded: Vec<[u8; FILTER_KEY_LEN]> = heights
            .iter()
            .map(|&h| {
                encode_filter_key(&FilterKey {
                    filter_type: FILTER_TYPE_BASIC,
                    height: h,
                })
            })
            .collect();
        encoded.sort();
        let decoded_heights: Vec<u32> = encoded
            .iter()
            .map(|k| decode_filter_key(k).unwrap().height)
            .collect();
        assert_eq!(decoded_heights, vec![1, 5, 7, 10, 1_000_000, u32::MAX]);
    }

    #[test]
    fn test_filter_key_type_prefix_isolates_types() {
        // Different filter_types must never interleave under byte-order
        // iteration. All type-0 keys precede all type-1 keys.
        let mut all = Vec::new();
        for h in [1u32, 2, 3] {
            all.push(encode_filter_key(&FilterKey {
                filter_type: 0,
                height: h,
            }));
            all.push(encode_filter_key(&FilterKey {
                filter_type: 1,
                height: h,
            }));
        }
        all.sort();
        for k in &all[..3] {
            assert_eq!(k[0], 0);
        }
        for k in &all[3..] {
            assert_eq!(k[0], 1);
        }
    }

    #[test]
    fn hash_keys_never_meet_height_keys() {
        let hash = [0xabu8; 32];
        let k = encode_filter_hash_key(FILTER_TYPE_BASIC, &hash);
        assert_eq!(k.len(), FILTER_HASH_KEY_LEN);
        assert_eq!(k[0], HASH_KEY_TAG);
        assert_eq!(k[1], FILTER_TYPE_BASIC);
        assert_eq!(&k[2..], &hash);
        // Not decodable as a height key, and after every basic height key.
        assert!(decode_filter_key(&k).is_none());
        let top = encode_filter_key(&FilterKey {
            filter_type: FILTER_TYPE_BASIC,
            height: u32::MAX,
        });
        assert!(k.as_slice() > top.as_slice());
    }

    #[test]
    fn digest_keys_never_meet_the_other_key_shapes() {
        let hash = [0xabu8; 32];
        let k = encode_filter_digest_key(FILTER_TYPE_BASIC, &hash);
        assert_eq!(k[0], DIGEST_KEY_TAG);
        assert_eq!(k[1], FILTER_TYPE_BASIC);
        assert_eq!(&k[2..], &hash);
        assert_ne!(k, encode_filter_hash_key(FILTER_TYPE_BASIC, &hash));
        assert!(decode_filter_key(&k).is_none());
        let top = encode_filter_key(&FilterKey {
            filter_type: FILTER_TYPE_BASIC,
            height: u32::MAX,
        });
        assert!(k.as_slice() > top.as_slice());
    }

    #[test]
    fn test_decode_rejects_wrong_length() {
        assert!(decode_filter_key(&[]).is_none());
        assert!(decode_filter_key(&[0u8; 4]).is_none());
        assert!(decode_filter_key(&[0u8; 6]).is_none());
    }
}

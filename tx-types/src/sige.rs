//! Proposed Sige `%2` post-quantum lock roots.
//!
//! Hashing follows the lean-wallets specification: `H(pk)` commits to a tagged
//! pq-bytes public key, and the version-2 lock root commits to LMS in `p` and
//! SLH-DSA in `q`. Key derivation is behind the `sige` feature.

use crate::hashing::{hash_hashable, Hashable};
use crate::transaction_types::Hash;
use crate::transaction_types_v1::{LockPrimitive, LockPrimitiveBody, Pqk, SpendCondition};
use crate::ZSet;
use alloc::vec;
use pokenoun::Arena;

pub const LMS_PK_LEN: usize = 56;
pub const SLH_PK_LEN: usize = 32;
pub const TAG_LMS_SHA: &str = "lms-sha";
pub const TAG_SLH_SHA: &str = "slh-sha";

#[cfg(feature = "sige")]
mod kdf;
#[cfg(feature = "sige")]
mod lms;
#[cfg(feature = "sige")]
mod wallet;

#[cfg(feature = "sige")]
pub use kdf::{
    kdf_out, ma1_reject, next_usable_idx, pq_root, slot_usable, LmsHeight, KDF_TAG, MA1_P_MAX,
    SLOT_SEARCH_FUEL, TC_LMS_H10_W4, TC_LMS_H5_W4, TC_SLH_128S,
};
#[cfg(feature = "sige")]
pub use lms::lms_public_key;
#[cfg(feature = "sige")]
pub use wallet::{derive_sige_lock, derive_sige_lock_at, SigeError, SigeLock};

/// Pack a byte string into 7-byte big-endian belts, right-padding the last chunk.
pub fn pack7(bytes: &[u8]) -> alloc::vec::Vec<u64> {
    bytes
        .chunks(7)
        .map(|chunk| {
            let mut value = 0u64;
            for i in 0..7 {
                value = (value << 8) | u64::from(chunk.get(i).copied().unwrap_or(0));
            }
            value
        })
        .collect()
}

fn hoon_list_leaf(belts: &[u64]) -> Hashable {
    let mut arena = Arena::new();
    let mut list = arena.atom0();
    for &belt in belts.iter().rev() {
        let head = arena.alloc_atom_u64(belt);
        list = arena.alloc_cell(head, list);
    }
    Hashable::Leaf(pokenoun::jam(list, &arena))
}

/// `H(pk) = hash [leaf+tag [leaf+len leaf+dat]]`.
pub fn hash_pq_pk(tag: &str, public_key: &[u8]) -> Hash {
    let pq_bytes = Hashable::cell(
        Hashable::leaf_from_atom((public_key.len() as u64).to_le_bytes()),
        hoon_list_leaf(&pack7(public_key)),
    );
    hash_hashable(&Hashable::cell(Hashable::leaf_from_tas(tag), pq_bytes))
        .expect("pq public-key hashable is based")
}

pub fn hash_lms_pk(public_key: &[u8; LMS_PK_LEN]) -> Hash {
    hash_pq_pk(TAG_LMS_SHA, public_key)
}

pub fn hash_slh_pk(public_key: &[u8; SLH_PK_LEN]) -> Hash {
    hash_pq_pk(TAG_SLH_SHA, public_key)
}

/// One-element `%pqk` spend condition with threshold 1.
pub fn pqk_spend_condition(key_hash: Hash) -> SpendCondition {
    let mut hashes = ZSet::new();
    hashes.put(key_hash);
    SpendCondition {
        p: vec![LockPrimitive {
            header: "pqk".into(),
            body: LockPrimitiveBody::Pqk(Pqk { m: 1, h: hashes }),
        }],
    }
}

/// Version-2 OR lock: LMS in `p`, SLH-DSA in `q`.
pub fn sige_lock(lms_hash: Hash, slh_hash: Hash) -> crate::lock::Lock {
    crate::lock::Lock::from_list(vec![
        pqk_spend_condition(lms_hash),
        pqk_spend_condition(slh_hash),
    ])
    .expect("two pqk conditions form a V2 lock")
}

/// Spec lock root: hash of `[leaf+2 [S(H(lms-pk)) S(H(slh-pk))]]`.
pub fn lock_root_v2(lms_hash: Hash, slh_hash: Hash) -> Hash {
    sige_lock(lms_hash, slh_hash).hash()
}

pub fn first_name(lock_root: Hash) -> Hash {
    crate::NName::first_v1(lock_root)
}

/// Digests committed by `wallet_pq_pqk_digests`: H(lms), H(slh), root, first-name.
pub fn pqk_digests(lms_pk: &[u8; LMS_PK_LEN], slh_pk: &[u8; SLH_PK_LEN]) -> [Hash; 4] {
    let h_lms = hash_lms_pk(lms_pk);
    let h_slh = hash_slh_pk(slh_pk);
    let root = lock_root_v2(h_lms.clone(), h_slh.clone());
    let first = first_name(root.clone());
    [h_lms, h_slh, root, first]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(values: [u64; 5]) -> Hash {
        Hash { values }
    }

    #[test]
    fn pack7_matches_spec_padding() {
        assert_eq!(pack7(&[0xab]), vec![0xab00_0000_0000_00]);
        assert_eq!(pack7(&(0u8..14).collect::<Vec<_>>()).len(), 2);
        let lms: Vec<u8> = (0u8..56).collect();
        assert_eq!(pack7(&lms).len(), 8);
        let slh: Vec<u8> = (0x40u8..0x60).collect();
        assert_eq!(pack7(&slh).len(), 5);
    }

    #[test]
    fn lean_wallets_pqk_digest_pins() {
        let lms: [u8; 56] = core::array::from_fn(|i| i as u8);
        let slh: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
        let [h_lms, h_slh, root, first] = pqk_digests(&lms, &slh);
        assert_eq!(
            h_lms,
            hash([
                1_656_961_979_937_018_760,
                3_031_919_314_063_144_154,
                5_474_697_032_163_957_383,
                6_137_490_739_318_957_406,
                15_457_414_816_550_093_243
            ])
        );
        assert_eq!(
            h_slh,
            hash([
                15_261_738_224_368_908_191,
                9_173_303_993_668_713_037,
                2_017_106_274_788_018_985,
                385_252_920_011_929_496,
                14_867_444_709_058_957_823
            ])
        );
        assert_eq!(
            root,
            hash([
                4_443_503_953_974_219_489,
                15_911_400_482_849_101_721,
                16_448_535_046_102_577_909,
                8_933_374_495_691_316_966,
                7_216_559_251_117_545_587
            ])
        );
        assert_eq!(
            first,
            hash([
                15_380_448_960_531_375_744,
                15_052_795_580_017_079_040,
                12_330_668_890_013_960_455,
                13_378_881_564_451_051_895,
                42_012_050_480_501_178
            ])
        );
        let swapped = lock_root_v2(h_slh, h_lms);
        assert_ne!(swapped, root);
        let mut flipped = lms;
        flipped[0] ^= 1;
        assert_ne!(hash_lms_pk(&flipped), hash_lms_pk(&lms));
    }
}

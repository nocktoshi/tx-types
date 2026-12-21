//! Derive a Sige lock from a 64-byte BIP-39 seed.

use super::kdf::{kdf_out, next_usable_idx, LmsHeight, SLOT_SEARCH_FUEL, TC_SLH_128S};
use super::lms::lms_public_key;
use super::{first_name, hash_lms_pk, hash_slh_pk, lock_root_v2, LMS_PK_LEN, SLH_PK_LEN};
use crate::transaction_types::Hash;
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{KeyGen, SerDes};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigeError {
    NoUsableSlot,
}

impl core::fmt::Display for SigeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("no MA-1 usable slot in the search window")
    }
}

/// Public Sige lock material derived from one seed slot.
pub struct SigeLock {
    pub acct: u32,
    pub idx: u32,
    pub height: LmsHeight,
    pub lms_pk: [u8; LMS_PK_LEN],
    pub slh_pk: [u8; SLH_PK_LEN],
    pub lms_hash: Hash,
    pub slh_hash: Hash,
    pub lock_root: Hash,
    pub first_name: Hash,
}

fn slh_public_key(sk_seed: &[u8; 16], sk_prf: &[u8; 16], pk_seed: &[u8; 16]) -> [u8; 32] {
    let (pk, _) = slh_dsa_sha2_128s::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
    pk.into_bytes()
}

/// Derive the default wallet lock: account 0, first usable index, chosen LMS height.
pub fn derive_sige_lock(seed: &[u8; 64], height: LmsHeight) -> Result<SigeLock, SigeError> {
    derive_sige_lock_at(seed, height, 0, 0)
}

pub fn derive_sige_lock_at(
    seed: &[u8; 64],
    height: LmsHeight,
    acct: u32,
    start_idx: u32,
) -> Result<SigeLock, SigeError> {
    let idx =
        next_usable_idx(seed, acct, start_idx, SLOT_SEARCH_FUEL).ok_or(SigeError::NoUsableSlot)?;
    let lms_out = kdf_out(seed, acct, idx, &height.tc8());
    let slh_out = kdf_out(seed, acct, idx, &TC_SLH_128S);
    let mut lms_seed = Zeroizing::new([0u8; 32]);
    let mut lms_id = [0u8; 16];
    lms_seed.copy_from_slice(&lms_out[..32]);
    lms_id.copy_from_slice(&lms_out[32..48]);
    let lms_pk = lms_public_key(height, &lms_id, &*lms_seed);
    let mut sk_seed = Zeroizing::new([0u8; 16]);
    let mut sk_prf = Zeroizing::new([0u8; 16]);
    let mut pk_seed = [0u8; 16];
    sk_seed.copy_from_slice(&slh_out[..16]);
    sk_prf.copy_from_slice(&slh_out[16..32]);
    pk_seed.copy_from_slice(&slh_out[32..48]);
    let slh_pk = slh_public_key(&*sk_seed, &*sk_prf, &pk_seed);
    let lms_hash = hash_lms_pk(&lms_pk);
    let slh_hash = hash_slh_pk(&slh_pk);
    let lock_root = lock_root_v2(lms_hash.clone(), slh_hash.clone());
    Ok(SigeLock {
        acct,
        idx,
        height,
        lms_pk,
        slh_pk,
        lms_hash,
        slh_hash,
        first_name: first_name(lock_root.clone()),
        lock_root,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sige::kdf::{kdf_out, TC_SLH_128S};

    #[test]
    fn slh_keygen_matches_lean_seed_vector() {
        let sk_seed = hex16("b5a3818c97e1f12c8c8f46bbfbfb0b06");
        let sk_prf = hex16("e88146bbd4d58090a4fcdd09e5582853");
        let pk_seed = hex16("f7865b38746e7f76d61877a4de5a2be3");
        let pk = slh_public_key(&sk_seed, &sk_prf, &pk_seed);
        assert_eq!(&pk[..16], &pk_seed);
        assert_eq!(
            &pk[16..],
            &hex16("8b4c7b5bc2c404ea0b0ceaa6d7d9c9b8")
        );
    }

    #[test]
    fn abandon_seed_derives_a_stable_h5_lock_root() {
        let seed = [
            0xc5, 0x52, 0x57, 0xc3, 0x60, 0xc0, 0x7c, 0x72, 0x02, 0x9a, 0xeb, 0xc1, 0xb5, 0x3c,
            0x05, 0xed, 0x03, 0x62, 0xad, 0xa3, 0x8e, 0xad, 0x3e, 0x3e, 0x9e, 0xfa, 0x37, 0x08,
            0xe5, 0x34, 0x95, 0x53, 0x1f, 0x09, 0xa6, 0x98, 0x75, 0x99, 0xd1, 0x82, 0x64, 0xc1,
            0xe1, 0xc9, 0x2f, 0x2c, 0xf1, 0x41, 0x63, 0x0c, 0x7a, 0x3c, 0x4a, 0xb7, 0xc8, 0x1b,
            0x2f, 0x00, 0x16, 0x98, 0xe7, 0x46, 0x3b, 0x04,
        ];
        let lock = derive_sige_lock(&seed, LmsHeight::H5).unwrap();
        assert_eq!(lock.idx, 0);
        let slh = kdf_out(&seed, 0, 0, &TC_SLH_128S);
        assert_eq!(&lock.slh_pk[..16], &slh[32..48]);
        let again = derive_sige_lock(&seed, LmsHeight::H5).unwrap();
        assert_eq!(lock.lock_root, again.lock_root);
        assert_ne!(
            lock.lock_root,
            derive_sige_lock(&seed, LmsHeight::H10).unwrap().lock_root
        );
    }

    fn hex16(hex: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
}

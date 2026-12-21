//! Flat HMAC-SHA-512 KDF and MA-1 slot filter from the Sige proposal.

use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::Zeroizing;

type HmacSha512 = Hmac<Sha512>;

pub const KDF_TAG: &[u8] = b"nockchain-pq-v1";
pub const TC_LMS_H5_W4: [u8; 8] = [0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x03];
pub const TC_LMS_H10_W4: [u8; 8] = [0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x03];
pub const TC_SLH_128S: [u8; 8] = *b"SLH-128s";
pub const MA1_P_MAX: u16 = 83;
pub const SLOT_SEARCH_FUEL: u32 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LmsHeight {
    H5,
    H10,
}

impl LmsHeight {
    pub fn from_u8(height: u8) -> Option<Self> {
        match height {
            5 => Some(Self::H5),
            10 => Some(Self::H10),
            _ => None,
        }
    }

    pub fn height(self) -> u8 {
        match self {
            Self::H5 => 5,
            Self::H10 => 10,
        }
    }

    pub fn typecode(self) -> u32 {
        match self {
            Self::H5 => 5,
            Self::H10 => 6,
        }
    }

    pub fn tc8(self) -> [u8; 8] {
        match self {
            Self::H5 => TC_LMS_H5_W4,
            Self::H10 => TC_LMS_H10_W4,
        }
    }
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = HmacSha512::new_from_slice(key).expect("HMAC-SHA-512 accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub fn pq_root(seed: &[u8; 64]) -> Zeroizing<[u8; 64]> {
    Zeroizing::new(hmac_sha512(KDF_TAG, seed))
}

pub fn kdf_out(seed: &[u8; 64], acct: u32, idx: u32, tc8: &[u8; 8]) -> Zeroizing<[u8; 64]> {
    let root = pq_root(seed);
    let mut data = [0u8; 16];
    data[..8].copy_from_slice(tc8);
    data[8..12].copy_from_slice(&acct.to_be_bytes());
    data[12..].copy_from_slice(&idx.to_be_bytes());
    Zeroizing::new(hmac_sha512(root.as_ref(), &data))
}

/// MA-1 reject rule with `p_max = 83`.
pub fn ma1_reject(pk_seed: &[u8]) -> bool {
    if pk_seed.len() < 6 {
        return true;
    }
    let prefix = u32::from_be_bytes(pk_seed[..4].try_into().unwrap());
    let tag = u16::from_be_bytes(pk_seed[4..6].try_into().unwrap());
    prefix < (1 << 11)
        && (tag < MA1_P_MAX
            || matches!(
                tag,
                0x8080 | 0x8181 | 0x8282 | 0x8383 | 0xFFFD | 0xFFFE | 0xFFFF
            ))
}

pub fn slot_usable(seed: &[u8; 64], acct: u32, idx: u32) -> bool {
    let out = kdf_out(seed, acct, idx, &TC_SLH_128S);
    !ma1_reject(&out[32..48])
}

/// Search at most `fuel` slots starting at `idx`. Returns the usable index.
pub fn next_usable_idx(seed: &[u8; 64], acct: u32, idx: u32, fuel: u32) -> Option<u32> {
    let mut current = idx;
    for _ in 0..fuel {
        if slot_usable(seed, acct, current) {
            return Some(current);
        }
        current = current.checked_add(1)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON_TREZOR: [u8; 64] = [
        0xc5, 0x52, 0x57, 0xc3, 0x60, 0xc0, 0x7c, 0x72, 0x02, 0x9a, 0xeb, 0xc1, 0xb5, 0x3c, 0x05,
        0xed, 0x03, 0x62, 0xad, 0xa3, 0x8e, 0xad, 0x3e, 0x3e, 0x9e, 0xfa, 0x37, 0x08, 0xe5, 0x34,
        0x95, 0x53, 0x1f, 0x09, 0xa6, 0x98, 0x75, 0x99, 0xd1, 0x82, 0x64, 0xc1, 0xe1, 0xc9, 0x2f,
        0x2c, 0xf1, 0x41, 0x63, 0x0c, 0x7a, 0x3c, 0x4a, 0xb7, 0xc8, 0x1b, 0x2f, 0x00, 0x16, 0x98,
        0xe7, 0x46, 0x3b, 0x04,
    ];

    #[test]
    fn kdf_matches_lean_wallets_abandon_slot_zero() {
        let root = pq_root(&ABANDON_TREZOR);
        assert_eq!(
            root.as_ref(),
            &[
                0x44, 0xdc, 0x4b, 0x6d, 0xc6, 0x24, 0x25, 0x63, 0x1f, 0x8b, 0xfa, 0x49, 0x08, 0x4d,
                0xb8, 0x57, 0x6c, 0x4f, 0xf7, 0xb9, 0xe9, 0x6d, 0x1d, 0x33, 0x45, 0x83, 0xfa, 0xa3,
                0x77, 0x63, 0x92, 0xb0, 0xdf, 0x7c, 0xc4, 0x34, 0xe6, 0x08, 0xfb, 0x7a, 0xad, 0x1e,
                0x3b, 0x17, 0xef, 0x69, 0x30, 0x78, 0xfb, 0x49, 0x91, 0x77, 0x5b, 0x45, 0xda, 0x16,
                0xd9, 0xa7, 0xcb, 0xc7, 0x13, 0xb0, 0x49, 0x7c
            ]
        );
        let lms = kdf_out(&ABANDON_TREZOR, 0, 0, &TC_LMS_H5_W4);
        assert_eq!(
            &lms[..32],
            &[
                0x6f, 0x74, 0x69, 0x5b, 0xa0, 0x32, 0x7a, 0x70, 0x03, 0x0d, 0xa3, 0xe4, 0x88, 0xc0,
                0xec, 0x79, 0x42, 0xd1, 0x41, 0xd2, 0x1c, 0x51, 0x52, 0x6a, 0x41, 0x25, 0xe4, 0x94,
                0xf3, 0x4e, 0x32, 0x37
            ]
        );
        assert_eq!(
            &lms[32..48],
            &[
                0xb2, 0xe7, 0xb3, 0xf2, 0x1d, 0xb4, 0x57, 0x32, 0x8b, 0x7b, 0x6c, 0x5f, 0x41, 0xbf,
                0x95, 0x24
            ]
        );
        let slh = kdf_out(&ABANDON_TREZOR, 0, 0, &TC_SLH_128S);
        assert_eq!(
            &slh[..16],
            &[
                0x4b, 0x2b, 0xa7, 0xbd, 0xdc, 0x71, 0x20, 0xc3, 0xb7, 0xf7, 0xda, 0x71, 0xa2, 0x43,
                0x8c, 0x74
            ]
        );
        assert_eq!(
            &slh[16..32],
            &[
                0x96, 0x64, 0xcd, 0x8f, 0x06, 0x0f, 0x1b, 0x70, 0x6b, 0xe1, 0x75, 0xc8, 0x9a, 0xab,
                0x96, 0x4b
            ]
        );
        assert_eq!(
            &slh[32..48],
            &[
                0x31, 0x72, 0xb6, 0xb2, 0x2c, 0x40, 0x43, 0xf2, 0xa7, 0x98, 0x86, 0x25, 0xd0, 0x53,
                0x84, 0x55
            ]
        );
        assert!(slot_usable(&ABANDON_TREZOR, 0, 0));
        assert_eq!(
            next_usable_idx(&ABANDON_TREZOR, 0, 0, SLOT_SEARCH_FUEL),
            Some(0)
        );
    }

    #[test]
    fn ma1_rejects_lms_domain_prefixes() {
        let mut seed = [0xff; 16];
        seed[0] = 0;
        seed[1] = 0;
        seed[2] = 0;
        seed[3] = 1;
        seed[4] = 0;
        seed[5] = 0;
        assert!(ma1_reject(&seed));
        seed[5] = 83;
        assert!(!ma1_reject(&seed));
        seed[4] = 0x80;
        seed[5] = 0x80;
        assert!(ma1_reject(&seed));
        seed[0] = 0x00;
        seed[1] = 0x00;
        seed[2] = 0x08;
        seed[3] = 0x00;
        assert!(!ma1_reject(&seed));
    }
}

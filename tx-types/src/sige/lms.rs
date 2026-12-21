//! RFC 8554 LMS public-key derivation for SHA-256 N32 W4 H5/H10.

use super::kdf::LmsHeight;
use alloc::vec;
use sha2::{Digest, Sha256};

const N: usize = 32;
const W: u32 = 4;
const P: usize = 67;
const D_PBLC: u16 = 0x8080;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;
const LMOTS_W4: u32 = 3;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn lmots_public_key(id: &[u8; 16], seed: &[u8; 32], q: u32) -> [u8; 32] {
    let q_bytes = q.to_be_bytes();
    let mut y = [[0u8; N]; P];
    for i in 0..P {
        let i_bytes = (i as u16).to_be_bytes();
        let mut tmp = sha256(&[id, &q_bytes, &i_bytes, &[0xff], seed]);
        for j in 0u8..((1 << W) - 1) {
            tmp = sha256(&[id, &q_bytes, &i_bytes, &[j], &tmp]);
        }
        y[i] = tmp;
    }
    let mut hasher = Sha256::new();
    hasher.update(id);
    hasher.update(q_bytes);
    hasher.update(D_PBLC.to_be_bytes());
    for item in &y {
        hasher.update(item);
    }
    hasher.finalize().into()
}

/// Derive the 56-byte LMS public key from `SEED` and identifier `I`.
pub fn lms_public_key(height: LmsHeight, id: &[u8; 16], seed: &[u8; 32]) -> [u8; 56] {
    let h = height.height();
    let leaves = 1u32 << h;
    let mut tree = vec![[0u8; 32]; (2 * leaves) as usize];
    for q in 0..leaves {
        let r = q + leaves;
        let ots = lmots_public_key(id, seed, q);
        tree[r as usize] = sha256(&[id, &r.to_be_bytes(), &D_LEAF.to_be_bytes(), &ots]);
    }
    for r in (1..leaves).rev() {
        tree[r as usize] = sha256(&[
            id,
            &r.to_be_bytes(),
            &D_INTR.to_be_bytes(),
            &tree[(2 * r) as usize],
            &tree[(2 * r + 1) as usize],
        ]);
    }
    let mut public = [0u8; 56];
    public[..4].copy_from_slice(&height.typecode().to_be_bytes());
    public[4..8].copy_from_slice(&LMOTS_W4.to_be_bytes());
    public[8..24].copy_from_slice(id);
    public[24..].copy_from_slice(&tree[1]);
    public
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lms_public_key_has_rfc_header_and_is_deterministic() {
        let id = [0x11; 16];
        let seed = [0x22; 32];
        let first = lms_public_key(LmsHeight::H5, &id, &seed);
        let second = lms_public_key(LmsHeight::H5, &id, &seed);
        assert_eq!(first, second);
        assert_eq!(&first[..4], &5u32.to_be_bytes());
        assert_eq!(&first[4..8], &3u32.to_be_bytes());
        assert_eq!(&first[8..24], &id);
        assert_eq!(
            first,
            [
                0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x03, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x84, 0x20, 0x07, 0x1e,
                0x4f, 0xcc, 0x01, 0xc1, 0xba, 0x60, 0x17, 0x6a, 0xbb, 0x97, 0xa2, 0x72, 0x73, 0x47,
                0x16, 0x03, 0x84, 0x5e, 0xb9, 0x7b, 0x20, 0xfa, 0x4e, 0x42, 0xa6, 0x8f, 0xdf, 0xed
            ]
        );
        let h10 = lms_public_key(LmsHeight::H10, &id, &seed);
        assert_eq!(&h10[..4], &6u32.to_be_bytes());
        assert_ne!(&h10[24..], &first[24..]);
    }
}

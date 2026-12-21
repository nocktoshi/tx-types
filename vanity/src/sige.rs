//! BIP39 English phrases, empty passphrase, Sige `%2` lock-root derivation.

use tx_types::sige::{derive_sige_lock, LmsHeight, SigeLock};
use zeroize::Zeroizing;

use super::{encode_pkh, AddressMatcher, Mnemonic};

/// Public Sige lock derived from a recoverable phrase.
pub struct SigeMatch {
    pub mnemonic: Mnemonic,
    pub lock: SigeLock,
}

impl SigeMatch {
    pub fn lock_root(&self) -> [u64; 5] {
        self.lock.lock_root.values
    }
}

pub struct SigeBatch {
    pub attempts: u64,
    pub matched: Option<SigeMatch>,
    pub exhausted: bool,
}

/// Allocation-capable search through 256-bit entropy values. Each candidate
/// runs BIP39, the Sige KDF, LMS/SLH keygen, and the `%2` lock-root hash.
pub struct SigeSearch {
    entropy: Zeroizing<[u8; 32]>,
    height: LmsHeight,
    exhausted: bool,
}

impl SigeSearch {
    pub fn new(entropy: Zeroizing<[u8; 32]>, height: LmsHeight) -> Self {
        Self {
            entropy,
            height,
            exhausted: false,
        }
    }

    pub fn search_batch(&mut self, pattern: &impl AddressMatcher, limit: u64) -> SigeBatch {
        let mut batch = SigeBatch {
            attempts: 0,
            matched: None,
            exhausted: self.exhausted,
        };
        while batch.attempts < limit && !self.exhausted {
            let mnemonic = Mnemonic::from_entropy(self.entropy.as_ref()).expect("256-bit entropy");
            batch.attempts += 1;
            self.advance();
            if let Some(found) = derive_sige_mnemonic(&mnemonic, self.height) {
                if pattern.matches(&encode_pkh(found.lock_root())) {
                    batch.matched = Some(found);
                    break;
                }
            }
        }
        batch.exhausted = self.exhausted;
        batch
    }

    fn advance(&mut self) {
        for byte in self.entropy.iter_mut().rev() {
            let (next, carry) = byte.overflowing_add(1);
            *byte = next;
            if !carry {
                return;
            }
        }
        self.exhausted = true;
    }
}

/// Derive the Sige lock Nockster would restore from this phrase with an empty
/// passphrase, account 0, and the first MA-1 usable index.
pub fn derive_sige_mnemonic(mnemonic: &Mnemonic, height: LmsHeight) -> Option<SigeMatch> {
    let seed = Zeroizing::new(mnemonic.to_seed_normalized(""));
    let lock = derive_sige_lock(&*seed, height).ok()?;
    Some(SigeMatch {
        mnemonic: mnemonic.clone(),
        lock,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Prefix;

    #[test]
    fn sige_phrase_restores_the_same_lock_root() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let mnemonic = Mnemonic::parse_in_normalized(bip39::Language::English, phrase).unwrap();
        let found = derive_sige_mnemonic(&mnemonic, LmsHeight::H5).unwrap();
        let again = derive_sige_mnemonic(&mnemonic, LmsHeight::H5).unwrap();
        assert_eq!(found.lock.lock_root, again.lock.lock_root);
        assert_ne!(
            found.lock.lock_root,
            derive_sige_mnemonic(&mnemonic, LmsHeight::H10)
                .unwrap()
                .lock
                .lock_root
        );
        let prefix = Prefix::new(encode_pkh(found.lock_root()).as_str()).unwrap();
        let mut entropy = [0u8; 32];
        let (bytes, len) = mnemonic.to_entropy_array();
        entropy.copy_from_slice(&bytes[..len]);
        let mut search = SigeSearch::new(Zeroizing::new(entropy), LmsHeight::H5);
        let batch = search.search_batch(&prefix, 1);
        assert_eq!(batch.attempts, 1);
        assert_eq!(batch.matched.unwrap().lock.lock_root, found.lock.lock_root);
    }
}

//! Authority-bearing results for use by consensus ingestion.

use crate::{
    hex_prefix::Nibbles,
    state::{self, Account, Address, Word},
    trie::{self, Digest, Hasher},
};

/// A root authenticated by the consensus boundary, paired with its hash adapter.
/// Retaining the adapter prevents a verifier caller from substituting a hash.
///
/// ```compile_fail,E0451
/// use litepulse_verify::consensus::TrustedRoot;
/// fn forge<H>(hash: H) -> TrustedRoot<H> {
///     TrustedRoot { digest: [0; 32], hash }
/// }
/// ```
pub struct TrustedRoot<H> {
    digest: Digest,
    hash: H,
}

/// A value checked under a trusted root. The public API exposes read access.
///
/// ```compile_fail,E0451
/// use litepulse_verify::consensus::Verified;
/// let forged = Verified { root: [0; 32], value: 42 };
/// ```
#[derive(Debug)]
pub struct Verified<T> {
    root: Digest,
    value: T,
}

impl<T> Verified<T> {
    pub fn root(&self) -> Digest {
        self.root
    }
    pub fn value(&self) -> &T {
        &self.value
    }
    pub fn into_value(self) -> T {
        self.value
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    DifferentRoot,
    State(state::Error),
}

impl<H> TrustedRoot<H> {
    pub fn digest(&self) -> Digest {
        self.digest
    }

    fn checked<T>(&self, value: T) -> Verified<T> {
        Verified {
            root: self.digest,
            value,
        }
    }
}

impl<H: Hasher> TrustedRoot<H> {
    pub fn verify<'a>(
        &self,
        key: Nibbles<'_>,
        proof: &[&'a [u8]],
    ) -> Result<Verified<Option<&'a [u8]>>, trie::Error> {
        trie::verify(&self.hash, self.digest, key, proof).map(|value| self.checked(value))
    }

    pub fn verify_account(
        &self,
        address: &Address,
        proof: &[&[u8]],
    ) -> Result<Verified<Option<Account>>, Error> {
        let account =
            state::verify_account(&self.hash, self.digest, address, proof).map_err(Error::State)?;
        Ok(self.checked(account))
    }

    pub fn verify_storage(
        &self,
        account: &Verified<Option<Account>>,
        slot: &Word,
        proof: &[&[u8]],
    ) -> Result<Verified<Word>, Error> {
        if account.root != self.digest {
            return Err(Error::DifferentRoot);
        }
        let state = match account.value {
            Some(account) => state::verify_storage(&self.hash, account.storage_root, slot, proof)
                .map_err(Error::State)?,
            None => Word::default(),
        };
        Ok(self.checked(state))
    }

    pub fn verify_code<'a>(
        &self,
        account: &Verified<Option<Account>>,
        code: &'a [u8],
    ) -> Result<Verified<&'a [u8]>, Error> {
        if account.root != self.digest {
            return Err(Error::DifferentRoot);
        }
        let account = account
            .value
            .ok_or(Error::State(state::Error::AbsentAccount))?;
        let code = state::check_code(&self.hash, account.code_hash, code).map_err(Error::State)?;
        Ok(self.checked(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tiny_keccak::{Hasher as _, Keccak};

    struct TestKeccak;
    impl Hasher for TestKeccak {
        fn hash(&self, bytes: &[u8]) -> Digest {
            let mut engine = Keccak::v256();
            let mut result = Digest::default();
            engine.update(bytes);
            engine.finalize(&mut result);
            result
        }
    }

    #[test]
    fn sealed_authority_can_verify_and_refuse() -> Result<(), trie::Error> {
        let leaf = [0xc2, 0x20, 0x01];
        let hash = TestKeccak;
        // This fixture chooses its checkpoint before invoking the public verifier.
        let trusted = TrustedRoot {
            digest: hash.hash(&leaf),
            hash,
        };
        let key = Nibbles::from_nibbles(&[]).map_err(trie::Error::HexPrefix)?;
        let verified = trusted.verify(key, &[&leaf])?;
        assert_eq!(verified.root(), trusted.digest());
        assert_eq!(verified.into_value(), Some(&[1][..]));
        assert!(trusted.verify(key, &[trie::EMPTY_TRIE]).is_err());
        Ok(())
    }
}

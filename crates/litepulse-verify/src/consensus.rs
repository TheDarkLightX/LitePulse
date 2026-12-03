//! Authority-bearing results for use by consensus ingestion.

use crate::{
    header::{self, Header},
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

mod channel {
    use super::*;

    /// A head notification received across the authenticated consensus boundary.
    ///
    /// The notification carries the hash adapter selected by that boundary.
    ///
    /// ```compile_fail,E0451
    /// use litepulse_verify::consensus::AuthenticatedHead;
    /// fn forge<H>(hash: H) -> AuthenticatedHead<H> {
    ///     AuthenticatedHead { block_hash: [0; 32], hash }
    /// }
    /// ```
    pub struct AuthenticatedHead<H> {
        block_hash: Digest,
        hash: H,
    }

    #[cfg(feature = "provisional-head")]
    impl<H> AuthenticatedHead<H> {
        /// Construct a temporary notification from the service's consensus boundary.
        /// The caller is responsible for authenticating the named block.
        pub fn provisional(block_hash: Digest, hash: H) -> Self {
            Self { block_hash, hash }
        }
    }

    impl<H: Hasher + Clone> TrustedRoot<H> {
        /// Decode and authenticate the execution header named by the notification.
        ///
        /// The root is read from the verified header. A borrowed notification
        /// allows retrying if a peer supplies an invalid header.
        pub fn from_header(
            head: &AuthenticatedHead<H>,
            wire: &[u8],
        ) -> Result<Self, header::Error> {
            let header = Header::decode(wire)?;
            let hash = head.hash.clone();
            header.check_hash(&hash, head.block_hash)?;
            Ok(Self {
                digest: header.state_root(),
                hash,
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::rlp;
        use alloc::vec::Vec;
        use tiny_keccak::{Hasher as _, Keccak};

        #[derive(Clone, Copy)]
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

        fn head_for(wire: &[u8]) -> AuthenticatedHead<TestKeccak> {
            AuthenticatedHead {
                block_hash: TestKeccak.hash(wire),
                hash: TestKeccak,
            }
        }

        fn header_wire(state_root: &Digest) -> Result<Vec<u8>, rlp::Error> {
            let zero_digest = Digest::default();
            // A legacy header has a 2048-bit bloom and a 64-bit nonce.
            let bloom = [0; 2048 / u8::BITS as usize];
            let nonce = [0; size_of::<u64>()];
            let author = Address::default();
            let fields: &[&[u8]] = &[
                &zero_digest, // Parent hash.
                &zero_digest, // Ommers hash.
                &author,
                state_root,
                &zero_digest, // Transactions root.
                &zero_digest, // Receipts root.
                &bloom,
                &[],          // Difficulty.
                &[],          // Block number.
                &[],          // Gas limit.
                &[],          // Gas used.
                &[],          // Timestamp.
                &[],          // Extra data.
                &zero_digest, // Mix hash.
                &nonce,
            ];
            let encoded: Vec<_> = fields
                .iter()
                .map(|field| rlp::encode_bytes(field))
                .collect::<Result<_, _>>()?;
            rlp::encode_encoded_list(encoded.iter().map(Vec::as_slice))
        }

        #[test]
        fn header_authority_matrix() -> Result<(), rlp::Error> {
            let first_root = Digest::default();
            let other_root = [1; size_of::<Digest>()];
            let first = header_wire(&first_root)?;
            let other = header_wire(&other_root)?;
            // An empty list is canonical RLP with no execution-header fields.
            let candidates: &[(&[u8], Result<Digest, header::Error>)] = &[
                (&first, Ok(first_root)),
                (&other, Ok(other_root)),
                (&[0xc0], Err(header::Error::FieldCount)),
            ];
            for (named, _) in candidates {
                let head = head_for(named);
                for (supplied, decoded) in candidates {
                    let expected = if supplied == named {
                        *decoded
                    } else {
                        decoded.and(Err(header::Error::HeaderHashMismatch))
                    };
                    let result = TrustedRoot::from_header(&head, supplied);
                    assert_eq!(result.map(|root| root.digest()), expected);
                }
            }
            Ok(())
        }

        #[test]
        fn root_from_named_header_verifies_state() -> Result<(), rlp::Error> {
            let leaf = [0xc2, 0x20, 0x01];
            let state_root = TestKeccak.hash(&leaf);
            let named_wire = header_wire(&state_root)?;
            let unrelated = header_wire(&Digest::default())?;
            let head = head_for(&named_wire);
            let key = Nibbles::from_nibbles(&[]);

            let wrong = TrustedRoot::from_header(&head, &unrelated);
            assert!(matches!(wrong, Err(header::Error::HeaderHashMismatch)));

            let verified = TrustedRoot::from_header(&head, &named_wire)
                .ok()
                .zip(key.ok())
                .and_then(|(root, key)| root.verify(key, &[&leaf]).ok());
            assert_eq!(verified.as_ref().map(Verified::root), Some(state_root));
            assert_eq!(verified.and_then(Verified::into_value), Some(&[1][..]));
            Ok(())
        }
    }
}

pub use channel::AuthenticatedHead;

//! Authority-bearing results for use by consensus ingestion.

use alloc::vec::Vec;
use litepulse_proof_core::{
    authority::{ParentError, parent_link},
    path::same_digest,
};

use crate::{
    header::{self, Header},
    hex_prefix::Nibbles,
    state::{self, Account, Address, Word},
    trie::{self, Digest, Hasher},
};

mod state_values;
pub use state_values::{StateValueError, VerifiedAccount, VerifiedCode, VerifiedStorage};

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

/// A value checked against an authenticated commitment.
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
    /// The state root for a state value, or the block hash for a body or receipts.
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

impl Verified<&[u8]> {
    /// Retain verified bytes beyond the lifetime of the input buffer.
    pub fn into_owned(self) -> Verified<Vec<u8>> {
        Verified {
            root: self.root,
            value: self.value.to_vec(),
        }
    }
}

mod owned_history;
pub use owned_history::{OwnedBody, OwnedReceipts};

/// A block body in the encodings used by its header commitments.
pub struct Body<'a> {
    /// Ordered trie values. Typed transaction envelopes omit the outer RLP string.
    pub transactions: &'a [&'a [u8]],
    /// The exact RLP-encoded list of ommers.
    pub ommers: &'a [u8],
    /// Ordered withdrawal trie values, present from Shanghai onward.
    pub withdrawals: Option<&'a [&'a [u8]]>,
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
        if !same_digest(&account.root, &self.digest) {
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
        if !same_digest(&account.root, &self.digest) {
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
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    static HEAD_AUTHORITY_TAKEN: AtomicBool = AtomicBool::new(false);

    /// The process-wide authority to name consensus heads.
    ///
    /// Acquire this during startup and move it into the configured consensus
    /// ingestion module. That module is responsible for trusting the selected
    /// consensus client and passing only hashes it named.
    ///
    /// ```compile_fail,E0451
    /// use litepulse_verify::consensus::HeadAuthority;
    /// fn forge<H>(hash: H) -> HeadAuthority<H> {
    ///     HeadAuthority { hash }
    /// }
    /// ```
    ///
    /// ```compile_fail,E0599
    /// use litepulse_verify::consensus::HeadAuthority;
    /// let authority = HeadAuthority::take(()).unwrap();
    /// let duplicate = authority.clone();
    /// ```
    pub struct HeadAuthority<H> {
        hash: H,
    }

    impl<H> HeadAuthority<H> {
        /// Take the authority once, fixing the hash adapter at acquisition.
        /// Dropping the authority leaves it permanently taken.
        pub fn take(hash: H) -> Option<Self> {
            Self::take_from(&HEAD_AUTHORITY_TAKEN, hash)
        }

        fn take_from(taken: &AtomicBool, hash: H) -> Option<Self> {
            // Only the flag arbitrates ownership. No other memory is published.
            if taken.swap(true, Ordering::Relaxed) {
                None
            } else {
                Some(Self { hash })
            }
        }
    }

    impl<H: Hasher + Clone> HeadAuthority<H> {
        /// Name an execution block hash received from the consensus client.
        pub fn authenticate(&mut self, block_hash: Digest) -> AuthenticatedHead<H> {
            AuthenticatedHead {
                block_hash,
                hash: self.hash.clone(),
            }
        }
    }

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

    /// An execution header linked to a particular consensus nomination.
    ///
    /// All retained commitments come from the same authenticated bytes.
    pub struct TrustedHeader<H> {
        anchor: Digest,
        block_hash: Digest,
        parent_hash: Digest,
        number: u64,
        state_root: Digest,
        transactions_root: Digest,
        receipts_root: Digest,
        ommers_hash: Digest,
        withdrawals_root: Option<Digest>,
        hash: H,
    }

    impl<H: Hasher + Clone> TrustedHeader<H> {
        /// Authenticate the exact execution header bytes named by consensus.
        pub fn from_head(head: &AuthenticatedHead<H>, wire: &[u8]) -> Result<Self, header::Error> {
            let header = head.decode_named(wire)?;
            Ok(Self::linked(head, head.block_hash, header))
        }

        fn linked(head: &AuthenticatedHead<H>, block_hash: Digest, header: Header<'_>) -> Self {
            Self {
                anchor: head.block_hash,
                block_hash,
                parent_hash: header.parent_hash(),
                number: header.number(),
                state_root: header.state_root(),
                transactions_root: header.transactions_root(),
                receipts_root: header.receipts_root(),
                ommers_hash: header.ommers_hash(),
                withdrawals_root: header.withdrawals_root(),
                hash: head.hash.clone(),
            }
        }

        /// The state commitment of this block and its associated hash adapter.
        pub fn state_root(&self) -> TrustedRoot<H> {
            TrustedRoot {
                digest: self.state_root,
                hash: self.hash.clone(),
            }
        }
    }

    impl<H> TrustedHeader<H> {
        /// Identify this block in a hash-indexed window.
        pub fn block_hash(&self) -> Digest {
            self.block_hash
        }

        /// Identify the parent to request from a peer.
        pub fn parent_hash(&self) -> Digest {
            self.parent_hash
        }

        /// Identify this block in a number-indexed window.
        pub fn number(&self) -> u64 {
            self.number
        }

        /// Whether a body at this header must include a withdrawals list.
        pub fn has_withdrawals(&self) -> bool {
            self.withdrawals_root.is_some()
        }

        fn checked<T>(&self, value: T) -> Verified<T> {
            Verified {
                root: self.block_hash,
                value,
            }
        }
    }

    impl<H: Hasher> TrustedHeader<H> {
        /// Check transactions, ommers, and the presence and commitment of withdrawals.
        pub fn verify_body<'a>(&self, body: Body<'a>) -> Result<Verified<Body<'a>>, header::Error> {
            header::check_root(
                &self.hash,
                body.transactions,
                self.transactions_root,
                header::Error::TransactionsRootMismatch,
            )?;
            if self.hash.hash(body.ommers) != self.ommers_hash {
                return Err(header::Error::OmmersHashMismatch);
            }
            header::check_withdrawals(&self.hash, self.withdrawals_root, body.withdrawals)?;
            Ok(self.checked(body))
        }

        /// Check the ordered receipts trie values for this block.
        pub fn verify_receipts<'a>(
            &self,
            receipts: &'a [&'a [u8]],
        ) -> Result<Verified<&'a [&'a [u8]]>, header::Error> {
            header::check_root(
                &self.hash,
                receipts,
                self.receipts_root,
                header::Error::ReceiptsRootMismatch,
            )?;
            Ok(self.checked(receipts))
        }
    }

    impl<H: Hasher + Clone> AuthenticatedHead<H> {
        fn decode_named<'a>(&self, wire: &'a [u8]) -> Result<Header<'a>, header::Error> {
            let header = Header::decode(wire)?;
            header.check_hash(&self.hash, self.block_hash)?;
            Ok(header)
        }

        /// Authenticate the parent of a header already linked to this nomination.
        pub fn verify_parent(
            &self,
            child: &TrustedHeader<H>,
            wire: &[u8],
        ) -> Result<TrustedHeader<H>, header::Error> {
            if !same_digest(&child.anchor, &self.block_hash) {
                return Err(header::Error::DifferentHead);
            }
            let parent = Header::decode(wire)?;
            parent_link(
                &self.block_hash,
                &child.anchor,
                &child.parent_hash,
                &self.hash.hash(wire),
                child.number,
                parent.number(),
            )
            .map_err(|error| match error {
                ParentError::DifferentHead => header::Error::DifferentHead,
                ParentError::DifferentParent => header::Error::ParentHashMismatch,
                ParentError::WrongHeight => header::Error::ParentNumberMismatch,
            })?;
            Ok(TrustedHeader::linked(self, child.parent_hash, parent))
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
            let header = head.decode_named(wire)?;
            Ok(Self {
                digest: header.state_root(),
                hash: head.hash.clone(),
            })
        }
    }

    #[cfg(test)]
    mod tests {
        extern crate std;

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
        #[allow(
            clippy::arithmetic_side_effects,
            clippy::indexing_slicing,
            reason = "fixture slots and trace counts have fixed bounds"
        )]
        fn ownership_sequences() -> Result<(), rlp::Error> {
            #[derive(Clone, Copy)]
            enum Action {
                Take(usize),
                Drop(usize),
                Move,
            }

            const ACTIONS: [Action; 5] = [
                Action::Take(0),
                Action::Take(1),
                Action::Drop(0),
                Action::Drop(1),
                Action::Move,
            ];
            // Long enough for acquire, move, drop and reacquire to occur.
            const HISTORY: usize = 4;
            let mut level = alloc::vec![Vec::new()];
            let mut histories = 0;
            for _ in 0..=HISTORY {
                let mut next_level = Vec::new();
                for trace in level {
                    let flag = AtomicBool::new(false);
                    let mut holders = [None, None];
                    let first = trace
                        .iter()
                        .position(|action| matches!(action, Action::Take(_)));
                    let mut oracle_owner = None;
                    for (position, &action) in trace.iter().enumerate() {
                        match action {
                            Action::Take(slot) => {
                                let result = HeadAuthority::take_from(&flag, TestKeccak);
                                assert_eq!(result.is_some(), first == Some(position));
                                if let Some(mut holder) = result {
                                    let wire = header_wire(&Digest::default())?;
                                    let head = holder.authenticate(TestKeccak.hash(&wire));
                                    assert!(TrustedRoot::from_header(&head, &wire).is_ok());
                                    holders[slot] = Some(holder);
                                    oracle_owner = Some(slot);
                                }
                            }
                            Action::Drop(slot) => {
                                holders[slot] = None;
                                if oracle_owner == Some(slot) {
                                    oracle_owner = None;
                                }
                            }
                            Action::Move => {
                                holders.swap(0, 1);
                                oracle_owner = oracle_owner.map(|slot| usize::from(slot == 0));
                            }
                        }
                        assert_eq!(holders[0].is_some(), oracle_owner == Some(0));
                        assert_eq!(holders[1].is_some(), oracle_owner == Some(1));
                    }
                    histories += 1;
                    if trace.len() < HISTORY {
                        next_level.extend(ACTIONS.iter().map(|&action| {
                            let mut extended = trace.clone();
                            extended.push(action);
                            extended
                        }));
                    }
                }
                level = next_level;
            }
            assert_eq!(histories, 781);
            std::println!("holder_histories={histories}");
            Ok(())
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

pub use channel::{AuthenticatedHead, HeadAuthority, TrustedHeader};

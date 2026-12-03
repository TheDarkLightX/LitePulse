use super::{Account, Address, Digest, Error, Hasher, TrustedRoot, Verified, Word, state};
use alloc::vec::Vec;

/// An account lookup at one state root and full address, including absence.
///
/// ```compile_fail,E0451
/// use litepulse_verify::consensus::VerifiedAccount;
/// fn substitute(token: VerifiedAccount) {
///     let _ = VerifiedAccount { address: [1; 20], ..token };
/// }
/// ```
#[derive(Debug)]
pub struct VerifiedAccount {
    checked: Verified<Option<Account>>,
    address: Address,
}

impl VerifiedAccount {
    pub fn root(&self) -> Digest {
        self.checked.root()
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    pub fn value(&self) -> &Option<Account> {
        self.checked.value()
    }

    fn at(&self, root: Digest, address: &Address) -> Result<Option<Account>, Error> {
        if self.root() != root {
            return Err(Error::DifferentRoot);
        }
        if self.address() != address {
            return Err(Error::DifferentAddress);
        }
        Ok(*self.value())
    }
}

/// A storage word at one state root, full address, and full slot.
///
/// The retained storage commitment identifies whether this word can be
/// reused when another checked account is available.
#[derive(Debug)]
pub struct VerifiedStorage {
    checked: Verified<Word>,
    address: Address,
    slot: Word,
    storage_root: Option<Digest>,
}

impl VerifiedStorage {
    pub fn root(&self) -> Digest {
        self.checked.root()
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    pub fn slot(&self) -> &Word {
        &self.slot
    }

    /// The checked account's storage root, or `None` for an absent account.
    pub fn storage_root(&self) -> Option<Digest> {
        self.storage_root
    }

    pub fn value(&self) -> &Word {
        self.checked.value()
    }
}

/// Bytecode verified against a code hash from a checked account.
///
/// Reuse under a state root requires a checked account at the requested
/// address that names the same hash.
#[derive(Debug)]
pub struct VerifiedCode<T> {
    hash: Digest,
    bytes: T,
}

impl<T> VerifiedCode<T> {
    pub fn code_hash(&self) -> Digest {
        self.hash
    }
}

impl VerifiedCode<&[u8]> {
    /// Keep the exact verified bytes and their code hash in owned storage.
    pub fn into_owned(self) -> VerifiedCode<Vec<u8>> {
        VerifiedCode {
            hash: self.hash,
            bytes: self.bytes.to_vec(),
        }
    }
}

impl<H: Hasher> TrustedRoot<H> {
    /// Check the account proof and retain the full address used for the lookup.
    pub fn verify_bound_account(
        &self,
        address: &Address,
        proof: &[&[u8]],
    ) -> Result<VerifiedAccount, Error> {
        Ok(VerifiedAccount {
            checked: self.verify_account(address, proof)?,
            address: *address,
        })
    }

    /// Check the slot and retain its full key and the account's commitment.
    pub fn verify_bound_storage(
        &self,
        address: &Address,
        account: &VerifiedAccount,
        slot: &Word,
        proof: &[&[u8]],
    ) -> Result<VerifiedStorage, Error> {
        let storage_root = account.at(self.digest, address)?.map(|a| a.storage_root);
        let value = match storage_root {
            Some(root) => {
                state::verify_storage(&self.hash, root, slot, proof).map_err(Error::State)?
            }
            None => Word::default(),
        };
        Ok(VerifiedStorage {
            checked: self.checked(value),
            address: *address,
            slot: *slot,
            storage_root,
        })
    }

    /// Scope a checked word to this root using the checked destination account.
    ///
    /// The same address and slot are required. An absent account can only
    /// reuse a word issued for an absent account. No proof or hash is needed.
    pub fn reuse_storage(
        &self,
        address: &Address,
        account: &VerifiedAccount,
        slot: &Word,
        held: &VerifiedStorage,
    ) -> Result<VerifiedStorage, Error> {
        let storage_root = account.at(self.digest, address)?.map(|a| a.storage_root);
        if held.address() != address {
            return Err(Error::DifferentAddress);
        }
        if held.slot() != slot {
            return Err(Error::DifferentSlot);
        }
        if held.storage_root() != storage_root {
            return Err(Error::DifferentStorageCommitment);
        }
        Ok(VerifiedStorage {
            checked: self.checked(*held.value()),
            address: *address,
            slot: *slot,
            storage_root,
        })
    }

    /// Check bytecode and retain the digest authenticated by the account.
    pub fn verify_bound_code<'a>(
        &self,
        address: &Address,
        account: &VerifiedAccount,
        code: &'a [u8],
    ) -> Result<VerifiedCode<&'a [u8]>, Error> {
        let fields = account
            .at(self.digest, address)?
            .ok_or(Error::State(state::Error::AbsentAccount))?;
        let bytes = state::check_code(&self.hash, fields.code_hash, code).map_err(Error::State)?;
        Ok(VerifiedCode {
            hash: fields.code_hash,
            bytes,
        })
    }

    /// Borrow verified bytes under this root, without hashing or copying them.
    ///
    /// Any checked destination account naming the same code hash may use
    /// the bytes, including accounts at other addresses.
    pub fn reuse_code<'a, T: AsRef<[u8]>>(
        &self,
        address: &Address,
        account: &VerifiedAccount,
        held: &'a VerifiedCode<T>,
    ) -> Result<Verified<&'a [u8]>, Error> {
        let fields = account
            .at(self.digest, address)?
            .ok_or(Error::State(state::Error::AbsentAccount))?;
        if held.code_hash() != fields.code_hash {
            return Err(Error::State(state::Error::CodeHashMismatch));
        }
        Ok(self.checked(held.bytes.as_ref()))
    }
}

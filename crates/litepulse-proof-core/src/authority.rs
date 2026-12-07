//! Binding execution header links to the consensus-nominated chain.

#[cfg(not(verus_keep_ghost))]
use verus_builtin_macros::verus;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use crate::path::same_digest;
use crate::trie::Digest;

verus! {

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParentError {
    DifferentHead,
    DifferentParent,
    WrongHeight,
}

/// A parent extends the nominated chain only if it is the exact header
/// named by the child, one height earlier, under the same nomination.
pub fn parent_link(
    nomination: &Digest, anchor: &Digest,
    requested: &Digest, computed: &Digest, child: u64, parent: u64,
) -> (result: Result<(), ParentError>)
    ensures result == if nomination@ != anchor@ {
        Err(ParentError::DifferentHead)
    } else if requested@ != computed@ {
        Err(ParentError::DifferentParent)
    } else if parent as int + 1 != child as int {
        Err(ParentError::WrongHeight)
    } else {
        Ok(())
    },
{
    if !same_digest(nomination, anchor) {
        return Err(ParentError::DifferentHead);
    }
    if !same_digest(requested, computed) {
        return Err(ParentError::DifferentParent);
    }
    if child == 0 || child - 1 != parent {
        return Err(ParentError::WrongHeight);
    }
    Ok(())
}

} // verus!

//! Retain the EVM stack while waiting at a database read.

use std::collections::HashSet;
use std::io;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;

use crate::ReadKey;

pub(crate) struct BlockingGate {
    admitted: HashSet<ReadKey>,
    requests: SyncSender<ReadKey>,
    replies: Receiver<bool>,
}

impl BlockingGate {
    pub(crate) fn admitted(&self) -> usize {
        self.admitted.len()
    }

    pub(crate) fn clear(&mut self) {
        self.admitted.clear();
    }

    pub(crate) fn allows(&mut self, key: ReadKey) -> bool {
        if self.admitted.contains(&key) {
            return true;
        }
        if self.requests.send(key).is_err() || self.replies.recv() != Ok(true) {
            return false;
        }
        self.admitted.insert(key);
        true
    }
}

/// Run the executor on a scoped worker. The caller resolves each first read.
///
/// The broker may admit a key once its value or absence has been verified for
/// this call's block. The database still owns and returns the verified value.
pub(crate) fn with_broker<T: Send>(
    execute: impl FnOnce(&mut BlockingGate) -> T + Send,
    mut admit: impl FnMut(ReadKey) -> bool,
) -> io::Result<thread::Result<T>> {
    thread::scope(|scope| {
        // Rendezvous channels permit one outstanding read per retained EVM.
        let (requests, received) = sync_channel(0);
        let (replies, answered) = sync_channel(0);
        let worker = thread::Builder::new().spawn_scoped(scope, move || {
            execute(&mut BlockingGate {
                admitted: HashSet::new(),
                requests,
                replies: answered,
            })
        })?;
        for key in received {
            if replies.send(admit(key)).is_err() {
                break;
            }
        }
        Ok(worker.join())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_once_per_call_and_rechecks_after_clear() {
        let allowed = ReadKey::BlockHash(1);
        let denied = ReadKey::BlockHash(2);
        let mut requested = Vec::new();
        with_broker(
            |gate| {
                assert!(gate.allows(allowed));
                assert!(gate.allows(allowed));
                assert!(!gate.allows(denied));
                gate.clear();
                assert!(gate.allows(allowed));
            },
            |key| {
                requested.push(key);
                key == allowed
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(requested, [allowed, denied, allowed]);
    }
}

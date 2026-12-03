//! PulseChain fork identifiers and the trusted local chain view used for Status.

use crate::messages::{ForkId, Hash, Status};
use crate::rlp::Uint;

/// PulseChain mainnet network ID from go-pulse params/pulse.go.
pub const NETWORK_ID: u64 = 369;
/// PulseChain shares Ethereum mainnet genesis (go-pulse params/config.go).
pub const GENESIS: Hash = [
    0xd4, 0xe5, 0x67, 0x40, 0xf8, 0x76, 0xae, 0xf8, 0xc0, 0x10, 0xb8, 0x6a, 0x40, 0xd5, 0xf5, 0x67,
    0x45, 0xa1, 0x18, 0xd0, 0x90, 0x6a, 0x34, 0xe6, 0x9a, 0xec, 0x8c, 0x0d, 0xb1, 0xcb, 0x8f, 0xa3,
];

// Fork activations from go-pulse params/pulse.go, with duplicate heights coalesced
// as required by EIP-2124. Block-number activations precede timestamp activations.
const BLOCK_FORKS: &[u64] = &[
    1_150_000, 1_920_000, 2_463_000, 2_675_000, 4_370_000, 7_280_000, 9_069_000, 9_200_000,
    12_244_000, 12_965_000, 13_773_000, 15_050_000, 17_233_000,
];
const TIME_FORKS: &[u64] = &[1_683_786_515];
// EIP-6122 uses Ethereum mainnet's genesis timestamp to separate timestamp
// announcements from height announcements in peers' unknown next forks.
const TIMESTAMP_THRESHOLD: u64 = 1_438_269_973;

#[derive(Clone, Copy, Debug)]
pub struct Head {
    pub number: u64,
    pub timestamp: u64,
    pub hash: Hash,
}

impl Head {
    fn forks(self) -> impl Iterator<Item = (u64, u64)> {
        BLOCK_FORKS
            .iter()
            .map(move |&fork| (fork, self.number))
            .chain(TIME_FORKS.iter().map(move |&fork| (fork, self.timestamp)))
    }

    pub fn fork_id(self) -> ForkId {
        let mut crc = crc32fast::Hasher::new();
        crc.update(&GENESIS);
        for (fork, head) in self.forks() {
            if head < fork {
                return ForkId {
                    hash: crc.finalize().to_be_bytes(),
                    next: fork,
                };
            }
            crc.update(&fork.to_be_bytes());
        }
        ForkId {
            hash: crc.finalize().to_be_bytes(),
            next: 0,
        }
    }

    /// EIP-2124 and EIP-6122. A peer behind us must name the next known fork.
    /// A known later checksum means our own view is behind that peer.
    pub fn accepts_fork(self, remote: ForkId) -> bool {
        let local = self.fork_id();
        if local.hash == remote.hash {
            let block_forks_complete = BLOCK_FORKS.last().is_none_or(|&fork| self.number >= fork);
            let head = if block_forks_complete {
                self.timestamp
            } else {
                self.number
            };
            return remote.next == 0
                || (remote.next > head
                    && (remote.next <= TIMESTAMP_THRESHOLD || remote.next > self.timestamp));
        }
        let mut crc = crc32fast::Hasher::new();
        crc.update(&GENESIS);
        let mut behind = true;
        for (fork, head) in self.forks() {
            if head < fork {
                behind = false;
            }
            if remote.hash == crc.clone().finalize().to_be_bytes() {
                return !behind || remote.next == fork;
            }
            crc.update(&fork.to_be_bytes());
        }
        !behind && remote.hash == crc.finalize().to_be_bytes()
    }

    pub(crate) fn status(self, version: crate::session::EthVersion) -> Status<'static> {
        match version {
            crate::session::EthVersion::V68 => Status::V68 {
                network_id: NETWORK_ID,
                total_difficulty: Uint::zero(),
                head: self.hash,
                genesis: GENESIS,
                fork_id: self.fork_id(),
            },
            crate::session::EthVersion::V69 => Status::V69 {
                network_id: NETWORK_ID,
                genesis: GENESIS,
                fork_id: self.fork_id(),
                earliest_block: self.number,
                latest_block: self.number,
                latest_block_hash: self.hash,
            },
        }
    }

    pub(crate) fn accepts_status(self, status: &Status<'_>) -> bool {
        let (network, genesis, fork) = match status {
            Status::V68 {
                network_id,
                genesis,
                fork_id,
                ..
            } => (network_id, genesis, fork_id),
            Status::V69 {
                network_id,
                genesis,
                fork_id,
                earliest_block,
                latest_block,
                latest_block_hash,
            } => {
                if earliest_block > latest_block || *latest_block_hash == [0; 32] {
                    return false;
                }
                (network_id, genesis, fork_id)
            }
        };
        *network == NETWORK_ID && *genesis == GENESIS && self.accepts_fork(*fork)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_requires_a_known_chain_and_a_nonzero_history_head() {
        let local = Head {
            number: 0,
            timestamp: 0,
            hash: GENESIS,
        };
        let mut status = local.status(crate::session::EthVersion::V69);
        assert!(local.accepts_status(&status));
        if let Status::V69 {
            latest_block_hash, ..
        } = &mut status
        {
            *latest_block_hash = [0; 32];
        }
        assert!(!local.accepts_status(&status));
    }

    #[test]
    fn go_pulse_genesis_and_current_forks() {
        let genesis = Head {
            number: 0,
            timestamp: 0,
            hash: GENESIS,
        };
        // Vendored referee chain output at height zero and post-Shanghai.
        assert_eq!(
            genesis.fork_id(),
            ForkId {
                hash: [0xfc, 0x64, 0xec, 0x04],
                next: 1_150_000
            }
        );
        let current = Head {
            number: 30_000_000,
            timestamp: 1_796_299_200,
            hash: GENESIS,
        };
        assert_eq!(
            current.fork_id(),
            ForkId {
                hash: [0x62, 0xeb, 0xcf, 0xaf],
                next: 0
            }
        );
        assert!(current.accepts_fork(genesis.fork_id()));
        assert!(genesis.accepts_fork(current.fork_id()));
        assert!(!current.accepts_fork(ForkId {
            next: 0,
            ..genesis.fork_id()
        }));
        assert!(!current.accepts_fork(ForkId {
            next: current.timestamp,
            ..current.fork_id()
        }));
    }
}

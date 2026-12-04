//! PulseChain fork identifiers and the trusted local chain view used for Status.
//!
//! Every network constant comes from the process's selected network
//! (`litepulse_verify::network`).

use litepulse_verify::network::{Network, Params};

use crate::messages::{ForkId, Hash, Status};
use crate::rlp::Uint;

// EIP-6122 uses Ethereum mainnet's genesis timestamp to separate timestamp
// announcements from height announcements in peers' unknown next forks.
const TIMESTAMP_THRESHOLD: u64 = 1_438_269_973;

/// The selected network's genesis block hash.
pub fn genesis() -> Hash {
    Network::selected().params().genesis
}

#[derive(Clone, Copy, Debug)]
pub struct Head {
    pub number: u64,
    pub timestamp: u64,
    pub hash: Hash,
}

impl Head {
    fn forks(self, network: &'static Params) -> impl Iterator<Item = (u64, u64)> {
        network
            .block_forks
            .iter()
            .map(move |&fork| (fork, self.number))
            .chain(
                network
                    .time_forks
                    .iter()
                    .map(move |&fork| (fork, self.timestamp)),
            )
    }

    /// EIP-2124 fork identifier of this head on the selected network.
    pub fn fork_id(self) -> ForkId {
        self.fork_id_on(Network::selected().params())
    }

    fn fork_id_on(self, network: &'static Params) -> ForkId {
        let mut crc = crc32fast::Hasher::new();
        crc.update(&network.genesis);
        for (fork, head) in self.forks(network) {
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
        self.accepts_fork_on(Network::selected().params(), remote)
    }

    fn accepts_fork_on(self, network: &'static Params, remote: ForkId) -> bool {
        let local = self.fork_id_on(network);
        if local.hash == remote.hash {
            let block_forks_complete = network
                .block_forks
                .last()
                .is_none_or(|&fork| self.number >= fork);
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
        crc.update(&network.genesis);
        let mut behind = true;
        for (fork, head) in self.forks(network) {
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
        let network = Network::selected().params();
        match version {
            crate::session::EthVersion::V68 => Status::V68 {
                network_id: network.network_id,
                total_difficulty: Uint::zero(),
                head: self.hash,
                genesis: network.genesis,
                fork_id: self.fork_id_on(network),
            },
            crate::session::EthVersion::V69 => Status::V69 {
                network_id: network.network_id,
                genesis: network.genesis,
                fork_id: self.fork_id_on(network),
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
        let local = Network::selected().params();
        *network == local.network_id
            && *genesis == local.genesis
            && self.accepts_fork_on(local, *fork)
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
            hash: genesis(),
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
            hash: genesis(),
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
            hash: super::genesis(),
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

    /// go-pulse v3.3.0 `forkid.NewID` output for each network's genesis
    /// block and configuration, at heads around each of its last forks.
    /// Produced by a referee program built against the vendored go-pulse
    /// tree (`pulselite/vendor`).
    /// Head number, head time, checksum and next fork.
    type ForkRow = (u64, u64, [u8; 4], u64);

    #[test]
    fn go_pulse_fork_ids_for_every_network() {
        let table: [(Network, &[ForkRow]); 2] = [
            (
                Network::PulseChain,
                &[
                    (0, 0, [0xfc, 0x64, 0xec, 0x04], 1_150_000),
                    (15_049_999, 0, [0x20, 0xc3, 0x27, 0xfc], 15_050_000),
                    (15_050_000, 0, [0xf0, 0xaf, 0xd0, 0xe3], 17_233_000),
                    (17_232_999, 0, [0xf0, 0xaf, 0xd0, 0xe3], 17_233_000),
                    (17_233_000, 0, [0xec, 0x48, 0xdb, 0xcc], 1_683_786_515),
                    (
                        17_233_000,
                        1_683_786_514,
                        [0xec, 0x48, 0xdb, 0xcc],
                        1_683_786_515,
                    ),
                    (17_300_000, 1_683_786_515, [0x62, 0xeb, 0xcf, 0xaf], 0),
                    (30_000_000, 1_796_299_200, [0x62, 0xeb, 0xcf, 0xaf], 0),
                ],
            ),
            (
                Network::PulseChainTestnetV4,
                &[
                    (0, 0, [0xfc, 0x64, 0xec, 0x04], 1_150_000),
                    (15_049_999, 0, [0x20, 0xc3, 0x27, 0xfc], 15_050_000),
                    (15_050_000, 0, [0xf0, 0xaf, 0xd0, 0xe3], 16_492_700),
                    (16_492_699, 0, [0xf0, 0xaf, 0xd0, 0xe3], 16_492_700),
                    (16_492_700, 0, [0x45, 0x36, 0x78, 0x77], 1_682_700_369),
                    (
                        16_492_700,
                        1_682_700_368,
                        [0x45, 0x36, 0x78, 0x77],
                        1_682_700_369,
                    ),
                    (17_000_000, 1_682_700_369, [0x56, 0x82, 0xe2, 0x87], 0),
                    (30_000_000, 1_796_299_200, [0x56, 0x82, 0xe2, 0x87], 0),
                ],
            ),
        ];
        for (network, rows) in table {
            let params = network.params();
            for &(number, timestamp, hash, next) in rows {
                let head = Head {
                    number,
                    timestamp,
                    hash: params.genesis,
                };
                assert_eq!(
                    head.fork_id_on(params),
                    ForkId { hash, next },
                    "{network:?} at {number}, {timestamp}"
                );
            }
        }
    }

    /// A current head of one network refuses the other network's current
    /// fork identifier, and accepts its own network's history.
    #[test]
    fn current_heads_refuse_the_other_network() {
        let current = |network: Network| Head {
            number: 30_000_000,
            timestamp: 1_796_299_200,
            hash: network.params().genesis,
        };
        for network in Network::ALL {
            let own = network.params();
            let local = current(network);
            for other in Network::ALL {
                let remote = current(other).fork_id_on(other.params());
                assert_eq!(
                    local.accepts_fork_on(own, remote),
                    network == other,
                    "{network:?} head, {other:?} identifier"
                );
            }
            let genesis = Head {
                number: 0,
                timestamp: 0,
                hash: own.genesis,
            };
            assert!(local.accepts_fork_on(own, genesis.fork_id_on(own)));
        }
    }
}

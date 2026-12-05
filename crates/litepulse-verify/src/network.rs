//! The PulseChain networks LitePulse can follow, with every constant that
//! identifies one of them.
//!
//! A process follows one network. It is selected once, before anything reads
//! it, and every reader sees that same selection, so no code path can combine
//! the constants of two networks. Reading without a selection fixes the
//! default, after which selecting another network is refused.
//!
//! Sources, read 2026-12-04:
//! - go-pulse v3.3.0 (commit a224d91967a31c2c3080a8f75784d8de13c80b7b,
//!   <https://gitlab.com/pulsechaincom/go-pulse>), the release vendored under
//!   `pulselite/vendor/github.com/ethereum/go-ethereum`: `params/pulse.go`
//!   (chain configurations), `cmd/utils/flags.go` (network IDs),
//!   `core/genesis.go` (genesis blocks), `params/bootnodes.go` (bootnodes).
//! - lighthouse-pulse v2.5.1 (commit e671e9dbf55f132e3189f618d2779a133f583086,
//!   <https://gitlab.com/pulsechaincom/lighthouse-pulse>):
//!   `common/eth2_network_config/built_in_network_configs/<network>/config.yaml`
//!   (`DEPOSIT_CHAIN_ID`, `DEPOSIT_NETWORK_ID`, and the Capella epoch that
//!   activates Shanghai).

use core::sync::atomic::{AtomicU8, Ordering};

use crate::trie::Digest;

/// Ethereum mainnet's genesis block hash. Both PulseChain networks start from
/// Ethereum mainnet's genesis block (go-pulse `core/genesis.go`,
/// `DefaultPulseChainGenesisBlock` and `DefaultPulseChainTestnetV4GenesisBlock`
/// take the fields of `DefaultGenesisBlock`; `params/config.go`
/// `MainnetGenesisHash`).
const ETHEREUM_GENESIS: Digest = [
    0xd4, 0xe5, 0x67, 0x40, 0xf8, 0x76, 0xae, 0xf8, 0xc0, 0x10, 0xb8, 0x6a, 0x40, 0xd5, 0xf5, 0x67,
    0x45, 0xa1, 0x18, 0xd0, 0x90, 0x6a, 0x34, 0xe6, 0x9a, 0xec, 0x8c, 0x0d, 0xb1, 0xcb, 0x8f, 0xa3,
];

/// Ethereum mainnet's Shanghai activation time (go-pulse `params/config.go`,
/// `MainnetChainConfig.ShanghaiTime`). Both networks inherit Ethereum's
/// history before their PrimordialPulse block, so a header below that block
/// follows Ethereum's schedule.
pub const ETHEREUM_SHANGHAI_TIME: u64 = 1_681_338_455;

/// A network LitePulse can follow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    PulseChain,
    PulseChainTestnetV4,
}

/// The constants of one network.
#[derive(Debug, Eq, PartialEq)]
pub struct Params {
    /// The `--network` value.
    pub name: &'static str,
    /// The network name wallets are told to use.
    pub wallet_name: &'static str,
    /// The native currency symbol wallets are told to use.
    pub currency_symbol: &'static str,
    /// EIP-155 chain ID: transaction signatures, `eth_chainId`, the EVM.
    pub chain_id: u64,
    /// devp2p `eth` Status network ID.
    pub network_id: u64,
    pub genesis: Digest,
    /// EIP-2124 block-number activations in ascending order, with forks that
    /// share a block coalesced (go-pulse `core/forkid/forkid.go` `gatherForks`).
    pub block_forks: &'static [u64],
    /// EIP-2124 timestamp activations in ascending order.
    pub time_forks: &'static [u64],
    /// First block whose header carries the EIP-1559 base fee.
    pub london_block: u64,
    /// The block at which PulseChain's own history starts.
    pub primordial_pulse_block: u64,
    /// First timestamp, from the PrimordialPulse block on, whose header
    /// carries the EIP-4895 withdrawals root.
    pub shanghai_time: u64,
    /// The go-pulse `params/bootnodes.go` declaration that lists this
    /// network's bootnodes.
    pub bootnodes: &'static str,
}

const PULSECHAIN: Params = Params {
    name: "pulsechain",
    // pulsechain-mainnet README.md (the official wallet settings, copied in
    // this repository under pulsechain-mainnet/).
    wallet_name: "PulseChain",
    currency_symbol: "PLS",
    // go-pulse params/pulse.go PulseChainConfig.ChainID; lighthouse-pulse
    // pulsechain/config.yaml DEPOSIT_CHAIN_ID.
    chain_id: 369,
    // go-pulse cmd/utils/flags.go (PulseChainFlag: cfg.NetworkId = 369);
    // lighthouse-pulse pulsechain/config.yaml DEPOSIT_NETWORK_ID.
    network_id: 369,
    // go-pulse core/genesis.go DefaultPulseChainGenesisBlock.
    genesis: ETHEREUM_GENESIS,
    // go-pulse params/pulse.go PulseChainConfig: Homestead, DAO, EIP-150,
    // EIP-155 and EIP-158, Byzantium, Constantinople and Petersburg,
    // Istanbul, Muir Glacier, Berlin, London, Arrow Glacier, Gray Glacier,
    // PrimordialPulse.
    block_forks: &[
        1_150_000, 1_920_000, 2_463_000, 2_675_000, 4_370_000, 7_280_000, 9_069_000, 9_200_000,
        12_244_000, 12_965_000, 13_773_000, 15_050_000, 17_233_000,
    ],
    // go-pulse params/pulse.go PulseChainConfig.ShanghaiTime.
    time_forks: &[1_683_786_515],
    // go-pulse params/pulse.go PulseChainConfig.LondonBlock.
    london_block: 12_965_000,
    // go-pulse params/pulse.go PulseChainConfig.PrimordialPulseBlock.
    primordial_pulse_block: 17_233_000,
    // go-pulse params/pulse.go PulseChainConfig.ShanghaiTime.
    shanghai_time: 1_683_786_515,
    // go-pulse params/bootnodes.go.
    bootnodes: "PulseChainBootnodes",
};

const PULSECHAIN_TESTNET_V4: Params = Params {
    name: "pulsechain-testnet-v4",
    // pulsechain-testnet README.md, wallet settings (commit
    // 014a90e6fe22f13b368cf336847ed49aa6079fd3,
    // <https://gitlab.com/pulsechaincom/pulsechain-testnet>).
    wallet_name: "PulseChain Testnet-V4",
    currency_symbol: "tPLS",
    // go-pulse params/pulse.go PulseChainTestnetV4Config.ChainID;
    // lighthouse-pulse pulsechain-testnet-v4/config.yaml DEPOSIT_CHAIN_ID.
    chain_id: 943,
    // go-pulse cmd/utils/flags.go (PulseChainTestnetV4Flag: cfg.NetworkId =
    // 943); lighthouse-pulse pulsechain-testnet-v4/config.yaml
    // DEPOSIT_NETWORK_ID.
    network_id: 943,
    // go-pulse core/genesis.go DefaultPulseChainTestnetV4GenesisBlock.
    genesis: ETHEREUM_GENESIS,
    // go-pulse params/pulse.go PulseChainTestnetV4Config: the same Ethereum
    // forks as mainnet through Gray Glacier, then PrimordialPulse.
    block_forks: &[
        1_150_000, 1_920_000, 2_463_000, 2_675_000, 4_370_000, 7_280_000, 9_069_000, 9_200_000,
        12_244_000, 12_965_000, 13_773_000, 15_050_000, 16_492_700,
    ],
    // go-pulse params/pulse.go PulseChainTestnetV4Config.ShanghaiTime.
    time_forks: &[1_682_700_369],
    // go-pulse params/pulse.go PulseChainTestnetV4Config.LondonBlock.
    london_block: 12_965_000,
    // go-pulse params/pulse.go PulseChainTestnetV4Config.PrimordialPulseBlock.
    primordial_pulse_block: 16_492_700,
    // go-pulse params/pulse.go PulseChainTestnetV4Config.ShanghaiTime. The
    // same instant as lighthouse-pulse pulsechain-testnet-v4/config.yaml
    // CAPELLA_FORK_EPOCH 4200 ("Apr-28-2023 04:46:09 PM UTC").
    shanghai_time: 1_682_700_369,
    // go-pulse params/bootnodes.go.
    bootnodes: "PulseChainTestnetV4Bootnodes",
};

/// No network has been selected or read yet.
const UNSET: u8 = 0;

/// The process's network selection: `UNSET` or a `Network::code`.
static SELECTED: AtomicU8 = AtomicU8::new(UNSET);

impl Network {
    /// Every network, the default first.
    pub const ALL: [Self; 2] = [Self::PulseChain, Self::PulseChainTestnetV4];
    /// The network followed when none is selected.
    pub const DEFAULT: Self = Self::PulseChain;

    pub const fn params(self) -> &'static Params {
        match self {
            Self::PulseChain => &PULSECHAIN,
            Self::PulseChainTestnetV4 => &PULSECHAIN_TESTNET_V4,
        }
    }

    /// The network named by a `--network` value.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|network| network.params().name == name)
    }

    /// Fix this process's network. Selecting the network already in force
    /// succeeds; selecting another one, also after a read fixed the default,
    /// returns the network in force.
    pub fn select(self) -> Result<(), Self> {
        self.select_in(&SELECTED)
    }

    /// The network this process follows. Without a selection, the first read
    /// fixes the default.
    pub fn selected() -> Self {
        Self::selected_in(&SELECTED)
    }

    const fn code(self) -> u8 {
        match self {
            Self::PulseChain => 1,
            Self::PulseChainTestnetV4 => 2,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|network| network.code() == code)
    }

    fn select_in(self, cell: &AtomicU8) -> Result<(), Self> {
        match cell.compare_exchange(UNSET, self.code(), Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Ok(()),
            Err(current) => match Self::from_code(current) {
                Some(network) if network == self => Ok(()),
                Some(network) => Err(network),
                // Only codes of `Network` values are ever stored.
                None => Err(Self::DEFAULT),
            },
        }
    }

    fn selected_in(cell: &AtomicU8) -> Self {
        let code = match cell.compare_exchange(
            UNSET,
            Self::DEFAULT.code(),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Self::DEFAULT.code(),
            Err(current) => current,
        };
        // Only codes of `Network` values are ever stored.
        Self::from_code(code).unwrap_or(Self::DEFAULT)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    #[derive(Clone, Copy, Debug)]
    enum Op {
        Select(Network),
        Read,
    }

    const OPS: [Op; 3] = [
        Op::Select(Network::PulseChain),
        Op::Select(Network::PulseChainTestnetV4),
        Op::Read,
    ];
    // Every operation sequence up to this length is checked. Three operations
    // over two networks already cover every order of a first selection, a
    // read and a conflicting selection; longer ones only repeat states.
    const MAX_SEQUENCE: u32 = 5;

    /// Every operation sequence on a fresh cell: all reads return one network,
    /// the first effective operation fixes it, and a later selection succeeds
    /// exactly when it names that network.
    #[test]
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "the sequence index is below OPS.len() to the power MAX_SEQUENCE"
    )]
    fn one_network_per_process_over_every_short_operation_sequence() {
        let ops = OPS.len();
        for length in 0..=MAX_SEQUENCE {
            let count = ops.pow(length);
            for index in 0..count {
                let mut rest = index;
                let sequence: Vec<Op> = (0..length)
                    .map(|_| {
                        let op = OPS[rest % ops];
                        rest /= ops;
                        op
                    })
                    .collect();
                let cell = AtomicU8::new(UNSET);
                let mut fixed = None::<Network>;
                for op in &sequence {
                    match *op {
                        Op::Select(network) => {
                            let result = network.select_in(&cell);
                            let expected = fixed.unwrap_or(network);
                            fixed = Some(expected);
                            if expected == network {
                                assert_eq!(result, Ok(()), "{sequence:?}");
                            } else {
                                assert_eq!(result, Err(expected), "{sequence:?}");
                            }
                        }
                        Op::Read => {
                            let read = Network::selected_in(&cell);
                            let expected = *fixed.get_or_insert(Network::DEFAULT);
                            assert_eq!(read, expected, "{sequence:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn names_are_unique_and_round_trip() {
        for network in Network::ALL {
            assert_eq!(Network::from_name(network.params().name), Some(network));
        }
        assert_eq!(Network::from_name("mainnet"), None);
        assert_eq!(Network::from_name(""), None);
    }

    #[test]
    #[allow(clippy::indexing_slicing, reason = "windows(2) yields pairs")]
    fn fork_lists_are_ascending_and_name_the_schedule_blocks() {
        for network in Network::ALL {
            let params = network.params();
            for list in [params.block_forks, params.time_forks] {
                assert!(list.windows(2).all(|pair| pair[0] < pair[1]), "{network:?}");
            }
            assert!(params.block_forks.contains(&params.london_block));
            assert_eq!(
                params.block_forks.last(),
                Some(&params.primordial_pulse_block)
            );
            assert_eq!(params.time_forks, &[params.shanghai_time]);
            assert!(params.shanghai_time > ETHEREUM_SHANGHAI_TIME);
        }
    }
}

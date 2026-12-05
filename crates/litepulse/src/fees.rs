//! Fee quotes and history from authenticated headers, bodies and receipts.

use std::fmt;

use revm::primitives::U256;

// The incumbent's tip sampling policy is in pulselite/internal/rpcapi/eth.go:792–826.
pub const TIP_LOOKBACK: usize = 20;
const SAMPLES_PER_BLOCK: usize = 3;
const TIP_PERCENTILE: usize = 60;
const GWEI: u64 = 1_000_000_000;

// The incumbent's fee history limits are in pulselite/internal/rpcapi/eth.go:836–865.
pub const HISTORY_BLOCK_LIMIT: u64 = 1024;
pub const MAX_REWARD_PERCENTILES: usize = 100;
const PERCENT: u8 = 100;

// EIP-1559 specifies the initial price (1 Gwei), elasticity and change denominator.
const INITIAL_BASE_FEE: u64 = GWEI;
const ELASTICITY: u64 = 2;
const BASE_FEE_CHANGE_DENOMINATOR: u64 = 8;
const MINIMUM_BASE_FEE_INCREASE: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeeHeader {
    pub number: u64,
    pub base_fee: Option<U256>,
    pub gas_used: u64,
    pub gas_limit: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxPrice {
    Fixed(U256),
    Dynamic {
        max_fee: U256,
        max_priority_fee: U256,
    },
}

impl TxPrice {
    /// The effective tip of a transaction that can pay the block's base fee.
    pub fn effective_tip(self, base_fee: Option<U256>) -> Option<U256> {
        let (cap, tip) = match self {
            Self::Fixed(price) => (price, price),
            Self::Dynamic {
                max_fee,
                max_priority_fee,
            } => (max_fee, max_priority_fee),
        };
        match base_fee {
            Some(base) => cap.checked_sub(base).map(|remaining| remaining.min(tip)),
            None => Some(tip),
        }
    }

    /// The transaction's RPC `gasPrice` for the given block base fee.
    pub fn effective_gas_price(self, base_fee: Option<U256>) -> U256 {
        match (self, base_fee) {
            (Self::Fixed(price), _) | (Self::Dynamic { max_fee: price, .. }, None) => price,
            (
                Self::Dynamic {
                    max_fee,
                    max_priority_fee,
                },
                Some(base),
            ) => {
                // An overflowing sum is above every representable cap.
                base.saturating_add(max_priority_fee).min(max_fee)
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct FeeBlock<'a> {
    pub header: FeeHeader,
    pub prices: Option<&'a [TxPrice]>,
    pub cumulative_gas: Option<&'a [u64]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeeError {
    NoHead,
    MissingBlock(u64),
    TooManyPercentiles,
    InvalidPercentile(usize),
    InconsistentRewardCurve(u64),
    DecreasingReceiptGas,
    PriceBelowBaseFee,
    InvalidBlockGas,
    Overflow,
    Allocation,
}

impl fmt::Display for FeeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHead => formatter.write_str("no head yet: waiting for the consensus client"),
            Self::MissingBlock(number) => write!(
                formatter,
                "block #{number} is outside the fee history window"
            ),
            Self::TooManyPercentiles => write!(
                formatter,
                "invalid reward percentile: over the query limit {MAX_REWARD_PERCENTILES}"
            ),
            Self::InvalidPercentile(index) => {
                write!(formatter, "invalid reward percentile at index {index}")
            }
            Self::InconsistentRewardCurve(number) => {
                write!(formatter, "reward curve does not match block #{number}")
            }
            Self::DecreasingReceiptGas => formatter.write_str("cumulative receipt gas decreased"),
            Self::PriceBelowBaseFee => {
                formatter.write_str("transaction cannot pay the block base fee")
            }
            Self::InvalidBlockGas => formatter.write_str("invalid block gas for the next base fee"),
            Self::Overflow => formatter.write_str("fee arithmetic exceeded its integer range"),
            Self::Allocation => formatter.write_str("could not allocate the fee reward curve"),
        }
    }
}

impl std::error::Error for FeeError {}

/// Select a tip from up to twenty contiguous headers, newest first.
/// A header can be present while its body is unavailable.
pub fn suggest_tip(newest_first: &[FeeBlock<'_>]) -> U256 {
    let Some(head) = newest_first.first() else {
        return U256::ZERO;
    };
    let mut tips = Vec::with_capacity(TIP_LOOKBACK * SAMPLES_PER_BLOCK);
    for (offset, block) in newest_first.iter().take(TIP_LOOKBACK).enumerate() {
        if head.header.number.checked_sub(offset as u64) != Some(block.header.number) {
            break;
        }
        if let Some(prices) = block.prices {
            let mut cheapest = [U256::MAX; SAMPLES_PER_BLOCK];
            let mut count = 0;
            for tip in prices
                .iter()
                .filter_map(|price| price.effective_tip(block.header.base_fee))
            {
                let [.., largest] = &mut cheapest;
                *largest = (*largest).min(tip);
                cheapest.sort_unstable();
                count = (count + 1).min(SAMPLES_PER_BLOCK);
            }
            tips.extend(cheapest.into_iter().take(count));
        }
    }
    tips.sort_unstable();
    let index = tips.len().saturating_sub(1) * TIP_PERCENTILE / usize::from(PERCENT);
    tips.get(index).copied().unwrap_or_else(|| U256::from(GWEI))
}

pub fn gas_price(head: Option<FeeHeader>, tip: U256) -> Result<U256, FeeError> {
    let head = head.ok_or(FeeError::NoHead)?;
    head.base_fee
        .unwrap_or_default()
        .checked_add(tip)
        .ok_or(FeeError::Overflow)
}

pub fn next_base_fee(parent: FeeHeader) -> Result<U256, FeeError> {
    let Some(base) = parent.base_fee else {
        return Ok(U256::from(INITIAL_BASE_FEE));
    };
    let target = parent.gas_limit / ELASTICITY;
    if target == 0 || parent.gas_used > parent.gas_limit {
        return Err(FeeError::InvalidBlockGas);
    }
    let gas_change = U256::from(parent.gas_used.abs_diff(target));
    let denominator = U256::from(u128::from(target) * u128::from(BASE_FEE_CHANGE_DENOMINATOR));
    // Split base = quotient * denominator + remainder. This computes the exact
    // floor without forming base * gas_change, which need not fit in a U256.
    let whole = (base / denominator)
        .checked_mul(gas_change)
        .ok_or(FeeError::Overflow)?;
    let fraction = (base % denominator)
        .checked_mul(gas_change)
        .ok_or(FeeError::Overflow)?
        / denominator;
    let delta = whole.checked_add(fraction).ok_or(FeeError::Overflow)?;
    if parent.gas_used > target {
        base.checked_add(delta.max(U256::from(MINIMUM_BASE_FEE_INCREASE)))
            .ok_or(FeeError::Overflow)
    } else {
        base.checked_sub(delta).ok_or(FeeError::Overflow)
    }
}

/// A block's tips sorted by value, with prefix sums of receipt gas in that order.
#[derive(Debug)]
pub struct RewardCurve {
    header: FeeHeader,
    points: Vec<(U256, u64)>,
}

impl RewardCurve {
    pub fn from_block(block: FeeBlock<'_>) -> Result<Self, FeeError> {
        let mut curve = Self {
            header: block.header,
            points: Vec::new(),
        };
        let (Some(prices), Some(cumulative)) = (block.prices, block.cumulative_gas) else {
            return Ok(curve);
        };
        if prices.len() != cumulative.len() {
            return Ok(curve);
        }

        curve
            .points
            .try_reserve_exact(prices.len())
            .map_err(|_| FeeError::Allocation)?;
        let mut previous = 0;
        for (price, &through) in prices.iter().zip(cumulative) {
            let gas = through
                .checked_sub(previous)
                .ok_or(FeeError::DecreasingReceiptGas)?;
            // An included EIP-1559 transaction must be able to pay its block's base fee.
            let tip = price
                .effective_tip(block.header.base_fee)
                .ok_or(FeeError::PriceBelowBaseFee)?;
            curve.points.push((tip, gas));
            previous = through;
        }
        curve.points.sort_unstable_by_key(|&(tip, _)| tip);
        let mut total_gas = 0u64;
        for (_, gas) in &mut curve.points {
            total_gas = total_gas.checked_add(*gas).ok_or(FeeError::Overflow)?;
            *gas = total_gas;
        }
        Ok(curve)
    }

    pub(crate) fn backing_bytes(&self) -> usize {
        self.points.capacity() * size_of::<(U256, u64)>()
    }

    pub fn rewards(&self, percentiles: &[f64]) -> Result<Vec<U256>, FeeError> {
        validate_percentiles(percentiles)?;
        Ok(self.rewards_at(percentiles))
    }

    fn rewards_at(&self, percentiles: &[f64]) -> Vec<U256> {
        percentiles
            .iter()
            .map(|&percentile| {
                // Match the incumbent's f64 calculation and truncation to whole gas.
                let threshold =
                    (self.header.gas_used as f64 * percentile / f64::from(PERCENT)) as u64;
                let index = self
                    .points
                    .partition_point(|&(_, through)| through < threshold);
                self.points
                    .get(index)
                    .or_else(|| self.points.last())
                    .map_or(U256::ZERO, |&(tip, _)| tip)
            })
            .collect()
    }
}

pub(crate) fn validate_percentiles(percentiles: &[f64]) -> Result<(), FeeError> {
    if percentiles.len() > MAX_REWARD_PERCENTILES {
        return Err(FeeError::TooManyPercentiles);
    }
    let mut previous = 0.0;
    for (index, &percentile) in percentiles.iter().enumerate() {
        if !(previous..=f64::from(PERCENT)).contains(&percentile) {
            return Err(FeeError::InvalidPercentile(index));
        }
        previous = percentile;
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct FeeHistoryBlock<'a> {
    pub header: FeeHeader,
    pub reward_curve: Option<&'a RewardCurve>,
}

#[derive(Debug, PartialEq)]
pub struct FeeHistory {
    pub oldest_block: u64,
    /// An empty vector means the response omits baseFeePerGas.
    pub base_fee_per_gas: Vec<U256>,
    pub gas_used_ratio: Vec<f64>,
    pub reward: Option<Vec<Vec<U256>>>,
}

/// Render history from a contiguous prefix starting with the selected last header.
/// The output runs from the oldest retained header to the selected header.
pub fn fee_history(
    last: FeeHeader,
    newest_first: &[FeeHistoryBlock<'_>],
    block_count: u64,
    percentiles: &[f64],
) -> Result<FeeHistory, FeeError> {
    if block_count == 0 {
        return Ok(FeeHistory {
            oldest_block: last.number,
            base_fee_per_gas: Vec::new(),
            gas_used_ratio: Vec::new(),
            reward: None,
        });
    }
    validate_percentiles(percentiles)?;
    if newest_first
        .first()
        .is_none_or(|block| block.header != last)
    {
        return Err(FeeError::MissingBlock(last.number));
    }
    let count = block_count.min(HISTORY_BLOCK_LIMIT) as usize;
    let available = newest_first
        .iter()
        .take(count)
        .enumerate()
        .take_while(|(index, block)| {
            last.number.checked_sub(*index as u64) == Some(block.header.number)
        })
        .count();
    let blocks = newest_first
        .get(..available)
        .ok_or(FeeError::MissingBlock(last.number))?;
    let oldest = blocks.last().ok_or(FeeError::MissingBlock(last.number))?;
    let mut history = FeeHistory {
        oldest_block: oldest.header.number,
        base_fee_per_gas: Vec::with_capacity(available + 1),
        gas_used_ratio: Vec::with_capacity(available),
        reward: (!percentiles.is_empty()).then(|| Vec::with_capacity(available)),
    };
    for block in blocks.iter().rev() {
        let header = block.header;
        history
            .base_fee_per_gas
            .push(header.base_fee.unwrap_or_default());
        let ratio = if header.gas_limit == 0 {
            0.0
        } else {
            header.gas_used as f64 / header.gas_limit as f64
        };
        history.gas_used_ratio.push(ratio);
        if let Some(reward) = &mut history.reward {
            let row = match block.reward_curve {
                Some(curve) if curve.header == header => curve.rewards_at(percentiles),
                Some(_) => return Err(FeeError::InconsistentRewardCurve(header.number)),
                None => vec![U256::ZERO; percentiles.len()],
            };
            reward.push(row);
        }
    }
    history.base_fee_per_gas.push(next_base_fee(last)?);
    Ok(history)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amount(wei: u64) -> U256 {
        U256::from(wei)
    }

    fn header(number: u64, base_fee: u64, gas_used: u64) -> FeeHeader {
        FeeHeader {
            number,
            base_fee: Some(amount(base_fee)),
            gas_used,
            gas_limit: 200,
        }
    }

    fn dynamic(max_fee: u64, max_priority_fee: u64) -> TxPrice {
        TxPrice::Dynamic {
            max_fee: amount(max_fee),
            max_priority_fee: amount(max_priority_fee),
        }
    }

    fn block<'a>(
        header: FeeHeader,
        prices: Option<&'a [TxPrice]>,
        cumulative_gas: Option<&'a [u64]>,
    ) -> FeeBlock<'a> {
        FeeBlock {
            header,
            prices,
            cumulative_gas,
        }
    }

    #[test]
    fn applies_fixed_and_dynamic_tip_caps() {
        for (price, base, expected) in [
            (TxPrice::Fixed(amount(7)), None, Some(7)),
            (TxPrice::Fixed(amount(12)), Some(10), Some(2)),
            (TxPrice::Fixed(amount(10)), Some(10), Some(0)),
            (TxPrice::Fixed(amount(9)), Some(10), None),
            (dynamic(20, 3), Some(10), Some(3)),
            (dynamic(11, 3), Some(10), Some(1)),
            (dynamic(9, 3), Some(10), None),
            (dynamic(20, 3), None, Some(3)),
        ] {
            assert_eq!(price.effective_tip(base.map(amount)), expected.map(amount));
        }
        assert_eq!(
            dynamic(11, 3).effective_gas_price(Some(amount(10))),
            amount(11)
        );
        assert_eq!(dynamic(11, 3).effective_gas_price(None), amount(11));
        let max_caps = TxPrice::Dynamic {
            max_fee: U256::MAX,
            max_priority_fee: U256::MAX,
        };
        assert_eq!(max_caps.effective_gas_price(Some(amount(1))), U256::MAX);
    }

    #[test]
    fn samples_low_tips_in_contiguous_recent_bodies() {
        let newest = [
            TxPrice::Fixed(amount(19)),
            dynamic(22, 3),
            TxPrice::Fixed(amount(12)),
            TxPrice::Fixed(amount(10)),
            TxPrice::Fixed(amount(9)),
        ];
        let older = [11, 16, 17, 18].map(|price| TxPrice::Fixed(amount(price)));
        let window = [
            block(header(5, 10, 100), Some(&newest), None),
            block(header(4, 10, 100), None, None),
            block(header(3, 10, 100), Some(&older), None),
        ];
        assert_eq!(suggest_tip(&window), amount(3));
        assert_eq!(
            gas_price(Some(window[0].header), suggest_tip(&window)),
            Ok(amount(13))
        );
        assert_eq!(suggest_tip(&[window[0], window[2]]), amount(2));
        assert_eq!(suggest_tip(&[]), U256::ZERO);
        assert_eq!(gas_price(None, U256::ZERO), Err(FeeError::NoHead));

        let old = [TxPrice::Fixed(amount(10))];
        let mut past_window: Vec<_> = (1..=TIP_LOOKBACK as u64)
            .rev()
            .map(|n| block(header(n, 10, 100), None, None))
            .collect();
        past_window.push(block(header(0, 10, 100), Some(&old), None));
        assert_eq!(suggest_tip(&past_window), amount(GWEI));
    }

    #[test]
    fn next_base_fee_rounds_exactly_and_checks_large_values() {
        for (base_fee, used, next) in [
            (100, 100, 100),
            (100, 200, 112),
            (100, 0, 88),
            (1, 101, 2),
            (1, 0, 1),
        ] {
            assert_eq!(next_base_fee(header(0, base_fee, used)), Ok(amount(next)));
        }
        let odd_limit = FeeHeader {
            gas_limit: 99,
            ..header(0, 80, 99)
        };
        assert_eq!(next_base_fee(odd_limit), Ok(amount(90)));
        assert_eq!(
            next_base_fee(FeeHeader {
                base_fee: None,
                ..odd_limit
            }),
            Ok(amount(INITIAL_BASE_FEE))
        );
        assert_eq!(
            next_base_fee(FeeHeader {
                gas_limit: 1,
                gas_used: 0,
                ..odd_limit
            }),
            Err(FeeError::InvalidBlockGas)
        );
        assert_eq!(
            next_base_fee(header(0, 10, 201)),
            Err(FeeError::InvalidBlockGas)
        );

        let largest = FeeHeader {
            number: 1,
            base_fee: Some(U256::MAX),
            gas_limit: u64::MAX,
            gas_used: 0,
        };
        assert_eq!(
            next_base_fee(largest),
            Ok(U256::MAX - U256::MAX / amount(8))
        );
        assert_eq!(
            next_base_fee(FeeHeader {
                gas_used: u64::MAX,
                ..largest
            }),
            Err(FeeError::Overflow)
        );
        assert_eq!(gas_price(Some(largest), amount(1)), Err(FeeError::Overflow));
    }

    #[test]
    fn rewards_use_cumulative_receipt_gas_and_allow_duplicate_percentiles() {
        let last = header(4, 10, 100);
        let prices = [
            TxPrice::Fixed(amount(17)),
            TxPrice::Fixed(amount(11)),
            dynamic(25, 3),
        ];
        let curve =
            RewardCurve::from_block(block(last, Some(&prices), Some(&[30, 80, 100]))).unwrap();
        let percentiles = [0.0, 50.0, 50.0, 50.99, 51.0, 70.0, 71.0, 100.0];
        assert_eq!(
            curve.rewards(&percentiles).unwrap(),
            [1, 1, 1, 1, 3, 3, 7, 7].map(amount)
        );
        let missing = RewardCurve::from_block(block(last, Some(&prices), Some(&[30]))).unwrap();
        assert_eq!(missing.rewards(&[25.0, 75.0]).unwrap(), [U256::ZERO; 2]);
        assert!(matches!(
            RewardCurve::from_block(block(last, Some(&prices), Some(&[30, 29, 100]))),
            Err(FeeError::DecreasingReceiptGas)
        ));
        assert!(matches!(
            RewardCurve::from_block(block(
                last,
                Some(&[TxPrice::Fixed(amount(9))]),
                Some(&[100])
            )),
            Err(FeeError::PriceBelowBaseFee)
        ));
        assert_eq!(
            curve.rewards(&[50.0, 49.0]),
            Err(FeeError::InvalidPercentile(1))
        );
        assert_eq!(
            curve.rewards(&[f64::NAN]),
            Err(FeeError::InvalidPercentile(0))
        );
        assert_eq!(
            curve.rewards(&[50.0; MAX_REWARD_PERCENTILES + 1]),
            Err(FeeError::TooManyPercentiles)
        );
    }

    #[test]
    fn fee_history_walks_a_contiguous_window_and_formats_zero_count() {
        let last = header(8, 100, 200);
        let pre_fee = FeeHeader {
            number: 7,
            base_fee: None,
            gas_used: 0,
            gas_limit: 0,
        };
        let prices = [TxPrice::Fixed(amount(103))];
        let reward = RewardCurve::from_block(block(last, Some(&prices), Some(&[200]))).unwrap();
        let blocks = [
            FeeHistoryBlock {
                header: last,
                reward_curve: Some(&reward),
            },
            FeeHistoryBlock {
                header: pre_fee,
                reward_curve: None,
            },
            FeeHistoryBlock {
                header: header(5, 9, 100),
                reward_curve: None,
            },
        ];
        let answer = fee_history(last, &blocks, 3, &[50.0]).unwrap();
        assert_eq!(answer.oldest_block, 7);
        assert_eq!(answer.base_fee_per_gas, [0, 100, 112].map(amount));
        assert_eq!(answer.gas_used_ratio, [0.0, 1.0]);
        assert_eq!(answer.reward, Some(vec![vec![U256::ZERO], vec![amount(3)]]));
        assert_eq!(fee_history(last, &blocks, 1, &[]).unwrap().reward, None);
        assert_eq!(
            fee_history(last, &[], 1, &[]),
            Err(FeeError::MissingBlock(8))
        );

        let empty = fee_history(last, &[], 0, &[f64::NAN]).unwrap();
        assert_eq!(empty.oldest_block, last.number);
        assert!(empty.base_fee_per_gas.is_empty());
        assert!(empty.gas_used_ratio.is_empty());
        assert_eq!(empty.reward, None);
    }

    #[test]
    fn fee_history_clamps_the_requested_count() {
        let last = header(HISTORY_BLOCK_LIMIT, 1, 100);
        let blocks: Vec<_> = (0..=HISTORY_BLOCK_LIMIT)
            .rev()
            .map(|number| FeeHistoryBlock {
                header: header(number, 1, 100),
                reward_curve: None,
            })
            .collect();
        let answer = fee_history(last, &blocks, u64::MAX, &[]).unwrap();
        assert_eq!(answer.oldest_block, 1);
        assert_eq!(answer.gas_used_ratio.len(), HISTORY_BLOCK_LIMIT as usize);
        assert_eq!(
            answer.base_fee_per_gas.len(),
            HISTORY_BLOCK_LIMIT as usize + 1
        );
    }
}

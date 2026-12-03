//! Offline timing of direct JSON-RPC calculation on a checked execution chain.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env,
    error::Error,
    fs::File,
    hint::black_box,
    io::{BufRead, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use litepulse_verify::trie::Digest;
use litepulse_wire::session::EthVersion;
use serde_json::{Value, json};

use super::{LOG_LIMIT, LogFilter, decode_hash, fee_header, fee_history_json, quantity};
use crate::{
    fees::{self, FeeBlock, FeeHeader, FeeHistoryBlock, RewardCurve, TxPrice},
    head::{Header, WindowConfig, fixture_header},
    history::{HeaderFields, VerifiedBody},
    receipts::VerifiedReceipts,
    rpc::block_number,
    transaction::Transaction,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

// The generated per-head comparison uses the 299-draw p99 exposure floor.
const HEAD_SAMPLES: usize = 299;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Method {
    GasPrice,
    PriorityFee,
    FeeHistory,
    Block,
    Logs,
    Receipt,
}

impl Method {
    const ALL: [Self; 6] = [
        Self::GasPrice,
        Self::PriorityFee,
        Self::FeeHistory,
        Self::Block,
        Self::Logs,
        Self::Receipt,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::GasPrice => "eth_gasPrice",
            Self::PriorityFee => "eth_maxPriorityFeePerGas",
            Self::FeeHistory => "eth_feeHistory",
            Self::Block => "eth_getBlockByHash",
            Self::Logs => "eth_getLogs",
            Self::Receipt => "eth_getTransactionReceipt",
        }
    }
}

struct Request {
    head: u64,
    method: Method,
    params: Value,
    expected: Value,
}

struct Block {
    header: Arc<Header>,
    body: Option<VerifiedBody>,
    receipts: Option<VerifiedReceipts>,
}

impl Block {
    fn fee_header(&self) -> Result<FeeHeader> {
        Ok(fee_header(&self.header).map_err(|error| error.to_string())?)
    }

    fn prices(&self) -> Result<Option<Vec<TxPrice>>> {
        self.body
            .as_ref()
            .map(|body| {
                body.transactions()
                    .iter()
                    .map(|raw| Ok(Transaction::decode(raw)?.price()))
                    .collect()
            })
            .transpose()
    }

    fn body(&self) -> Result<&VerifiedBody> {
        self.body
            .as_ref()
            .ok_or_else(|| format!("no fixture body for block {}", self.header.number()).into())
    }

    fn receipts(&self) -> Result<&VerifiedReceipts> {
        self.receipts
            .as_ref()
            .ok_or_else(|| format!("no fixture receipts for block {}", self.header.number()).into())
    }
}

#[derive(Default)]
struct Fixture {
    blocks: BTreeMap<u64, Block>,
    transactions: HashMap<Digest, (u64, usize)>,
    requests: Vec<Request>,
}

impl Fixture {
    fn read(path: &Path) -> Result<Self> {
        let mut fixture = Self::default();
        for (index, line) in BufReader::new(File::open(path)?).lines().enumerate() {
            let row: Value = serde_json::from_str(&line?)?;
            let outcome = match row.get("kind").and_then(Value::as_str) {
                Some("block") => fixture.read_block(&row),
                Some("request") => fixture.read_request(row),
                _ => Err("unknown fixture row kind".into()),
            };
            outcome.map_err(|error| format!("{}:{}: {error}", path.display(), index + 1))?;
        }
        fixture.validate_requests()?;
        Ok(fixture)
    }

    fn read_block(&mut self, row: &Value) -> Result<()> {
        let hash = read_hash(field(row, "hash")?)?;
        let wire = wire(field(row, "header")?)?;
        let header = fixture_header(hash, &wire)?;
        let number = header.number();
        if let Some((&previous, block)) = self.blocks.last_key_value() {
            if previous.checked_add(1) != Some(number)
                || header.parent_hash() != block.header.hash()
            {
                return Err(format!("invalid parent link at fixture block {number}").into());
            }
        } else if number != 0 {
            return Err("fixture chain must start at genesis".into());
        }
        let body = optional_wire(field(row, "body")?)?
            .map(|bytes| VerifiedBody::check(Arc::clone(&header), &bytes))
            .transpose()?;
        let receipts = match optional_wire(field(row, "receipts")?)? {
            Some(bytes) => Some(VerifiedReceipts::check(
                body.as_ref().ok_or("receipt row without body")?,
                EthVersion::V68,
                &bytes,
            )?),
            None => None,
        };
        if let Some(body) = &body {
            for (index, raw) in body.transactions().iter().enumerate() {
                let hash = Transaction::decode(raw)?.hash();
                if self.transactions.insert(hash, (number, index)).is_some() {
                    return Err(
                        format!("duplicate fixture transaction: 0x{}", hex::encode(hash)).into(),
                    );
                }
            }
        }
        self.blocks.insert(
            number,
            Block {
                header,
                body,
                receipts,
            },
        );
        Ok(())
    }

    fn read_request(&mut self, row: Value) -> Result<()> {
        let head = field(&row, "head")?
            .as_u64()
            .ok_or("expected numeric fixture head")?;
        let name = field(&row, "method")?
            .as_str()
            .ok_or("expected fixture method name")?;
        let method = Method::ALL
            .into_iter()
            .find(|method| method.name() == name)
            .ok_or("unrecognized fixture method")?;
        let params = field(&row, "params")?.clone();
        let expected = field(&row, "expected")?.clone();
        self.requests.push(Request {
            head,
            method,
            params,
            expected,
        });
        Ok(())
    }

    fn validate_requests(&self) -> Result<()> {
        let mut heads = BTreeMap::<u64, BTreeSet<Method>>::new();
        for request in &self.requests {
            let block = self.block(request.head)?;
            block.body()?;
            block.receipts()?;
            if !heads
                .entry(request.head)
                .or_default()
                .insert(request.method)
            {
                return Err(format!(
                    "duplicate {} request at head {}",
                    request.method.name(),
                    request.head
                )
                .into());
            }
        }
        if heads.len() != HEAD_SAMPLES
            || heads
                .values()
                .any(|methods| methods.len() != Method::ALL.len())
        {
            return Err(
                "fixture must contain all six methods at each of the 299 sampled heads".into(),
            );
        }
        let first = heads.first_key_value().ok_or("fixture has no samples")?.0;
        if *first < WindowConfig::default().headers {
            return Err("fixture does not contain a complete initial header window".into());
        }
        for (offset, &head) in heads.keys().enumerate() {
            if first.checked_add(offset as u64) != Some(head) {
                return Err("fixture sample heads are not consecutive".into());
            }
        }
        Ok(())
    }

    fn block(&self, number: u64) -> Result<&Block> {
        self.blocks
            .get(&number)
            .ok_or_else(|| format!("fixture block {number} unavailable").into())
    }

    fn window(&self, head: u64, count: u64) -> impl Iterator<Item = &Block> {
        (0..count).map_while(move |age| self.blocks.get(&head.checked_sub(age)?))
    }

    fn quote(&self, head: u64, includes_base: bool) -> Result<Value> {
        let blocks = self
            .window(head, fees::TIP_LOOKBACK as u64)
            .map(|block| Ok((block.fee_header()?, block.prices()?)))
            .collect::<Result<Vec<_>>>()?;
        let inputs = blocks
            .iter()
            .map(|(header, prices)| FeeBlock {
                header: *header,
                prices: prices.as_deref(),
                cumulative_gas: None,
            })
            .collect::<Vec<_>>();
        let tip = fees::suggest_tip(&inputs);
        let result = if includes_base {
            fees::gas_price(inputs.first().map(|block| block.header), tip)?
        } else {
            tip
        };
        Ok(json!(quantity(result)))
    }

    fn fee_history(&self, head: u64, params: &[Value]) -> Result<Value> {
        let [count, last, percentiles] = params else {
            return Err("invalid fee history fixture parameters".into());
        };
        if last.as_str() != Some("latest") {
            return Err("fee history fixture must select the sampled head".into());
        }
        let count = count
            .as_str()
            .and_then(block_number)
            .ok_or("expected hex fee history count")?;
        let percentiles = percentiles
            .as_array()
            .ok_or("expected fee history percentile list")?
            .iter()
            .map(|value| value.as_f64().ok_or("expected numeric percentile"))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let history = self
            .window(head, count.min(fees::HISTORY_BLOCK_LIMIT))
            .map(|block| {
                let header = block.fee_header()?;
                let curve = if percentiles.is_empty() {
                    None
                } else {
                    let prices = block.prices()?;
                    let cumulative_gas = block
                        .receipts
                        .as_ref()
                        .map(VerifiedReceipts::cumulative_gas);
                    Some(RewardCurve::from_block(FeeBlock {
                        header,
                        prices: prices.as_deref(),
                        cumulative_gas: cumulative_gas.as_deref(),
                    })?)
                };
                Ok((header, curve))
            })
            .collect::<Result<Vec<_>>>()?;
        let history = history
            .iter()
            .map(|(header, curve)| FeeHistoryBlock {
                header: *header,
                reward_curve: curve.as_ref(),
            })
            .collect::<Vec<_>>();
        let last = self.block(head)?.fee_header()?;
        Ok(fee_history_json(fees::fee_history(
            last,
            &history,
            count,
            &percentiles,
        )?))
    }

    fn answer(&self, request: &Request) -> Result<Value> {
        let params = request
            .params
            .as_array()
            .ok_or("expected request parameter list")?
            .as_slice();
        let block = self.block(request.head)?;
        match (request.method, params) {
            (Method::GasPrice, []) => self.quote(request.head, true),
            (Method::PriorityFee, []) => self.quote(request.head, false),
            (Method::FeeHistory, params) => self.fee_history(request.head, params),
            (Method::Block, [hash, full]) if read_hash(hash)? == block.header.hash() => Ok(block
                .body()?
                .block_json(full.as_bool().ok_or("expected full transaction flag")?)?),
            (Method::Logs, [filter]) => {
                let filter = LogFilter::parse(filter).map_err(|error| error.to_string())?;
                if filter.hash != Some(block.header.hash())
                    || filter.from.is_some()
                    || filter.to.is_some()
                {
                    return Err("log fixture must select one block by hash".into());
                }
                let mut logs = Vec::new();
                if filter.matches_bloom(HeaderFields::decode(&block.header)?.logs_bloom()) {
                    for record in block.receipts()?.records(block.body()?)? {
                        for log in record
                            .get("logs")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                        {
                            if filter.matches(log) {
                                if logs.len() == LOG_LIMIT {
                                    return Err(format!(
                                        "fixture query returned more than {LOG_LIMIT} logs"
                                    )
                                    .into());
                                }
                                logs.push(log.clone());
                            }
                        }
                    }
                }
                Ok(Value::Array(logs))
            }
            (Method::Receipt, [hash]) => {
                let &(number, index) = self
                    .transactions
                    .get(&read_hash(hash)?)
                    .ok_or("unknown fixture transaction")?;
                if number != request.head {
                    return Err(
                        "receipt fixture must select a transaction at the sampled head".into(),
                    );
                }
                Ok(block
                    .receipts()?
                    .records(block.body()?)?
                    .into_iter()
                    .nth(index)
                    .ok_or("missing fixture transaction receipt")?)
            }
            _ => Err("invalid fixture method parameters".into()),
        }
    }
}

fn field<'a>(row: &'a Value, name: &str) -> Result<&'a Value> {
    row.get(name)
        .ok_or_else(|| format!("missing fixture field {name}").into())
}

fn wire(value: &Value) -> Result<Vec<u8>> {
    let text = value
        .as_str()
        .and_then(|text| text.strip_prefix("0x"))
        .ok_or("expected hex fixture wire bytes")?;
    Ok(hex::decode(text)?)
}

fn optional_wire(value: &Value) -> Result<Option<Vec<u8>>> {
    if value.is_null() {
        Ok(None)
    } else {
        wire(value).map(Some)
    }
}

fn read_hash(value: &Value) -> Result<Digest> {
    Ok(decode_hash(value).map_err(|error| error.to_string())?)
}

#[derive(Default)]
struct Timings {
    equal: Vec<u64>,
    different: usize,
    errors: usize,
}

fn nearest_rank(sorted: &[u64], percentile: usize) -> Option<u64> {
    let rank = (sorted.len() * percentile).div_ceil(100);
    sorted.get(rank.checked_sub(1)?).copied()
}

fn measure(fixture: Fixture, output: &Path) -> Result<()> {
    let mut file = BufWriter::new(File::create(output)?);
    let mut strata = BTreeMap::<Method, Timings>::new();
    for request in &fixture.requests {
        let start = Instant::now();
        let response = fixture
            .answer(request)
            .and_then(|value| Ok(serde_json::to_vec(&value)?));
        let _ = black_box(&response);
        let elapsed = u64::try_from(start.elapsed().as_nanos())?;

        let timings = strata.entry(request.method).or_default();
        let method = request.method.name();
        let row = match response {
            Ok(response) => {
                let actual: Value = serde_json::from_slice(&response)?;
                if request.expected == actual {
                    timings.equal.push(elapsed);
                    json!({"head": request.head, "method": method, "direct_ns": elapsed, "verdict": "equal"})
                } else {
                    timings.different += 1;
                    json!({"head": request.head, "method": method, "params": request.params, "direct_ns": elapsed,
                        "verdict": "different", "expected": request.expected, "actual": actual})
                }
            }
            Err(error) => {
                timings.errors += 1;
                json!({"head": request.head, "method": method, "params": request.params, "direct_ns": elapsed,
                    "verdict": "error", "expected": request.expected, "error": error.to_string()})
            }
        };
        serde_json::to_writer(&mut file, &row)?;
        writeln!(file)?;
    }
    file.flush()?;

    let mut summary = BTreeMap::new();
    let mut failures = 0;
    for (method, mut timings) in strata {
        failures += timings.different + timings.errors;
        timings.equal.sort_unstable();
        summary.insert(method.name(), json!({
            "equal": timings.equal.len(), "different": timings.different, "errors": timings.errors,
            "p50_ns": nearest_rank(&timings.equal, 50), "p90_ns": nearest_rank(&timings.equal, 90),
            "p99_ns": nearest_rank(&timings.equal, 99),
        }));
    }
    let summary_file = output.with_extension("summary.json");
    let mut summary_writer = BufWriter::new(File::create(&summary_file)?);
    serde_json::to_writer_pretty(&mut summary_writer, &summary)?;
    writeln!(summary_writer)?;
    summary_writer.flush()?;
    if failures != 0 {
        return Err(format!(
            "{failures} direct answers did not match the fixture; see {}",
            output.display()
        )
        .into());
    }
    Ok(())
}

#[test]
#[ignore = "requires the generated execution chain and output paths"]
fn direct_fixture() -> Result<()> {
    let input = PathBuf::from(env::var_os("LP_HEAD_FIXTURE").ok_or("LP_HEAD_FIXTURE is required")?);
    let output =
        PathBuf::from(env::var_os("LP_HEAD_TIMINGS").ok_or("LP_HEAD_TIMINGS is required")?);
    if input == output || input == output.with_extension("summary.json") {
        return Err("fixture and timing paths must differ".into());
    }
    measure(Fixture::read(&input)?, &output)
}

mod rpc;

use std::{
    collections::{BTreeMap, HashSet},
    error::Error,
    fs::{File, OpenOptions},
    io::{self, BufReader, BufWriter, Write},
    num::NonZeroU32,
    path::PathBuf,
    time::{Duration, Instant},
};

use clap::Parser;
use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use rpc::{Comparison, Endpoint, Outcome, Role};

const WORKLOAD_VERSION: u32 = 1;
const ANCHOR_CASE_ID: &str = "_workload_anchor";
const HEAD_METHOD: &str = "eth_getBlockByNumber";
const PRIMARY_ORDER_COUNT: usize = 2; // Upstream-first and candidate-first.

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Versioned JSON request list.
    #[arg(long)]
    workload: PathBuf,
    /// Baseline JSON-RPC HTTP(S) URL.
    #[arg(long)]
    upstream: Url,
    /// Candidate JSON-RPC HTTP(S) URL.
    #[arg(long)]
    candidate: Option<Url>,
    /// Independent JSON-RPC HTTP(S) URL, used only for conformance.
    #[arg(long)]
    oracle: Option<Url>,
    /// New NDJSON file. Existing evidence files are preserved.
    #[arg(long)]
    out: PathBuf,
    /// Unique label for joining this run's JSON-RPC IDs to server traces.
    #[arg(long)]
    run_id: String,
    /// Registered deadline per HTTP request, including the response body.
    #[arg(long)]
    timeout_ms: NonZeroU32,
    /// Registered minimum interval between dispatches across all arms.
    #[arg(long)]
    pace_ms: NonZeroU32,
    /// Registered total barrier and priming deadline per head-change case.
    #[arg(long)]
    head_wait_ms: NonZeroU32,
    /// Begin the alternating schedule with the candidate.
    #[arg(long)]
    candidate_first: bool,
    /// Disable pooling so each dispatch opens a fresh HTTP connection.
    #[arg(long)]
    new_connection: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Cold,
    Warm,
    HeadChange,
}

#[derive(Clone, Deserialize)]
struct Case {
    case_id: String,
    phase: Phase,
    scenario: String,
    method: String,
    params: Vec<Value>,
    #[serde(default)]
    batch: bool,
    #[serde(default = "compare_default")]
    compare: bool,
    head_param: Option<usize>,
}

fn compare_default() -> bool {
    true
}

#[derive(Deserialize)]
struct Anchor {
    number: String,
    hash: String,
}

#[derive(Deserialize)]
struct Workload {
    version: u32,
    requests: Vec<Case>,
    head_anchor: Option<Anchor>,
}

fn quantity(value: &str) -> Option<u64> {
    let digits = value.strip_prefix("0x")?;
    if (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

fn hash(value: &str) -> Option<&str> {
    const BLOCK_HASH_BYTES: usize = 32; // Keccak-256 output length.
    let digits = value.strip_prefix("0x")?;
    (digits.len() == 2 * BLOCK_HASH_BYTES && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then_some(value)
}

impl Workload {
    fn validate(&self) -> Result<(), String> {
        if self.version != WORKLOAD_VERSION || self.requests.is_empty() {
            return Err("expected a nonempty version 1 workload".into());
        }
        if let Some(anchor) = &self.head_anchor
            && (quantity(&anchor.number).is_none() || hash(&anchor.hash).is_none())
        {
            return Err("invalid frozen block number or hash".into());
        }
        let mut ids = HashSet::new();
        let mut previous_phase = Phase::Cold;
        for case in &self.requests {
            if case.case_id.is_empty()
                || case.case_id == ANCHOR_CASE_ID
                || !ids.insert(&case.case_id)
                || case.method.is_empty()
                || case.scenario.is_empty()
            {
                return Err(format!("invalid or duplicate case {}", case.case_id));
            }
            if case.phase < previous_phase {
                return Err("workload phases must be in cold, warm, head_change order".into());
            }
            if case.batch
                && (case.phase == Phase::HeadChange || rpc::batch_items(&case.params).is_err())
            {
                return Err(format!("invalid batch case {}", case.case_id));
            }
            previous_phase = case.phase;
            match (case.phase, case.head_param) {
                (Phase::HeadChange, Some(index)) if index < case.params.len() => {}
                (Phase::HeadChange, _) => {
                    return Err(format!("invalid head_param for case {}", case.case_id));
                }
                (_, Some(_)) => return Err("head_param requires the head_change phase".into()),
                _ => {}
            }
        }
        Ok(())
    }
}

#[derive(Clone, Eq, PartialEq)]
struct Block {
    number: u64,
    hash: String,
    parent: String,
}

impl Block {
    fn from_result(result: &Value) -> Option<Self> {
        Some(Self {
            number: quantity(result.get("number")?.as_str()?)?,
            hash: hash(result.get("hash")?.as_str()?)?.to_ascii_lowercase(),
            parent: hash(result.get("parentHash")?.as_str()?)?.to_ascii_lowercase(),
        })
    }

    fn pin(&self, case: &Case) -> Case {
        let mut pinned = case.clone();
        let index = case.head_param.expect("head cases are validated");
        pinned.params[index] = json!({"blockHash": self.hash, "requireCanonical": true});
        pinned
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum RowType {
    Request,
    Preflight,
    HeadPoll,
    HeadPrime,
}

#[derive(Serialize)]
struct Timing {
    rpc_id: String,
    start_ns: u128,
    end_ns: u128,
    timeout_ms: u128,
    request_bytes: usize,
    response_bytes: usize,
    http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    server_ns: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connection_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alloc_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alloc_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_work: Option<rpc::PeerWork>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state_pin: Option<rpc::StatePin>,
}

#[derive(Serialize)]
struct Row<'a> {
    row_type: RowType,
    case_id: &'a str,
    phase: Option<Phase>,
    scenario: &'a str,
    method: &'a str,
    params: &'a [Value],
    params_sha256: &'a str,
    endpoint: Role,
    order: usize,
    compare: bool,
    #[serde(flatten)]
    timing: Option<Timing>,
    #[serde(flatten)]
    outcome: &'a Outcome,
    comparison: BTreeMap<Role, Comparison>,
}

#[derive(Clone, Copy)]
struct Group<'a> {
    row_type: RowType,
    case_id: &'a str,
    phase: Option<Phase>,
    scenario: &'a str,
    method: &'a str,
    params: &'a [Value],
    batch: bool,
    compare: bool,
    deadline: Option<Instant>,
    stop: Option<&'static str>,
    skip_oracle: Option<&'static str>,
}

impl<'a> Group<'a> {
    fn request(case: &'a Case) -> Self {
        Self {
            row_type: RowType::Request,
            case_id: &case.case_id,
            phase: Some(case.phase),
            scenario: &case.scenario,
            method: &case.method,
            params: &case.params,
            batch: case.batch,
            compare: case.compare,
            deadline: None,
            stop: None,
            skip_oracle: (!case.compare).then_some("case excluded from oracle comparison"),
        }
    }
}

struct Driver {
    client: Client,
    endpoints: Vec<Endpoint>,
    output: BufWriter<File>,
    run_id: String,
    timeout: Duration,
    pace: Duration,
    head_wait: Duration,
    origin: Instant,
    last_dispatch: Option<Instant>,
    sequence: u64,
    oracle_anchor_ok: bool,
    candidate_first: bool,
}

impl Driver {
    fn new(args: Args) -> Result<Self, Box<dyn Error>> {
        let mut endpoints = vec![Endpoint {
            role: Role::Upstream,
            url: args.upstream,
        }];
        if let Some(url) = args.candidate {
            endpoints.push(Endpoint {
                role: Role::Candidate,
                url,
            });
        }
        if let Some(url) = args.oracle {
            endpoints.push(Endpoint {
                role: Role::Oracle,
                url,
            });
        }
        let mut urls = HashSet::new();
        for endpoint in &endpoints {
            if !matches!(endpoint.url.scheme(), "http" | "https")
                || endpoint.url.host().is_none()
                || endpoint.url.fragment().is_some()
                || !urls.insert(&endpoint.url)
            {
                return Err(format!("invalid or duplicate URL for {:?}", endpoint.role).into());
            }
        }
        if args.run_id.trim().is_empty() {
            return Err("run ID must be nonempty".into());
        }
        let mut builder = Client::builder()
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy();
        if args.new_connection {
            builder = builder.pool_max_idle_per_host(0);
        }
        let client = builder.build()?;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(args.out)?;
        Ok(Self {
            client,
            endpoints,
            output: BufWriter::new(file),
            run_id: args.run_id,
            timeout: Duration::from_millis(args.timeout_ms.get().into()),
            pace: Duration::from_millis(args.pace_ms.get().into()),
            head_wait: Duration::from_millis(args.head_wait_ms.get().into()),
            origin: Instant::now(),
            last_dispatch: None,
            sequence: 0,
            oracle_anchor_ok: true,
            candidate_first: args.candidate_first,
        })
    }

    fn arms(&self, reverse: bool, include_oracle: bool) -> Vec<usize> {
        let mut primary: Vec<_> = self
            .endpoints
            .iter()
            .enumerate()
            .filter(|(_, endpoint)| endpoint.role != Role::Oracle)
            .map(|(index, _)| index)
            .collect();
        if reverse {
            primary.reverse();
        }
        if include_oracle
            && let Some(index) = self.endpoints.iter().position(|ep| ep.role == Role::Oracle)
        {
            primary.push(index);
        }
        primary
    }

    async fn send(
        &mut self,
        endpoint_index: usize,
        group: &Group<'_>,
        params: &serde_json::value::RawValue,
    ) -> Result<(Option<Timing>, Outcome), Box<dyn Error>> {
        let schedule = self
            .last_dispatch
            .map_or_else(Instant::now, |last| last + self.pace);
        let wait_until = group
            .deadline
            .map_or(schedule, |deadline| schedule.min(deadline));
        if wait_until > Instant::now() {
            tokio::time::sleep_until(wait_until.into()).await;
        }
        let Some(sequence) = self.sequence.checked_add(1) else {
            return Err("JSON-RPC ID space exhausted".into());
        };
        let id = format!("{}/{sequence}", self.run_id);
        let batch_len = if group.batch { group.params.len() } else { 0 };
        let request = if group.batch {
            rpc::encode_batch(&id, group.params)?
        } else {
            rpc::encode(&id, group.method, params)?
        };
        let request_bytes = request.len();
        let start = Instant::now();
        let timeout = group.deadline.map_or(self.timeout, |deadline| {
            self.timeout.min(deadline.saturating_duration_since(start))
        });
        if timeout.is_zero() {
            return Ok((
                None,
                Outcome::Stopped {
                    detail: "head-change deadline expired before dispatch",
                },
            ));
        }
        self.sequence = sequence;
        self.last_dispatch = Some(start);
        let mut response = rpc::exchange(
            &self.client,
            &self.endpoints[endpoint_index],
            request,
            timeout,
        )
        .await;
        let end = Instant::now();
        let timing = Timing {
            rpc_id: id,
            start_ns: (start - self.origin).as_nanos(),
            end_ns: (end - self.origin).as_nanos(),
            timeout_ms: timeout.as_millis(),
            request_bytes,
            response_bytes: response.response_bytes,
            http_status: response.status,
            server_ns: response.server_ns,
            connection_id: response.connection_id,
            alloc_count: response.alloc_count,
            alloc_bytes: response.alloc_bytes,
            peer_work: response.peer_work,
            state_pin: response.state_pin.take(),
        };
        let outcome = response.decode(&timing.rpc_id, batch_len);
        Ok((Some(timing), outcome))
    }

    async fn group(
        &mut self,
        group: Group<'_>,
        arms: &[usize],
    ) -> Result<Vec<(Role, Outcome)>, Box<dyn Error>> {
        let params = rpc::compact_params(group.params)?;
        let params_sha256 = rpc::params_digest(&params);
        let mut prior = Vec::with_capacity(arms.len());
        for (order, &index) in arms.iter().enumerate() {
            let endpoint = self.endpoints[index].role;
            let (timing, outcome) = match (group.stop, group.skip_oracle, endpoint) {
                (Some(detail), _, _) => (None, Outcome::Stopped { detail }),
                (None, Some(detail), Role::Oracle) => (None, Outcome::Skipped { detail }),
                _ => self.send(index, &group, &params).await?,
            };
            let comparison = if matches!(group.row_type, RowType::Request) {
                prior
                    .iter()
                    .map(|(role, previous)| {
                        (
                            *role,
                            if group.compare {
                                rpc::compare(previous, &outcome)
                            } else {
                                Comparison::Skipped
                            },
                        )
                    })
                    .collect()
            } else {
                BTreeMap::new()
            };
            serde_json::to_writer(
                &mut self.output,
                &Row {
                    row_type: group.row_type,
                    case_id: group.case_id,
                    phase: group.phase,
                    scenario: group.scenario,
                    method: group.method,
                    params: group.params,
                    params_sha256: &params_sha256,
                    endpoint,
                    order,
                    compare: group.compare,
                    timing,
                    outcome: &outcome,
                    comparison,
                },
            )?;
            self.output.write_all(b"\n")?;
            self.output.flush()?;
            prior.push((endpoint, outcome));
        }
        Ok(prior)
    }

    async fn preflight(&mut self, anchor: &Anchor) -> Result<bool, Box<dyn Error>> {
        let params = [json!(anchor.number), Value::Bool(false)];
        let arms = self.arms(false, true);
        let replies = self
            .group(
                Group {
                    row_type: RowType::Preflight,
                    case_id: ANCHOR_CASE_ID,
                    phase: None,
                    scenario: "frozen_anchor",
                    method: HEAD_METHOD,
                    params: &params,
                    batch: false,
                    compare: false,
                    deadline: None,
                    stop: None,
                    skip_oracle: None,
                },
                &arms,
            )
            .await?;
        let valid = |outcome: &Outcome| {
            outcome
                .result()
                .and_then(Block::from_result)
                .is_some_and(|block| {
                    quantity(&anchor.number) == Some(block.number)
                        && anchor.hash.eq_ignore_ascii_case(&block.hash)
                })
        };
        self.oracle_anchor_ok = replies
            .iter()
            .all(|(role, reply)| *role != Role::Oracle || valid(reply));
        Ok(replies
            .iter()
            .all(|(role, reply)| *role == Role::Oracle || valid(reply)))
    }

    async fn poll(
        &mut self,
        case: &Case,
        deadline: Instant,
        arms: &[usize],
    ) -> Result<Option<Block>, Box<dyn Error>> {
        let params = [Value::String("latest".into()), Value::Bool(false)];
        let replies = self
            .group(
                Group {
                    row_type: RowType::HeadPoll,
                    method: HEAD_METHOD,
                    params: &params,
                    compare: false,
                    deadline: Some(deadline),
                    ..Group::request(case)
                },
                arms,
            )
            .await?;
        let mut blocks = replies
            .iter()
            .map(|(_, reply)| reply.result().and_then(Block::from_result));
        let Some(Some(first)) = blocks.next() else {
            return Ok(None);
        };
        Ok(blocks
            .all(|block| block.as_ref() == Some(&first))
            .then_some(first))
    }

    async fn prepare_head(
        &mut self,
        case: &Case,
        arms: &[usize],
    ) -> Result<Result<Block, &'static str>, Box<dyn Error>> {
        let deadline = Instant::now() + self.head_wait;
        let base = loop {
            if Instant::now() >= deadline {
                return Ok(Err("common head could not be primed before deadline"));
            }
            let Some(head) = self.poll(case, deadline, arms).await? else {
                continue;
            };
            let pinned = head.pin(case);
            let replies = self
                .group(
                    Group {
                        row_type: RowType::HeadPrime,
                        deadline: Some(deadline),
                        compare: false,
                        ..Group::request(&pinned)
                    },
                    arms,
                )
                .await?;
            if !replies.iter().all(|(_, reply)| reply.result().is_some()) {
                return Ok(Err("hot key priming did not succeed on every primary"));
            }
            if self.poll(case, deadline, arms).await?.as_ref() == Some(&head) {
                break head;
            }
        };
        let Some(child_number) = base.number.checked_add(1) else {
            return Ok(Err("primed head has no representable successor height"));
        };
        while Instant::now() < deadline {
            let Some(child) = self.poll(case, deadline, arms).await? else {
                continue;
            };
            if child == base || child.number < base.number {
                continue;
            }
            if child.number == child_number && child.parent == base.hash {
                return Ok(Ok(child));
            }
            return Ok(Err(
                "primed head's immediate canonical successor was missed",
            ));
        }
        Ok(Err("primed head's successor did not align before deadline"))
    }

    async fn run(&mut self, workload: &Workload) -> Result<(), Box<dyn Error>> {
        let anchor_ok = if let Some(anchor) = &workload.head_anchor {
            self.preflight(anchor).await?
        } else {
            true
        };
        for (position, case) in workload.requests.iter().enumerate() {
            let reverse = self.candidate_first ^ (position % PRIMARY_ORDER_COUNT != 0);
            let arms = self.arms(reverse, true);
            let pinned;
            let mut group = if !anchor_ok {
                Group {
                    stop: Some("frozen block number and hash not confirmed on every primary"),
                    ..Group::request(case)
                }
            } else if case.phase == Phase::HeadChange {
                let primary = self.arms(reverse, false);
                match self.prepare_head(case, &primary).await? {
                    Ok(child) => {
                        pinned = child.pin(case);
                        Group::request(&pinned)
                    }
                    Err(reason) => Group {
                        stop: Some(reason),
                        ..Group::request(case)
                    },
                }
            } else {
                Group::request(case)
            };
            if !self.oracle_anchor_ok {
                group.skip_oracle = Some("oracle did not confirm the frozen block number and hash");
            }
            self.group(group, &arms).await?;
        }
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let workload: Workload = serde_json::from_reader(BufReader::new(File::open(&args.workload)?))?;
    workload.validate().map_err(io::Error::other)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut driver = Driver::new(args)?;
        driver.run(&workload).await
    })
}

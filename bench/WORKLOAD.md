# LitePulse wallet workload v1

Frozen sampling rules registered at 2026-12-03T11:41:17Z (`date -u`).
The R0 seed is `litepulse/measure/r0/v1/2026-12-03`. R0 asks for two
replicates so each method and phase can supply at least two pilot observations.
Other run sizes use an explicit replicate count. The JSON files bind each
request list to its snapshot SHA-256 and record the cohort's coverage.

## Capture and replay

Use a ready LitePulse-compatible **sampler** on loopback. For cold service
measurements give the sampler its own process and data directory. If the
measured upstream doubles as sampler, its observed blocks and receipts have
been touched before timing, along with the accounts and storage needed by
the quote probes. Record that run as a sampled-cache profile.

```sh
python3.12 bench/freeze_workload.py sample --rpc "$SAMPLER" \
  --seed litepulse/measure/r0/v1/2026-12-03 --replicates 2 \
  --timeout-ms "$RPC_TIMEOUT_MS" --pace-ms "$PACE_MS" --out snapshot.json
python3.12 bench/freeze_workload.py freeze --snapshot snapshot.json --out workload.json
sha256sum snapshot.json workload.json
```

The sampler anchors on one latest header and follows verified parent hashes
back through 20 blocks, the recent-block lookback that upstream itself uses
for fee suggestions. It captures full transactions and standard ERC-20
Transfer-shaped logs within each block, then checks the numbered anchor is
still canonical. Each RPC completes before the next starts. The caller
specifies the corresponding driver pacing and timeout. Main-network
sampling requires a working local client. The generator can replay a saved
snapshot entirely offline.

For each role, sample without replacement by sorting distinct candidates by
SHA-256 of the canonical JSON tuple `[seed, role, candidate]`. Use the
canonical JSON bytes to break digest ties. Greedy assignments reserve
explicit account keys across state roles and block hashes across history
roles. The generator records each missing replicate/scenario in
`unavailable`. A later cohort requires its own capture and fresh explicit keys. The
paired runner carries forward account, block and router-pair reservations.
A new measured service data directory resets its cache history.

## Scenarios

| Scenario | Input rule |
| --- | --- |
| `balance`, `nonce` | Separate sampled transaction senders. Exclude the readiness-probe WPLS account. |
| `code` | Distinct sampled recipients of nonempty calldata, preferring ERC-20 Transfer emitters. |
| `storage` | Prefer a slot explicitly named by one of the observed transactions' access lists. If the resulting pool is exhausted, read slot zero of a sampled ERC-20 Transfer emitter. This fallback covers a conventional base slot and may return zero. |
| `token_balance` | Sample the token address and a nonzero indexed sender or recipient from an ERC-20 Transfer-shaped log. Send a standard `balanceOf(address)` call at the anchor. The log shape is the eligibility test. |
| `router_quote` | Decode a standard Uniswap V2 Router02 swap ABI path and build a quote through two distinct pairs. Use either a prefix of an observed three-token path or join the first pair of an observed swap with an adjacent observed pair from the same router. Use the original swap's input amount or input bound. A sampler-side `getAmountsOut` probe must return an ABI array of three positive amounts whose first amount matches the input. Rank candidates by the same seed rule, avoid pair reuse across accepted quotes for the same router, and allow one backup probe per requested quote. Shared routers can reuse code or other dependencies. |
| `estimate_transfer` | Simulate a zero-value native transfer between two distinct sampled senders at the anchor. Zero value avoids assuming any current transferable balance. |
| `gas_price`, `priority_fee` | Read wallet fee suggestions. These methods have no block selector. Keep the upstream and candidate timings and treat their head-relative value equality as diagnostic. |
| `fee_history` | Read one sampled block with the median reward percentile. The single-block query covers the fee history path and keeps the request inside the sampled history. |
| `block` | Fetch a sampled block by hash with full transactions. |
| `receipt` | Read a sampled transaction's receipt by hash. Upstream's autonomous body fetcher may already have indexed the transaction or fetched its receipts. |
| `logs` | Query one sampled block hash for the Transfer topic and a sampled emitter from that block. |

Numeric state selectors all use the sampled anchor. The driver verifies its
hash at that height on the configured endpoints. Results depend on the
anchor staying canonical and servable for the cohort. History methods that
accept a block hash use the captured hash. There is no external endpoint in
workload generation.

Cold is each first explicit sampled read of the cohort on a fresh measured
service. Warm repeats the same requests at the same parameters in the same
order. Shared trie paths, EVM dependencies, readiness checks, and autonomous
body/receipt following can populate cache entries. Use the operational
trace to measure actual cache behavior. The head-change phase uses each
replicate's warm balance, storage and code keys. For each case the driver
primes the key at a common current head, waits for its immediate canonical
successor, and times the first workload read of that key at the new block.
The prime and head controls are separate from timed phase rows.

All samples are read-only. The workload does not submit transactions,
request archive data, or alter service peer limits.

Set `PULSELITE_TRACE` to a local trace file on the Go measurement arm
to record its completed peer exchanges and payload sizes. For an
isolated Go arm, supply `--p2p.fixed-peers`, a private data directory
and JWT path, and the same loopback Beacon URL as the candidate. Use
the listener addresses printed at startup. Keep the sampler process
separate when measuring first requests on either arm.

Candidate rows can include peer waves, exchanges, payload sizes,
RLPx frame sizes and the verified state block pin. A wave can cover
more than one exchange. Compare the two services' payload byte counts
at the RLP boundary. Keep frame counts and diagnostic unpinned fee
rows with the raw observations.

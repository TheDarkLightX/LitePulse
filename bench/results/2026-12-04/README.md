# Paired comparison, 4 December 2026: the Rust service against the Go service

**Result.** On requests sampled from PulseChain mainnet, the Rust service answered faster than the Go service in 10
of the 23 request types with data, and at least twice as fast in 7 of them. The largest gap was 12×, for a cold
`eth_feeHistory` (0.49 ms against 5.8 ms, by median). All 182 answers that could be compared were identical. In the
other 13 types the comparison showed no difference under its rule. In one of them, a cold `eth_getCode`, the Rust
median was slower: 81 ms against 72 ms. These are measurements from one machine and one network location, at commit
`b18b238`, under the conditions below.

## What was compared

- **Builds.** Both services were built in release mode from commit `b18b238` of this repository: the Rust service in
  `crates/litepulse` and the Go service in `pulselite/`. Each carried a measurement-only limit on how often it dials
  peers ([`measurement-dial-limit.patch`](measurement-dial-limit.patch)), so the runs stayed within a fixed budget of
  connections to the public network.
- **Machine.** Both services and the request driver were pinned to the same single core of an AMD Ryzen Threadripper
  1950X (x86-64, Ubuntu 24.04, 64 GB).
- **Network.** Both services used the same fixed list of 13 PulseChain mainnet peers and the same local
  lighthouse-pulse consensus client. The Rust service ran with discovery off.
- **Requests.** `litepulse-bench` samples requests from the live chain, freezes them at a block, and sends each one to
  both services, 500 ms apart, with a 26 s timeout. The method is in [`bench/COMPARE.md`](../../COMPARE.md).
- **Runs.** The table uses eight complete runs from 19:35 to 20:40 UTC on 4 December 2026. A ninth run was stopped
  early and is not included. Runs with request tracing are not included either, because tracing adds work.

## Results

Request types (defined in [`bench/COMPARE.md`](../../COMPARE.md#read-the-report)):
- **E4:** a balance read again right after a new block, as a wallet does.
- **E3:** the first read of a sampled key (cold).
- **E1:** the same reads with the key already read once (warm).
- **E2:** fee, block, receipt and log queries.

Times are medians in milliseconds. A ratio is the Go time divided by the Rust time, so above 1 means the Rust service
was faster.

| Type | Phase | Request | Method | Pairs | Go ms | Rust ms | Ratio of medians [95%] | Median paired ratio [95%] | Verdict |
|---|---|---|---|---:|---:|---:|---|---|---|
| E4 | head change | balance | `eth_getBalance` | 6 | 119 | 35.8 | 3.34 [2.08–3.48] | 3.00 [1.48–3.58] | faster |
| E3 | cold | balance | `eth_getBalance` | 8 | 75.8 | 41.1 | 1.84 [0.92–2.99] | 1.74 [0.81–3.37] | no difference shown |
| E3 | cold | code | `eth_getCode` | 8 | 71.8 | 81.4 | 0.88 [0.70–1.20] | 0.93 [0.58–1.35] | no difference shown |
| E3 | cold | estimate transfer | `eth_estimateGas` | 8 | 44.8 | 41.1 | 1.09 [0.79–1.56] | 1.14 [0.74–3.15] | no difference shown |
| E3 | cold | nonce | `eth_getTransactionCount` | 8 | 40.1 | 41.7 | 0.96 [0.67–1.31] | 0.96 [0.55–2.56] | no difference shown |
| E3 | cold | router quote | `eth_call` | 8 | 376 | 287 | 1.31 [1.17–2.11] | 1.33 [0.80–3.17] | no difference shown |
| E3 | cold | storage | `eth_getStorageAt` | 8 | 145 | 37.4 | 3.87 [3.13–4.80] | 4.15 [2.89–5.43] | at least 2x faster |
| E3 | cold | token balance | `eth_call` | 8 | 163 | 124 | 1.31 [0.97–1.73] | 1.26 [0.93–2.14] | no difference shown |
| E1 | warm | balance | `eth_getBalance` | 8 | 1.11 | 0.479 | 2.31 [1.56–4.28] | 2.28 [0.94–8.12] | no difference shown |
| E1 | warm | code | `eth_getCode` | 8 | 1.27 | 0.456 | 2.79 [1.23–4.20] | 2.46 [0.44–4.31] | no difference shown |
| E1 | warm | estimate transfer | `eth_estimateGas` | 8 | 1.31 | 0.649 | 2.02 [1.28–3.39] | 2.22 [0.20–3.39] | no difference shown |
| E1 | warm | nonce | `eth_getTransactionCount` | 8 | 1.16 | 0.428 | 2.72 [1.46–5.11] | 3.19 [0.22–64.62] | no difference shown |
| E1 | warm | router quote | `eth_call` | 8 | 1.79 | 0.922 | 1.94 [0.72–5.91] | 2.42 [0.36–28.93] | no difference shown |
| E1 | warm | storage | `eth_getStorageAt` | 8 | 1.32 | 0.59 | 2.24 [1.88–2.58] | 2.22 [1.25–2.58] | faster |
| E1 | warm | token balance | `eth_call` | 8 | 1.58 | 0.792 | 1.99 [0.80–3.87] | 2.10 [0.63–4.49] | no difference shown |
| E2 | cold | block | `eth_getBlockByHash` | 8 | 31.9 | 5.35 | 5.97 [2.65–8.86] | 6.19 [2.45–9.43] | at least 2x faster |
| E2 | cold | fee history | `eth_feeHistory` | 8 | 5.84 | 0.487 | 12.00 [5.85–17.90] | 9.80 [3.40–25.34] | at least 2x faster |
| E2 | cold | gas price | `eth_gasPrice` | 0 | — | — | — | — | no difference shown |
| E2 | cold | logs | `eth_getLogs` | 8 | 4.61 | 0.53 | 8.71 [4.52–16.25] | 5.92 [2.73–18.40] | at least 2x faster |
| E2 | cold | priority fee | `eth_maxPriorityFeePerGas` | 0 | — | — | — | — | no difference shown |
| E2 | cold | receipt | `eth_getTransactionReceipt` | 8 | 3.88 | 0.747 | 5.19 [1.45–8.66] | 6.89 [0.62–12.69] | no difference shown |
| E2 | warm | block | `eth_getBlockByHash` | 8 | 29.5 | 3.44 | 8.56 [5.01–16.32] | 7.59 [3.98–45.77] | at least 2x faster |
| E2 | warm | fee history | `eth_feeHistory` | 8 | 3.74 | 0.752 | 4.98 [3.30–8.17] | 4.67 [1.91–9.59] | faster |
| E2 | warm | gas price | `eth_gasPrice` | 0 | — | — | — | — | no difference shown |
| E2 | warm | logs | `eth_getLogs` | 8 | 3.95 | 0.546 | 7.23 [4.76–11.06] | 7.42 [2.73–13.21] | at least 2x faster |
| E2 | warm | priority fee | `eth_maxPriorityFeePerGas` | 0 | — | — | — | — | no difference shown |
| E2 | warm | receipt | `eth_getTransactionReceipt` | 8 | 4.96 | 1.03 | 4.83 [3.79–10.99] | 4.73 [3.51–20.36] | at least 2x faster |

**The verdict rule was fixed before the runs.**
- **Faster:** the lower ends of both 95% intervals are above 1. One interval is a paired bootstrap of the ratio of
  medians; the other is an order-statistic interval of the median paired ratio.
- **At least 2x faster:** both lower ends are at least 2.
- **Slower:** both upper ends are below 1.
- **No difference shown:** every other case.

With eight pairs the intervals are wide. That is why six warm reads with a Rust median of 36% to 52% of the Go median
show no difference. `eth_gasPrice` and `eth_maxPriorityFeePerGas` depend on recent transactions and can't be pinned
to a block, so they were compared only as diagnostics.

## Answers

All 182 answers that could be compared were identical between the two services. Another 32 were skipped: the fee
suggestions above, which have no block pin. For 2 E4 requests no new block arrived within the run's wait, so there was
no answer to compare.

## Limits

- **Later commits were not re-measured.** Commits after `b18b238` (transaction relay, the testnet profile and
  reliability fixes) were not part of these runs. Since then the Go service has also moved to Go 1.27 and newer
  modules, including x/crypto's pure-Go Keccak and the GODEBUG defaults of Go 1.26. Neither service's speed at the
  current commit was measured.
- **Narrow conditions.** One machine, one network location and eight pairs per request type. Other machines, peers or
  workloads can give other numbers.
- **What the table leaves out.** Startup time and memory use are not part of this table.

## Reproduce

The runs are in `runs.tar.xz`: for each run, its workload, the frozen snapshot, every request with both answers and
timings, readiness and resource samples, and the manifest. The services' own logs are left out, because they record
peer addresses. From the repository root:

```sh
mkdir -p /tmp/lp-2026-12-04 && tar -xJf bench/results/2026-12-04/runs.tar.xz -C /tmp/lp-2026-12-04
python3.12 bench/report.py /tmp/lp-2026-12-04/runs/*-untraced --out /tmp/lp-2026-12-04/report
cmp /tmp/lp-2026-12-04/report/RESULTS.md bench/results/2026-12-04/RESULTS.md
```

[`RESULTS.md`](RESULTS.md) and [`summary.json`](summary.json) are the report this produces.

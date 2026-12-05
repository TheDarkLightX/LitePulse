# LitePulse paired comparison v1

Latency cells show median / nearest-rank p50 / p90 / p99 / max in ms.
The sample target columns show the registered target, when supplied, and the estimate from these rows.
The registered p99 tail floor applies to every stratum with a measurable speed endpoint.
Fewer than 6 compared pairs means no interval.

Runs can cover different input schedules and times. The manifest records the number of peers.

| Endpoint | Phase | Scenario | Method | Scheduled | Eligible | Compared | Go ms | Rust ms | Registered n | Estimated n | Tail floor | Go/Rust medians [95%] | Median pair ratio [95%] | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E1 | warm | balance | eth_getBalance | 8 | 8 | 8 | 1.10749 / 1.02226 / 4.7082 / 4.7082 / 4.7082 | 0.478639 / 0.44811 / 1.26929 / 1.26929 / 1.26929 | — | 299 | 299 | 2.31382 [1.5601–4.28489] | 2.28389 [0.939667–8.11926] | no difference shown |
| E1 | warm | code | eth_getCode | 8 | 8 | 8 | 1.27493 / 1.14487 / 1.90413 / 1.90413 / 1.90413 | 0.456368 / 0.442378 / 2.19058 / 2.19058 / 2.19058 | — | 299 | 299 | 2.79365 [1.22824–4.20238] | 2.45739 [0.436496–4.3083] | no difference shown |
| E1 | warm | estimate_transfer | eth_estimateGas | 8 | 8 | 8 | 1.31169 / 1.21603 / 2.10965 / 2.10965 / 2.10965 | 0.648548 / 0.575657 / 7.02337 / 7.02337 / 7.02337 | — | 346 | 299 | 2.0225 [1.28215–3.38969] | 2.2234 [0.20038–3.38969] | no difference shown |
| E1 | warm | nonce | eth_getTransactionCount | 8 | 8 | 8 | 1.16417 / 0.952635 / 28.6118 / 28.6118 / 28.6118 | 0.427609 / 0.41895 / 3.73213 / 3.73213 / 3.73213 | — | 1008 | 299 | 2.72251 [1.45884–5.10654] | 3.19131 [0.220474–64.6245] | no difference shown |
| E1 | warm | router_quote | eth_call | 8 | 8 | 8 | 1.78735 / 1.71307 / 19.6951 / 19.6951 / 19.6951 | 0.921929 / 0.749258 / 4.26998 / 4.26998 / 4.26998 | — | 683 | 299 | 1.9387 [0.723724–5.91318] | 2.41894 [0.359258–28.927] | no difference shown |
| E1 | warm | storage | eth_getStorageAt | 8 | 8 | 8 | 1.32176 / 1.27779 / 1.88681 / 1.88681 / 1.88681 | 0.589995 / 0.522851 / 1.51309 / 1.51309 / 1.51309 | — | 299 | 299 | 2.2403 [1.88031–2.58233] | 2.22086 [1.24699–2.58233] | faster |
| E1 | warm | token_balance | eth_call | 8 | 8 | 8 | 1.57513 / 1.30811 / 3.82435 / 3.82435 / 3.82435 | 0.792049 / 0.644738 / 5.31049 / 5.31049 / 5.31049 | — | 330 | 299 | 1.98868 [0.799031–3.86661] | 2.09629 [0.632682–4.48738] | no difference shown |
| E2 | cold | block | eth_getBlockByHash | 8 | 8 | 8 | 31.9019 / 31.3215 / 49.9411 / 49.9411 / 49.9411 | 5.34767 / 5.1456 / 6.78031 / 6.78031 / 6.78031 | — | 299 | 299 | 5.96557 [2.65341–8.86212] | 6.19229 [2.44954–9.4343] | at least 2x faster |
| E2 | cold | fee_history | eth_feeHistory | 8 | 8 | 8 | 5.84415 / 4.60784 / 10.2799 / 10.2799 / 10.2799 | 0.487013 / 0.446499 / 0.907908 / 0.907908 / 0.907908 | — | 299 | 299 | 12 [5.85092–17.9023] | 9.79688 [3.39668–25.3412] | at least 2x faster |
| E2 | cold | gas_price | eth_gasPrice | 8 | 0 | 0 | — / — / — / — / — | — / — / — / — / — | — | — | 299 | — [—] | — [—] | no difference shown (no interval) |
| E2 | cold | logs | eth_getLogs | 8 | 8 | 8 | 4.61486 / 3.79679 / 8.39268 / 8.39268 / 8.39268 | 0.529948 / 0.523078 / 1.34989 / 1.34989 / 1.34989 | — | 299 | 299 | 8.70815 [4.51703–16.2546] | 5.92147 [2.73165–18.3952] | at least 2x faster |
| E2 | cold | priority_fee | eth_maxPriorityFeePerGas | 8 | 0 | 0 | — / — / — / — / — | — / — / — / — / — | — | — | 299 | — [—] | — [—] | no difference shown (no interval) |
| E2 | cold | receipt | eth_getTransactionReceipt | 8 | 8 | 8 | 3.87683 / 3.69427 / 8.78914 / 8.78914 / 8.78914 | 0.747105 / 0.689365 / 3.36951 / 3.36951 / 3.36951 | — | 460 | 299 | 5.18913 [1.44958–8.66076] | 6.8904 [0.62457–12.6858] | no difference shown |
| E2 | warm | block | eth_getBlockByHash | 8 | 8 | 8 | 29.4658 / 28.2411 / 85.0568 / 85.0568 / 85.0568 | 3.44065 / 3.22705 / 7.78119 / 7.78119 / 7.78119 | — | 299 | 299 | 8.56402 [5.00765–16.3241] | 7.5877 [3.97571–45.7743] | at least 2x faster |
| E2 | warm | fee_history | eth_feeHistory | 8 | 8 | 8 | 3.74123 / 3.40383 / 7.09641 / 7.09641 / 7.09641 | 0.751826 / 0.747505 / 1.04324 / 1.04324 / 1.04324 | — | 299 | 299 | 4.97619 [3.30436–8.1744] | 4.66602 [1.9111–9.58547] | faster |
| E2 | warm | gas_price | eth_gasPrice | 8 | 0 | 0 | — / — / — / — / — | — / — / — / — / — | — | — | 299 | — [—] | — [—] | no difference shown (no interval) |
| E2 | warm | logs | eth_getLogs | 8 | 8 | 8 | 3.95012 / 3.84084 / 8.22203 / 8.22203 / 8.22203 | 0.546104 / 0.54451 / 1.112 / 1.112 / 1.112 | — | 299 | 299 | 7.23328 [4.76261–11.0595] | 7.41602 [2.73188–13.2059] | at least 2x faster |
| E2 | warm | priority_fee | eth_maxPriorityFeePerGas | 8 | 0 | 0 | — / — / — / — / — | — / — / — / — / — | — | — | 299 | — [—] | — [—] | no difference shown (no interval) |
| E2 | warm | receipt | eth_getTransactionReceipt | 8 | 8 | 8 | 4.95875 / 4.32289 / 11.4071 / 11.4071 / 11.4071 | 1.02664 / 1.00337 / 3.04635 / 3.04635 / 3.04635 | — | 299 | 299 | 4.83007 [3.78846–10.9865] | 4.72554 [3.51248–20.3595] | at least 2x faster |
| E3 | cold | balance | eth_getBalance | 8 | 8 | 8 | 75.844 / 49.8365 / 133.108 / 133.108 / 133.108 | 41.1438 / 39.9969 / 48.9937 / 48.9937 / 48.9937 | — | 299 | 299 | 1.84339 [0.922341–2.98905] | 1.7449 [0.807134–3.37325] | no difference shown |
| E3 | cold | code | eth_getCode | 8 | 8 | 8 | 71.7906 / 65.7619 / 88.5766 / 88.5766 / 88.5766 | 81.4279 / 81.1222 / 94.5528 / 94.5528 / 94.5528 | — | 299 | 299 | 0.881646 [0.696644–1.19574] | 0.931697 [0.581677–1.35448] | no difference shown |
| E3 | cold | estimate_transfer | eth_estimateGas | 8 | 8 | 8 | 44.7596 / 43.0997 / 127.373 / 127.373 / 127.373 | 41.1364 / 40.3869 / 45.3355 / 45.3355 / 45.3355 | — | 299 | 299 | 1.08808 [0.791881–1.56112] | 1.13737 [0.735406–3.15383] | no difference shown |
| E3 | cold | nonce | eth_getTransactionCount | 8 | 8 | 8 | 40.1481 / 37.2738 / 116.739 / 116.739 / 116.739 | 41.7017 / 40.5626 / 61.4057 / 61.4057 / 61.4057 | — | 299 | 299 | 0.962745 [0.671984–1.31209] | 0.9571 [0.547301–2.56171] | no difference shown |
| E3 | cold | router_quote | eth_call | 8 | 8 | 8 | 376.142 / 374.446 / 630.625 / 630.625 / 630.625 | 286.751 / 285.535 / 433.281 / 433.281 / 433.281 | — | 299 | 299 | 1.31174 [1.16849–2.11444] | 1.33464 [0.800232–3.17394] | no difference shown |
| E3 | cold | storage | eth_getStorageAt | 8 | 8 | 8 | 144.778 / 144.229 / 217.26 / 217.26 / 217.26 | 37.4375 / 36.9685 / 45.4079 / 45.4079 / 45.4079 | — | 299 | 299 | 3.86718 [3.13014–4.80425] | 4.14793 [2.88986–5.4267] | at least 2x faster |
| E3 | cold | token_balance | eth_call | 8 | 8 | 8 | 162.927 / 160.645 / 365.758 / 365.758 / 365.758 | 124.227 / 120.479 / 262.772 / 262.772 / 262.772 | — | 299 | 299 | 1.31153 [0.965882–1.72893] | 1.26431 [0.930987–2.14065] | no difference shown |
| E4 | head_change | balance | eth_getBalance | 8 | 6 | 6 | 119.453 / 119.126 / 122.2 / 122.2 / 122.2 | 35.7617 / 35.7052 / 42.7746 / 42.7746 / 42.7746 | — | 299 | 299 | 3.34024 [2.08239–3.48166] | 2.99717 [1.47542–3.57646] | faster |

## Peer work

Cells give median / total / observed compared pairs. Payload bytes are uncompressed RLP.

| Endpoint | Phase | Scenario | Method | Go trips | Rust exchanges | Go sent B | Rust sent B | Go received B | Rust received B |
|---|---|---|---|---|---|---|---|---|---|
| E1 | warm | balance | eth_getBalance | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E1 | warm | code | eth_getCode | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E1 | warm | estimate_transfer | eth_estimateGas | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E1 | warm | nonce | eth_getTransactionCount | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E1 | warm | router_quote | eth_call | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E1 | warm | storage | eth_getStorageAt | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E1 | warm | token_balance | eth_call | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E2 | cold | block | eth_getBlockByHash | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E2 | cold | fee_history | eth_feeHistory | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E2 | cold | gas_price | eth_gasPrice | — | — | — | — | — | — |
| E2 | cold | logs | eth_getLogs | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E2 | cold | priority_fee | eth_maxPriorityFeePerGas | — | — | — | — | — | — |
| E2 | cold | receipt | eth_getTransactionReceipt | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E2 | warm | block | eth_getBlockByHash | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E2 | warm | fee_history | eth_feeHistory | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E2 | warm | gas_price | eth_gasPrice | — | — | — | — | — | — |
| E2 | warm | logs | eth_getLogs | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E2 | warm | priority_fee | eth_maxPriorityFeePerGas | — | — | — | — | — | — |
| E2 | warm | receipt | eth_getTransactionReceipt | — | 0 / 0 / 8 | — | 0 / 0 / 8 | — | 0 / 0 / 8 |
| E3 | cold | balance | eth_getBalance | — | 1 / 8 / 8 | — | 103 / 824 / 8 | — | 3,796 / 30,601 / 8 |
| E3 | cold | code | eth_getCode | — | 2 / 16 / 8 | — | 143 / 1,144 / 8 | — | 4,376 / 41,755 / 8 |
| E3 | cold | estimate_transfer | eth_estimateGas | — | 2 / 16 / 8 | — | 206 / 1,648 / 8 | — | 7,639.5 / 61,064 / 8 |
| E3 | cold | nonce | eth_getTransactionCount | — | 1 / 8 / 8 | — | 103 / 824 / 8 | — | 3,881 / 31,048 / 8 |
| E3 | cold | router_quote | eth_call | — | 7 / 56 / 8 | — | 663 / 5,304 / 8 | — | 46,457.5 / 371,759 / 8 |
| E3 | cold | storage | eth_getStorageAt | — | 2 / 16 / 8 | — | 240 / 1,920 / 8 | — | 5,305 / 41,924 / 8 |
| E3 | cold | token_balance | eth_call | — | 4 / 35 / 8 | — | 383 / 3,344 / 8 | — | 14,601 / 125,328 / 8 |
| E4 | head_change | balance | eth_getBalance | — | 1 / 6 / 6 | — | 103 / 618 / 6 | — | 3,796 / 22,871 / 6 |

## Conformance

| Endpoint | Phase | Scenario | Method | Equal | Different | Unavailable | Skipped |
|---|---|---|---|---|---|---|---|
| All | — | — | — | 182 | 0 | 2 | 32 |
| E1 | warm | balance | eth_getBalance | 8 | 0 | 0 | 0 |
| E1 | warm | code | eth_getCode | 8 | 0 | 0 | 0 |
| E1 | warm | estimate_transfer | eth_estimateGas | 8 | 0 | 0 | 0 |
| E1 | warm | nonce | eth_getTransactionCount | 8 | 0 | 0 | 0 |
| E1 | warm | router_quote | eth_call | 8 | 0 | 0 | 0 |
| E1 | warm | storage | eth_getStorageAt | 8 | 0 | 0 | 0 |
| E1 | warm | token_balance | eth_call | 8 | 0 | 0 | 0 |
| E2 | cold | block | eth_getBlockByHash | 8 | 0 | 0 | 0 |
| E2 | cold | fee_history | eth_feeHistory | 8 | 0 | 0 | 0 |
| E2 | cold | gas_price | eth_gasPrice | 0 | 0 | 0 | 8 |
| E2 | cold | logs | eth_getLogs | 8 | 0 | 0 | 0 |
| E2 | cold | priority_fee | eth_maxPriorityFeePerGas | 0 | 0 | 0 | 8 |
| E2 | cold | receipt | eth_getTransactionReceipt | 8 | 0 | 0 | 0 |
| E2 | warm | block | eth_getBlockByHash | 8 | 0 | 0 | 0 |
| E2 | warm | fee_history | eth_feeHistory | 8 | 0 | 0 | 0 |
| E2 | warm | gas_price | eth_gasPrice | 0 | 0 | 0 | 8 |
| E2 | warm | logs | eth_getLogs | 8 | 0 | 0 | 0 |
| E2 | warm | priority_fee | eth_maxPriorityFeePerGas | 0 | 0 | 0 | 8 |
| E2 | warm | receipt | eth_getTransactionReceipt | 8 | 0 | 0 | 0 |
| E3 | cold | balance | eth_getBalance | 8 | 0 | 0 | 0 |
| E3 | cold | code | eth_getCode | 8 | 0 | 0 | 0 |
| E3 | cold | estimate_transfer | eth_estimateGas | 8 | 0 | 0 | 0 |
| E3 | cold | nonce | eth_getTransactionCount | 8 | 0 | 0 | 0 |
| E3 | cold | router_quote | eth_call | 8 | 0 | 0 | 0 |
| E3 | cold | storage | eth_getStorageAt | 8 | 0 | 0 | 0 |
| E3 | cold | token_balance | eth_call | 8 | 0 | 0 | 0 |
| E4 | head_change | balance | eth_getBalance | 6 | 0 | 2 | 0 |

### Differing replies

Diagnostic differences come from unpinned requests and are counted as skipped above.

| Run | Cohort | Case | Go RPC ID | Rust RPC ID | Diagnostic |
|---|---|---|---|---|---|
| 1 | cohort-0001 | warm/0/gas_price | cohort-0001/43 | cohort-0001/44 | yes |
| 2 | cohort-0001 | cold/0/gas_price | cohort-0001/18 | cohort-0001/17 | yes |
| 3 | cohort-0001 | cold/0/gas_price | cohort-0001/18 | cohort-0001/17 | yes |
| 4 | cohort-0001 | cold/0/gas_price | cohort-0001/18 | cohort-0001/17 | yes |
| 4 | cohort-0001 | warm/0/gas_price | cohort-0001/43 | cohort-0001/44 | yes |
| 5 | cohort-0001 | warm/0/gas_price | cohort-0001/43 | cohort-0001/44 | yes |
| 6 | cohort-0001 | cold/0/gas_price | cohort-0001/18 | cohort-0001/17 | yes |
| 7 | cohort-0001 | cold/0/gas_price | cohort-0001/18 | cohort-0001/17 | yes |
| 8 | cohort-0001 | cold/0/gas_price | cohort-0001/18 | cohort-0001/17 | yes |

## Startup and resources

E6 observations give first observed readiness after a fresh start. E5 needs starts with remembered peers.

| Run | Mode | Status | Go ready (s) | Rust ready (s) | Launch gap (s) |
|---|---|---|---|---|---|
| 1 | spawn | complete | 36.09353028499754 | 15.592995965998853 | 35.50875797899789 |
| 2 | spawn | complete | 36.10003546599182 | 10.596354314009659 | 35.51022416897467 |
| 3 | spawn | complete | 36.10049626798718 | 10.59780158000649 | 35.50697944799322 |
| 4 | spawn | complete | 36.089307579997694 | 10.58664802002022 | 35.50785780098522 |
| 5 | spawn | complete | 36.09959150699433 | 15.599372130003758 | 35.51050985400798 |
| 6 | spawn | complete | 36.103677066013915 | 10.60022354600369 | 35.508102235995466 |
| 7 | spawn | complete | 36.087910058995476 | 10.585380884003825 | 35.508026375988265 |
| 8 | spawn | complete | 36.095000230008736 | 10.593275658000493 | 35.50801628798945 |

| Run | Sample | UTC | Metric | Go | Rust |
|---|---|---|---|---|---|
| 1 | ready | 2026-12-04T20:12:01.172+00:00 | RSS from smaps_rollup (B) | 97787904 | 11444224 |
| 1 | ready | 2026-12-04T20:12:01.172+00:00 | RSS from status (B) | 97787904 | 11444224 |
| 1 | ready | 2026-12-04T20:12:01.172+00:00 | RSS high-water mark (B) | 97787904 | 11444224 |
| 1 | ready | 2026-12-04T20:12:01.172+00:00 | Threads | 7 | 6 |
| 1 | ready | 2026-12-04T20:12:01.172+00:00 | Process CPU (s) | 2.46 | 1.37 |
| 1 | ready | 2026-12-04T20:12:01.172+00:00 | Allocated data (B) | 61362176 | 4096 |
| 1 | ready | 2026-12-04T20:12:01.172+00:00 | Binary size (B) | 59653608 | 5253584 |
| 1 | cohort-0001 | 2026-12-04T20:13:04.640+00:00 | RSS from smaps_rollup (B) | 131293184 | 31731712 |
| 1 | cohort-0001 | 2026-12-04T20:13:04.640+00:00 | RSS from status (B) | 131293184 | 31731712 |
| 1 | cohort-0001 | 2026-12-04T20:13:04.640+00:00 | RSS high-water mark (B) | 137101312 | 31731712 |
| 1 | cohort-0001 | 2026-12-04T20:13:04.640+00:00 | Threads | 7 | 6 |
| 1 | cohort-0001 | 2026-12-04T20:13:04.640+00:00 | Process CPU (s) | 5.37 | 5.81 |
| 1 | cohort-0001 | 2026-12-04T20:13:04.640+00:00 | Allocated data (B) | 75440128 | 4096 |
| 1 | cohort-0001 | 2026-12-04T20:13:04.640+00:00 | Binary size (B) | 59653608 | 5253584 |
| 1 | final | 2026-12-04T20:13:04.653+00:00 | RSS from smaps_rollup (B) | 131293184 | 31731712 |
| 1 | final | 2026-12-04T20:13:04.653+00:00 | RSS from status (B) | 131293184 | 31731712 |
| 1 | final | 2026-12-04T20:13:04.653+00:00 | RSS high-water mark (B) | 137101312 | 31731712 |
| 1 | final | 2026-12-04T20:13:04.653+00:00 | Threads | 7 | 6 |
| 1 | final | 2026-12-04T20:13:04.653+00:00 | Process CPU (s) | 5.37 | 5.81 |
| 1 | final | 2026-12-04T20:13:04.653+00:00 | Allocated data (B) | 75440128 | 4096 |
| 1 | final | 2026-12-04T20:13:04.653+00:00 | Binary size (B) | 59653608 | 5253584 |
| 2 | ready | 2026-12-04T19:42:18.135+00:00 | RSS from smaps_rollup (B) | 97255424 | 10424320 |
| 2 | ready | 2026-12-04T19:42:18.135+00:00 | RSS from status (B) | 97255424 | 10424320 |
| 2 | ready | 2026-12-04T19:42:18.135+00:00 | RSS high-water mark (B) | 104472576 | 10457088 |
| 2 | ready | 2026-12-04T19:42:18.135+00:00 | Threads | 8 | 6 |
| 2 | ready | 2026-12-04T19:42:18.135+00:00 | Process CPU (s) | 2.87 | 0.85 |
| 2 | ready | 2026-12-04T19:42:18.135+00:00 | Allocated data (B) | 61112320 | 4096 |
| 2 | ready | 2026-12-04T19:42:18.135+00:00 | Binary size (B) | 59653608 | 5253584 |
| 2 | cohort-0001 | 2026-12-04T19:43:25.699+00:00 | RSS from smaps_rollup (B) | 139268096 | 30937088 |
| 2 | cohort-0001 | 2026-12-04T19:43:25.699+00:00 | RSS from status (B) | 139268096 | 30937088 |
| 2 | cohort-0001 | 2026-12-04T19:43:25.699+00:00 | RSS high-water mark (B) | 145424384 | 31363072 |
| 2 | cohort-0001 | 2026-12-04T19:43:25.699+00:00 | Threads | 8 | 6 |
| 2 | cohort-0001 | 2026-12-04T19:43:25.699+00:00 | Process CPU (s) | 6.12 | 5.99 |
| 2 | cohort-0001 | 2026-12-04T19:43:25.699+00:00 | Allocated data (B) | 74780672 | 4096 |
| 2 | cohort-0001 | 2026-12-04T19:43:25.699+00:00 | Binary size (B) | 59653608 | 5253584 |
| 2 | final | 2026-12-04T19:43:25.722+00:00 | RSS from smaps_rollup (B) | 139268096 | 30937088 |
| 2 | final | 2026-12-04T19:43:25.722+00:00 | RSS from status (B) | 139268096 | 30937088 |
| 2 | final | 2026-12-04T19:43:25.722+00:00 | RSS high-water mark (B) | 145424384 | 31363072 |
| 2 | final | 2026-12-04T19:43:25.722+00:00 | Threads | 8 | 6 |
| 2 | final | 2026-12-04T19:43:25.722+00:00 | Process CPU (s) | 6.12 | 5.99 |
| 2 | final | 2026-12-04T19:43:25.722+00:00 | Allocated data (B) | 74780672 | 4096 |
| 2 | final | 2026-12-04T19:43:25.722+00:00 | Binary size (B) | 59653608 | 5253584 |
| 3 | ready | 2026-12-04T20:27:57.595+00:00 | RSS from smaps_rollup (B) | 94146560 | 9482240 |
| 3 | ready | 2026-12-04T20:27:57.595+00:00 | RSS from status (B) | 94146560 | 9482240 |
| 3 | ready | 2026-12-04T20:27:57.595+00:00 | RSS high-water mark (B) | 98971648 | 9482240 |
| 3 | ready | 2026-12-04T20:27:57.595+00:00 | Threads | 7 | 6 |
| 3 | ready | 2026-12-04T20:27:57.595+00:00 | Process CPU (s) | 2.93 | 0.72 |
| 3 | ready | 2026-12-04T20:27:57.595+00:00 | Allocated data (B) | 64180224 | 4096 |
| 3 | ready | 2026-12-04T20:27:57.595+00:00 | Binary size (B) | 59653608 | 5253584 |
| 3 | cohort-0001 | 2026-12-04T20:29:05.088+00:00 | RSS from smaps_rollup (B) | 145293312 | 30724096 |
| 3 | cohort-0001 | 2026-12-04T20:29:05.088+00:00 | RSS from status (B) | 145293312 | 30724096 |
| 3 | cohort-0001 | 2026-12-04T20:29:05.088+00:00 | RSS high-water mark (B) | 148082688 | 30724096 |
| 3 | cohort-0001 | 2026-12-04T20:29:05.088+00:00 | Threads | 7 | 6 |
| 3 | cohort-0001 | 2026-12-04T20:29:05.088+00:00 | Process CPU (s) | 6.25 | 6.96 |
| 3 | cohort-0001 | 2026-12-04T20:29:05.088+00:00 | Allocated data (B) | 75964416 | 4096 |
| 3 | cohort-0001 | 2026-12-04T20:29:05.088+00:00 | Binary size (B) | 59653608 | 5253584 |
| 3 | final | 2026-12-04T20:29:05.102+00:00 | RSS from smaps_rollup (B) | 145293312 | 30724096 |
| 3 | final | 2026-12-04T20:29:05.102+00:00 | RSS from status (B) | 145293312 | 30724096 |
| 3 | final | 2026-12-04T20:29:05.102+00:00 | RSS high-water mark (B) | 148082688 | 30724096 |
| 3 | final | 2026-12-04T20:29:05.102+00:00 | Threads | 7 | 6 |
| 3 | final | 2026-12-04T20:29:05.102+00:00 | Process CPU (s) | 6.25 | 6.96 |
| 3 | final | 2026-12-04T20:29:05.102+00:00 | Allocated data (B) | 75964416 | 4096 |
| 3 | final | 2026-12-04T20:29:05.102+00:00 | Binary size (B) | 59653608 | 5253584 |
| 4 | ready | 2026-12-04T19:36:00.162+00:00 | RSS from smaps_rollup (B) | 98770944 | 10846208 |
| 4 | ready | 2026-12-04T19:36:00.162+00:00 | RSS from status (B) | 98770944 | 10846208 |
| 4 | ready | 2026-12-04T19:36:00.162+00:00 | RSS high-water mark (B) | 102002688 | 10846208 |
| 4 | ready | 2026-12-04T19:36:00.162+00:00 | Threads | 7 | 6 |
| 4 | ready | 2026-12-04T19:36:00.162+00:00 | Process CPU (s) | 2.6 | 1.02 |
| 4 | ready | 2026-12-04T19:36:00.162+00:00 | Allocated data (B) | 61145088 | 4096 |
| 4 | ready | 2026-12-04T19:36:00.162+00:00 | Binary size (B) | 59653608 | 5253584 |
| 4 | cohort-0001 | 2026-12-04T19:38:22.428+00:00 | RSS from smaps_rollup (B) | 186458112 | 60747776 |
| 4 | cohort-0001 | 2026-12-04T19:38:22.428+00:00 | RSS from status (B) | 186458112 | 60747776 |
| 4 | cohort-0001 | 2026-12-04T19:38:22.428+00:00 | RSS high-water mark (B) | 189652992 | 60944384 |
| 4 | cohort-0001 | 2026-12-04T19:38:22.428+00:00 | Threads | 8 | 6 |
| 4 | cohort-0001 | 2026-12-04T19:38:22.428+00:00 | Process CPU (s) | 9.93 | 11.49 |
| 4 | cohort-0001 | 2026-12-04T19:38:22.428+00:00 | Allocated data (B) | 80498688 | 4096 |
| 4 | cohort-0001 | 2026-12-04T19:38:22.428+00:00 | Binary size (B) | 59653608 | 5253584 |
| 4 | final | 2026-12-04T19:38:22.448+00:00 | RSS from smaps_rollup (B) | 186458112 | 60747776 |
| 4 | final | 2026-12-04T19:38:22.448+00:00 | RSS from status (B) | 186458112 | 60747776 |
| 4 | final | 2026-12-04T19:38:22.448+00:00 | RSS high-water mark (B) | 189652992 | 60944384 |
| 4 | final | 2026-12-04T19:38:22.448+00:00 | Threads | 8 | 6 |
| 4 | final | 2026-12-04T19:38:22.448+00:00 | Process CPU (s) | 9.93 | 11.49 |
| 4 | final | 2026-12-04T19:38:22.448+00:00 | Allocated data (B) | 80498688 | 4096 |
| 4 | final | 2026-12-04T19:38:22.448+00:00 | Binary size (B) | 59653608 | 5253584 |
| 5 | ready | 2026-12-04T20:39:00.759+00:00 | RSS from smaps_rollup (B) | 99061760 | 10182656 |
| 5 | ready | 2026-12-04T20:39:00.759+00:00 | RSS from status (B) | 99061760 | 10182656 |
| 5 | ready | 2026-12-04T20:39:00.759+00:00 | RSS high-water mark (B) | 99061760 | 10182656 |
| 5 | ready | 2026-12-04T20:39:00.759+00:00 | Threads | 7 | 6 |
| 5 | ready | 2026-12-04T20:39:00.759+00:00 | Process CPU (s) | 3.09 | 0.88 |
| 5 | ready | 2026-12-04T20:39:00.759+00:00 | Allocated data (B) | 61358080 | 4096 |
| 5 | ready | 2026-12-04T20:39:00.759+00:00 | Binary size (B) | 59653608 | 5253584 |
| 5 | cohort-0001 | 2026-12-04T20:40:03.830+00:00 | RSS from smaps_rollup (B) | 143118336 | 31109120 |
| 5 | cohort-0001 | 2026-12-04T20:40:03.830+00:00 | RSS from status (B) | 143118336 | 31109120 |
| 5 | cohort-0001 | 2026-12-04T20:40:03.830+00:00 | RSS high-water mark (B) | 147460096 | 31109120 |
| 5 | cohort-0001 | 2026-12-04T20:40:03.830+00:00 | Threads | 7 | 6 |
| 5 | cohort-0001 | 2026-12-04T20:40:03.830+00:00 | Process CPU (s) | 6.85 | 6.74 |
| 5 | cohort-0001 | 2026-12-04T20:40:03.830+00:00 | Allocated data (B) | 76345344 | 4096 |
| 5 | cohort-0001 | 2026-12-04T20:40:03.830+00:00 | Binary size (B) | 59653608 | 5253584 |
| 5 | final | 2026-12-04T20:40:03.848+00:00 | RSS from smaps_rollup (B) | 143118336 | 31109120 |
| 5 | final | 2026-12-04T20:40:03.848+00:00 | RSS from status (B) | 143118336 | 31109120 |
| 5 | final | 2026-12-04T20:40:03.848+00:00 | RSS high-water mark (B) | 147460096 | 31109120 |
| 5 | final | 2026-12-04T20:40:03.848+00:00 | Threads | 7 | 6 |
| 5 | final | 2026-12-04T20:40:03.848+00:00 | Process CPU (s) | 6.85 | 6.74 |
| 5 | final | 2026-12-04T20:40:03.848+00:00 | Allocated data (B) | 76345344 | 4096 |
| 5 | final | 2026-12-04T20:40:03.848+00:00 | Binary size (B) | 59653608 | 5253584 |
| 6 | ready | 2026-12-04T20:06:48.018+00:00 | RSS from smaps_rollup (B) | 111325184 | 10735616 |
| 6 | ready | 2026-12-04T20:06:48.018+00:00 | RSS from status (B) | 111325184 | 10735616 |
| 6 | ready | 2026-12-04T20:06:48.018+00:00 | RSS high-water mark (B) | 111325184 | 10735616 |
| 6 | ready | 2026-12-04T20:06:48.018+00:00 | Threads | 7 | 6 |
| 6 | ready | 2026-12-04T20:06:48.018+00:00 | Process CPU (s) | 2.6 | 0.93 |
| 6 | ready | 2026-12-04T20:06:48.018+00:00 | Allocated data (B) | 61353984 | 4096 |
| 6 | ready | 2026-12-04T20:06:48.018+00:00 | Binary size (B) | 59653608 | 5253584 |
| 6 | cohort-0001 | 2026-12-04T20:07:55.721+00:00 | RSS from smaps_rollup (B) | 146632704 | 28504064 |
| 6 | cohort-0001 | 2026-12-04T20:07:55.721+00:00 | RSS from status (B) | 146632704 | 28504064 |
| 6 | cohort-0001 | 2026-12-04T20:07:55.721+00:00 | RSS high-water mark (B) | 148877312 | 28905472 |
| 6 | cohort-0001 | 2026-12-04T20:07:55.721+00:00 | Threads | 7 | 6 |
| 6 | cohort-0001 | 2026-12-04T20:07:55.721+00:00 | Process CPU (s) | 5.9 | 5.66 |
| 6 | cohort-0001 | 2026-12-04T20:07:55.721+00:00 | Allocated data (B) | 75366400 | 4096 |
| 6 | cohort-0001 | 2026-12-04T20:07:55.721+00:00 | Binary size (B) | 59653608 | 5253584 |
| 6 | final | 2026-12-04T20:07:55.741+00:00 | RSS from smaps_rollup (B) | 146632704 | 28504064 |
| 6 | final | 2026-12-04T20:07:55.741+00:00 | RSS from status (B) | 146632704 | 28504064 |
| 6 | final | 2026-12-04T20:07:55.741+00:00 | RSS high-water mark (B) | 148877312 | 28905472 |
| 6 | final | 2026-12-04T20:07:55.741+00:00 | Threads | 7 | 6 |
| 6 | final | 2026-12-04T20:07:55.741+00:00 | Process CPU (s) | 5.9 | 5.66 |
| 6 | final | 2026-12-04T20:07:55.741+00:00 | Allocated data (B) | 75366400 | 4096 |
| 6 | final | 2026-12-04T20:07:55.741+00:00 | Binary size (B) | 59653608 | 5253584 |
| 7 | ready | 2026-12-04T19:48:37.805+00:00 | RSS from smaps_rollup (B) | 105119744 | 8761344 |
| 7 | ready | 2026-12-04T19:48:37.805+00:00 | RSS from status (B) | 105119744 | 8761344 |
| 7 | ready | 2026-12-04T19:48:37.805+00:00 | RSS high-water mark (B) | 105119744 | 8761344 |
| 7 | ready | 2026-12-04T19:48:37.805+00:00 | Threads | 8 | 6 |
| 7 | ready | 2026-12-04T19:48:37.805+00:00 | Process CPU (s) | 2.9 | 0.41 |
| 7 | ready | 2026-12-04T19:48:37.805+00:00 | Allocated data (B) | 61161472 | 4096 |
| 7 | ready | 2026-12-04T19:48:37.805+00:00 | Binary size (B) | 59653608 | 5253584 |
| 7 | cohort-0001 | 2026-12-04T19:51:00.109+00:00 | RSS from smaps_rollup (B) | 181395456 | 57470976 |
| 7 | cohort-0001 | 2026-12-04T19:51:00.109+00:00 | RSS from status (B) | 181395456 | 57470976 |
| 7 | cohort-0001 | 2026-12-04T19:51:00.109+00:00 | RSS high-water mark (B) | 183926784 | 57802752 |
| 7 | cohort-0001 | 2026-12-04T19:51:00.109+00:00 | Threads | 8 | 6 |
| 7 | cohort-0001 | 2026-12-04T19:51:00.109+00:00 | Process CPU (s) | 9.67 | 12.45 |
| 7 | cohort-0001 | 2026-12-04T19:51:00.109+00:00 | Allocated data (B) | 80474112 | 4096 |
| 7 | cohort-0001 | 2026-12-04T19:51:00.109+00:00 | Binary size (B) | 59653608 | 5253584 |
| 7 | final | 2026-12-04T19:51:00.126+00:00 | RSS from smaps_rollup (B) | 181395456 | 57470976 |
| 7 | final | 2026-12-04T19:51:00.126+00:00 | RSS from status (B) | 181395456 | 57470976 |
| 7 | final | 2026-12-04T19:51:00.126+00:00 | RSS high-water mark (B) | 183926784 | 57802752 |
| 7 | final | 2026-12-04T19:51:00.126+00:00 | Threads | 8 | 6 |
| 7 | final | 2026-12-04T19:51:00.126+00:00 | Process CPU (s) | 9.67 | 12.45 |
| 7 | final | 2026-12-04T19:51:00.126+00:00 | Allocated data (B) | 80474112 | 4096 |
| 7 | final | 2026-12-04T19:51:00.126+00:00 | Binary size (B) | 59653608 | 5253584 |
| 8 | ready | 2026-12-04T20:18:17.893+00:00 | RSS from smaps_rollup (B) | 96927744 | 9723904 |
| 8 | ready | 2026-12-04T20:18:17.893+00:00 | RSS from status (B) | 96927744 | 9723904 |
| 8 | ready | 2026-12-04T20:18:17.893+00:00 | RSS high-water mark (B) | 96927744 | 9723904 |
| 8 | ready | 2026-12-04T20:18:17.893+00:00 | Threads | 7 | 6 |
| 8 | ready | 2026-12-04T20:18:17.893+00:00 | Process CPU (s) | 3.0 | 0.68 |
| 8 | ready | 2026-12-04T20:18:17.893+00:00 | Allocated data (B) | 61304832 | 4096 |
| 8 | ready | 2026-12-04T20:18:17.893+00:00 | Binary size (B) | 59653608 | 5253584 |
| 8 | cohort-0001 | 2026-12-04T20:20:06.083+00:00 | RSS from smaps_rollup (B) | 155250688 | 41873408 |
| 8 | cohort-0001 | 2026-12-04T20:20:06.083+00:00 | RSS from status (B) | 155250688 | 41873408 |
| 8 | cohort-0001 | 2026-12-04T20:20:06.083+00:00 | RSS high-water mark (B) | 158937088 | 41877504 |
| 8 | cohort-0001 | 2026-12-04T20:20:06.083+00:00 | Threads | 7 | 6 |
| 8 | cohort-0001 | 2026-12-04T20:20:06.083+00:00 | Process CPU (s) | 8.44 | 10.17 |
| 8 | cohort-0001 | 2026-12-04T20:20:06.083+00:00 | Allocated data (B) | 77967360 | 4096 |
| 8 | cohort-0001 | 2026-12-04T20:20:06.083+00:00 | Binary size (B) | 59653608 | 5253584 |
| 8 | final | 2026-12-04T20:20:06.110+00:00 | RSS from smaps_rollup (B) | 155250688 | 41873408 |
| 8 | final | 2026-12-04T20:20:06.110+00:00 | RSS from status (B) | 155250688 | 41873408 |
| 8 | final | 2026-12-04T20:20:06.110+00:00 | RSS high-water mark (B) | 158937088 | 41877504 |
| 8 | final | 2026-12-04T20:20:06.110+00:00 | Threads | 7 | 6 |
| 8 | final | 2026-12-04T20:20:06.110+00:00 | Process CPU (s) | 8.44 | 10.18 |
| 8 | final | 2026-12-04T20:20:06.110+00:00 | Allocated data (B) | 77967360 | 4096 |
| 8 | final | 2026-12-04T20:20:06.110+00:00 | Binary size (B) | 59653608 | 5253584 |

## Inputs

Run numbers follow the manifest SHA-256 order. See the manifests for commands, placement and machine details.

| Run | Manifest SHA-256 | Cohort | Cohort status | Workload SHA-256 |
|---|---|---|---|---|
| 1 | 0214b2c1cb8c3bb6f88713793722b14d47298c67bc894bf1f68b0f4cf968b88a | cohort-0001 | complete | 4ed1e04c74fa187091957bf36a560664cd85c9f76450c9a582d4342ed9af2f5d |
| 2 | 2434eab09be53862cddd5d1360001cb8c0e0210fd625de1b3c3383037d6f4871 | cohort-0001 | complete | 2f8257436301b630dd48fd41798139b583cffb25833810544efc3b16fe3a1787 |
| 3 | 3d50519d767f415cfca992bf140824d5221c7f953c079e4faaebd07417f281d3 | cohort-0001 | complete | 0282f08f9586ff015660bf6c54d12af860444a4839b2654226d3c1b6c4b6712c |
| 4 | 4f79bc5fa33c2d9cb4b02ae481e5a0e82999a904ed5061b51b8836a529444f22 | cohort-0001 | complete | 5a56150abe4836c1fd4629b2f522ae15e7a74a0224dea73f61a5b52a37e4d2f4 |
| 5 | 8b578311c72138f5627c60feb0bf22ce359b7c0cd5fcfb268fccd8d2962f3b53 | cohort-0001 | complete | f601516011a0f08847c08011b988a4b9f303d9c52dd2e3b803da5c5b62c6e58d |
| 6 | d699780a59945090097226261f4972fe828fa55ad91fe329843cc8559a787cdd | cohort-0001 | complete | 4b3c4b91fcabf738b02176e8d627d38abbed4e67cb7540f3c1ca964893b14f0d |
| 7 | e2bf5f80bbc95047ae1f3cd0c30f607e6c0170bba3ae4e9287df683da51a59d8 | cohort-0001 | complete | 9e56ec942599f49a0b0e0bc9f6c76b5b1be7e268fbe9b94a1e88ec8121b8c8f8 |
| 8 | edf15d293a4e70645c7977d7638b13a621e6bd3a7e9f4f4174d8f83b09876370 | cohort-0001 | complete | 6db5d6828ec735ad44708d1a78ca93983975b84110022d81ba23002fff70a8e0 |

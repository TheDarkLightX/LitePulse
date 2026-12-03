# LitePulse benchmark driver

Build with `cargo build --locked -p litepulse-bench`. Use `litepulse-bench --help` for the endpoint and output options. A run supplies a unique `--run-id`, a response deadline, a dispatch interval and a head-change deadline in milliseconds. Its plan and machine manifest specify those values. The output path must be new.

A version 1 workload has a `requests` array in cold, warm, head-change order and an optional `head_anchor` with hex `number` and `hash`. Each case has a unique `case_id`, `phase` (`cold`, `warm`, `head_change`), `scenario`, `method` and positional `params`. The optional `compare` defaults to true. A head-change case also names the zero-based block argument index in `head_param`.

A cold or warm case may set `batch` and put objects containing a method and positional params in the top-level `params` array. The driver sends one HTTP request and matches replies to child IDs before comparing them. Pass `--new-connection` to disable the client's connection pool.

The driver checks the frozen anchor against each endpoint before measurement when present. It dispatches a single RPC at a time. Primary order alternates per case and the oracle follows the primary pair for conformance cases. Pass `--candidate-first` to start a cohort with the candidate. When measuring a head change, the driver primes the hot key on the common current primary head and checks that the reported head stayed fixed across priming. It waits for the immediate canonical child to become the head on both primaries. The measured state request specifies that child by a canonical block-hash selector.

## Raw rows

Each row records `row_type`, `case_id`, `phase`, `scenario`, `method`, `params`, SHA-256 of compact wire parameters (`params_sha256`), `endpoint`, zero-based arm `order`, `compare`, `outcome` and `comparison`. The types are `request` for workload dispatches and `preflight`, `head_poll`, `head_prime` for setup observations.

Rows for dispatched RPCs also give `rpc_id` (`run-id/sequence`), monotonic `start_ns` and `end_ns` relative to driver start, `timeout_ms`, `request_bytes`, `response_bytes` and nullable `http_status`. Subtract start from end for latency from client dispatch through body completion or failure. Decoding, comparison, scheduling and trace-file writes occur outside that interval. A response cap follows the incumbent's 25 MiB batch response budget to bound driver memory.

`ok` carries a parsed `result` and `rpc_error` carries `error_code`, `error_class` and the parsed `error`. The other outcomes are `timeout`, `transport_error`, `http_error`, `invalid_response`, `response_too_large`, `stopped` and `skipped`. Stopped and skipped rows have no dispatch timestamps. The driver flushes each row as it arrives, leaving a recoverable prefix on interruption. The frozen workload gives the keys for counting rows that were scheduled but absent.

A `batch` outcome carries the ordered `replies` outcomes. Fixture response headers can supply `server_ns`, `connection_id`, `alloc_count` and `alloc_bytes`. Allocation headers come from separate instrumented runs.

`comparison` lists earlier endpoint roles in the same request group. The values are `equal`, `different`, `unavailable` and `skipped`. Arrays preserve their order, object key order is irrelevant and numbers compare as exact decimal values. RPC errors compare by code, with aliases for EVM revert, unavailable state or history, and noncanonical block errors. The raw error object supports auditing those aliases. Unpinned comparisons use `compare: false` and skip the oracle dispatch. Transport and protocol failures have unavailable comparisons.

Run the loopback conformance smoke with `python3 crates/litepulse-bench/tests/loopback.py "$CARGO_TARGET_DIR/debug/litepulse-bench"`.

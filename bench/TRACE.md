# HTTP RPC measurement trace

Set `PULSELITE_TRACE` to a path for an append-only JSONL file. Use a new file
for each process and run. The default is an empty setting. The service opens
only the configured file and uses no external collectors. Flush completion
follows normal process shutdown. File errors appear in the service log.

## Fields and consumers

| Fields | Consumer |
| --- | --- |
| `endpoint`, `method` | Select public workload calls or Engine-port observations. Group elapsed time and bytes by method. |
| `rpc_id`, `params_sha256` | Join driver rows and verify request identity. The digest is SHA-256 of the wire params after removing insignificant JSON whitespace. Object order and token spellings are preserved. Absent params hash the empty byte string. |
| `scope`, `start_ns`, `end_ns` | Validate coverage and measure elapsed wall. Timestamps are offsets from a process-local monotonic epoch. Compare durations across processes. |
| `spans[].{kind,start_ns,end_ns,round}` | Recover unions and overlaps for verification, peer acquisition and EVM. EVM rounds use a 1-based index into the round array. |
| `rounds[].{inline_fetches,inline_success}` | Count discovery passes and synchronous resolution attempts, including inline fetch failures. |
| `cache.<kind>.{reads,hits}` | Calculate counts and hit rates for the listed local lookups. |
| `peers[].{kind,peer_sha256,hedge,outcome}` | Group ETH/SNAP dispatches by kind, repeat peer, timer-launched hedge and terminal outcome. The digest hashes the node ID string. |
| `peers[].{start_ns,end_ns,sent_bytes,received_bytes}` | Compare attempt durations and RLP payload bytes, including known bytes from unsuccessful attempts. |
| Traced P2P `/health.background_payload.{sent_bytes,received_bytes}` | Estimate the rate of request/response payload outside traced RPC callbacks from counter deltas. Sample against elapsed monotonic time. |

## Boundaries

The trace sits inside the HTTP stack and observes the request body as
the stock RPC server reads it. A single call has `scope=http` from traced
handler entry through the stock HTTP timeout handler's return. Trace JSON encoding and
sink writing follow the recorded end, outside the public server's timeout. A normal batch uses one row per
identifiable item. Each registered application callback has its own
`scope=callback` span when it can be matched in the vendor's sequential
dispatch. Repeated methods with partial dispatch, unknown methods, Engine API
methods without callback hooks, and other requests outside callback hooks
carry `scope=batch_envelope`. A callback still running at the server's
timeout uses `scope=callback_censored`. That row shares the HTTP bounds and provides
identity only for per-item analysis. A syntactically unreadable envelope
or item with no method has no method trace. In-process and direct Go callers
have no HTTP trace context. Unsupported HTTP requests and timeouts retain
the service's original validation and response path.

`peer_wait` spans start at the logical ETH/SNAP request entry and cover peer
selection, retry delays and final selection. The number of these spans is the
number of logical peer requests, including no-peer failures. The analyzer
counts sends only when a payload write succeeds and round trips only when
that send also has a matching reply. Attempt time starts at launch and
ends at attempt completion, including its response check. A hedge is a peer
launched by the hedge timer. Retried peers launched after a failure can overlap
other attempts and have `hedge=false`. A winner marks completion of the
logical request. Attempts still executing when the trace closes have
`outcome=in_flight_at_end` and their durations are lower bounds. Bytes are
the size of successful `WriteMsg` payloads and matching decoded responses
observed by the snapshot. Failed partial writes, replies after abandonment,
malformed unmatched packets, RLPx framing, encryption and transport costs
fall outside these counters.

Verification spans cover the peer response check, complete storage
reconstruction, application proof and code verification, and the trie-node,
code and header hash checks in the fetch path. RLP decode at the peer
receiver and proof admission writes remain in their containing stages.
EVM spans measure `core.ApplyMessage` or `gasestimator.Estimate`, including
synchronous state access and estimation search. The analysis uses interval
union with priority verification, peer wait, EVM, then other so parallel
or nested work is counted once in the request's wall partition. H1 and H4 use traces with complete
peer attempt timing because a cancelled hedge can still be verifying. Verification
during other parallel peer waits can claim that overlapping wall time.
The EVM-by-round output also retains unpartitioned wall inside the EVM scope.

Cache counts are logical lookup events at named boundaries. `account_memo`
is the request/round-shared account map. `account_trie` and `storage_trie`
are trie queries including proven absences. `code` is a bytecode cache lookup.
`ancestor_header`, `body`, `receipts` and `transaction_index` are named
lookups for the corresponding RPC paths. Vendor-level hashdb/Pebble cache
lines, all internal chain reads, and negative memo short circuits are outside
these counts. `background_payload` covers observable outbound P2P requests
and bound replies outside traced callbacks, including polling and readiness
traffic. ETH/SNAP serving replies, handshakes, gossip, and discovery traffic
fall outside this rate. The opt-in RPC provider transport has no ETH/SNAP
span. Validation-mode Engine jobs and transaction broadcasts fall outside
the registered workload.

The analyzer verifies the request join and reports clipped spans, failed or
incomplete attempts and trace coverage separately. Handler-clock validation
comes from a fixture timer around the wrapped handler, and overhead comes
from paired fixture invocations that include trace output.

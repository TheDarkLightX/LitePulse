# State reuse across execution heads

This compares two Rust RPC implementations against an independent loopback
RLPx/SNAP peer. Both arms run the same production JSON-RPC dispatcher, proof
reader, PeerPool and verification kernel. The fixture admits the same four
synthetic execution headers into the actual header window. Each measurement
primes a fresh cache at the parent, moves the canonical head to its immediate
child, and issues the same method. The test checks the result and destination
block pin.

The workload covers unchanged and changed storage commitments and unchanged
and changed bytecode hashes. Two additional storage cases use an untimed
`eth_getBalance` at the destination to verify and cache its account before
the measured slot read. The bytecode sharing case changes the address while
keeping the code hash. The peer stays connected for each chunk. The first untimed
SNAP reply waits 50 ms to give the production peer deadline estimator room
for shared-runner jitter. State and code backing
use the same 64 KiB and 16 KiB caps in both arms, with a 128-entry state cap.
SNAP work comes from the production RPC trace headers. Memory fields report
charged cache backing. Latency starts at the production JSON-RPC dispatcher
and ends at its encoded response, including RLPx network work on loopback. The
fixture does not exercise HTTP transport or a mainnet peer.

Build the loopback peer with the vendored Go dependencies.

```sh
(cd pulselite && go build -mod=vendor -o ../snap-reuse-peer ../bench/state_reuse/snap_peer.go)
```

For each Rust checkout, copy the same test fixture module and test-only header
helper from the candidate. Run `cargo test --locked --release -p litepulse
--lib --no-run` and save its emitted test binary as a separate path. Then run
the paired driver.

```sh
python3 bench/state_reuse/paired.py \
  --baseline /path/to/incumbent-test --candidate /path/to/candidate-test \
  --peer ./snap-reuse-peer --out state-reuse-trial
```

The driver alternates the starting arm by chunk and pairs rows by chunk and
sample. It preserves raw JSONL and logs, and uses LitePulse’s registered
latency statistics for the summary. Default repetitions produce 300 pairs
per case. Interpret the distributions for this loopback workload. Live runs
can use the [paired comparison](../COMPARE.md) and [workload freezer](../WORKLOAD.md)
with their head-change storage and code cases.

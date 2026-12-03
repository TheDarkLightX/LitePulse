# LitePulse for Rust

LitePulse is a PulseChain light JSON-RPC client under construction. The Go
service remains the supported implementation.

Run beside a PulseChain consensus client with its Beacon REST listener
enabled. Supply a file with one serving peer enode URL per line and set
`BEACON_MAX_RESPONSE_BYTES` for the largest Beacon response the deployment
will accept.

```sh
cargo run --locked -p litepulse -- \
  --listen 127.0.0.1:8546 \
  --beacon http://127.0.0.1:3500 \
  --beacon.max-response-bytes "$BEACON_MAX_RESPONSE_BYTES" \
  --peers /path/to/serving-peers.txt \
  --datadir /path/to/litepulse-data
```

LitePulse follows the execution hash announced by the configured Beacon URL.
It checks the exact RLP header hash before admitting the header and checks
backfill headers against their child's parent hash. The header window
supports upstream's `--headers.window`, `--logs.window`, `--blocks.window`,
and `--state.window` flags. The Beacon-only follower has no safe pointer.
The data directory holds this client's devp2p key.

The binary prints the bound address and the block hash of each accepted
head. It checks block bodies and receipts against those headers and serves
recent block, transaction, receipt, log, and fee queries from verified data.
State reads and calls refuse until the verification kernel can issue roots
from the checked headers. The proof reader accepts kernel-issued roots and
keeps verified accounts and slots scoped by root. Live EVM execution and
Engine API support are pending.

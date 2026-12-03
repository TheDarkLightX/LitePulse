# LitePulse network probe

Build with `cargo build --release -p litepulse-netprobe`.

```text
litepulse-netprobe probe PEERS TARGET OUT SECONDS [REFEREE]
litepulse-netprobe account PEERS TARGET OUT SECONDS
litepulse-netprobe census BOOTNODES TARGET OUT SECONDS [EXCLUDED_PEERS]
litepulse-netprobe interactive PEER TARGET OUT SECONDS
litepulse-netprobe shape session PEER TARGET
litepulse-netprobe shape check
```

Peer lists contain one advertised enode URL per line. The target JSON contains numeric block and time fields and 32-byte hex head, root, account and slot fields. The account and slot are secure-trie keys. Supply code_hash from a trusted account or use the optional referee to verify an account response before requesting its code. Supply the target from your trusted chain source. The probe records request and response payloads as binary RLP beside JSONL timing rows. The raw output labels responses as unverified.

The census performs paced discovery v4 from the supplied PulseChain bootnodes. It dials publicly routable peers whose authenticated node record advertises SNAP with a compatible fork ID. It deduplicates IDs, skips caller exclusions, and sends one account request per compatible session. It records whether the proof verifies against the supplied state root. The sequential pass ends on a received Disconnect, a discovery fixed point or its time allocation.

The shape session takes one enode and reads commands from stdin. An `exchange` command supplies a `requests` array. Each entry names its SNAP kind and inputs. The session records request IDs, frame sizes, monotonic send and receive offsets, and the exact RLP payloads. It enforces 500 ms request spacing outside the burst arm and handles peer controls during an `idle` command.

`shape check` accepts one JSON line per exchange with `capture`, `accounts` and `nodes` fields. The latter two arrays contain the relevant account and prior trie captures. Replaying a capture checks its packet identity, compares account and storage witnesses to the trusted root, and compares code to authenticated account commitments. A trie witness that reaches a missing node reports its depth and digest. The caller determines the trusted roots and any application-level dependency between issued requests.

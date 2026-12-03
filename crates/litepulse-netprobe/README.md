# LitePulse network probe

Build with `cargo build --release -p litepulse-netprobe`.

```text
litepulse-netprobe probe PEERS TARGET OUT SECONDS [REFEREE]
litepulse-netprobe account PEERS TARGET OUT SECONDS
litepulse-netprobe census BOOTNODES TARGET OUT SECONDS [EXCLUDED_PEERS]
litepulse-netprobe interactive PEER TARGET OUT SECONDS
```

Peer lists contain one advertised enode URL per line. The target JSON contains numeric block and time fields and 32-byte hex head, root, account and slot fields. The account and slot are secure-trie keys. Supply code_hash from a trusted account or use the optional referee to verify an account response before requesting its code. Supply the target from your trusted chain source. The probe records request and response payloads as binary RLP beside JSONL timing rows. The raw output labels responses as unverified.

The census performs paced discovery v4 from the supplied PulseChain bootnodes. It records signed ENRs when available, deduplicates peer IDs and sends one account request per compatible snap session. It stops at a discovery fixed point or the caller's time allocation. Its socket concurrency follows the incumbent's 16-outbound allowance.

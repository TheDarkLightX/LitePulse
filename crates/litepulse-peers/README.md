# LitePulse peer pool

The pool finds PulseChain peers over discovery v4 and opens outbound devp2p
sessions. A session enters the serving pool after it supplies a verified
single-account proof at the execution root provided by the caller.

1. Create a `PeerPool` with the node key, an explicit `DialPolicy`, and resource
   `Limits`. Load a `RememberedFile` if available and offer its fresh entries.
2. Run `discovery::discover` with the same node key and initial head. Offer each
   candidate to the pool. Notify the pool when discovery is exhausted.
3. Drive `launch` with the current `Probe` and a deadline, and call `receive` to
   collect completed attempts. Use a trusted consensus root and a secure key
   for a known present account. The pool pauses launching at the hold target.
4. Inspect `serving` for authenticated identities, proof roots and probe round
   trips. Use `session` to send requests and verify each reply against its
   requested root. Call `retire` after a terminal session error. Once the
   deadline for that identity passes, an eligible identity can be tried
   again within the configured attempt limits.
5. Save last-verified identities with `RememberedFile::save`. The file is a
   text snapshot of enode URLs and Unix seconds, separated by tabs. Malformed
   and stale entries are counted. A loaded identity still requires a proof.

`Order::SignedFirst` prioritizes peers with a signed SNAP advertisement and
   compatible fork ID. It can widen when discovery is exhausted or after a
   caller-specified interval without a launchable signed candidate. Cooldown
   and hold bookkeeping belong to each pool. Use a single pool for a node
   identity when one locality must share those limits.

## Tool

```text
litepulse-peer-tool census TARGET SEEDS NODE_KEY TRACE POLICY -
litepulse-peer-tool start TARGET SEEDS NODE_KEY TRACE POLICY REMEMBERED
litepulse-peer-tool id ENODE
```

The target JSON contains `block` and `time` as unsigned integers, and `head`,
`root`, and `account` as 32-byte hex strings. Replace the target atomically
to follow consensus updates. The seed file has one enode URL per line. The
tool creates a binary node key at the supplied path if absent.

Policy JSON requires `seconds`, `max_dials`, `max_queries`, `max_nodes`,
`fanout`, `adaptive`, `order`, `probe_ms`, `connect_ms`, `hold`,
`retry_secs`, `cooldown_secs`, and `remember_age_secs`. Set `hold` to zero
for a census. Orders are `any`, `signed`, `signed-only`, and `fork-only`.
For `signed`, an optional `widen_ms` adds an idle deadline to the discovery
exhaustion rule. A run attempts each admitted identity at most once. Use
`exclude` to skip a list of enode URLs or IDs. Use `exclude_ips` for explicit address exclusions and `bootnodes_only` to disable
the discovery walk. The tool writes JSONL to a new trace file with discovery
events, phase durations, socket bytes, and state proof outcomes.

`cargo test --locked -p litepulse-peers` runs the offline tests.

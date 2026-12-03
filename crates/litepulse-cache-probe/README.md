# LitePulse verified-state cache probe

The probe compares a root-local path index with a digest-indexed node arena. It
uses the same account, storage and absence observations as the Go `GenStore`
probe in `pulselite/internal/store/cache_probe_test.go`. The probe CLI expects a
JSON object with `heads`. Each head contains a `header` with `stateRoot` and an
`entries` list with an `id`, `address`, optional `slot`, and the associated
`eth_getProof` `result`. For a carry or refresh comparison the heads also
supply `number`, `hash`, and `parentHash`, and use the same list of held keys.

```text
litepulse-cache-probe oracle FILE
litepulse-cache-probe bench FILE path|arena DRAWS OFFSET SNAPSHOT
litepulse-cache-probe carry FILE path|arena SNAPSHOT
litepulse-cache-probe refresh FILE
litepulse-cache-probe refresh-shape FILE
```

`oracle` emits canonical values after checking the proofs with
`litepulse-verify`. The cache benchmarks report ordered checking, extraction of
consumed nodes, admission, lookup, retained bytes, and arena snapshot replay.
`carry` checks and admits a new proof for each already held key. `refresh`
replays the new observations with the union of retained nodes and newly needed
nodes. Its byte estimates exclude encoding and transport for a shared request.
The `refresh-shape` command uses generated fixtures and emits absent values for
wire costs and verification timings.
The benchmark's roots come from the fixture, so proof verification does not
authenticate consensus headers.

The default build uses the system allocator. Build with `alloc-profile` for
separate allocation counts. The arena snapshot stores complete digest-addressed
node encodings. On restore it checks file size, validates each digest and walks
from the caller-supplied roots before exposing any restored observation.

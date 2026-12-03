# LitePulse wire

An outbound PulseChain state-reading library. It negotiates RLPx v5, eth/68 or eth/69, and snap/1. It also encodes and decodes signed discovery v4 messages and checks v4-identity ENRs.

A session becomes available after authenticating the first encrypted frame, binding Hello to the peer key, and checking Status against the local PulseChain view. A response carries the canonical wire payload and message byte counts. Callers verify history against trusted headers and snap witnesses against trusted roots before using them.

| Packet | Fields and consumers |
|---|---|
| Auth and Ack | Transport uses the signature, static identity, ephemeral keys and nonces to establish the authenticated frame state. The prefix and tag authenticate the handshake payload. |
| RLPx frame | Transport checks the MACs, padding, code and size. The session dispatches the code and the probe records raw, compressed and framed sizes. |
| Hello | The session uses version for Snappy, capabilities for offsets and node ID for key binding. The probe records client name and capabilities. Listen port and EIP-8 extensions survive canonical replay. |
| Ping, Pong, Disconnect | The session answers Ping, handles Pong and records the peer's Disconnect reason. |
| eth Status | The session checks version, network, genesis, fork ID and range order. Head, latest hash and total difficulty survive canonical replay. |
| eth history | The verifier uses request ID, origin, amount, skip, direction, block hashes and checked response items. The session sends empty replies for history it does not hold. |
| Pooled transactions | The session echoes the request ID with an empty list. |
| Block range update | Range and latest hash are available for codec replay. |
| snap ranges | The verifier needs ID, root, boundaries, account hashes, returned keys and values, and proof nodes. |
| snap code and trie nodes | The verifier uses ID, hashes, root, path sets, payloads and positional missing-node markers. The peer uses byte budgets to bound the response. |
| Discovery Ping, Pong, FindNode and Neighbors | The crawler uses signer, IP and ports, expiry, request token, lookup target and advertised nodes. Version, sequence and extensions survive replay. |
| ENRRequest and ENRResponse | The crawler checks token and record key, tracks sequence and endpoints, and observes eth fork ID and snap presence. The signature binds the entire record. |

For each supported typed payload within its protocol envelope, decoding the canonical encoding reproduces the payload. Encoding an accepted canonical payload reproduces the original bytes. Signed discovery replay includes extensions covered by the signature. The Cargo tests check both directions over finite domains and deterministic randomized cases.

# LitePulse verification kernel

Pure Rust verification primitives for PulseChain. The library uses `no_std` with `alloc`, forbids unsafe code, and has no runtime dependencies. Callers choose the 32-byte hash adapter. The fixture tests use the workspace’s Keccak-256 adapter backed by RustCrypto `sha3`.

- `rlp` and `hex_prefix` decode canonical encodings into borrowed views and encode values back to bytes.
- `trie::verify` reads the root first and hashed descendants in traversal order. It reads embedded children directly from their parent. Trailing proof items are ignored. An empty proof establishes absence for the empty-trie root.
- `trie::NodeStore` admits bytes under matching digests, preserves existing entries on refusal, and returns the next missing nibble prefix and digest. A fully admitted path returns a borrowed value or proven absence.
- `state` checks account and slot proofs, decodes full or snap slim accounts, and checks code against the proven code hash.
- `consensus` defines `TrustedRoot` and `Verified<T>` for an authenticated consensus adapter. This crate supplies the type boundary and verification methods. Live consensus ingestion is an integration responsibility.
- `ordered` and `header` check index-keyed body commitments and header hashes against digests supplied by the caller. A child header links its parent by the parent's hash.

The trusted root or expected header hash must come from the caller's authenticated consensus path. Hash-based soundness relies on the distinct encodings encountered having distinct digests, including the empty-trie preimage. File and network access belong outside the library.

Formats follow the [Ethereum Yellow Paper](https://ethereum.github.io/yellowpaper/paper.pdf), Appendices B through D, with the applicable execution-header extensions. [EIP-1559](https://eips.ethereum.org/EIPS/eip-1559) · [EIP-4895](https://eips.ethereum.org/EIPS/eip-4895) · [EIP-4844](https://eips.ethereum.org/EIPS/eip-4844) · [EIP-4788](https://eips.ethereum.org/EIPS/eip-4788) · [EIP-7685](https://eips.ethereum.org/EIPS/eip-7685)

From the workspace root, run `cargo test --locked` and `cargo clippy --all-targets -- -D warnings`. The tests include the recorded PulseChain state proofs, code and body data in `pulselite/testdata`. Run `cargo run --release --locked --example time_mainnet` for per-proof and warm-walk timing on those files.

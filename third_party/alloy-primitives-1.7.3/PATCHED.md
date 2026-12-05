# alloy-primitives 1.7.3, patched

- **Upstream:** alloy-primitives 1.7.3 from crates.io, the latest release. Cargo.lock recorded its checksum as
  `d5e9dbd49258ac3ab893a481d46be29b58be7f734dcac46cd80b6b13ee36566c`. It was published from commit
  `87080853083c909b34f8c8cff3622570c114985d` of <https://github.com/alloy-rs/core> (`crates/primitives`).
- **Why it is patched:** the release requires two crates with open advisories:
  - k256 0.13, which brings in crypto-bigint 0.5.5 (RUSTSEC-2026-0387);
  - paste, which is unmaintained (RUSTSEC-2024-0436).
- **Left out:** the package's `Cargo.lock`, because the workspace lock governs the build.
- **Added:** `LICENSE-MIT` and `LICENSE-APACHE`, from the source commit, because the package ships no licence files.
- `Cargo.toml.orig` is the upstream manifest as published. The build does not read it.

## Changes

Every other file is as published.

1. `Cargo.toml`: k256 `0.13` becomes `0.14`.
2. `Cargo.toml`: the dependency named `paste` is now pastey 0.2.3 (`package = "pastey"`), so the source still says
   `paste::paste!`.
   - pastey is the maintained successor that the advisory names first.
   - Its licence is MIT OR Apache-2.0.
3. `src/bits/address.rs`: `ToEncodedPoint` and `to_encoded_point` become `ToSec1Point` and `to_sec1_point`, their
   names in elliptic-curve 0.14.

ecdsa 0.17's `recover_from_prehash` no longer verifies the recovered key. This changes no answer here, because
`Signature` normalizes S before it calls k256. The reason is given in revm-precompile's `PATCHED.md`.

## Checks

- The crate's own tests passed before and after the change, with the same counts:
  - default features: 132 passed;
  - `--features k256,rlp,map-indexmap,serde,arbitrary,rand,getrandom`: 159 passed.
- The macro-expanded source is byte-identical with paste 1.0.15 and with pastey 0.2.3, both for the default features
  and for `k256,rlp,map,map-indexmap`.
- `Signature::recover_address_from_prehash` gave the same answer as the unpatched release on 52,028 signatures:
  - valid ones;
  - wrong parity;
  - high S;
  - random ones;
  - edge values of r and s.

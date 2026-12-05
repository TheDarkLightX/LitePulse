# revm-precompile 43.0.3, patched

- **Upstream:** revm-precompile 43.0.3 from crates.io, the latest release. Cargo.lock recorded its checksum as
  `aa80b8cef09bead8c8b1afa7733b09fc1428f49158d8657c239268409d2a2bf7`. It was published from commit
  `6b2e655b91f21c3a21770bed78def5b379ed1d17` of <https://github.com/bluealloy/revm> (`crates/precompile`).
- **Why it is patched:** the release requires k256 0.13 and p256 0.13, which bring in crypto-bigint 0.5.5
  (RUSTSEC-2026-0387).
- **Left out:** the package's `Cargo.lock`, because the workspace lock governs the build.
- `Cargo.toml.orig` is the upstream manifest as published. The build does not read it.

## Changes

Every other file is as published.

1. `Cargo.toml`: k256 `0.13.4` becomes `0.14.0`, and p256 `0.13.2` becomes `0.14.0`, both as a dependency and as a
   dev-dependency.
2. `src/secp256k1/k256.rs` (`ecrecover`):
   - In ecdsa 0.17, `Signature::normalize_s` returns the signature itself, where 0.16 returned `None` for a low S.
     The high-S test is therefore `s().is_high()`, which is what 0.16 checked inside `normalize_s`. A high S is
     still normalized and the recovery id flipped.
   - `to_encoded_point` becomes `to_sec1_point`.
3. `src/secp256r1.rs` (P256VERIFY): `EncodedPoint` and `VerifyingKey::from_encoded_point` become `Sec1Point` and
   `VerifyingKey::from_sec1_point`.

ecdsa 0.16's `recover_from_prehash` verified the recovered key, and 0.17's does not. This changes no answer.
`ecrecover` passes only low-S signatures, and for those the check always holds: the recovered key `Q` gives
`z/s·G + r/s·Q = R`, whose x-coordinate is `r`.

## Checks

- The crate's own tests passed before and after the change, with the same counts, including its P-256 vectors:
  - default features: 57 passed, 3 doc tests ignored;
  - `--no-default-features`: 57 passed, 3 doc tests ignored.
- `ecrecover`, the ecrecover precompile, `verify_impl` and both P256VERIFY entry points gave the same answers as the
  unpatched release on 232,366 inputs. They covered:
  - valid, high-S and wrong-recovery-id signatures;
  - random and edge values;
  - malformed input lengths, `v` values and padding;
  - bit flips;
  - public keys off the curve.
- The k256 `ecrecover` answer equalled libsecp256k1's on every one of its 62,028 inputs.

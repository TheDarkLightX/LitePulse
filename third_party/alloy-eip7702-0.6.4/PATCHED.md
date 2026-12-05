# alloy-eip7702 0.6.4, patched

- **Upstream:** alloy-eip7702 0.6.4 from crates.io, the latest release. Cargo.lock recorded its checksum as
  `515c4fa7c8247e02225201e31986552d903af033c8108a554a48af750eb6df7d`. It was published from commit
  `f815f2088d7984dbddc00bfb3d3c5a5cbf23da9c` of <https://github.com/alloy-rs/eips> (`crates/eip7702`).
- **Why it is patched:** the release requires k256 0.13, which brings in crypto-bigint 0.5.5 (RUSTSEC-2026-0387).
- **Left out:** the package's `Cargo.lock`, because the workspace lock governs the build.
- **Added:** `LICENSE-MIT` and `LICENSE-APACHE`, from the source commit, because the package ships no licence files.
- `Cargo.toml.orig` is the upstream manifest as published. The build does not read it.

## Changes

Every other file is as published.

1. `Cargo.toml`: k256 `0.13` becomes `0.14`.
2. `src/auth_list.rs`, in the `Arbitrary` implementation used by tests and fuzzing: k256 0.14 accepts only
   rand_core 0.10 generators, so the signing scalar is drawn as k256 0.13's `NonZeroScalar::random` drew it. It
   takes 32 bytes from the seeded generator and rejects them when they are zero or not below the group order, so a
   seed gives the same key as before.

## Checks

- The crate's own tests passed before and after the change, with the same counts:
  - default features: 3 passed;
  - `--features k256,serde,serde-bincode-compat,arbitrary,borsh`: 8 passed.
- `recover_authority` gave the same answer as the unpatched release on 50,000 authorizations:
  - signed authorizations;
  - wrong parity;
  - high S;
  - parity 2;
  - random signatures.

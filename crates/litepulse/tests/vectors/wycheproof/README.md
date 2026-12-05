# Wycheproof ECDSA vectors

These two files come unmodified from [Project Wycheproof](https://github.com/C2SP/wycheproof), commit
`c0cfeee0654850a5f407628a00381e6e685227cd`, directory `testvectors_v1`. They are under the Apache License 2.0
(`LICENSE`, from the same commit).

| File | SHA-256 | Tests |
|---|---|---|
| `ecdsa_secp256k1_sha256_p1363_test.json` | `7a339efc7134fb2495cd32afdbd692e0f86427d3c24e9073f6a7d858bb8788d2` | 252: 167 valid, 85 invalid |
| `ecdsa_secp256r1_sha256_p1363_test.json` | `c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986` | 262: 173 valid, 89 invalid |

`src/exec/precompile_vectors.rs` runs them through the engine that `eth_call` uses:

- the secp256k1 vectors through ecrecover;
- the secp256r1 vectors through P256VERIFY.

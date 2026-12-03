# Differential EVM fixture probe

The Go fixture test exports PulseChain calls, proof material, and ordered outcomes from the vendored interpreter. The Rust executable admits the fixture with the verification kernel, uses the Shanghai EVM configuration, and compares gas, status, bytes and logs. The paired driver samples only equal cases. The optional allocator profile is a separate executable.

Run from the workspace with Go 1.24.4, the pinned Rust compiler, and Go's vendored dependency mode. Set `SCRATCH` to a writable directory for the proof export and executables.

```sh
GOFLAGS=-mod=vendor GOPROXY=off go -C pulselite test -c -o "$SCRATCH/go-exec.test" ./internal/exec
cargo build --release --locked -p litepulse-exec-probe
cp target/release/litepulse-exec-probe "$SCRATCH/rust-exec"
cargo build --release --locked -p litepulse-exec-probe --features alloc-profile
cp target/release/litepulse-exec-probe "$SCRATCH/rust-exec-alloc"
python3 bench/exec/paired.py \
  --go "$SCRATCH/go-exec.test" --go-dir "$PWD/pulselite/internal/exec" \
  --rust "$SCRATCH/rust-exec" --rust-alloc "$SCRATCH/rust-exec-alloc" \
  --scratch "$SCRATCH" --out "$SCRATCH/rows"
```

The release candidate pins revm 3.5.0, selects the Shanghai precompile registry, and uses the workspace's Keccak-256 adapter for the Alloy interface. The token coinbase control uses the parent-state proof with the given child miner as explicit block override. The fresh storage estimate exposes differences between estimate policies separately from execution.

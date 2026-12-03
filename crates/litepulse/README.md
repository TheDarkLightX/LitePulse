# LitePulse for Rust

LitePulse is a PulseChain light JSON-RPC client under construction. The Go
service remains the supported implementation.

```sh
cargo run --locked -p litepulse -- --listen 127.0.0.1:0
```

The binary prints the assigned port. This version serves the HTTP/1.1
transport and JSON-RPC refusals. Beacon connectivity, verified state reads,
and EVM execution are pending.

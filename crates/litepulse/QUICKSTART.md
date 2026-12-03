# Run LitePulse

LitePulse needs a trusted PulseChain Beacon REST endpoint. It discovers execution
peers and checks their state proofs against headers anchored to that Beacon node.

## Run from source

Install Rust with `rustup` and run the commands from the repository root. Cargo
uses the version in [`rust-toolchain.toml`](../../rust-toolchain.toml).

If you already run lighthouse-pulse with Beacon REST enabled, use that URL for
`--beacon`. Otherwise, start the repository’s lighthouse-pulse stack with Docker
Compose using the `deploy/.env` shipped in the repository. The Go service
provides the authenticated Engine API and shared JWT secret required by
Lighthouse. Lighthouse exposes Beacon REST on loopback.

```sh
docker compose --env-file deploy/.env -f deploy/docker-compose.yml \
  --profile lighthouse up -d --build lighthouse
```

Build and run LitePulse in a terminal. The example listens on port 8546 so the
Go service can keep its port 8545. With port 8545 free, you can omit `--listen`.

```sh
cargo build --locked --release -p litepulse
./target/release/litepulse --beacon http://127.0.0.1:3500 --listen 127.0.0.1:8546
```

## Check readiness and read a balance

Open `http://127.0.0.1:8546` for the dashboard. `/ready` returns HTTP 200 when
all checks pass. While they are pending, `/api/status` shows which checks are
still waiting.

In another terminal, request the balance of the zero address at `latest`.

```sh
curl -fsS http://127.0.0.1:8546/ready
curl -fsSi http://127.0.0.1:8546/ \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["0x0000000000000000000000000000000000000000","latest"]}'
```

A successful reply has a hexadecimal quantity in `result` and an
`x-litepulse-state-block-hash` header identifying the block used to verify it.
`eth_getBalance` reports the balance in wei.

The source check repeats the build and query in a fresh snapshot of `HEAD` and
reports snapshot, build, and launch-to-balance times. Set `WAIT_SECONDS` to the
time you can give peer discovery and sync. The script uses a free loopback RPC
port and a fresh data directory. With `--start-beacon` in place of `--beacon URL`,
it provisions and removes its own Lighthouse Compose project. Use that option
on a host with the Go and Lighthouse stack’s ports free.

```sh
python3 -B deploy/scripts/check-litepulse.py source \
  --beacon http://127.0.0.1:3500 --wait "$WAIT_SECONDS"
```

## Run with Docker Compose

The optional Compose file starts Rust alongside the Go service and Lighthouse.
Rust gets Beacon REST on the Compose network and uses a separate named volume
for its keys and remembered peers.

```sh
docker compose --env-file deploy/.env -f deploy/docker-compose.yml \
  -f deploy/docker-compose.litepulse.yml --profile lighthouse --profile litepulse \
  up -d --build litepulse
```

On a Linux Docker host with an existing Beacon endpoint at `127.0.0.1:3500`,
you can run the Rust image by itself. Host networking lets the container reach
Beacon REST on the host’s loopback address. The explicit `--listen` also keeps
Rust RPC on loopback. The named volume retains its identity and remembered
peers between runs.

```sh
docker build -f deploy/litepulse.Dockerfile -t litepulse:local .
docker run --rm --network host --mount type=volume,source=litepulse-data,target=/var/lib/litepulse \
  --entrypoint /usr/local/bin/litepulse litepulse:local \
  --beacon http://127.0.0.1:3500 --listen 127.0.0.1:8546 --datadir /var/lib/litepulse
```

## Run under systemd

Start a Beacon endpoint first. Build the executable as above, then install the
binary and unit on a Linux system that uses systemd.

```sh
sudo install -Dm755 target/release/litepulse /usr/local/bin/litepulse
sudo install -Dm644 deploy/litepulse.service /etc/systemd/system/litepulse.service
sudo systemctl daemon-reload
sudo systemctl enable --now litepulse.service
```

The unit defaults to `http://127.0.0.1:3500`. Set `LITEPULSE_BEACON_URL` in
`/etc/litepulse.env` and restart the unit to use a different endpoint. systemd
owns the service user and persistent data directory at `/var/lib/litepulse`.

`systemctl stop litepulse` sends SIGTERM. LitePulse stops accepting new work and
gives active handlers up to 10 seconds to finish. Both the Compose file and the
systemd unit allow two application shutdown windows so the manager has time to
reap the process. The systemd unit restarts on failure after 35 seconds, matching
the incumbent peer dial history window. Use `journalctl -u litepulse` to inspect
an exit, including a configured disk limit violation.

## Check a deployment

Run the same readiness and balance check against a running container or systemd
unit. The script requires both `/ready` and a balance with a pinned block hash.

```sh
python3 -B deploy/scripts/check-litepulse.py rpc http://127.0.0.1:8546 --wait "$WAIT_SECONDS"
```

The static deployment check validates the Compose merge, systemd unit and
Dockerfile on hosts with the corresponding tools installed.

```sh
bash deploy/scripts/check-litepulse-deploy.sh
```

| Symptom | Check |
| --- | --- |
| Beacon unavailable or behind | Check the Beacon URL and `/eth/v1/node/syncing`. In Compose, inspect `docker compose -f deploy/docker-compose.yml logs lighthouse`. |
| Head available but state pending | Inspect `/api/status` for serving peer readiness. A fresh folder needs a peer that can supply a valid proof at a recent head. Check outbound peer connectivity. |
| Address already in use | Stop your other LitePulse instance or choose another `--listen` address. Update the port in the readiness and RPC commands. |
| Service exits with a disk limit error | Free space in the data directory or configure a limit appropriate to the filesystem. Keep each LitePulse instance’s data directory separate. |

See the [CLI and operational reference](README.md) for flags, status fields,
and the trust model.

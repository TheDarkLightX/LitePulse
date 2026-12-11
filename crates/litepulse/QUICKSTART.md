# Run LitePulse

LitePulse 0.2.0 needs a trusted PulseChain Beacon REST endpoint for verified
state reads. It discovers execution peers and checks their proofs against
headers anchored to that Beacon node.

## Install as a background service (Linux)

One command installs LitePulse together with lighthouse-pulse, the PulseChain
consensus client that LitePulse trusts. Both run as background services that
start at boot and restart after a failure. The command waits until LitePulse
answers a balance read it has verified, or until a service fails. Ctrl-C
during that wait leaves the services running. Set `LITEPULSE_WAIT=SECONDS` to
bound the wait.

```sh
curl -fsSL https://raw.githubusercontent.com/TheDarkLightX/LitePulse/main/deploy/install.sh | sh
```

The installer needs Linux with systemd, `curl` or `wget`, `tar`, `sha256sum`
and `perl` (Debian and Ubuntu have all of them). It downloads the LitePulse
release archive and checks it against the checksum file published with the
release. It downloads lighthouse-pulse v2.5.1 and checks it against a checksum
written in the installer itself. For a transient HTTP error, the installer
honours a numeric Retry-After or sleeps one second and doubles the delay on
successive retries. Retry waits are capped at an hour per download.
The installer's own options:

- `--archive FILE` installs LitePulse from a release archive already on this
  machine; `FILE.sha256` must sit beside it.
- `--lighthouse-archive FILE` uses a lighthouse-pulse archive you already
  have. It must match the checksum built into the installer. Both archive
  options also accept the `--archive=FILE` or `--lighthouse-archive=FILE` form.
- `--no-wait` returns once the services have started.
- `--dry-run` downloads and checks both archives, prints the two unit files
  the install would write, and exits without binding ports, installing or
  starting services. The dry run works on supported Linux architectures even
  when systemd is not running; a real service install still requires it.
- `-h` or `--help` prints the installer's usage and exits before any check or
  download. Under `curl ... | sh`, pass options after `sh -s --`.

`LITEPULSE_VERSION` selects the release to download and defaults to
`v0.2.0`. The wrapper accepts
`--network`, `--listen`, `--engine-port`, `--beacon-port` and `--p2p-port`.
The LitePulse release archive contains one executable named `litepulse`.
The consensus portable archive contains `lighthouse` at its top level.

To read the installer before running it, download it first:

```sh
curl -fsSLO https://raw.githubusercontent.com/TheDarkLightX/LitePulse/main/deploy/install.sh
less install.sh
sh install.sh
```

Run as root (for example `curl ... | sudo sh`), the install creates system
services that run as a `litepulse` account and start at boot. systemd
sandboxes them: they can write only to `/var/lib/litepulse` and their own
private temporary directories, and they cannot see home directories or devices
or change the kernel's settings. Run as another user, it creates that user's
services. They start at login, and at boot once lingering is on. The install
turns lingering on where the system allows it, and otherwise prints the one
command that does (`sudo loginctl enable-linger USER`).

| What | Root install | User install |
| --- | --- | --- |
| `litepulse` program | `/usr/local/bin/litepulse` | `~/.local/bin/litepulse` |
| lighthouse and its launcher | `/usr/local/lib/litepulse/` | `~/.local/lib/litepulse/` |
| Data: JWT secret, `litepulse/`, `lighthouse/`, `service.json` | `/var/lib/litepulse/` | `~/.local/share/litepulse/` |
| Units `litepulse.service` and `litepulse-lighthouse.service` | `/etc/systemd/system/` | `~/.config/systemd/user/` |

A user install follows `XDG_DATA_HOME` and `XDG_CONFIG_HOME` when they name
absolute directories: the data goes to `$XDG_DATA_HOME/litepulse/` and the
units to `$XDG_CONFIG_HOME/systemd/user/`.

LitePulse's ports and lighthouse's REST port listen on loopback only.
lighthouse's peer-to-peer ports listen on every interface; inbound connections
to them are optional, since outbound connections suffice:

| Port | Service |
| --- | --- |
| `127.0.0.1:8545` | LitePulse JSON-RPC, dashboard, `/ready`, `/api/status`, `/metrics` |
| `127.0.0.1:8551` | LitePulse's Engine API, for lighthouse only (JWT) |
| `127.0.0.1:5052` | lighthouse REST, which LitePulse reads |
| `9000` TCP and UDP, `9001` UDP, on every interface | lighthouse peer-to-peer |

Pass `--listen`, `--engine-port`, `--beacon-port` or `--p2p-port` to the
installer to choose others, and `--network pulsechain-testnet-v4` for the
testnet. `--listen` must have a loopback IP and a fixed, nonzero port. A real
install probes the required TCP and UDP ports before writing files. An
upgrade stops the existing units first to free their ports. The dry run
validates the plan without probing ports.

### Install from unpacked archives

Run the following command with the unpacked executables to install and get
a verified balance in one step. The command returns success after the
services are running, readiness passes and a balance reply names its
verified block. Append a whole number of seconds after `--wait` to set
the polling budget, or leave the number off to wait until success or a
unit failure. An in-flight status check can finish after the budget.
Ctrl-C ends the wait and leaves the services running.

```sh
"$LITEPULSE_BIN" service install --lighthouse "$LIGHTHOUSE_BIN" --wait
```

Use `litepulse service --help` or `litepulse service -h` for the native
commands. Native install accepts `--lighthouse FILE`, `--network NAME`,
`--listen IP:PORT`, `--engine-port PORT`, `--beacon-port PORT`,
`--p2p-port PORT`, `--dry-run` and `--wait [SECONDS]`. A fresh install
requires the lighthouse executable. An upgrade can reuse the installed
copy. Native `--dry-run` validates the plan and prints the units. It
skips executable and port probes.

### Install refusals

The wrapper checks option names, required values and the numeric format of
the wait setting before obtaining archives. Once it can run the LitePulse executable, it
checks the service plan before obtaining the lighthouse-pulse archive.

| Diagnostic | Repair |
| --- | --- |
| An option `is not an install option` or `needs a value` | Run the help for the command you invoked and supply the required file, network or port. |
| `LITEPULSE_WAIT must be a whole number of seconds` or `--wait needs a whole number of seconds` | Use whole seconds or omit the number for an open-ended wait. |
| `--archive needs the release archive and its adjacent .sha256 file` or `LitePulse archive checksum mismatch` | Put the archive and its matching checksum side by side. Use the checksum for the selected release archive. |
| `The LitePulse checksum file must contain one SHA-256 digest` | Use the checksum file that was published for the selected archive. |
| `The release archive must contain exactly one litepulse executable` | Use the packaged archive for this architecture. A file without its executable bit is also refused. |
| `lighthouse-pulse archive checksum mismatch` or `The portable archive needs an executable named lighthouse at its top level` | Supply the portable archive matching the installer and architecture. For native install pass its unpacked executable to `--lighthouse`. |
| `--lighthouse FILE is required`, `--lighthouse could not run` or `--lighthouse is not lighthouse-pulse` | Pass the executable from the lighthouse-pulse portable archive for the machine's architecture. |
| `systemd is not running` | Use Linux with a running systemd instance, or follow the source or Docker instructions below. |
| `--listen for the systemd service must be on loopback` or `--listen requires a fixed nonzero port` | Choose a loopback IP and an unused fixed port. |
| A port `must be nonzero`, needs the next port for QUIC, or the listeners `overlap` | Give the RPC, Engine, Beacon REST and consensus peer-to-peer TCP listeners distinct nonzero ports. Leave the peer-to-peer UDP port and its next port free. |
| `TCP ... is unavailable` or `UDP ... is unavailable` | Use the port option named in the message to choose a free port. |
| `--network is unknown` | Set the network to `pulsechain` or `pulsechain-testnet-v4`. |
| `--network differs from service.json` | Use the recorded network. To replace it, back up the data and run `service uninstall --purge` before installing for the other network. |

See [installer archive tests](../../bench/test_install_entrypoint.py) and
[service plan tests](src/service.rs). The direct RPC command's
[startup refusals](README.md#startup-refusals) apply separately.

### Manage the services

```sh
litepulse service status            # both services, lighthouse's sync, readiness, a verified read
litepulse service status --wait     # wait until all of that is good, or a service fails
litepulse service logs -f           # follow both services' logs
litepulse service stop              # stop both
litepulse service start             # start both again
litepulse service uninstall         # remove both services and programs; keep the data and choices
litepulse service uninstall --purge # also delete the data, and the litepulse account if the install created it
```

After a root install, any user can run `status`; `start`, `stop` and
`uninstall` need `sudo`. `logs` runs `journalctl`, which shows the system
services' lines only to root and to members of the `adm`, `systemd-journal`
or `wheel` group. For a user install, run `~/.local/bin/litepulse` if
`~/.local/bin` is not on your `PATH` yet; it is added at your next login on
Debian and Ubuntu. A user install's `logs` needs persistent journal storage,
which Ubuntu has by default: `journalctl --user` works only with it.

`logs` shows lighthouse's lines as well as LitePulse's. lighthouse's lines
hold network addresses and may include peer addresses. In run 47484421957,
the lines from `service stop` to the check held 12 of this host's own
addresses in the root install and 12 in the user install, and no other
host's. The Install workflow fails if LitePulse's own lines hold another
host's address; for lighthouse's lines it only reports what they hold, since
they are lighthouse's own output. Look over the logs before you share them.

`litepulse service status` exits 0 only when both services run, LitePulse is
ready, and a balance read carries the block it was verified against. It exits
1 otherwise, and 2 when it cannot run.

Running the installer again upgrades in place: it stops both services,
replaces the programs and units, keeps the data, the JWT secret and the
choices recorded in `service.json`, and starts both again. A plain `uninstall`
keeps `service.json` with the data, so installing again after it also uses the
recorded network and ports, unless options change them. To delete the data
after a plain `uninstall`, run `litepulse service uninstall --purge` with the
`litepulse` program from a release archive, since the installed copy is gone.

lighthouse starts from a fresh checkpoint sync each time its unit starts and
re-checkpoints when its database outgrows 2,000 MB, as in the Compose stack.
LitePulse keeps its node key and remembered peers in `litepulse/`.

### How long it takes

The following measurements are from development builds before 0.2.0.
The repository's Install workflow (`.github/workflows/install.yml`) measures the
rest on fresh GitHub-hosted Ubuntu 24.04 machines (4 CPUs, 16 GB of memory,
systemd 255) against PulseChain mainnet. Four runs on 2026-12-05 gave:

| From the command or event to the result | Run 47467068673 (commit bf3a0d2) | Run 47470902061 (commit 4fb8310) | Run 47476185118 (commit 9fc8a7b) | Run 47484421957 (commit 1b0c54d) |
| --- | --- | --- | --- | --- |
| Root install (the one command), until a verified balance read | 318.6 s | 247.7 s | 1,534.7 s | 202.1 s |
| User install (the same command), until a verified balance read | not measured (a bug, fixed since, stopped it) | 1,776.4 s | 382.2 s | 677.7 s |
| LitePulse killed with `kill -9`, until it runs again | 35.2 s | 35.3 s | 35.2 s | 35.2 s |
| lighthouse unit's main process (its launcher) killed with `kill -9`, until it runs again | 1.0 s | 1.0 s | 1.0 s | 1.0 s |
| After both restarts, until a verified read | 25.1 s | 25.1 s | 15.1 s | 15.2 s |
| Running the installer again (upgrade), until a verified read | 33.7 s | 28.6 s | 27.1 s | 27.1 s |
| `litepulse service stop`, until both units are inactive: root / user | not measured | not measured | 0.6 s / 1.9 s | 0.6 s / 0.3 s |
| `litepulse service start`, until a verified read: root / user | not measured | not measured | 60.2 s / 135.4 s | 60.2 s / 25.3 s |
| Peak memory after the root install: LitePulse / lighthouse | 19.0 MB / 941.1 MB | 11.7 MB / 1,021.6 MB | 11.3 MB / 1,120.6 MB | 14.6 MB / 933.7 MB |

The `service stop` and `service start` rows come from the third and fourth
runs only: the first two had no step for those commands. All four runs
installed LitePulse from an archive built in the run. The first downloaded
lighthouse-pulse from GitLab inside each install; the second downloaded it
once, in 1 s, and the third and fourth used the copy the second saved.

Root installs took from 202.1 s to 1,534.7 s, and user installs from 382.2 s
to 1,776.4 s. In the fresh installs of the second, third and fourth runs, most
of that time went to finding the first execution peers that serve state. The
status poll (every 5 s) first saw them at these points:

| Run | Root install | User install |
| --- | --- | --- |
| 47470902061 | about 238 s | about 1,746 s |
| 47476185118 | about 1,525 s | about 367 s |
| 47484421957 | about 192 s | about 577 s |

The time to the first verified read is therefore not bounded: a first start
can take minutes or longer, and `litepulse service status` shows what is
still pending. A restart, an upgrade, or a stop and start keeps LitePulse's
node key and remembered peers; in every run those reads came back within
136 s. The units set the restart delays: 35 s for LitePulse and systemd's
default 100 ms for the lighthouse launcher; the check polls once a second.
When lighthouse itself exits, the launcher notices within its 10 s poll and
restarts it on its existing database after 5 s; no run measured that case. No
run rebooted the machine: the boot start is read from the units, which are
enabled and wanted by `multi-user.target` (root) or `default.target` (user,
with lingering on).

### Point your wallet at it

Wait until `litepulse service status` exits 0. Then, in your wallet's network
settings, open the PulseChain network (chain ID 369) and change its RPC URL to
`http://127.0.0.1:8545`, or add that URL and select it. If the wallet has no
PulseChain network, add one with chain ID `369`, currency symbol `PLS` and that
RPC URL. The dashboard can copy the endpoint and ask the browser wallet
to add the network. If the wallet rejects the request, enter the displayed
settings manually.

### Other systems

On Windows and macOS, run LitePulse and lighthouse-pulse in Docker Desktop, as
[Run with Docker](#run-with-docker) describes. The installer and
`litepulse service` support Linux with systemd only: a native service for
macOS (launchd) or Windows could not be tested here.

## Run from source

Install Rust with `rustup` and run the commands from the repository root. Cargo
uses the version in [`rust-toolchain.toml`](../../rust-toolchain.toml).

If you already run lighthouse-pulse with Beacon REST enabled, use that URL for
`--beacon`. Otherwise, start the repository’s Docker stack
([Run with Docker](#run-with-docker)). Its LitePulse container serves the
authenticated Engine API that lighthouse-pulse needs, and lighthouse-pulse
exposes Beacon REST on loopback port 3500.

Build and run LitePulse in a terminal. The example listens on port 8546 so the
stack's LitePulse can keep port 8545. With port 8545 free, you can omit `--listen`.

```sh
cargo build --locked --release -p litepulse
./target/release/litepulse --beacon http://127.0.0.1:3500 --listen 127.0.0.1:8546
```

## Check readiness and read a balance

Open the wallet RPC URL in a browser for the dashboard. The overview
shows whether verified reads are ready, what is blocking, what to do next,
head freshness, peers by kind, held history bounds and trace drops. Use
**Pause updates** to keep the observed sample in view. With JavaScript
blocked, open the dashboard's raw-status link. The `/ready` endpoint
returns HTTP 200 when all checks pass and 503 otherwise. `/api/status`
includes the checks and observations the dashboard uses.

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

For a local diagnostic run, set `--trace-requests PATH` to a new filename.
The owner-only JSON Lines trace records decisions and fingerprints, and
the dashboard reports dropped records. The separate
`--measure-peer-order` mode is opt-in for conformance measurement. Keep
it off when serving normal traffic. See the
[trace reference](README.md#request-decision-trace) and the
[Verus reproduction instructions](RELIABILITY.md#checked-rust-decisions).

The source check repeats the build and query in a fresh snapshot of `HEAD` and
reports snapshot, build, and launch-to-balance times. Set `WAIT_SECONDS` to the
time you can give peer discovery and sync. The script uses a free loopback RPC
port and a fresh data directory. With `--start-beacon` in place of `--beacon URL`,
it provisions and removes its own copy of the Docker stack, with LitePulse built
from the snapshot as lighthouse-pulse's Engine API. Use that option on a host
with the stack’s ports free (8545, 3500 and 13000). With `--worktree`, it
checks the working files instead of the committed `HEAD`.

```sh
python3 -B deploy/scripts/check-litepulse.py source \
  --beacon http://127.0.0.1:3500 --wait "$WAIT_SECONDS"
```

## Run with Docker

Docker is the easy way to run LitePulse and lighthouse-pulse on Windows and
macOS (Docker Desktop) and on Linux (Docker Engine with Compose v2). The stack
pulls the published image `ghcr.io/thedarklightx/litepulse` at the release
that `deploy/docker-compose.yml` pins; the image is built for `linux/amd64` and
`linux/arm64` from the release's own static binaries. Start Docker first, then
run the setup script:

- **Windows:** double-click `deploy\setup.cmd`.
- **Linux and macOS:** `cd deploy && ./scripts/setup.sh`

The script checks that Docker is running (it starts Docker Desktop when it is
installed but stopped) and that Compose v2 is present, writes its choices to
`deploy/.env`, starts the stack, waits until `/ready` reports ready, and then
prints the wallet settings. `docker compose up -d` in `deploy/` starts the same
stack without the checks and the wait. A first start can take minutes or
longer; see [How long it takes](#how-long-it-takes).

| Container | What it does | Listens on |
| --- | --- | --- |
| `prepare` | Runs once per start, as root, then exits. Creates the data folders and the shared JWT secret. | nothing |
| `litepulse` | LitePulse, as the non-root ID 65532. Reads the head from lighthouse-pulse's Beacon REST API and serves it the Engine API. | `127.0.0.1:8545` (RPC and dashboard); Engine API on port 8551 inside the Compose network only |
| `lighthouse` | lighthouse-pulse, as the same ID, run by `deploy/consensus/lighthouse-run.sh` with the database and peer settings of a native install. | p2p on port 13000 (TCP and UDP); Beacon REST on `127.0.0.1:3500` |

The wiring is the native install's. `prepare` writes the Engine API secret to
`/blockchain/jwt.hex` only when the file is missing or empty: 32 random bytes
as hex, created owner-only (mode 0600) and owned by the ID both services run
as. LitePulse listens for the Engine API on the Compose network under the host
name `execution`, and lighthouse-pulse reaches it with that secret; the port is
not published. Everything is kept in one named volume, `litepulse-data`
(Docker lists it as `litepulse_litepulse-data`): the secret, LitePulse's node
key and remembered peers in `litepulse/`, and lighthouse-pulse's database in
`consensus/lighthouse/`. Set `DATA_DIR` in `deploy/.env` to a host path to use
a folder instead; on Docker Desktop keep the named volume, because folders
shared from the host are slow for databases.

| Setup option (`setup.sh` / `setup.ps1`, `setup.cmd`) | Effect |
| --- | --- |
| `--lan` / `-Lan` | Publishes the RPC port on every interface, so phones and other computers on your network can use it. It has no token: never forward the port to the internet. |
| `--proxy` / `-Proxy` | Adds one endpoint on `127.0.0.1:8080`: JSON-RPC at `/`, Beacon REST at `/eth/...`. |
| `--build` / `-Build` | Builds LitePulse from this checkout instead of pulling the image. |
| `--no-wait` / `-NoWait` | Returns after starting. |
| `--wait-minutes N` / `-WaitMinutes N` | Stops waiting for readiness after N minutes. By default the script waits until ready; Ctrl+C stops the wait and leaves the stack running. |
| `--go` / `-Go` | Runs the Go service LitePulse was forked from in LitePulse's place (see the [Go service's quick start](../../README.md#quick-start)). |

To build from source without the script, add the source file to the
command. The image is named `litepulse:source`, so it never stands in for
the published one:

```sh
cd deploy
docker compose -f docker-compose.yml -f docker-compose.source.yml up -d --build
```

Run these from `deploy/`:

| Task | Command |
| --- | --- |
| Containers and their state | `docker compose ps` |
| Logs | `docker compose logs -f litepulse` or `docker compose logs -f lighthouse` |
| Stop, keeping the data | `docker compose down` |
| Start again | `docker compose up -d`, or rerun the setup script |
| Erase the data | `docker compose down -v` |

**Memory on Windows and macOS.** Docker Desktop runs the containers inside a
Linux virtual machine. The machine needs memory of its own on top of the two
services, and it may use up to the limit set in Docker Desktop's Resources
settings (on Windows with WSL 2, in `.wslconfig`). Natively, on the GitHub
machines in [How long it takes](#how-long-it-takes), LitePulse peaked at
11.3 MB to 19.0 MB and lighthouse-pulse at 933.7 MB to 1,120.6 MB. The
virtual machine's own use was not measured. A native install on Linux has
no virtual machine and is the most efficient way to run LitePulse.

**Upgrading from the stack before 0.2.1.** That stack ran the Go service as
the Compose project `pulselite`. Stop it first with
`docker compose -p pulselite down`; the setup scripts refuse to start while
it runs. Its volume, `pulselite_pulselite-data`, is kept and no longer used:
lighthouse-pulse starts from a fresh checkpoint sync, and LitePulse finds its
peers again. Remove the old volume with
`docker volume rm pulselite_pulselite-data` when you no longer need it.

**Testing.** The Node test (Docker) workflow
(`.github/workflows/node-test-docker.yml`) runs the setup script on a
GitHub-hosted Ubuntu machine with Docker Engine and checks the answers against
a reference node. GitHub's hosted Windows and macOS machines cannot run Linux
containers, so Docker Desktop on those systems is not tested by the project.

On a Linux Docker host with an existing Beacon endpoint at `127.0.0.1:3500`,
you can run the image by itself. Host networking lets the container reach
Beacon REST on the host’s loopback address. The explicit `--listen` replaces
the image's own `0.0.0.0:8545` and keeps RPC on loopback. The named volume
keeps the node key and remembered peers between runs.

```sh
docker run --rm --network host --mount type=volume,source=litepulse-data,target=/var/lib/litepulse \
  ghcr.io/thedarklightx/litepulse:0.2.1 --beacon http://127.0.0.1:3500 --listen 127.0.0.1:8546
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
The Docker stack listens on port 8545, the example systemd unit on 8546.

```sh
python3 -B deploy/scripts/check-litepulse.py rpc http://127.0.0.1:8545 --wait "$WAIT_SECONDS"
```

The static deployment check validates the Compose models of the default and
opt-in profiles, the systemd unit and both Dockerfile paths on hosts with the
corresponding tools installed.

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

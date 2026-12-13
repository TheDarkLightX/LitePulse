# Run LitePulse

LitePulse needs a trusted PulseChain Beacon REST endpoint for verified
state reads. It discovers execution peers and checks their proofs against
headers anchored to that Beacon node.

## Install as a background service (Linux)

**Check disk writes before enabling background operation.** The installer
checks the storage backing Lighthouse's database when possible. A small
database can still cause heavy SSD wear. One earlier Docker run at a
1,000 MiB threshold wrote 434 GB in 47.6 hours. Native and default rates
are unknown. See [storage limits](../../README.md#disk-space-and-writes-rpc-mode).

**The published v0.2.0 binary enables both services automatically.** While
that version is pinned, the installer offers to compile the corrected
code as a regular user. You need Git, a C toolchain and Rust (the repository
pins 1.97.1 via rustup). Type `build` to allow the download and compilation.
This uses temporary disk space and writes to the Cargo cache. Press Enter to
cancel before either step. [Docker setup](../../README.md#quick-start)
is another option. The startup choice follows the build.

| Type at the prompt | Installer flag | Behaviour |
| --- | --- | --- |
| **manual** | `--manual` | Install stopped and disable both units, including on upgrade. Start later with `litepulse service start`. |
| **once** | `--start-once` | Start both services in the background without enabling later boot or login startup. |
| **auto** | `--autostart` | Start now and enable both for boot or login. |

Blank or invalid responses and unattended installs default to manual.
Explicit flags skip the prompt. When starting, the wrapper waits for a
verified balance or service failure. Ctrl-C ends that wait and leaves
the services running. Set `LITEPULSE_WAIT=SECONDS` to bound the wait.
Run the installer from a terminal with

```sh
curl -fsSL https://raw.githubusercontent.com/TheDarkLightX/LitePulse/main/deploy/install.sh | sh
```

The installer needs Linux with systemd, `curl` or `wget`, `tar`, `sha256sum`
and `perl`. The temporary build uses an exact Git commit and the checked-in
Cargo lockfile. When a newer release is selected, the wrapper checks its
archive against the published checksum. It downloads lighthouse-pulse
v2.5.1 and checks it against a checksum
written in the installer itself. For a transient HTTP error, the installer
honours a numeric Retry-After or sleeps one second and doubles the delay on
successive retries. Retry waits are capped at an hour per download.
The installer's own options:

- `--from-source` opts into the temporary build without a build prompt.
  It grants no permission to start services. A noninteractive build needs
  this flag. For a system install, use the archive procedure below.
- `--archive FILE` installs LitePulse from a release archive already on this
  machine; `FILE.sha256` must sit beside it.
- `--lighthouse-archive FILE` uses a lighthouse-pulse archive you already
  have. It must match the checksum built into the installer. Both archive
  options also accept the `--archive=FILE` or `--lighthouse-archive=FILE` form.
- `--no-wait` returns once the services have started.
- `--dry-run` prepares both programs, prints the two unit files
  the install would write, and exits without binding ports, installing or
  starting services.
- `-h` or `--help` prints the installer's usage and exits before any check or
  download. Under `curl ... | sh`, pass options after `sh -s --`.

`LITEPULSE_VERSION` selects the release to download and defaults to
`v0.2.0`. To test this checkout’s 0.2.1 build before publication, pass
`--archive FILE` with the local archive and its adjacent checksum.
The wrapper accepts
`--network`, `--listen`, `--engine-port`, `--beacon-port` and `--p2p-port`.
The LitePulse release archive contains one executable named `litepulse`.
The consensus portable archive contains `lighthouse` at its top level.

To read the installer before running it, download it first:

```sh
curl -fsSLO https://raw.githubusercontent.com/TheDarkLightX/LitePulse/main/deploy/install.sh
less install.sh
sh install.sh
```

For a system install before the next release, build a local archive **as a
regular user** from the updated repository root. Inspect the installer
before running it with elevated privileges.

```sh
cargo build --release --locked -p litepulse
tar -czf litepulse-local.tar.gz -C target/release litepulse
sha256sum litepulse-local.tar.gz > litepulse-local.tar.gz.sha256
sudo sh deploy/install.sh --archive litepulse-local.tar.gz
```

Run as root, the installer creates system
services that run as a `litepulse` account. Auto enables boot startup. systemd
sandboxes them: they can write only to `/var/lib/litepulse` and their own
private temporary directories, and they cannot see home directories or devices
or change the kernel's settings. Run as another user, it creates that user's
services. Auto enables login startup and requests lingering so they can
start at boot. Lingering affects all of that user's services. Choosing manual
or once later disables both LitePulse units and leaves unrelated user
settings, including existing lingering, alone.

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
"$LITEPULSE_BIN" service install --lighthouse "$LIGHTHOUSE_BIN" --start-once --wait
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
choices recorded in `service.json`, and applies the new startup choice. A plain `uninstall`
keeps `service.json` with the data, so installing again after it also uses the
recorded network and ports, unless options change them. To delete the data
after a plain `uninstall`, run `litepulse service uninstall --purge` with the
`litepulse` program from a release archive, since the installed copy is gone.

Lighthouse resumes from its database. Above 2,000 MiB the launcher
stops with status 78 and records the reason in
`lighthouse/litepulse-storage-stop` under the data directory. RPC loses
freshness. Read `litepulse service logs` and stop both services. Review
capacity and the total disk limit. To adjust the threshold, use
`systemctl --user edit litepulse-lighthouse.service` (or `sudo systemctl edit
litepulse-lighthouse.service` for system services). Set
`Environment=LH_DB_BUDGET_MB=...` under `[Service]` to the chosen MiB.
The same method sets `LH_WRITE_BUDGET_MB` or `LH_RANGE_SECONDS`.
After correcting the cause, remove only the marker and run
`litepulse service start`. An oversized database will stop again.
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

macOS (launchd) and Windows are not supported by the installer or by
`litepulse service` yet: neither could be tested here. On those systems, run
LitePulse from source or in Docker as described below, with your own
lighthouse-pulse.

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
it provisions and removes its own Lighthouse Compose project. Use that option
on a host with the Go and Lighthouse stack’s ports free. With `--worktree`, it
checks the working files instead of the committed `HEAD`.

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

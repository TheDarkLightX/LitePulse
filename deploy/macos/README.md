# LitePulse on Apple Silicon

The macOS port pairs LitePulse with a local Lighthouse-Pulse beacon node on Apple Silicon.
The native development run used macOS 27.2.1 (26B131). The build's 15.0 deployment target controls
linking. Signed distribution requires separate clean-host qualification. The published v0.2.0
downloads are Linux releases.

## Build and sign

On an Apple Silicon build Mac, install [Apple Command Line Tools](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/)
and [rustup](https://rustup.rs/). Put CMake on PATH for Lighthouse-Pulse’s LevelDB build.
Use the [CMake 3.31.12 release archive](https://github.com/Kitware/CMake/releases/tag/v3.31.12)
for a pinned build. From a committed checkout of this port, run:

~~~sh
sh deploy/macos/build.sh /absolute/path/to/new-build-directory
~~~

The build uses Rust 1.97.1, aarch64-apple-darwin, MACOSX_DEPLOYMENT_TARGET=15.0, and locked
dependencies for both binaries. It checks that Lighthouse-Pulse v2.5.1 resolves to
`e671e9dbf55f132e3189f618d2779a133f583086`, uses its default features with portable BLS and
checks both Cargo.lock SHA-256 digests. Keep the compiler and linker logs and
`payload/build-info.txt`. The build checks each binary's Mach-O architecture, deployment target,
system-library dependencies, signature and command line. After all checks pass, it writes
`payload.sha256`. The signing script verifies the five staged payload files against that manifest.

An authorized release maintainer signs both binaries with Developer ID Application and hardened
runtime, signs the disk image, submits it with their configured Apple notary profile, and staples and
validates the accepted ticket. Keep the signed image and the emitted SHA-256 sidecar together.
[Apple notarization requirements](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution).

~~~sh
sh deploy/macos/sign-package.sh /absolute/path/to/build-dir LitePulse-arm64.dmg \
  "$LITEPULSE_DEVELOPER_ID" "$LITEPULSE_NOTARY_PROFILE"
~~~

Authorization to use the publisher's signing identity and notary profile is required for this step.

## Install a signed package

From the authenticated release instructions, obtain the installer, the signed DMG and adjacent
`.dmg.sha256` file, and the publisher's ten-character Developer ID Team ID. From the logged-in desktop
account with Gatekeeper and the firewall enabled, run:

~~~sh
sh deploy/install-macos.sh LitePulse-arm64.dmg "$LITEPULSE_TEAM_ID"
~~~

The installer verifies the SHA-256 of the exact image it mounts, checks the signer against the
publisher's Team ID, requires a notarized Gatekeeper assessment, and checks both embedded binary
signatures. It uses macOS system utilities. LaunchAgents run at user login and restart while loaded.
Use `--dry-run` to see both agent definitions. Use `--no-wait` for a quick return while sync runs.
A repeat install updates the programs and retains the Engine JWT and the recorded network choices.
Each install writes a complete generation (both programs, the launcher, the settings and the two
launch scripts) under `generations/` in the installation directory, then switches the `current`
link to it in one step. The two agent definitions only run `current/rpc.sh` and
`current/beacon.sh`, so launchd always starts one complete generation, never a mix of two installs.
An upgrade keeps the previous generation until the new LitePulse and Lighthouse processes listen
on their ports, for at most `--startup-wait SECONDS` (default 180, the Beacon agent's stop
allowance; no startup time has been measured yet), and restores the previous generation otherwise.
`--wait` then waits for a verified balance.

Lighthouse fetches a checkpoint when it starts with an empty database. The Mac LaunchAgents retain
its existing Beacon database across restarts and upgrades. When the Lighthouse data directory
passes its budget, 2000 MiB by default (the Compose stack's setting), the launcher restarts
Lighthouse from a fresh checkpoint. It counts the directory as LitePulse's disk guard does: the
logical length of every regular file, sparse files included. Set the budget with `--beacon-db-budget-mib MIB`, from 1 to 4557; the install
saves it. On startup Lighthouse dials its cached peers and also discovers new peers.

LitePulse's default disk guard stops it when its execution data exceeds 3 GiB, or when its
execution data and the Lighthouse data directory together exceed 8 GB. The Beacon budget's upper
bound keeps the re-checkpoint ahead of the combined limit. The two agent logs are outside both
limits: the Beacon agent copies `litepulse.log` or `lighthouse.log` past 200 MiB to `NAME.1` and
truncates it, so each log stays near 400 MiB at most. It leaves a linked log alone. The launcher
runs both checks every 300 seconds of wall-clock time, and before restarting a Lighthouse that
exited, so a Lighthouse that keeps exiting cannot postpone them. Use the disk figures in `/api/status` and the
service logs to diagnose storage growth.

The default JSON-RPC, Engine API and Beacon REST addresses are `127.0.0.1:8545`,
`127.0.0.1:8551` and `127.0.0.1:5052`. Fresh installs and older records default to read-only RPC.
The shared
Engine JWT is stored at mode 0600. Lighthouse uses TCP and UDP for peers, with UPnP and automatic
updates to its advertised address disabled. Keep incoming connections blocked by the existing
firewall policy. The node needs outgoing checkpoint HTTPS, TCP peer connections and UDP discovery.

~~~sh
lp="$HOME/Library/Application Support/LitePulse/bin/litepulse"
"$lp" service status --wait 4500
"$lp" service logs -n 200 -f    # -n 0 -f shows only new lines
"$lp" service stop
"$lp" service start
"$lp" service restart
"$lp" service uninstall
~~~

Status requires two running agents, a reachable Beacon REST endpoint, readiness, and a balance
carrying a verified block hash. With `--wait SECONDS`, the limit also bounds each probe. An
interrupted install leaves the previous generation current; the next install removes the partial
one. Stopping unloads both agents until the next login or explicit start, and works on an
interrupted first install too. Uninstall removes the agents and programs and
preserves the data, settings and logs. It removes both plists first, so a login during the removal
cannot load them, then unloads any agent that is still loaded. Without a GUI session (after
logout, over SSH) neither agent is loaded. To also remove the managed
installation directory, use `service uninstall --purge` on the installed program or the executable
in the verified image. An installed program always manages its own installation and refuses
`LITEPULSE_MACOS_INSTANCE` or `LITEPULSE_MACOS_HOME` values that name another one. A program
inside `Library/Application Support/LitePulse*` whose installation marker is missing or names
another installation refuses every command rather than guess. Any other program, such as the one
in the image, uses those variables to choose. An installation made before generations (programs
in `bin/` and `lib/` directories) is refused: uninstall it with its own program, which keeps the
data and settings, then install again. An upgrade after uninstall
uses the retained settings with a newly supplied Lighthouse binary.

See the [native acceptance runbook](../../bench/NODE-TEST-MACOS.md) for the isolated test setup.

### Enable local wallet sends

The wallet signs the transaction. To allow LitePulse to relay signed transactions from local
wallet software, use the explicit install option. An existing install can reuse its Lighthouse
binary.

~~~sh
"$lp" service install --enable-transaction-relay
"$lp" service status
~~~

The installer saves the relay setting in its service record and keeps the RPC listener on loopback.
Restarts and upgrades retain the recorded choice. To restore read-only RPC, run
`"$lp" service install --no-transaction-relay`.

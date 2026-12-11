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
Lighthouse fetches a checkpoint when it starts with an empty database. The Mac LaunchAgents retain
its existing Beacon database across restarts and upgrades. On startup Lighthouse dials its
cached peers and also discovers new peers. LitePulse watches the combined data size with its
3 GiB default disk guard. Use the disk figures in `/api/status` and the service
logs to diagnose storage growth.

The default JSON-RPC, Engine API and Beacon REST addresses are `127.0.0.1:8545`,
`127.0.0.1:8551` and `127.0.0.1:5052`. Fresh installs and older records default to read-only RPC.
The shared
Engine JWT is stored at mode 0600. Lighthouse uses TCP and UDP for peers, with UPnP and automatic
updates to its advertised address disabled. Keep incoming connections blocked by the existing
firewall policy. The node needs outgoing checkpoint HTTPS, TCP peer connections and UDP discovery.

~~~sh
lp="$HOME/Library/Application Support/LitePulse/bin/litepulse"
"$lp" service status --wait 4500
"$lp" service logs -f
"$lp" service stop
"$lp" service start
"$lp" service restart
"$lp" service uninstall
~~~

Status requires two running agents, readiness, and a balance carrying a verified block hash.
Stopping unloads both agents until the next login or explicit start. Uninstall removes the agents
and programs and preserves the data and logs. To also remove the managed installation directory,
use `service uninstall --purge` on the installed program or the executable in the verified image.
An upgrade after uninstall uses the retained settings with a newly supplied Lighthouse binary.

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

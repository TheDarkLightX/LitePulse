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
checks both Cargo.lock SHA-256 digests. The build uses a fresh Cargo home and records
the hashes of ignored caller configuration files. Keep the compiler and linker logs and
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
signatures. The desktop account has one installation at
`~/Library/Application Support/LitePulse` and one LaunchAgent,
`io.github.thedarklightx.litepulse`. The installer takes the home from the account
record and refuses symbolic links in the root path or at `generations/`. Unset
`LITEPULSE_MACOS_INSTANCE` and `LITEPULSE_MACOS_HOME` from earlier builds. Use
the Docker setup for a second node or a disposable desktop account for native testing.

The LaunchAgent starts at desktop login. Its supervisor selects one generation
for both programs. Use `--dry-run` to read the verified settings and preview the
plist without changing the installation. A repeat install retains the Engine JWT
and the saved network choices. The supervisor acknowledges the pair that answered
the startup probes. The installer rechecks ownership of all three loopback listeners
before publishing the commit record. HTTP 503 with a readiness report is sufficient
from LitePulse while the chain syncs. Once the previous job has stopped, the startup
window defaults to 180 seconds. Set and save a different window with
`--startup-wait SECONDS`. A positive `--wait SECONDS` starts a separate wait for a
verified balance after commit. The signed installer's `--no-wait` omits that balance wait.

`state.json` records the last verified generation and any pending activation. The
plist stays published through an upgrade. The next desktop login starts the last
verified generation if the installer lost its lease before commit, even if `current`
still points at the trial. A failed activation restores the previous job's state
when the desktop session is available. An interrupted first install leaves its data
for a retry. The previous generation's files remain through commit and can be pruned
on a subsequent install once it has read the verified record.

Lighthouse retains its Beacon database across ordinary restarts and upgrades.
The supervisor checks the logical length of every regular file in the Beacon
directory, including sparse files. It checks before starting either process and
uses the disk guard's 60-second sampling interval while running. The saved
`--beacon-db-budget-mib` defaults to 2000 MiB and accepts 1 through 2278 MiB.
The upper bound leaves space for another budget's worth of sampled growth with
a full 3 GiB execution store under LitePulse's 8 GB combined guard.

An active trial runs without store maintenance and fails if the shared Beacon
directory exceeds the candidate budget. The recovered verified generation can use
the warm store while the interrupted trial remains pending. A subsequent install
resolves that pending record. A verified installation can re-checkpoint when the
Beacon directory exceeds its budget. The supervisor stops both children first and
allows one attempt. The saved `--startup-wait` also bounds the wait for the same
Lighthouse process to serve a synced, non-optimistic head with a store that fits
the budget. If the attempt fails or remains uncertain, move the retained Beacon
store out of the install root while the service is stopped, create an empty
`data/lighthouse` directory, and run `service start`. Check `service status` and
`supervisor.log` for the outcome. Destructive operations require an owned store
path on the root's device, with no linked path components. The rebuild also refuses
links and nested mounts inside the store.

Lighthouse starts with cached peers when available. The stock launcher's peer
check enables discovery when connections fall below its minimum. The launcher
paces respawns and saves peers outside the Beacon database. Install checks for
system Perl with `IO::Socket::INET`, which the launcher uses for its peer probes.

The three logs under `logs/` keep a current segment and one previous `NAME.1`
segment of at most 200 MiB each. The writer renames a full segment. When free space
falls below one segment, the writer records a pause message while it can still
write and drains further output without growing the files. A restored log larger
than the cap can remain as the previous segment until the next rotation.

The default JSON-RPC, Engine API and Beacon REST addresses are `127.0.0.1:8545`,
`127.0.0.1:8551` and `127.0.0.1:5052`. Fresh installs default to read-only RPC.
The shared Engine JWT has mode 0600. Lighthouse uses TCP and UDP for peers, with
UPnP and automatic advertised-address updates disabled. The node needs
outgoing checkpoint HTTPS, TCP peer connections and UDP discovery.

~~~sh
lp="$HOME/Library/Application Support/LitePulse/bin/litepulse"
"$lp" service status --wait 4500
"$lp" service logs -n 200 -f    # -n 0 -f shows only new lines
"$lp" service stop
"$lp" service start
"$lp" service restart
"$lp" service uninstall
~~~

Status requires the supervisor, a current Beacon REST probe, readiness, and a
balance carrying a verified block hash. `--wait SECONDS` requires a positive value
and bounds job queries and network operations. Stop uses the managed root and job
identity, so it can unload the stack until the next login or explicit start even
if the activation record is damaged. Uninstall withdraws the plist, waits for the
job to leave launchd and removes the programs. It keeps data, settings and
logs. A later install uses the saved settings with a newly supplied Lighthouse
binary.

Use `service uninstall --purge` to remove the managed root as well. The command
withdraws the plist before inspecting the GUI domain. It can be retried and
uses the root marker and job identity even when settings or generation links
are damaged. Purge claims the contents in a private directory inside the locked
root and preserves the root marker until deletion is complete. It refuses nested
installation markers, mounted filesystems and linked Beacon store components.
Other symbolic links are removed as entries. Finish a purge before moving the
installation or allowing backup or restore software to relocate its contents. The
same command, run with the new binary, removes unreleased layouts at the fixed
root. Save any data you need first. Earlier named roots outside the fixed root
need cleanup using the software that created them.

See the [native acceptance runbook](../../bench/NODE-TEST-MACOS.md).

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

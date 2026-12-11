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

The LaunchAgent starts at desktop login. Its supervisor resolves `current` once,
starts Lighthouse, then starts LitePulse from the same generation. Use `--dry-run`
to see the plist and settings. A repeat install retains the Engine JWT and the saved
network choices. Each install proves that the new processes own the loopback
listeners and that LitePulse answers `/ready`. HTTP 503 with a readiness report
is sufficient while the chain syncs. Once the previous job has stopped, the
startup deadline defaults to 180 seconds and can be changed with
`--startup-wait SECONDS`. The signed installer's `--no-wait` skips the additional
wait for a verified balance.

`state.json` records the last verified generation and any pending activation. A
failed activation restores the verified generation and its prior job state. If
the controller is interrupted, an uncommitted supervisor loses its activation
lease and the next service command rolls back before carrying out its action.
An interrupted first install leaves the data available for a retry.

Lighthouse retains its Beacon database across ordinary restarts and upgrades.
The supervisor checks the logical length of every regular file in the Beacon
directory, including sparse files. It checks before starting either process and
uses the disk guard's 60-second sampling interval while running. The saved
`--beacon-db-budget-mib` defaults to 2000 MiB and accepts 1 through 2278 MiB.
The upper bound leaves space for another budget's worth of sampled growth with
a full 3 GiB execution store under LitePulse's 8 GB combined guard.

When the Beacon directory exceeds its budget, the supervisor gives Lighthouse
one re-checkpoint attempt and waits for usage to drop below budget before starting
RPC again. If usage stays over budget, the stack stops and reports the observed
bytes in `supervisor.log`. Move retained files out of the Beacon directory and
run `service start`. Re-checkpointing requires a Beacon directory without links
or mounts. Ordinary Beacon restarts reuse cached peers.

The three logs under `logs/` use a sampled rotation threshold of 200 MiB per
file. The supervisor keeps one `NAME.1` copy and truncates an open log only when
it has one link. It records skipped rotations when space is low. A log can
grow beyond the threshold between samples or while rotation is skipped.
Output appended during a rotation can be lost between the copy and truncation.

The default JSON-RPC, Engine API and Beacon REST addresses are `127.0.0.1:8545`,
`127.0.0.1:8551` and `127.0.0.1:5052`. Fresh installs default to read-only RPC.
The shared Engine JWT is private. Lighthouse uses TCP and UDP for peers, with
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
balance carrying a verified block hash. With `--wait SECONDS`, its deadline
also bounds job queries and network operations. Stop unloads the stack until
the next login or explicit start. Uninstall withdraws the plist, waits for the
job to leave launchd and removes the programs. It keeps data, settings and
logs. A later install uses the saved settings with a newly supplied Lighthouse
binary.

Use `service uninstall --purge` to remove the managed root as well. The command
withdraws the plist before inspecting the GUI domain. It can be retried and
uses the root marker and job identity even when settings or generation links
are damaged. Purge removes links as directory entries and leaves their targets
alone. It refuses nested installation markers and mounted filesystems. The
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

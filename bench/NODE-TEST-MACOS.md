# LitePulse native Apple Silicon acceptance

Use a real Apple Silicon Mac. Record `sw_vers` and `uname -sm`. Run the signed-install gate on a clean
Apple Silicon user environment with macOS system utilities. A development build can qualify the
runtime separately. Signing, notarization and clean installation each require their own evidence.

The starting LitePulse main and v0.2.0 commit is `ce410963399ffb384d2be589d512048abbfb9814`. The Linux
qualification tool and runbook remain on [PR #45](https://github.com/TheDarkLightX/LitePulse/pull/45),
reviewed at `4586cbfebceab2f75d63c06c828e481c0c5c540c`. Fetch that commit into a separate checkout to use its
comparison driver. Use the [native build and package commands](../deploy/macos/README.md) and retain
the complete build, signing, architecture and dependency receipts.

## Isolated development session

Run from the committed port checkout in a logged-in desktop session. Use an approved runtime with
direct outbound PulseChain traffic. Keep Gatekeeper and the macOS firewall active and decline
requests to allow inbound traffic. All live requests must be public reads or ordinary peer traffic.
The only transaction request in the live run is the invalid local `0x00` test in C9.
Use `--no-transaction-relay` on all live qualification installs and upgrades. Exercise the
wallet-send opt-in separately with loopback-only fixtures.

~~~sh
umask 077
OUT=$(mktemp -d "${TMPDIR:-/tmp}/litepulse-mac-evidence.XXXXXX")
export LITEPULSE_MACOS_HOME="$OUT/isolated home"
export LITEPULSE_MACOS_INSTANCE="qual-$(date +%s)-$$"
mkdir -m 700 "$LITEPULSE_MACOS_HOME"
touch "$LITEPULSE_MACOS_HOME/outside-install"
PORT=28545
ENGINE=28551
BEACON=25052
P2P=29000
RPC="http://127.0.0.1:$PORT"
REST="http://127.0.0.1:$BEACON"
DOMAIN="gui/$(id -u)"
LABEL="io.github.thedarklightx.litepulse-$LITEPULSE_MACOS_INSTANCE"
STATE="$LITEPULSE_MACOS_HOME/Library/Application Support/LitePulse-$LITEPULSE_MACOS_INSTANCE"
{
  date -u
  uname -sm
  sw_vers
  df -h "$OUT"
  sysctl hw.memsize hw.logicalcpu
  /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate
  spctl --status
} > "$OUT/host.txt" 2>&1
~~~

Check the checkpoint and reference against their own HTTPS URLs. Save HTTP status and body. Check
TCP to at least the three bootstrap peers listed in PR #45 before starting live service. Record each
socket error or success separately. After startup, record established outbound connections, protocol
peer counts and discovery evidence. A TCP preflight proves only that TCP connected. Use the local
beacon peer endpoint and the node's logs plus `nettop -m udp -p LIGHTHOUSE_PID -L 1` where the host
permits it to observe discovery traffic. An unavailable diagnostic should identify which permission
or network policy prevented it.

~~~sh
curl --noproxy '*' --max-time 15 -fsS -D "$OUT/checkpoint-headers.txt" \
  https://checkpoint.pulsechain.com/eth/v1/node/version > "$OUT/checkpoint-version.json"
for route in eth/v2/debug/beacon/states/finalized eth/v2/beacon/blocks/finalized; do
  printf '%s\n' "$route"
  curl --noproxy '*' --max-time 15 --max-filesize 32768 --range 0-0 -sS \
    -H 'Accept: application/octet-stream' -o /dev/null \
    -w 'HTTP %{http_code} %{content_type}, received %{size_download} bytes\n' \
    "https://checkpoint.pulsechain.com/$route"
done > "$OUT/checkpoint-ssz-probe.txt" 2>&1
curl --noproxy '*' --max-time 15 -fsS -D "$OUT/reference-headers.txt" \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' \
  https://rpc.pulsechain.com > "$OUT/reference-chain.json"
for ip in 5.9.124.244 148.251.54.222 65.108.236.231; do
  nc -G 5 -zv "$ip" 30303
done > "$OUT/peer-tcp.txt" 2>&1
~~~

The SSZ probe can reach its byte limit when the server ignores Range. Use the HTTP status and content
type to diagnose reachability. During actual startup Lighthouse downloads the finalized state and
the block at the state's checkpoint slot.

Keep the reference client confined to the tester. The node itself uses the loopback Beacon REST
endpoint and the JWT-authenticated Engine API. At readiness save `/eth/v1/node/version`,
`/eth/v1/node/syncing`, `/eth/v1/node/peer_count` and `/eth/v1/beacon/headers/finalized` from
`$REST`. Compare the checkpoint slot/root and timestamp with the boot log and the local beacon's
advancing finalized head. Save both programs' logs, JWT file mode, the unauthenticated Engine HTTP
refusal, and a successful `engine_exchangeCapabilities` using a fresh HS256 token generated locally
from that file. Keep the JWT and bearer token out of the receipts. Filesystem and RPC evidence can be
gathered without a packet capture.

## Service and reference checks

For the signed package, use the invocation below with the actual publisher Team ID. For development,
use the build's LitePulse binary with `service install --lighthouse /path/to/payload/lighthouse` and the
same service options and wait bound. Record the install form in the result.

~~~sh
sh deploy/install-macos.sh "$DMG" "$LITEPULSE_TEAM_ID" --no-transaction-relay --dry-run \
  --listen "127.0.0.1:$PORT" --engine-port "$ENGINE" --beacon-port "$BEACON" --p2p-port "$P2P" \
  > "$OUT/install-preview.txt" 2>&1
date +%s > "$OUT/install-started"
/usr/bin/time -p sh deploy/install-macos.sh "$DMG" "$LITEPULSE_TEAM_ID" --no-transaction-relay \
  --listen "127.0.0.1:$PORT" --engine-port "$ENGINE" --beacon-port "$BEACON" --p2p-port "$P2P" \
  > "$OUT/install.txt" 2>&1
lp="$STATE/bin/litepulse"
"$lp" service status > "$OUT/first-verified-balance.txt" 2>&1
stat -f '%Lp' "$STATE/data/jwt.hex" > "$OUT/jwt-mode.txt"
lsof -nP -iTCP -sTCP:LISTEN > "$OUT/listeners.txt"
~~~

Keep the command exit codes alongside the output. In the listener snapshot, confirm that the three
RPC ports bind to loopback. From a non-loopback address of the Mac try each port with `nc -G 3 -z`.
Record refusal or timeout for each, including active IPv6 interfaces. Where an authorized second
host is available, repeat against the Mac's LAN address. Recheck the firewall state before and after.
Lighthouse's P2P sockets need network access for discovery and outbound handshakes.

During readiness polls and after each lifecycle event, save `/ready`, `/api/status` and
`/metrics`. Capture `ps -o pid,ppid,rss,etime,comm -p PID` for both native processes at regular
intervals, and `du -sm "$STATE/data/lighthouse" "$STATE/data/litepulse"`. Report the maximum
**sampled** RSS in KiB and total runtime and disk size. Save the per-label `launchctl print` output.
A 75-minute wait bound matches PR #45. Use the final readiness blockers, logs, peer counts and
checkpoint results to distinguish a timeout, a host restriction and a defect.

Use `bench/macos_reference.py` with the pinned PR checkout to save the raw comparison replies.
Run round 2 at least ten minutes after round 1 starts. On a reorg keep the old receipts and repeat
the round at another common canonical block. The driver keeps the PR's result comparison and marks
required empty or unavailable samples as BLOCKED. Preserve all C7 response bodies. C6 needs both
successful 32-byte ERC-20 responses from the same contract at the pinned block. The PR’s fixture
search includes Transfer logs, and its fee-history rule arbitrates reward-only differences with
go-ethereum’s percentile calculation. Retain those notes alongside the raw replies.

The grader loads the comparison driver from a clean export of the pinned commit, checks every
exported file against the commit's blobs and refuses any driver module loaded from elsewhere, so
local edits in `$PR_CHECKOUT` cannot change it. Around the C9 request each round reads the RPC
agent's pid, the program that pid runs and the arguments of the install generation it runs, and
requires the same process, the compared listen address and `--no-transaction-relay` before and
after. Round 2 needs a round 1 that passed every check, a new shared block, and a start no earlier
than 600 seconds after round 1's recorded start, the spacing of `bench/NODE-TEST-0.2.0.md` at the
pinned commit. The block below runs in a subshell. Each step ends it on failure, and the subshell's
exit status is the failing step's, recorded in `$OUT/rounds.exit`.

~~~sh
(
  set -eu
  grade() {
    python3 bench/macos_reference.py --pr-checkout "$PR_CHECKOUT" --port "$PORT" --out "$OUT" "$@"
  }
  grade --rpc-target "$DOMAIN/$LABEL.rpc" --round round-1 > "$OUT/round-1.log" 2>&1 || exit
  # The recorded start has a fraction; the added second covers the part cut by `cut`.
  next=$(( $(cut -d. -f1 "$OUT/round-1.started") + 600 + 1 ))
  now=$(date +%s)
  [ "$now" -ge "$next" ] || sleep $(( next - now )) || exit
  grade --rpc-target "$DOMAIN/$LABEL.rpc" --round round-2 > "$OUT/round-2.log" 2>&1 || exit
  "$lp" service restart > "$OUT/restart.txt" 2>&1 || exit
  "$lp" service status --wait 4500 >> "$OUT/restart.txt" 2>&1 || exit
  grade --restart-from "$OUT/round-2.jsonl" > "$OUT/restart-balances.log" 2>&1 || exit
)
echo $? > "$OUT/rounds.exit"
~~~

Also save the dashboard HTML (with `Accept: text/html`), the readiness JSON and the metrics response.
Check the dashboard title, `ready: true`, and text metrics. Exercise the remaining service behaviors:

1. Repeat the install with the identical package and options. Check that both services can answer
   again and that the service record and JWT were preserved. Record only a same/different verdict
   for the JWT.
2. Stop both agents and verify that both disappear from this launchd domain. Start them again. For
   the unavailable test, boot out only `$DOMAIN/$LABEL.beacon` while the RPC agent runs. Save the
   readiness blocker and the eventual unavailable response to a verified latest-state read. Let the
   existing freshness window expire. Start the beacon again with `service start`.
3. For the crash test, read the RPC PID from `launchctl print "$DOMAIN/$LABEL.rpc"`. Confirm its
   executable and UID belong to the isolated instance, then send SIGKILL to that PID only.
   Compare the old and new PIDs, restart time and post-recovery readiness. Preserve both crash and
   recovery receipts.
4. Save both logs with `service logs` and record the installed paths before cleanup. Run
   `service uninstall`, verify the agents and executables are gone and the data and sentinel remain.
   Use the original local build executable or the verified mounted image for `service uninstall --purge`.
   Confirm `$STATE` and both plists are gone and the sentinel remains. Retain `$OUT` with receipts.

| Check | Evidence for PASS |
|---|---|
| C1 install | Both plists preview. Signed image verifies and both native agents load. The install reports a verified balance. |
| C2 readiness | HTTP 200, in time, with a current local checkpoint and serving peers. |
| C3 chain | Chain ID `0x171` and network version `369` match the reference in both rounds. |
| C4 balances and nonces | Successful matching results at the shared canonical hash in both rounds. |
| C5 code and storage | Successful matching contract code and slots 0, 1 and 2 in both rounds. |
| C6 ERC-20 calls | Matching successful totalSupply and balanceOf at one contract in each round. |
| C7 blocks, receipts and logs | Same canonical block hash and state root, and matching successful results for every C7 method, including transaction and receipt lookups. A key the reference returns that LitePulse omits is a FAIL, except Erigon's `totalDifficulty`. A block without transactions is BLOCKED. Retained raw replies. |
| C8 fees | Matching fee history in both rounds, with any reward-only difference checked by the pinned PR's go-ethereum rule. |
| C9 invalid transaction | Local call with `0x00` returns error -32000 `unsupported transaction type 0x0`, and the loaded RPC agent's arguments include `--no-transaction-relay`. |
| C10 surface | Dashboard, status JSON with readiness true, and text metrics. |
| C11 restart | Both agents restart, recover readiness, and three previous sample addresses match at a fresh shared canonical hash. |

Report PASS, FAIL or BLOCKED for every row, with file names, round counts, elapsed times and the
reason for each block. Record signed installation, launchd cleanup, offline behavior, crash recovery,
non-loopback reachability and the native Apple Silicon build as additional rows.

## Deterministic lifecycle regression

Run `python3.12 -B bench/macos_lifecycle_model.py` for the launchd model. Its
state space is finite, so by default the search runs until no state is left
unexplored and reports `"closed": true`. `--depth N` bounds the trace length
instead. It reports the shortest legacy restart trace, the patched replay, the
states and edges explored, and the representative restart, child exit, handled
rollback and interrupted-install retry traces.
The Rust tests exercise the unload wait against simulated launchd replies.

On the disposable live instance, save the first Lighthouse child's command line,
the launcher and child PIDs, and the device and inode of the warmed Beacon store
before and after an upgrade and restart. The generated Mac LaunchAgent keeps the
store across restarts and upgrades and re-checkpoints only once it passes the
saved Beacon budget. The stock Linux launcher retains its existing sampled
re-checkpoint policy.

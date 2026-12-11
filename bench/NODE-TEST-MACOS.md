# LitePulse native Apple Silicon acceptance

Use a real Apple Silicon Mac. Record `sw_vers` and `uname -sm`. Run the signed-install gate on a clean
Apple Silicon user environment with macOS system utilities. A development build can qualify the
runtime separately. Signing, notarization and clean installation each require their own evidence.

The starting LitePulse main and v0.2.0 commit is `ce410963399ffb384d2be589d512048abbfb9814`. The Linux
qualification tool and runbook remain on [PR #45](https://github.com/TheDarkLightX/LitePulse/pull/45),
reviewed at `4586cbfebceab2f75d63c06c828e481c0c5c540c`. Fetch that commit into a separate checkout to use its
comparison driver. Use the [native build and package commands](../deploy/macos/README.md) and retain
the complete build, signing, architecture and dependency receipts.

## Disposable desktop account

Run from the committed port checkout in a disposable account logged in to the desktop.
Start with the account's fixed LitePulse root and LaunchAgent absent. Use an approved runtime with
direct outbound PulseChain traffic. Keep Gatekeeper and the macOS firewall active and decline
requests to allow inbound traffic. All live requests must be public reads or ordinary peer traffic.
The only transaction request in the live run is the invalid local `0x00` test in C9.
Use `--no-transaction-relay` on all live qualification installs and upgrades. Exercise the
wallet-send opt-in separately with loopback-only fixtures.

~~~sh
umask 077
OUT=$(mktemp -d "${TMPDIR:-/tmp}/litepulse-mac-evidence.XXXXXX")
unset LITEPULSE_MACOS_HOME LITEPULSE_MACOS_INSTANCE
touch "$OUT/outside-install"
PORT=28545
ENGINE=28551
BEACON=25052
P2P=29000
RPC="http://127.0.0.1:$PORT"
REST="http://127.0.0.1:$BEACON"
DOMAIN="gui/$(id -u)"
LABEL="io.github.thedarklightx.litepulse"
STATE="$HOME/Library/Application Support/LitePulse"
{
  date -u
  uname -sm
  sw_vers
  dscl . -read "/Users/$(id -un)" NFSHomeDirectory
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
**sampled** RSS in KiB and total runtime and disk size. Save `launchctl print "$DOMAIN/$LABEL"` and note the supervisor PID and both child PIDs.
A 75-minute wait bound matches PR #45. Use the final readiness blockers, logs, peer counts and
checkpoint results to distinguish a timeout, a host restriction and a defect.

Use `bench/macos_reference.py` with the pinned PR checkout to save the raw comparison replies.
Run round 2 at least ten minutes after round 1 starts. On a reorg keep the old receipts and repeat
the round at another common canonical block. The driver keeps the PR's result comparison and marks
required empty or unavailable samples as BLOCKED. Preserve all C7 response bodies. C6 needs both
successful 32-byte ERC-20 responses from the same contract at the pinned block. The PR’s fixture
search includes Transfer logs, and its fee-history rule arbitrates reward-only differences with
go-ethereum’s percentile calculation. Retain those notes alongside the raw replies.

The grader loads the comparison driver in an isolated interpreter from the pinned
commit's verified export. C7 uses the selection replies' hash, height, state root
and transaction roster to check the returned block and transaction identities.
Around C9 it records the actual socket listener's PID, executable, live argument
vector and supervisor. Both snapshots must identify the same process at the
compared address with `--no-transaction-relay`.

Round 2 requires a passing round 1, a new common height and the ten-minute
spacing from the pinned runbook. The grader can wait for that spacing. The exit
trap records the subshell's status in `$OUT/rounds.exit` and returns it.

~~~sh
(
  set -eu
  trap 'rc=$?; trap - 0; printf "%s\n" "$rc" > "$OUT/rounds.exit" || { [ "$rc" -ne 0 ] || rc=1; }; exit "$rc"' 0
  grade() {
    python3 -I -S -B bench/macos_reference.py --pr-checkout "$PR_CHECKOUT" --port "$PORT" --out "$OUT" "$@"
  }
  grade --round round-1 > "$OUT/round-1.log" 2>&1 || exit
  grade --round round-2 --wait-for-spacing > "$OUT/round-2.log" 2>&1 || exit
  "$lp" service restart > "$OUT/restart.txt" 2>&1 || exit
  "$lp" service status --wait 4500 >> "$OUT/restart.txt" 2>&1 || exit
  grade --restart-from "$OUT/round-2.jsonl" > "$OUT/restart-balances.log" 2>&1 || exit
)
~~~

Also save the dashboard HTML (with `Accept: text/html`), the readiness JSON and the metrics response.
Check the dashboard title, `ready: true`, and text metrics. Exercise the remaining service behaviors:

1. Repeat the install with the same package and options. Save `state.json` before
   and after. Check that each install answers `/ready` and that the saved network,
   ports, relay setting and JWT survive. Record only a same/different verdict for
   the JWT.
2. Stop the LaunchAgent and verify that the job and both listeners are gone.
   Start it and wait for recovery. Exercise prolonged Beacon unavailability
   with the loopback fixtures. Save the readiness blocker and an unavailable
   result for a verified latest-state read after the freshness window expires.
3. Capture the RPC listener PID with `lsof` and confirm its executable and
   parent supervisor belong to this account's install. Send SIGKILL to that RPC
   PID only. Save launchd and listener evidence before and after the stack
   restarts and check that it recovers readiness.
4. Save the service logs and installed paths. Run `service uninstall` and
   verify that the job, plist and executables are gone and the data remain.
   Run `service uninstall --purge` using the original build executable or a
   verified mounted image. Confirm the fixed root and plist are gone and
   `$OUT/outside-install` remains. Retain the receipts.

| Check | Evidence for PASS |
|---|---|
| C1 install | One plist previews. Signed image verifies and the LaunchAgent proves serving. The install reports a verified balance. |
| C2 readiness | HTTP 200, in time, with a current local checkpoint and serving peers. |
| C3 chain | Chain ID `0x171` and network version `369` match the reference in both rounds. |
| C4 balances and nonces | Successful matching results at the shared canonical hash in both rounds. |
| C5 code and storage | Successful matching contract code and slots 0, 1 and 2 in both rounds. |
| C6 ERC-20 calls | Matching successful totalSupply and balanceOf at one contract in each round. |
| C7 blocks, receipts and logs | Matching selected block hash, height and state root, and matching results bound to each C7 request. A key the reference returns that LitePulse omits is a FAIL, except Erigon's `totalDifficulty`. A block without transactions is BLOCKED. Retained raw replies. |
| C8 fees | Matching fee history in both rounds, with any reward-only difference checked by the pinned PR's go-ethereum rule. |
| C9 invalid transaction | Local call with `0x00` returns error -32000 `unsupported transaction type 0x0`, and the same listener's live arguments before and after include `--no-transaction-relay`. |
| C10 surface | Dashboard, status JSON with readiness true, and text metrics. |
| C11 restart | The stack restarts and recovers readiness, and three previous sample addresses match at a fresh shared canonical hash. |

Report PASS, FAIL or BLOCKED for every row, with file names, round counts, elapsed times and the
reason for each block. Record signed installation, launchd cleanup, offline behavior, crash recovery,
non-loopback reachability and the native Apple Silicon build as additional rows.

## Deterministic lifecycle regression

The [finite lifecycle specification](macos_lifecycle_model.zal) describes the
commit record, current generation, single supervisor and retryable withdrawal.
Run the workspace tests for filesystem ownership, the activation lease, listener
response checks, and rotation of a linked log.

On the disposable Mac, save the first Lighthouse command line, supervisor and
child PIDs, and the device and inode of the warmed Beacon store before and after
an upgrade and restart. Check that the store is kept below budget and that an
over-budget re-checkpoint either returns under budget or parks the job with a
diagnostic. Exercise an interrupted upgrade on the disposable account and verify
that the next service command restores the last verified generation.

# LitePulse 0.2.0: final node test

## Goal

This runbook is written for an agent or a person running the test unattended on a fresh Linux machine.

Install the **published** LitePulse v0.2.0 the way a new user would, run it as a PulseChain mainnet node, and
check that its answers are right. Report each check as PASS, FAIL or BLOCKED, with the raw output saved. LitePulse is
ready to launch only if every check passes and nothing returns a wrong answer.

- Repository: https://github.com/TheDarkLightX/LitePulse (public, Apache-2.0)
- Release: https://github.com/TheDarkLightX/LitePulse/releases/tag/v0.2.0 (tag on commit `ce41096`)
- Quick start: `crates/litepulse/QUICKSTART.md`. Service reference: `crates/litepulse/README.md`.

## Where to run it

LitePulse needs **direct** outbound connections to PulseChain peers: TCP and UDP to port 30303 and others. Many
cloud sandboxes allow only HTTPS through a proxy, and there LitePulse can't find peers. Either:

- **GitHub Actions (recommended):** push any branch named `node-test/...`. The
  [Node test workflow](../.github/workflows/node-test.yml) runs these steps against the published release on a
  fresh Ubuntu runner with systemd, and uploads the results as an artifact. On main, it can also be started
  from the Actions tab.
- **A Linux machine or VM** with direct outbound network access, following the steps one at a time or with
  `bench/node_test.py` (Python 3, standard library only).

## Rules

1. **Don't change LitePulse.** Use the published installer and binaries. If something fails, record it; don't
   patch it. A workaround is allowed only for a limit of the test machine, such as missing systemd (see the fallback).
2. **No money.** Never send a transaction that could spend funds. Only the deliberately invalid
   `eth_sendRawTransaction` in check C9 is allowed.
3. **Outbound only.** Don't open inbound ports or expose port 8545. LitePulse listens on 127.0.0.1.
4. **Tell environment from product.** If the sandbox blocks the network LitePulse needs (outbound TCP to port 30303
   and other peer ports, UDP for discovery, HTTPS to checkpoint.pulsechain.com), mark the affected checks BLOCKED,
   say what was blocked, and stop. That is not a LitePulse failure.
5. **Save everything** under one folder, `$OUT` (for example `~/litepulse-final-test`): commands, outputs and logs.
6. **Clean up at the end** (step 6), also after a failure.

## Requirements

- Linux on x86-64 or arm64. systemd is preferred; without it, use the fallback.
- `curl`, `tar`, `sha256sum`, `perl` and `jq`. Install `jq` if it is missing; it is only for reading results.
- About 4 GB of free disk and 2 GB of RAM. lighthouse's database is capped at 2,000 MB by the installer's
  `LH_DB_BUDGET_MB`, and LitePulse's peak memory was 76.0 MB in conformance run 47563225083.

## Step 0: environment probe (2 minutes)

Record `uname -a`, `nproc`, `free -m`, `df -h ~`, `systemctl --version` (or its absence) and `ps -p 1 -o comm=`.
Then check outbound reach:

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://checkpoint.pulsechain.com/eth/v1/node/version
curl -sS -o /dev/null -w '%{http_code}\n' https://rpc.pulsechain.com -X POST \
  -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
```

`rpc.pulsechain.com` is the **reference node** for comparisons. It is PulseChain's public full-node RPC, used here
only as a test oracle. If either request fails, report BLOCKED and stop.

The HTTPS checks can pass through a proxy even when direct peer sockets are blocked. Before installing,
check TCP against three [Go-Pulse mainnet bootstrap endpoints](https://gitlab.com/pulsechaincom/go-pulse/-/blob/f1426c51/params/bootnodes.go).
This opens an outbound TCP connection only; it sends no application data.

```sh
perl -MIO::Socket::INET -MErrno=ENETUNREACH,EACCES,EPERM -e '
  my ($ok, $blocked) = (0, 0);
  for my $ip (@ARGV) {
    my $s = IO::Socket::INET->new(PeerAddr => $ip, PeerPort => 30303,
                                 Proto => "tcp", Timeout => 5);
    if ($s) { print "$ip:30303 connected\n"; ++$ok; close $s; next; }
    my ($n, $msg) = (0 + $!, "$!");
    print "$ip:30303 errno=$n $msg\n";
    ++$blocked if $n == ENETUNREACH || $n == EACCES || $n == EPERM;
  }
  exit($ok ? 0 : $blocked == @ARGV ? 2 : 1);
' 5.9.124.244 148.251.54.222 65.108.236.231 > "$OUT/peer-preflight.txt" 2>&1
rc=$?
cat "$OUT/peer-preflight.txt"
printf 'peer_preflight_exit=%s\n' "$rc" >> "$OUT/peer-preflight.txt"
```

From a checkout of the repository, `python3 bench/node_test.py preflight` runs the same check against every
mainnet bootnode in the vendored `params/bootnodes.go`, with go-pulse's 15 s dial timeout, and uses the same exit
codes.

Exit 2 is **BLOCKED**: the machine rejected direct peer networking. Stop before installation. Exit 1 is
inconclusive: a peer can be offline or can decline TCP. Check the runner's network policy or use known live
PulseChain peers before deciding. Exit 0 confirms TCP reach to at least one endpoint, not protocol handshakes,
UDP discovery, or peer readiness. Do not open inbound ports to make this pass.

## Step 1: install

With systemd, run the documented one-line installer as a normal user, so it creates user services:

```sh
curl -fsSL https://raw.githubusercontent.com/TheDarkLightX/LitePulse/main/deploy/install.sh -o "$OUT/install.sh" || exit 1
sh "$OUT/install.sh" --dry-run > "$OUT/install-dry-run.txt" 2>&1
rc=$?; printf 'installer_exit=%s\n' "$rc" >> "$OUT/install-dry-run.txt"
cat "$OUT/install-dry-run.txt"; [ "$rc" -eq 0 ] || exit "$rc"
LITEPULSE_WAIT=4500 sh "$OUT/install.sh" > "$OUT/install.txt" 2>&1   # 75 minutes: the step 2 bound
rc=$?; printf 'installer_exit=%s\n' "$rc" >> "$OUT/install.txt"
cat "$OUT/install.txt"; [ "$rc" -eq 0 ] || exit "$rc"
```

The second command waits until LitePulse answers a balance read it has verified. `LITEPULSE_WAIT` bounds that
wait by step 2's time bound, so an unattended run always goes on to save its status and clean up. If the install
exits non-zero because the wait ran out while both services are still running, continue with step 2's timeout
report, then step 6.

**C1 install:** PASS if the dry run exits 0 and prints two unit files, and the install exits 0 after reporting a
verified balance. Record the elapsed time from the install command to its exit. To follow progress without
losing the installer's exit code, use `tail -f "$OUT/install.txt"` in a separate terminal.

### Fallback without systemd

A real service install needs systemd. Use the branch's updated wrapper with `--dry-run` to render and save
both unit files without starting anything, then run the same release programs in the foreground. If using the
v0.2.0-tagged wrapper, its dry run also refuses without systemd; after verifying and unpacking both archives,
get the same preview with `"$LP" service install --lighthouse "$PWD/lighthouse" --dry-run` instead.

The binaries below are Linux binaries. On an Apple Silicon Mac, use an ARM64 Linux VM with outbound peer TCP
and UDP discovery; rerun Step 0 inside the guest. A native macOS build is a separate test and cannot qualify the
published Linux installer.

```sh
V=v0.2.0; A=$(uname -m | sed 's/amd64/x86_64/;s/arm64/aarch64/')
mkdir -p $OUT/run && cd $OUT/run
curl -fsSLO https://github.com/TheDarkLightX/LitePulse/releases/download/$V/litepulse-$V-$A-unknown-linux-musl.tar.gz
curl -fsSLO https://github.com/TheDarkLightX/LitePulse/releases/download/$V/litepulse-$V-$A-unknown-linux-musl.tar.gz.sha256
sha256sum -c litepulse-$V-$A-unknown-linux-musl.tar.gz.sha256          # must print OK
tar xzf litepulse-$V-$A-unknown-linux-musl.tar.gz
LP=$PWD/litepulse-$V-$A-unknown-linux-musl/litepulse
# lighthouse-pulse v2.5.1: read the URL and SHA-256 for your architecture from deploy/install.sh at tag v0.2.0
# (LIGHTHOUSE_BASE, LIGHTHOUSE_SHA256_*). Download, check the hash, unpack.
curl -fsSLO https://raw.githubusercontent.com/TheDarkLightX/LitePulse/v0.2.0/deploy/consensus/lighthouse-run.sh
openssl rand -hex 32 > jwt.hex
LH_BINARY=$PWD/lighthouse LH_NETWORK=pulsechain LH_CHECKPOINT_URL=https://checkpoint.pulsechain.com \
LH_EXECUTION_ENDPOINT=http://127.0.0.1:8551 LH_JWT=$PWD/jwt.hex LH_HTTP_ADDRESS=127.0.0.1 LH_HTTP_PORT=5052 \
LH_P2P_PORT=9000 LH_FRESH_START=true LH_DB_BUDGET_MB=2000 LH_DATADIR=$PWD/lighthouse-data \
LH_CHECK_SECONDS=300 CL_TARGET_PEERS=50 LIGHTHOUSE_EXTRA_FLAGS='--disable-deposit-contract-sync --disable-upnp' \
  nohup sh lighthouse-run.sh > $OUT/lighthouse.log 2>&1 &
nohup "$LP" --network pulsechain --listen 127.0.0.1:8545 --beacon http://127.0.0.1:5052 \
  --datadir $PWD/litepulse-data --disk.watch $PWD/lighthouse-data \
  --authrpc.listen 127.0.0.1:8551 --authrpc.jwtsecret $PWD/jwt.hex > $OUT/litepulse.log 2>&1 &
```

Compare these settings with the two units in `install-dry-run.txt`, adapting paths to the scratch directory.
Keep `--disable-upnp` in the foreground test so it does not request inbound port mappings. For C1 in the fallback: PASS if both checksums
match and both processes keep running.

## Step 2: wait for readiness

Poll `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8545/ready` every 30 s until it returns 200. Every 5
minutes, save `curl -s http://127.0.0.1:8545/api/status` to `$OUT/status-<minute>.json`.

**Time bound: 75 minutes, adjustable.** The longest recorded time from start to the first verified read is 3,358 s
(56 min, conformance run 47563225083). The 0.2.0 dial measurements averaged 200.5 s. The remaining ~19 minutes are an
allowance, not a measurement. If the bound passes, don't call it a failure yet: save the last status. Its blockers and
next steps say what LitePulse is waiting for, usually peers that serve state. Report it as **C2 TIMEOUT** with that
status.

**C2 ready:** PASS if `/ready` returns 200 within the bound. Record the minutes it took.

## Step 3: correctness against the reference node

Compare answers at one **shared block hash**, not just the same height:

1. Start at `N` = LitePulse's `eth_blockNumber`, minus 2. Fetch block `N` from both endpoints and save both
   replies. Proceed only when both report the same non-null hash `H` and state root. If the hashes differ,
   choose an earlier common block inside LitePulse's recent window or retry after the heads converge.
   If the hashes match but the state roots differ, save both replies and record a C7 failure.
2. Fetch the full transactions by `H` from LitePulse. Take up to 10 sender addresses, up to 10 recipient
   addresses, and up to 5 recipients that are contracts (`eth_getCode` not `0x` at the reference).
3. At that same block, pick at least one ERC-20 contract for which the reference returns a 32-byte result
   from both calls in C6. A contract can have code without implementing ERC-20. Record the address,
   calldata and reference results before grading LitePulse.

`python3 bench/node_test.py compare --round round-1` runs this whole step with these rules and saves every
pair of replies.

Use `{"blockHash":H,"requireCanonical":true}` for state reads and calls where both endpoints support it.
For methods that require a number, or if the reference does not support the hash selector, use the same
hex `N` on both endpoints, never `latest`. Recheck block `N` on both endpoints after each round. If either
canonical hash has changed or cannot be confirmed, save the replies separately and retry the round
before scoring it. Keep both endpoints' raw JSON replies; compare the RPC result, not the envelope.

| Check | Requests | PASS when |
|---|---|---|
| C3 chain | `eth_chainId`, `net_version` | `0x171` / `369`, equal to the reference |
| C4 balances, nonces | `eth_getBalance`, `eth_getTransactionCount` for every sampled address at `N` | every result identical |
| C5 code, storage | `eth_getCode` for each contract; `eth_getStorageAt` slots `0x0`, `0x1` and `0x2` | identical |
| C6 calls | At the shared block, `eth_call` with `data` = `0x18160ddd` (`totalSupply()`) and with `data` = `0x70a08231` plus a 32-byte-padded sampled address (`balanceOf`) | Both successful results match the reference for at least one ERC-20 fixture. Report expected reverts separately; matching errors cannot pass C6. |
| C7 blocks, receipts, logs | `eth_getBlockByNumber [N,false]`, `eth_getBlockByHash`, `eth_getTransactionByHash` and `eth_getTransactionReceipt` for 5 transactions in `N`, `eth_getBlockReceipts [N]`, `eth_getLogs {fromBlock:N-5,toBlock:N}` | identical (compare the canonical JSON: `jq -S`) |
| C8 fees | `eth_feeHistory [5, N, [25,50,75]]` | identical; where only `reward` differs, LitePulse matches go-ethereum's percentile rule recomputed from the reference's block and receipts (the reference runs Erigon, which can differ) |
| C9 invalid send | `eth_sendRawTransaction ["0x00"]` | an error, never a transaction hash |

Write `$OUT/compare.txt`: one line per request with `same`, `different` or `unavailable`.

- **`different` is a FAIL.** Save both full replies.
- **`unavailable`** means LitePulse refused with a `-32000` error, for example data outside its recent window or
  no free peer. It is not a wrong answer. Ask once more after 30 s and count it. Report the refusal messages.
- Large `eth_getLogs` ranges are allowed to be refused.

Repeat step 3 one more time with a new `N`, at least 10 minutes later.

## Step 4: dashboard and status

- **C10:** `http://127.0.0.1:8545/` with `Accept: text/html` returns the dashboard page (HTML, title `LitePulse`).
  `/api/status` parses as JSON and shows readiness true. `/metrics` returns text.
- If a headless browser is available, take a screenshot of the dashboard and save it.

## Step 5: restart

- **C11:** restart both services: `systemctl --user restart litepulse-lighthouse litepulse`, or in the fallback stop
  and start both processes. Wait for `/ready` within the same bound, then repeat C4 for three addresses at a new
  `N`. PASS if it is ready again and the answers are identical at a shared block hash, checked as in Step 3.
- Record LitePulse's peak memory: `VmHWM` from `/proc/<pid>/status`, or systemd's `MemoryPeak`.

## Step 6: clean up (always)

- With systemd: `litepulse service uninstall --purge` (or `~/.local/bin/litepulse service uninstall --purge`).
  Then confirm the units and `~/.local/share/litepulse` are gone.
- In the fallback: stop both processes and delete `$OUT/run` after saving the logs.
- Keep `$OUT` and its results; delete everything else the test created.

## Report

Reply with:

1. **Verdict:** READY TO LAUNCH (every check PASS) / NOT READY (list the FAILs) / BLOCKED (environment).
2. A table with C1 to C11: result, one-line evidence and the file name in `$OUT`.
3. The numbers: minutes to ready (C2, C11); counts of `same`, `different` and `unavailable` in each comparison
   round; peak memory.
4. Every `different` pair in full, and every refusal message.
5. The environment probe from step 0, and anything confusing in the install or the docs a new user would trip on.

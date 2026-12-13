#!/bin/sh
# Runs lighthouse-pulse's beacon node with a bounded database.
#
# In RPC mode, keep the checkpoint database. v2.5.1 also backfills history.
# Re-checkpointing before that finishes makes it download the same blocks
# forever (#54). Stop on a storage limit and require operator intervention.
# Never infer permission to delete data from a legacy LH_FRESH_START setting.
#
# lighthouse-pulse v2.5.1 panics on some discv5 records circulating on the
# network, which shuts the beacon node down. The addresses of connected
# outbound peers are saved every 10 s; when lighthouse exits on its own it is
# restarted here on its existing database (no re-checkpoint) with discovery
# disabled, dialing those peers. Once fewer than LH_MIN_PEERS remain, it is
# restarted with discovery on to find new ones.
#
# The LH_* settings below default to the Compose stack's layout; the
# `litepulse service` units set them for a local install.
set -u

LIGHTHOUSE=${LH_BINARY:-lighthouse}
DATADIR=${LH_DATADIR:-/blockchain/consensus/lighthouse}
NETWORK=${LH_NETWORK:-pulsechain}
CHECKPOINT=${LH_CHECKPOINT_URL:-https://checkpoint.pulsechain.com}
EXECUTION=${LH_EXECUTION_ENDPOINT:-http://execution:8551}
JWT=${LH_JWT:-/blockchain/jwt.hex}
HTTP_ADDRESS=${LH_HTTP_ADDRESS:-0.0.0.0}
HTTP_PORT=${LH_HTTP_PORT:-3500}
P2P_PORT=${LH_P2P_PORT:-13000}
PEERS=$DATADIR/known-peers.txt
MODE=${LH_MODE:-rpc}
WRITE_MB=${LH_WRITE_BUDGET_MB:-0}
RANGE_SECONDS=${LH_RANGE_SECONDS:-0}
STOP_FILE=$DATADIR/litepulse-storage-stop
BUDGET_MB=${LH_DB_BUDGET_MB:-0}
CHECK=${LH_CHECK_SECONDS:-300}
MIN_PEERS=${LH_MIN_PEERS:-3}

# api PATH prints the body of GET http://127.0.0.1:$HTTP_PORT PATH (the image has
# no curl or wget).
api() {
  perl -MIO::Socket::INET -e '
    alarm 10;
    my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$ARGV[1]", Timeout => 5) or exit 1;
    print $s "GET $ARGV[0] HTTP/1.0\r\nHost: localhost\r\n\r\n";
    local $/; my $r = <$s> // ""; $r =~ s/^.*?\r\n\r\n//s; print $r;' "$1" "$HTTP_PORT" 2>/dev/null
}

# save_peers merges the connected outbound peers into $PEERS (newest first,
# at most 64; "<peer id> <multiaddr>" per line). The file is left unchanged
# when no peer is connected.
save_peers() {
  api "/eth/v1/node/peers?state=connected&direction=outbound" | perl -e '
    my $f = shift; my $j = do { local $/; <STDIN> // "" };
    my (@out, %seen);
    while ($j =~ /\{[^{}]*\}/g) {
      my $o = $&;
      my ($id) = $o =~ /"peer_id":"([^"]+)"/;
      my ($a) = $o =~ /"last_seen_p2p_address":"([^"]+)"/;
      next unless $id && $a && !$seen{$id}++;
      $a .= "/p2p/$id" unless $a =~ m{/p2p/};
      push @out, "$id $a";
    }
    exit 0 unless @out;
    my @previous;
    if (open my $in, "<", $f) {
      while (<$in>) { chomp; push @previous, $_; my ($id) = split / /; push @out, $_ if $id && !$seen{$id}++ }
    }
    splice @out, 64 if @out > 64;
    exit 0 if join("\n", @out) eq join("\n", @previous);
    open my $w, ">", "$f.tmp" or exit 1;
    print $w "$_\n" for @out;
    close $w; rename "$f.tmp", $f;' "$PEERS"
}

peer_count() {
  api /eth/v1/node/peer_count | sed -n 's/.*"connected":"\([0-9]*\)".*/\1/p'
}

# systemd treats exit 78 as terminal. Docker's unless-stopped also restarts
# successful exits, so in that mode park only the wrapper until explicitly
# stopped. The health check and the marker survive a container recreation.
storage_stop() {
  echo "lighthouse-run: $1. Lighthouse stopped, database preserved. RPC will go stale." >&2
  echo "lighthouse-run: review limits, then clear $STOP_FILE and restart." >&2
  if [ -n "$pid" ]; then
    kill -TERM "$pid" 2>/dev/null
    wait "$pid"
    pid=""
  fi
  if [ "${LH_RESTART_POLICY:-no}" = unless-stopped ]; then
    : > /tmp/litepulse-lighthouse-stopped
    while :; do sleep 3600 & wait $!; done
  fi
  exit 78
}

trip_limit() {
  printf '%s\n' "$1" > "$STOP_FILE" || echo "Cannot record stop in $STOP_FILE" >&2
  storage_stop "$1"
}

check_size() {
  [ "$BUDGET_MB" -gt 0 ] && [ -d "$DATADIR/beacon" ] || return 0
  usage=$(du -sm "$DATADIR/beacon") || storage_stop "cannot measure beacon database"
  used=${usage%%[[:space:]]*}
  [ "$used" -le "$BUDGET_MB" ] || trip_limit "database $used MiB exceeds LH_DB_BUDGET_MB=$BUDGET_MB"
}

# Linux accounts for reaped children in the parent. Count the live child
# separately. This measures process I/O, not physical NAND wear.
write_bytes() {
  while read -r field value; do
    if [ "$field" = write_bytes: ]; then echo "$value"; return 0; fi
  done < "/proc/$1/io"
  return 1
}

check_writes() {
  [ "$WRITE_MB" -gt 0 ] || return 0
  total=$(write_bytes "$$") || storage_stop "cannot read launcher I/O"
  if [ -n "$pid" ]; then
    if ! live=$(write_bytes "$pid"); then
      kill -0 "$pid" 2>/dev/null || return 0
      storage_stop "cannot read Lighthouse I/O"
    fi
    total=$((total + live))
  fi
  [ "$total" -lt "$((WRITE_MB * 1048576))" ] || trip_limit "write_bytes=$total reached LH_WRITE_BUDGET_MB=$WRITE_MB"
}

pid=""
trap '[ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null; [ -n "$pid" ] && wait "$pid"; exit 0' TERM INT
[ "${LH_RESTART_POLICY:-no}" != unless-stopped ] || rm -f /tmp/litepulse-lighthouse-stopped
case "$MODE" in
  validator|full) BUDGET_MB=0; WRITE_MB=0; RANGE_SECONDS=0 ;;
  rpc) ;;
  *) storage_stop "invalid LH_MODE" ;;
esac
for value in "$BUDGET_MB" "$CHECK" "$WRITE_MB" "$RANGE_SECONDS"; do
  case "$value" in
    ''|*[!0-9]*|0[0-9]*|??????????*) storage_stop "invalid storage or rate setting" ;;
  esac
done
range=""
if [ "$RANGE_SECONDS" -gt 0 ]; then
  # One PulseChain epoch per peer. Applies to forward sync too, so opt in.
  range="--self-limiter=beacon_blocks_by_range:32/$RANGE_SECONDS"
fi
if [ "$MODE" = rpc ]; then
  echo "lighthouse-run: ongoing database writes can wear an SSD. Stop the node when unused." >&2
  case " ${LIGHTHOUSE_EXTRA_FLAGS:-} " in
    *--purge-db*) storage_stop "remove --purge-db from LIGHTHOUSE_EXTRA_FLAGS" ;;
  esac
fi
discovery=on
[ -s "$PEERS" ] && discovery=off
while :; do
  if [ "$MODE" = rpc ] && [ -e "$STOP_FILE" ]; then
    storage_stop "previous storage stop (see $STOP_FILE)"
  fi
  check_size
  check_writes
  disc=""
  if [ "$discovery" = off ]; then
    disc="--disable-discovery --libp2p-addresses=$(cut -d' ' -f2 "$PEERS" | paste -sd, -)"
    echo "lighthouse-run: discovery off, dialing $(wc -l < "$PEERS") known peers"
  fi
  # shellcheck disable=SC2086 # word lists
  "$LIGHTHOUSE" bn \
    --network="$NETWORK" \
    --datadir="$DATADIR" \
    --execution-endpoint="$EXECUTION" \
    --execution-jwt="$JWT" \
    --checkpoint-sync-url="$CHECKPOINT" \
    --http --http-address="$HTTP_ADDRESS" --http-port="$HTTP_PORT" \
    --port="$P2P_PORT" \
    --target-peers="${CL_TARGET_PEERS:-50}" \
    --prune-payloads=true \
    --logfile-max-number=0 \
    --suggested-fee-recipient="${FEE_RECIPIENT:-0x0000000000000000000000000000000000000000}" \
    $range $disc ${LIGHTHOUSE_EXTRA_FLAGS:-} &
  pid=$!
  refresh=""
  waited=0
  up=0
  while kill -0 "$pid" 2>/dev/null; do
    sleep 10 &
    wait $!
    waited=$((waited + 10))
    up=$((up + 10))
    check_writes
    save_peers
    if [ "$discovery" = off ] && [ "$up" -ge 120 ] && [ $((up % 60)) -eq 0 ]; then
      n=$(peer_count)
      if [ "${n:-0}" -lt "$MIN_PEERS" ]; then
        echo "lighthouse-run: ${n:-0} peers left; restarting with discovery to find more"
        kill -TERM "$pid"
        wait "$pid"
        refresh=1
        break
      fi
    fi
    [ "$waited" -ge "$CHECK" ] || continue
    waited=0
    check_size
  done
  if [ -n "$refresh" ]; then
    pid=""
    discovery=on
    continue
  fi
  wait "$pid"
  rc=$?
  pid=""
  discovery=on
  [ -s "$PEERS" ] && discovery=off
  echo "lighthouse-run: lighthouse exited (code $rc); restarting on the existing database"
  sleep 5 &
  wait $!
done

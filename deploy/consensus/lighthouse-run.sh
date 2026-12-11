#!/bin/sh
# Runs lighthouse-pulse's beacon node with a bounded database.
#
# lighthouse keeps every block since its checkpoint plus a ~17-week
# historical backfill (several GB), and this release cannot disable the
# backfill. An RPC node needs none of it, so with
#   LH_FRESH_START=true  every start begins from a fresh checkpoint sync
#   LH_DB_BUDGET_MB=N    the database is re-checkpointed whenever it
#                        outgrows N MB (checked every LH_CHECK_SECONDS)
# Both are off (0/false) for the experimental validator modes.
#
# lighthouse-pulse v2.5.1 panics on some discv5 records circulating on the
# network, which shuts the beacon node down. The addresses of connected
# outbound peers are saved every 10 s; when lighthouse exits on its own it is
# restarted here on its existing database (no re-checkpoint) with discovery
# disabled, dialing those peers. Once fewer than LH_MIN_PEERS remain, it is
# restarted with discovery on to find new ones.
#
# The macOS LaunchAgents set three more settings, which the stock settings
# leave off:
#   LH_DATADIR_BUDGET_BYTES=N  re-checkpoint once the regular files under
#                        LH_DATADIR exceed N bytes of logical length, counted
#                        as LitePulse's disk guard counts them (no symlinks)
#   LH_LOG_DIR, LH_LOG_NAMES, LH_LOG_LIMIT_MB  each named log in LH_LOG_DIR
#                        that has grown past LH_LOG_LIMIT_MB MiB is copied to
#                        NAME.1 (replaced at once) and truncated. Writers open
#                        these logs for appending, so they continue at the new
#                        end; lines written between the copy and the
#                        truncation are lost. A linked log or directory is
#                        left alone.
# With any of them set, the checks run every LH_CHECK_SECONDS of wall-clock
# time across lighthouse restarts, and before each restart, so a lighthouse
# that keeps exiting cannot postpone them.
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
FRESH=${LH_FRESH_START:-false}
BUDGET_MB=${LH_DB_BUDGET_MB:-0}
CHECK=${LH_CHECK_SECONDS:-300}
MIN_PEERS=${LH_MIN_PEERS:-3}
BUDGET_BYTES=${LH_DATADIR_BUDGET_BYTES:-0}
LOG_DIR=${LH_LOG_DIR:-}
LOG_NAMES=${LH_LOG_NAMES:-}
LOG_LIMIT_MB=${LH_LOG_LIMIT_MB:-0}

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
    my $f = shift; local $/; my $j = <STDIN> // "";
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
    if (open my $in, "<", $f) {
      while (<$in>) { chomp; my ($id) = split / /; push @out, $_ if $id && !$seen{$id}++ }
    }
    splice @out, 64 if @out > 64;
    open my $w, ">", "$f.tmp" or exit 1;
    print $w "$_\n" for @out;
    close $w; rename "$f.tmp", $f;' "$PEERS"
}

rotate_logs() {
  [ -n "$LOG_DIR" ] && [ "$LOG_LIMIT_MB" -gt 0 ] 2>/dev/null || return 0
  [ -d "$LOG_DIR" ] && [ ! -L "$LOG_DIR" ] || return 0
  for name in $LOG_NAMES; do
    case $name in */* | . | ..) continue ;; esac
    log=$LOG_DIR/$name
    [ -f "$log" ] && [ ! -L "$log" ] || continue
    size=$(($(wc -c < "$log")))
    if [ "$size" -gt $((LOG_LIMIT_MB * 1048576)) ]; then
      rm -f "$log.1.tmp"
      cp "$log" "$log.1.tmp" && mv -f "$log.1.tmp" "$log.1" && : > "$log"
    fi
  done
}

# datadir_bytes prints the logical length of the regular files under
# $DATADIR, skipping symlinks, as LitePulse's disk guard measures it.
datadir_bytes() {
  perl -MFile::Find -e '
    my $t = 0;
    find({ no_chdir => 1, wanted => sub { lstat $_; $t += -s _ if -f _ } }, $ARGV[0]);
    print $t;' "$DATADIR" 2>/dev/null
}

# over_budget reports whether the database has outgrown its budget.
over_budget() {
  if [ "$BUDGET_MB" -gt 0 ] 2>/dev/null; then
    used=$(du -sm "$DATADIR/beacon" 2>/dev/null | cut -f1)
    if [ "${used:-0}" -gt "$BUDGET_MB" ]; then
      echo "lighthouse-run: database ${used} MB exceeds LH_DB_BUDGET_MB=${BUDGET_MB}; restarting from a fresh checkpoint"
      return 0
    fi
  fi
  if [ "$BUDGET_BYTES" -gt 0 ] 2>/dev/null; then
    used=$(datadir_bytes)
    if [ "${used:-0}" -gt "$BUDGET_BYTES" ]; then
      echo "lighthouse-run: data directory ${used} bytes exceeds LH_DATADIR_BUDGET_BYTES=${BUDGET_BYTES}; restarting from a fresh checkpoint"
      return 0
    fi
  fi
  return 1
}

# With the macOS settings, the checks keep a wall-clock schedule across
# lighthouse restarts; the stock settings count from each start.
scheduled=""
if [ "$BUDGET_BYTES" -gt 0 ] 2>/dev/null \
  || { [ -n "$LOG_DIR" ] && [ "$LOG_LIMIT_MB" -gt 0 ] 2>/dev/null; }; then
  scheduled=1
  next=$(($(date +%s) + CHECK))
fi
due() {
  if [ -n "$scheduled" ]; then
    [ "$(date +%s)" -ge "$next" ] || return 1
    next=$(($(date +%s) + CHECK))
  else
    [ "$waited" -ge "$CHECK" ] || return 1
    waited=0
  fi
}

peer_count() {
  api /eth/v1/node/peer_count | sed -n 's/.*"connected":"\([0-9]*\)".*/\1/p'
}

purge=""
[ "$FRESH" = true ] && purge="--purge-db"
discovery=on
discover_on_start=${LH_DISCOVERY_ON_START:-false}
if [ "$discover_on_start" != true ] && [ -s "$PEERS" ]; then
  discovery=off
fi
pid=""
trap '[ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null; [ -n "$pid" ] && wait "$pid"; exit 0' TERM INT

while :; do
  if [ -n "$scheduled" ] && due; then
    rotate_logs
    over_budget && purge="--purge-db"
  fi
  [ -n "$purge" ] && echo "lighthouse-run: starting from a fresh checkpoint sync (--purge-db)"
  disc=""
  if [ "$discovery" = off ] || { [ "$discover_on_start" = true ] && [ -s "$PEERS" ]; }; then
    disc="--libp2p-addresses=$(cut -d' ' -f2 "$PEERS" | paste -sd, -)"
    if [ "$discovery" = off ]; then
      disc="--disable-discovery $disc"
      echo "lighthouse-run: discovery off, dialing $(wc -l < "$PEERS") known peers"
    else
      echo "lighthouse-run: discovery on, dialing $(wc -l < "$PEERS") known peers"
    fi
  fi
  discover_on_start=false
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
    $purge $disc ${LIGHTHOUSE_EXTRA_FLAGS:-} &
  pid=$!
  purge=""
  over=""
  refresh=""
  waited=0
  up=0
  while kill -0 "$pid" 2>/dev/null; do
    sleep 10 &
    wait $!
    waited=$((waited + 10))
    up=$((up + 10))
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
    due || continue
    rotate_logs
    if over_budget; then
      kill -TERM "$pid"
      wait "$pid"
      over=1
      break
    fi
  done
  if [ -n "$over" ]; then
    purge="--purge-db"
    continue
  fi
  if [ -n "$refresh" ]; then
    discovery=on
    continue
  fi
  wait "$pid"
  rc=$?
  discovery=on
  [ -s "$PEERS" ] && discovery=off
  echo "lighthouse-run: lighthouse exited (code $rc); restarting on the existing database"
  sleep 5 &
  wait $!
done

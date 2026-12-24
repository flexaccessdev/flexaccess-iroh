#!/usr/bin/env bash
#
# mDNS discovery between two hosts on one local network, for flexaccess-iroh.
#
# On demand only: it needs two Linux hosts reached over ssh, on a network that
# carries multicast between them, so CI does not run it. Everything is built
# here and copied over; both hosts are left as they were. While it runs, the
# test servers' throwaway endpoint ids are announced on that network.
#
# Three servers run on the server host, beside a relay for this run, and five
# clients on the client host, all at once. Every client dials its server by
# EndpointId alone, with no relay hints and no internet discovery, so it
# connects only if mDNS finds the server:
#
#   found-direct      a server that publishes, a client that looks up:
#                     connected, over a direct path
#   found-relay-only  the same server, a relay-only client: connected through
#                     the relay whose URL the announcement carries
#   client-off        the same server, a client without mDNS: not found
#   server-lookup     a server that only looks up: not found
#   server-relay-only a relay-only server that publishes: not found (it has no
#                     addresses to announce; see EndpointOptions::mdns)
#
# and in the mDNS packets seen on the client host meanwhile:
#
#   wire-publish      the publishing server announces its EndpointId
#   wire-lookup       the server that only looks up never does, and no client
#                     announces anything, though clients do send queries
#
# Usage:
#   ./e2e/run_mdns_lan.sh SERVER_HOST CLIENT_HOST      # ssh destinations
#
# Each host needs key-based ssh and a C library no older than this host's; the
# client host also needs tcpdump, and sudo without a password to run it.
#
# Environment: E2E_BIN (built with the `mdns` feature), IROH_RELAY_BIN,
# KEEP_LOGS, READY_TIMEOUT (see lib.sh).
#
set -euo pipefail

if [[ $# -ne 2 || "$1" == -* || "$2" == -* ]]; then
    echo "Usage: run_mdns_lan.sh SERVER_HOST CLIENT_HOST" >&2
    exit 2
fi
SERVER_HOST="$1"
CLIENT_HOST="$2"

if [[ -z "${E2E_BIN:-}" ]]; then
    REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    echo "==> Building the e2e harness with mDNS..."
    (cd "$REPO" && cargo build -q --example e2e --features mdns)
    E2E_BIN="$REPO/target/debug/examples/e2e"
fi

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_iroh_relay

# ---------------------------------------------------------------------------
# The two hosts
# ---------------------------------------------------------------------------
# No process outlives this many seconds on a host, should this script lose it.
REMOTE_LIMIT=180
declare -A REMOTE_DIR=()

on() {
    local host="$1"; shift
    ssh -n -o BatchMode=yes -o ConnectTimeout=10 "$host" "$@"
}

# Start a command in $1's directory, logging to $2 here. Its pid is kept there
# for remote_cleanup: ending the local ssh does not end it.
start_on() {
    local host="$1" logfile="$2" command="$3"
    start_bg "$logfile" ssh -n -o BatchMode=yes -o ConnectTimeout=10 "$host" \
        "cd '${REMOTE_DIR[$host]}' && echo \$\$ >>pids && exec timeout $REMOTE_LIMIT $command"
}

remote_cleanup() {
    local status=$? host dir
    trap - EXIT INT TERM
    set +e
    for host in "${!REMOTE_DIR[@]}"; do
        dir="${REMOTE_DIR[$host]}"
        # tcpdump is root's, so only root can end it.
        on "$host" "cd '$dir' && {
            [ ! -s root.pid ] || sudo -n kill \$(cat root.pid) 2>/dev/null
            [ ! -s pids ] || kill \$(cat pids) 2>/dev/null
            sleep 1; cd / && rm -rf '$dir'; }" ||
            echo "ERROR: could not clean up $host:$dir" >&2
    done
    (exit "$status")
    cleanup
}
trap remote_cleanup EXIT INT TERM

# The address $1 sends multicast from, and the interface: `<address> <dev>`.
multicast_source() {
    on "$1" "ip -4 -o route get 224.0.0.251" |
        sed -nE 's/.* dev ([^ ]+).* src ([0-9.]+).*/\2 \1/p'
}

log "Copying the harness to $SERVER_HOST and $CLIENT_HOST..."
mkdir "$WORK/bin"
strip -o "$WORK/bin/e2e" "$BIN"
strip -o "$WORK/bin/iroh-relay" "$RELAY_BIN"
keygen "e2e client" "$WORK/client.key" "$WORK/authorized_clients"
for host in "$SERVER_HOST" "$CLIENT_HOST"; do
    dir="$(on "$host" 'mktemp -d "${TMPDIR:-/tmp}/flexaccess-iroh-mdns.XXXXXX"')" ||
        die "cannot reach $host"
    REMOTE_DIR[$host]="$dir"
done
[[ ${#REMOTE_DIR[@]} -eq 2 ]] || die "the server and client hosts must be two"
scp -q -p -o BatchMode=yes "$WORK/bin/e2e" "$WORK/bin/iroh-relay" "$WORK/server.key" \
    "$WORK/authorized_clients" "$SERVER_HOST:${REMOTE_DIR[$SERVER_HOST]}/" &
scp -q -p -o BatchMode=yes "$WORK/bin/e2e" "$WORK/client.key" \
    "$CLIENT_HOST:${REMOTE_DIR[$CLIENT_HOST]}/"
wait $! || die "copying to $SERVER_HOST failed"

read -r SERVER_IP _ < <(multicast_source "$SERVER_HOST") || die "$SERVER_HOST has no route for multicast"
read -r CLIENT_IP CLIENT_DEV < <(multicast_source "$CLIENT_HOST") || die "$CLIENT_HOST has no route for multicast"
note "server host $SERVER_IP, client host $CLIENT_IP ($CLIENT_DEV)"

# ---------------------------------------------------------------------------
# The capture, the relay and the servers
# ---------------------------------------------------------------------------
CAPTURE="$WORK/capture.log"
start_bg "$CAPTURE" ssh -n -o BatchMode=yes -o ConnectTimeout=10 "$CLIENT_HOST" \
    "cd '${REMOTE_DIR[$CLIENT_HOST]}' && exec sudo -n sh -c 'echo \$\$ >root.pid; exec timeout $REMOTE_LIMIT \
        tcpdump -l -n -vv -i $CLIENT_DEV \"(src host $SERVER_IP or src host $CLIENT_IP) and udp port 5353\"'"
wait_for_log_or_death "$BG_PID" "$CAPTURE" "listening on" 15 || {
    dump_log "$CAPTURE"
    die "tcpdump did not start on $CLIENT_HOST"
}

RELAY_PORT_LAN="$(on "$SERVER_HOST" "'${REMOTE_DIR[$SERVER_HOST]}/e2e' pick-port --count 1")"
RELAY="http://$SERVER_IP:$RELAY_PORT_LAN"
on "$SERVER_HOST" "cd '${REMOTE_DIR[$SERVER_HOST]}' && printf '%s\n' 'enable_metrics = false' \
    'http_bind_addr = \"0.0.0.0:$RELAY_PORT_LAN\"' >relay.toml"
start_on "$SERVER_HOST" "$WORK/relay.log" "./iroh-relay --dev -c relay.toml"

# The servers wait for the relay by themselves: their startup probe has 10 s.
declare -A SERVER_ARGS=(
    [publish]="--mdns publish"
    [lookup]="--mdns lookup"
    [relay-only]="--mdns publish --relay-only"
)
declare -A SERVER_ID=()
declare -A SERVER_SSH=()
for name in "${!SERVER_ARGS[@]}"; do
    start_on "$SERVER_HOST" "$WORK/server_$name.log" \
        "./e2e server --server-key-file server.key --authorized-clients authorized_clients \
            --relay-url $RELAY ${SERVER_ARGS[$name]}"
    SERVER_SSH[$name]="$BG_PID"
done
for name in "${!SERVER_ARGS[@]}"; do
    wait_for_log_or_death "${SERVER_SSH[$name]}" "$WORK/server_$name.log" \
        "Waiting for clients to connect" "$READY_TIMEOUT" || {
        dump_log "$WORK/server_$name.log"
        dump_log "$WORK/relay.log"
        die "the $name server did not come up"
    }
    SERVER_ID[$name]="$(server_endpoint_id "$WORK/server_$name.log")"
done
log "Three servers and a relay are up on $SERVER_HOST"

# ---------------------------------------------------------------------------
# The clients
# ---------------------------------------------------------------------------
declare -A CLIENT_ARGS=(
    [found-direct]="--mdns lookup --server-id ${SERVER_ID[publish]}"
    [found-relay-only]="--mdns lookup --relay-only --server-id ${SERVER_ID[publish]}"
    [client-off]="--mdns off --server-id ${SERVER_ID[publish]}"
    [server-lookup]="--mdns lookup --server-id ${SERVER_ID[lookup]}"
    [server-relay-only]="--mdns lookup --server-id ${SERVER_ID[relay-only]}"
)
declare -A CLIENT_SSH=()
log "Dialing by EndpointId alone from $CLIENT_HOST..."
for name in "${!CLIENT_ARGS[@]}"; do
    start_on "$CLIENT_HOST" "$WORK/client_$name.log" \
        "./e2e client --by-id --private-key-file client.key --server-fingerprint $E2E_SERVER_FINGERPRINT \
            --relay-url $RELAY --hold-secs 6 --echo-interval-secs 2 ${CLIENT_ARGS[$name]}"
    CLIENT_SSH[$name]="$BG_PID"
done
declare -A CLIENT_RC=()
for name in "${!CLIENT_ARGS[@]}"; do
    rc=0
    wait "${CLIENT_SSH[$name]}" || rc=$?
    CLIENT_RC[$name]="$rc"
done

RESULT=0
declare -a SUMMARY=()
record() {
    local id="$1" ok="$2" detail="${3:-}"
    if [[ "$ok" -eq 0 ]]; then
        SUMMARY+=("PASS  $id${detail:+  ($detail)}")
    else
        SUMMARY+=("FAIL  $id${detail:+  ($detail)}"); RESULT=1
    fi
}

# A client that was to find its server: the last echo of the held connection
# ran over a path of kind $2. Only the last, since a connection may start on
# the relay and go direct from there.
expect_found() {
    local name="$1" kind="$2" logfile="$WORK/client_$1.log" ok=0 last
    last="$(sed -nE 's/.*Echo #[0-9]+ OK via (.*) \[paths:.*/\1/p' "$logfile" | tail -1)"
    [[ "${CLIENT_RC[$name]}" -eq 0 ]] || { note "$name: the client exited with ${CLIENT_RC[$name]}"; ok=1; }
    [[ "$last" == "$kind "* ]] || { note "$name: expected a $kind path, got '${last:-none}'"; ok=1; }
    if [[ "$kind" == Relay ]] && grep -Eq "(via|paths:|,) *Direct " "$logfile"; then
        note "$name: a relay-only client had a direct path"; ok=1
    fi
    [[ "$ok" -eq 0 ]] || dump_log "$logfile"
    record "$name" "$ok" "$last"
}

# A client that was not to: nothing told it an address, which is not the same
# as a dial that failed or timed out.
expect_not_found() {
    local name="$1" logfile="$WORK/client_$1.log" ok=0 detail="not found"
    if [[ "${CLIENT_RC[$name]}" -eq 0 ]] || ! grep -q "Endpoint online after" "$logfile" ||
        ! grep -q "No addressing information available" "$logfile"; then
        note "$name: expected the server not to be found (exit ${CLIENT_RC[$name]})"
        dump_log "$logfile"
        ok=1
        detail="client exit ${CLIENT_RC[$name]}"
    fi
    record "$name" "$ok" "$detail"
}

expect_found found-direct Direct
expect_found found-relay-only Relay
expect_not_found client-off
expect_not_found server-lookup
expect_not_found server-relay-only

# ---------------------------------------------------------------------------
# On the wire
# ---------------------------------------------------------------------------
# One line per packet, from tcpdump's two: `<source address> <DNS message>`.
PACKETS="$WORK/packets.log"
awk '/^[0-9:.]+ IP / { next } /^ +[0-9.]+ > / { split($1, a, "."); $1 = a[1] "." a[2] "." a[3] "." a[4]; print }' \
    "$CAPTURE" >"$PACKETS"

# mDNS names an endpoint by its id in unpadded lowercase base32.
mdns_name() {
    printf '%s' "$1" | sed 's/../\\x&/g' | xargs -0 printf | base32 -w0 | tr -d '=' | tr '[:upper:]' '[:lower:]'
}
# How many packets of host $1 announce the endpoint $2 (any, when empty). An
# answer names it in a record; a query only asks for the service.
announcements() {
    awk -v ip="$1" -v name="${2:-[a-z2-7]+}" \
        '$1 == ip && $0 ~ (name "\\._irohv1\\._udp\\.local\\. ") && $0 ~ (" SRV | PTR " name) { n++ } END { print n + 0 }' "$PACKETS"
}
queries() {
    awk -v ip="$1" '$1 == ip && / PTR \(QM\)\? _irohv1\._udp/ { n++ } END { print n + 0 }' "$PACKETS"
}

published="$(announcements "$SERVER_IP" "$(mdns_name "${SERVER_ID[publish]}")")"
ok=0; [[ "$published" -gt 0 ]] || ok=1
record wire-publish "$ok" "$published announcements"

lookup_only="$(announcements "$SERVER_IP" "$(mdns_name "${SERVER_ID[lookup]}")")"
from_clients="$(announcements "$CLIENT_IP")"
asked="$(queries "$CLIENT_IP")"
ok=0; [[ "$lookup_only" -eq 0 && "$from_clients" -eq 0 && "$asked" -gt 0 ]] || ok=1
record wire-lookup "$ok" "$lookup_only by the server, $from_clients and $asked queries by the clients"

echo
log "mDNS between $SERVER_HOST and $CLIENT_HOST e2e summary:"
for line in "${SUMMARY[@]}"; do note "$line"; done
if [[ "$RESULT" -eq 0 ]]; then
    log "E2E RESULT: ALL PASS ✅"
else
    log "E2E RESULT: FAILURES ❌ (re-run with KEEP_LOGS=1 to inspect $WORK)"
fi
exit "$RESULT"

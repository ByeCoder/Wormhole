#!/usr/bin/env bash
# [tunnel.sockopt] on two Linux hosts joined by two links: the segment size gets a tunnel
# through a path that drops large packets, the interface and the mark choose the way.
set -euo pipefail

BIN=$(readlink -f "${1:?usage: sockopt_ns.sh PATH-TO-wormhole}")
WORK=$(mktemp -d)
ENTRY="wh-so-entry-$$"
EXIT="wh-so-exit-$$"
FORWARD=18090
TARGET=18091
PORT=31090

cleanup() {
    local result=$?
    if ((result != 0)); then
        tail -n 60 "$WORK"/*.log 2>/dev/null || true
    fi
    for ns in "$ENTRY" "$EXIT"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf -- "$WORK"
}
trap cleanup EXIT

in_entry() { ip netns exec "$ENTRY" "$@"; }
in_exit() { ip netns exec "$EXIT" "$@"; }

ip netns add "$ENTRY"
ip netns add "$EXIT"
for i in 1 2; do
    ip -n "$ENTRY" link add "e$i" type veth peer name "x$i" netns "$EXIT"
    ip -n "$ENTRY" addr add "10.99.$i.1/24" dev "e$i"
    ip -n "$EXIT" addr add "10.99.$i.2/24" dev "x$i"
    ip -n "$ENTRY" link set "e$i" up
    ip -n "$EXIT" link set "x$i" up
    # One packet is one segment, so the filter below sees what a real path would.
    in_entry ethtool -K "e$i" tso off gso off gro off >/dev/null
    in_exit ethtool -K "x$i" tso off gso off gro off >/dev/null
done
ip -n "$ENTRY" link set lo up
ip -n "$EXIT" link set lo up
for ns in in_entry in_exit; do
    # The kernel's own cure for such a path would hide what is tested.
    "$ns" sysctl -qw net.ipv4.tcp_mtu_probing=0
    # Answers may leave by another link than the question came in on.
    for key in all default; do
        "$ns" sysctl -qw "net.ipv4.conf.$key.rp_filter=0"
    done
done
in_entry sysctl -qw net.ipv4.conf.e1.rp_filter=0 net.ipv4.conf.e2.rp_filter=0
in_exit sysctl -qw net.ipv4.conf.x1.rp_filter=0 net.ipv4.conf.x2.rp_filter=0
# The exit is one address that both links lead to; the first is the usual way.
ip -n "$EXIT" addr add 10.99.0.2/32 dev lo
ip -n "$ENTRY" route add 10.99.0.2 via 10.99.1.2 metric 10
ip -n "$ENTRY" route add 10.99.0.2 via 10.99.2.2 metric 20
ip -n "$ENTRY" route add 10.99.0.2 via 10.99.2.2 table 77
ip -n "$ENTRY" rule add fwmark 77 table 77

head -c 3000000 /dev/urandom >"$WORK/file"
in_exit python3 -m http.server "$TARGET" --bind 127.0.0.1 --directory "$WORK" >"$WORK/target.log" 2>&1 &

token=$("$BIN" token)
PIDS=()
# start ENTRY-OPTIONS EXIT-OPTIONS: a direct tunnel with these [tunnel.sockopt] tables.
start() {
    cat >"$WORK/entry.toml" <<TOML
role = "entry"
mode = "direct"
[tunnel]
transport = "tcpmux"
remote = "10.99.0.2:$PORT"
token = "$token"
[tunnel.sockopt]
$1
[[forward]]
listen = "127.0.0.1:$FORWARD"
target = "127.0.0.1:$TARGET"
TOML
    cat >"$WORK/exit.toml" <<TOML
role = "exit"
mode = "direct"
[tunnel]
transport = "tcpmux"
listen = "0.0.0.0:$PORT"
token = "$token"
[tunnel.sockopt]
$2
TOML
    # Not through in_exit: "$!" would be a subshell's, and stop would leave wormhole running.
    ip netns exec "$EXIT" "$BIN" run -c "$WORK/exit.toml" >"$WORK/exit.log" 2>&1 &
    PIDS=("$!")
    ip netns exec "$ENTRY" "$BIN" run -c "$WORK/entry.toml" >"$WORK/entry.log" 2>&1 &
    PIDS+=("$!")
    sleep 2
}
stop() {
    kill "${PIDS[@]}" 2>/dev/null || true
    wait "${PIDS[@]}" 2>/dev/null || true
}
fetch() {
    in_entry curl -sf -m 8 -o "$WORK/got" "http://127.0.0.1:$FORWARD/file" && cmp -s "$WORK/file" "$WORK/got"
}
fail() {
    echo "FAIL: $1" >&2
    exit 1
}
# The bytes the entry has sent on a link.
sent() { ip netns exec "$ENTRY" cat "/sys/class/net/$1/statistics/tx_bytes"; }
# uses LINK OTHER: a download goes over LINK and not over OTHER.
uses() {
    local a b
    a=$(sent "$1") b=$(sent "$2")
    fetch || fail "no download over $1"
    a=$(($(sent "$1") - a)) b=$(($(sent "$2") - b))
    ((a > 10000 && b < 2000)) || fail "expected $1, but $a bytes on $1 and $b on $2"
}

echo "== a path that drops large packets"
for ns in in_entry in_exit; do
    "$ns" iptables -A INPUT -p tcp --dport "$PORT" -m length --length 1300:65535 -j DROP
    "$ns" iptables -A INPUT -p tcp --sport "$PORT" -m length --length 1300:65535 -j DROP
done
start "" ""
if fetch; then fail "the path was meant to stall"; fi
stop
start "mss = 1200" ""
fetch || fail "mss on the dialing side did not get the tunnel through"
stop
start "" "mss = 1200"
fetch || fail "mss on the listening side did not get the tunnel through"
stop
for ns in in_entry in_exit; do "$ns" iptables -F INPUT; done

echo "== the way: the usual one, by interface, by mark"
start "" ""
uses e1 e2
stop
start 'interface = "e2"' ""
uses e2 e1
stop
start "mark = 77" ""
uses e2 e1
stop

echo "== congestion control and user timeout are on the live connections"
start $'congestion = "reno"\nuser_timeout_secs = 20' 'congestion = "cubic"'
fetch || fail "no download"
in_entry ss -tin "dport = :$PORT" | grep -w reno >/dev/null || fail "the entry is not on reno"
in_exit ss -tin "sport = :$PORT" | grep -w cubic >/dev/null || fail "the exit is not on cubic"
stop

echo "== what the kernel refuses is said"
start 'interface = "nope0"' ""
if fetch; then fail "a tunnel on an interface that is not there"; fi
grep -q 'interface = "nope0"' "$WORK/entry.log" || fail "the log does not name the interface"
in_entry "$BIN" check -c "$WORK/entry.toml" | grep 'warning.*nope0' >/dev/null || fail "check does not name it"
stop
echo "OK"

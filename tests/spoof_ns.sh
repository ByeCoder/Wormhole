#!/usr/bin/env bash
# Two Linux hosts on a veth pair behind a strict Layer-3 source-IP whitelist and
# stateful host firewalls exercise `wormhole spoof-scan` and `transport = "spoof"`
# (asymmetric carriers, CIDR/file source pools, mux.connections > 1, separate recv_port,
# firewall cleanup and rp_filter restoration).
set -euo pipefail

BIN=$(readlink -f "${1:?usage: spoof_ns.sh PATH-TO-wormhole}")
WORK=$(mktemp -d)
ENTRY="wormhole-spoof-entry-$$"
EXIT="wormhole-spoof-exit-$$"
VE="kse$$"
VX="ksx$$"
A=192.0.2.21
B=192.0.2.22
SCAN_PORT=31090
PORT=31080
RECV_PORT=35001
TARGET=18081

cleanup() {
    local result=$?
    if (( result != 0 )); then
        for log in "$WORK"/*.log; do
            if [[ -f $log ]]; then
                printf '\n--- %s ---\n' "$log"
                tail -n 100 "$log"
            fi
        done
    fi
    for ns in "$ENTRY" "$EXIT"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
        ip netns del "$ns" 2>/dev/null || true
    done
    ip link del "$VE" 2>/dev/null || true
    rm -rf -- "$WORK"
}
trap cleanup EXIT

ip netns add "$ENTRY"
ip netns add "$EXIT"
ip link add "$VE" type veth peer name "$VX"
ip link set "$VE" netns "$ENTRY"
ip link set "$VX" netns "$EXIT"
ip -n "$ENTRY" addr add "$A/24" dev "$VE"
ip -n "$EXIT" addr add "$B/24" dev "$VX"
ip -n "$ENTRY" link set "$VE" up
ip -n "$EXIT" link set "$VX" up
ip -n "$ENTRY" link set lo up
ip -n "$EXIT" link set lo up

# Pre-populate L2 ARP neighbors as an upstream router would have on a WAN subnet,
# and turn strict rp_filter=1 ON in both namespaces (Ubuntu default, which drops
# forged source IPs unless Wormhole relaxes and later restores it).
MAC_E=$(ip -n "$ENTRY" -o link show "$VE" | awk '{for(i=1;i<=NF;i++) if($i=="link/ether") print $(i+1)}')
MAC_X=$(ip -n "$EXIT" -o link show "$VX" | awk '{for(i=1;i<=NF;i++) if($i=="link/ether") print $(i+1)}')
ip -n "$ENTRY" neigh replace "$B" lladdr "$MAC_X" dev "$VE" nud permanent
ip -n "$EXIT" neigh replace "$A" lladdr "$MAC_E" dev "$VX" nud permanent
ip netns exec "$ENTRY" sysctl -qw net.ipv4.conf.all.rp_filter=1 "net.ipv4.conf.$VE.rp_filter=1"
ip netns exec "$EXIT" sysctl -qw net.ipv4.conf.all.rp_filter=1 "net.ipv4.conf.$VX.rp_filter=1"

entry_fw() { ip netns exec "$ENTRY" iptables -w "$@"; }
exit_fw() { ip netns exec "$EXIT" iptables -w "$@"; }

# Simulated upstream Layer-3 whitelist firewall in mangle PREROUTING (runs before
# filter INPUT, and is never touched by Wormhole):
# - EXIT only receives packets claiming to come from 5.6.7.0/29 (drops ENTRY's real 192.0.2.21!).
# - ENTRY only receives packets claiming to come from 9.10.11.0/29 (drops EXIT's real 192.0.2.22!).
exit_fw -t mangle -A PREROUTING -i lo -j ACCEPT
exit_fw -t mangle -A PREROUTING -s 5.6.7.0/29 -j ACCEPT
exit_fw -t mangle -A PREROUTING -j DROP

entry_fw -t mangle -A PREROUTING -i lo -j ACCEPT
entry_fw -t mangle -A PREROUTING -s 9.10.11.0/29 -j ACCEPT
entry_fw -t mangle -A PREROUTING -j DROP

# Stateful host firewall (like ufw) on both servers: default DROP in filter INPUT.
for fw in entry_fw exit_fw; do
    "$fw" -A INPUT -i lo -j ACCEPT
    "$fw" -A INPUT -m conntrack --ctstate INVALID -j DROP
    "$fw" -A INPUT -p tcp -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    "$fw" -P INPUT DROP
done

rules_left() {
    { "$1" -t raw -S; "$1" -S; } | grep -c wormhole-spoof || true
}

# ---- 1. Test `wormhole spoof-scan` discovery across the Layer-3 whitelist ----
cat >"$WORK/candidates.txt" <<'EOF'
# Mix of whitelisted (5.6.7.1-5.6.7.3) and blocked (5.6.8.1-5.6.8.3) ranges
5.6.7.1-5.6.7.3
5.6.8.1-5.6.8.3
EOF

ip netns exec "$EXIT" "$BIN" spoof-scan recv \
    --protocol tcp --port "$SCAN_PORT" --count 4 --timeout 3 \
    --save "$WORK/passed.txt" >"$WORK/scan-recv.log" 2>&1 &
scan_recv_pid=$!

for _ in $(seq 1 60); do
    if (( $(rules_left exit_fw) > 0 )); then
        break
    fi
    sleep 0.05
done

ip netns exec "$ENTRY" "$BIN" spoof-scan send \
    --sources "$WORK/candidates.txt" --dst "$B" \
    --protocol tcp --port "$SCAN_PORT" --count 4 --pps 500 >"$WORK/scan-send.log" 2>&1
wait "$scan_recv_pid"

test "$(wc -l <"$WORK/passed.txt")" -eq 3
grep -qx "5.6.7.1" "$WORK/passed.txt"
grep -qx "5.6.7.2" "$WORK/passed.txt"
grep -qx "5.6.7.3" "$WORK/passed.txt"
if grep -q "5.6.8" "$WORK/passed.txt"; then exit 1; fi
test "$(rules_left entry_fw)" -eq 0
test "$(rules_left exit_fw)" -eq 0
test "$(ip netns exec "$EXIT" cat /proc/sys/net/ipv4/conf/all/rp_filter)" -eq 1
echo "spoof-scan discovered only the 3 whitelisted IPs and cleaned up firewall + rp_filter"

# ---- 2. End-to-end `transport = "spoof"` tunnel (asymmetric TCP SYN + ICMPv6, mux=4, separate recv_port) ----
cat >"$WORK/echo.py" <<'PY'
import socketserver
import sys
import threading


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(8192):
            self.request.sendall(data)


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


address = ("127.0.0.1", int(sys.argv[1]))
with socketserver.ThreadingTCPServer(address, TcpEcho) as tcp, socketserver.UDPServer(address, UdpEcho) as udp:
    threading.Thread(target=udp.serve_forever, daemon=True).start()
    tcp.serve_forever()
PY

cat >"$WORK/client.py" <<'PY'
import socket
import sys
import time


port = int(sys.argv[1])
protocol = sys.argv[2]
deadline = time.monotonic() + float(sys.argv[3])
payload = bytes(range(256)) * (512 if protocol == "tcp" else 2)
kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
last_error = None
while time.monotonic() < deadline:
    try:
        with socket.socket(socket.AF_INET, kind) as conn:
            conn.settimeout(1)
            conn.connect(("127.0.0.1", port))
            conn.sendall(payload)
            received = bytearray()
            while len(received) < len(payload):
                data = conn.recv(min(8192, len(payload) - len(received)))
                if not data:
                    raise OSError("connection ended before the echo")
                received.extend(data)
            if received != payload:
                raise OSError("echo differed from the payload")
            sys.exit(0)
    except OSError as error:
        last_error = error
        time.sleep(0.15)
sys.exit(str(last_error))
PY

# Notice ENTRY forwards local port $PORT (31080) while dialing EXIT on $B:$PORT (31080),
# made conflict-free by `recv_port = 35001` + `peer_port = 35001`, with 4 multiplexed
# KCP sessions sharing `SpoofDialMux` and rotating across `$WORK/passed.txt` and `9.10.11.0/29`.
token=$("$BIN" token)
cat >"$WORK/exit.toml" <<EOF
role = "exit"
mode = "direct"
[tunnel]
transport = "spoof"
listen = "0.0.0.0:$PORT"
token = "$token"
[tunnel.mux]
connections = 4
[tunnel.spoof]
spoof_ip = "9.10.11.0/29"
peer_ip = "$A"
peer_port = $RECV_PORT
send_protocol = "icmpv6"
recv_protocol = "tcp"
EOF

cat >"$WORK/entry.toml" <<EOF
role = "entry"
mode = "direct"
[tunnel]
transport = "spoof"
remote = "$B:$PORT"
token = "$token"
[tunnel.mux]
connections = 4
[tunnel.spoof]
spoof_ips_file = "$WORK/passed.txt"
recv_port = $RECV_PORT
send_protocol = "tcp"
recv_protocol = "icmpv6"
[[forward]]
listen = "127.0.0.1:$PORT"
target = "127.0.0.1:$TARGET"
protocol = "tcp+udp"
EOF

ip netns exec "$EXIT" python3 "$WORK/echo.py" "$TARGET" >"$WORK/echo.log" 2>&1 &
ip netns exec "$EXIT" "$BIN" run -c "$WORK/exit.toml" >"$WORK/exit.log" 2>&1 &
exit_pid=$!
ip netns exec "$ENTRY" "$BIN" run -c "$WORK/entry.toml" >"$WORK/entry.log" 2>&1 &
entry_pid=$!

for _ in $(seq 1 4); do
    ip netns exec "$ENTRY" python3 "$WORK/client.py" "$PORT" tcp 15
done
ip netns exec "$ENTRY" python3 "$WORK/client.py" "$PORT" udp 15

kill "$entry_pid" "$exit_pid"
wait "$entry_pid" "$exit_pid" || true

test "$(rules_left entry_fw)" -eq 0
test "$(rules_left exit_fw)" -eq 0
test "$(ip netns exec "$ENTRY" cat /proc/sys/net/ipv4/conf/all/rp_filter)" -eq 1
test "$(ip netns exec "$EXIT" cat /proc/sys/net/ipv4/conf/all/rp_filter)" -eq 1

# ---- 3. Symmetric `protocol = "udp"` spoof carrier check ----
cat >"$WORK/exit-udp.toml" <<EOF
role = "exit"
mode = "direct"
[tunnel]
transport = "spoof"
listen = "0.0.0.0:$PORT"
token = "$token"
[tunnel.mux]
connections = 2
[tunnel.spoof]
spoof_ip = "9.10.11.1-9.10.11.6"
peer_ip = "$A"
peer_port = $RECV_PORT
protocol = "udp"
EOF

cat >"$WORK/entry-udp.toml" <<EOF
role = "entry"
mode = "direct"
[tunnel]
transport = "spoof"
remote = "$B:$PORT"
token = "$token"
[tunnel.mux]
connections = 2
[tunnel.spoof]
spoof_ip = "5.6.7.0/29"
recv_port = $RECV_PORT
protocol = "udp"
[[forward]]
listen = "127.0.0.1:$PORT"
target = "127.0.0.1:$TARGET"
protocol = "tcp+udp"
EOF

ip netns exec "$EXIT" "$BIN" run -c "$WORK/exit-udp.toml" >"$WORK/exit-udp.log" 2>&1 &
exit_pid=$!
ip netns exec "$ENTRY" "$BIN" run -c "$WORK/entry-udp.toml" >"$WORK/entry-udp.log" 2>&1 &
entry_pid=$!

ip netns exec "$ENTRY" python3 "$WORK/client.py" "$PORT" tcp 15
ip netns exec "$ENTRY" python3 "$WORK/client.py" "$PORT" udp 15

kill "$entry_pid" "$exit_pid"
wait "$entry_pid" "$exit_pid" || true

test "$(rules_left entry_fw)" -eq 0
test "$(rules_left exit_fw)" -eq 0
echo "Spoof forwarded TCP and UDP across asymmetric TCP+ICMPv6 and UDP carriers with IP pools, mux=4, separate recv_port, and clean firewall/rp_filter teardown"

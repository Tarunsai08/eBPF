#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# setup_veth.sh - local test harness for MemX XDP_TX bouncing.
#
#   client_ns                            server_ns
#   +---------------+   veth pair   +-----------------+
#   | veth_client   |<============= | veth_server     |
#   | 10.10.1.1/24  |               | 10.10.1.2/24    |
#   +---------------+               | XDP: memx_kern  |
#                                   +-----------------+
#
# usage:
#   sudo ./setup_veth.sh up            create the namespaces
#   sudo ./setup_veth.sh server [...]  run memx_user inside server_ns
#   sudo ./setup_veth.sh bench  [...]  run memx_bench inside client_ns
#   sudo ./setup_veth.sh status        show links, XDP state, counters
#   sudo ./setup_veth.sh trace         dump bpf_printk output (debugging)
#   sudo ./setup_veth.sh down          tear everything down
#
# Typical session (three terminals, or use `server` in the background):
#   sudo ./setup_veth.sh up
#   sudo ./setup_veth.sh server -n 10000 &
#   sudo ./setup_veth.sh bench -t 8 -d 10
#   sudo ./setup_veth.sh down

set -euo pipefail

CLIENT_NS=client_ns
SERVER_NS=server_ns
CLIENT_IF=veth_client
SERVER_IF=veth_server
CLIENT_IP=10.10.1.1
SERVER_IP=10.10.1.2
PREFIX=24

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die()  { echo "error: $*" >&2; exit 1; }
info() { echo "[veth] $*"; }

need_root() {
	[ "$(id -u)" -eq 0 ] || die "must run as root (use sudo)"
}

need_tools() {
	for t in ip ethtool; do
		command -v "$t" >/dev/null 2>&1 || die "missing '$t' (apt install iproute2 ethtool)"
	done
}

# Turn off every offload: XDP must see real, fully formed frames, and the
# client must compute real UDP checksums instead of leaving them partial.
strip_offloads() {
	local ns=$1 dev=$2
	ip netns exec "$ns" ethtool -K "$dev" \
		rx off tx off sg off tso off gso off gro off lro off 2>/dev/null || true
}

cmd_up() {
    need_root; need_tools
    cmd_down >/dev/null 2>&1 || true

    info "creating namespaces $CLIENT_NS / $SERVER_NS"
    ip netns add "$CLIENT_NS"
    ip netns add "$SERVER_NS"

    info "creating veth pair $CLIENT_IF <-> $SERVER_IF"
    ip link add "$CLIENT_IF" type veth peer name "$SERVER_IF"
    ip link set "$CLIENT_IF" netns "$CLIENT_NS"
    ip link set "$SERVER_IF" netns "$SERVER_NS"

    ip netns exec "$CLIENT_NS" ip addr add "$CLIENT_IP/$PREFIX" dev "$CLIENT_IF"
    ip netns exec "$SERVER_NS" ip addr add "$SERVER_IP/$PREFIX" dev "$SERVER_IF"

    ip netns exec "$CLIENT_NS" ip link set lo up
    ip netns exec "$SERVER_NS" ip link set lo up
    ip netns exec "$CLIENT_NS" ip link set "$CLIENT_IF" up
    ip netns exec "$SERVER_NS" ip link set "$SERVER_IF" up

    strip_offloads "$CLIENT_NS" "$CLIENT_IF"
    strip_offloads "$SERVER_NS" "$SERVER_IF"

    # IPv6 router solicitations would just be noise on the XDP path.
    ip netns exec "$CLIENT_NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 || true
    ip netns exec "$SERVER_NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 || true

    # Static neighbours: no ARP round trip, and the reply MAC the XDP
    # program swaps in is guaranteed to be routable back.
    local cmac smac
    cmac=$(ip netns exec "$CLIENT_NS" cat "/sys/class/net/$CLIENT_IF/address")
    smac=$(ip netns exec "$SERVER_NS" cat "/sys/class/net/$SERVER_IF/address")
    ip netns exec "$CLIENT_NS" ip neigh replace "$SERVER_IP" lladdr "$smac" dev "$CLIENT_IF" nud permanent
    ip netns exec "$SERVER_NS" ip neigh replace "$CLIENT_IP" lladdr "$cmac" dev "$SERVER_IF" nud permanent

    # Bigger socket buffers on the host (net.core is global, not per-namespace)
    sysctl -qw net.core.rmem_max=16777216 || true
    sysctl -qw net.core.wmem_max=16777216 || true

    # --- FIX FOR NATIVE XDP_TX ON VETH PAIRS ---
    info "attaching pass-through XDP program to peer ($CLIENT_IF)"
    local pass_c="/tmp/memx_pass.c"
    local pass_o="/tmp/memx_pass.o"
    echo '#include <linux/bpf.h>' > "$pass_c"
    echo '#include <bpf/bpf_helpers.h>' >> "$pass_c"
    echo 'char LICENSE[] SEC("license") = "GPL";' >> "$pass_c"
    echo 'SEC("xdp") int pass(struct xdp_md *ctx) { return XDP_PASS; }' >> "$pass_c"
    
    # Include architecture-specific headers so clang can find asm/types.h
    clang -O2 -target bpf -I/usr/include/$(uname -m)-linux-gnu -c "$pass_c" -o "$pass_o" 2>/dev/null || \
    clang -O2 -g -Wall -target bpf -I/usr/include/$(uname -m)-linux-gnu -c "$pass_c" -o "$pass_o"

    ip netns exec "$CLIENT_NS" ip link set dev "$CLIENT_IF" xdp obj "$pass_o" sec xdp
    rm -f "$pass_c" "$pass_o"
    # -------------------------------------------

    info "client $CLIENT_IP ($cmac)  <->  server $SERVER_IP ($smac)"
    info "sanity ping:"
    ip netns exec "$CLIENT_NS" ping -c1 -W1 "$SERVER_IP" >/dev/null 2>&1 \
        && info "  ok, link is live" \
        || info "  ping failed (harmless if XDP is already attached)"
    echo
    info "next:  sudo $0 server -n 10000 &"
    info "then:  sudo $0 bench -t 8 -d 10"
}

cmd_server() {
	need_root
	[ -x "$HERE/bin/memx_user" ] || die "bin/memx_user not built - run 'make'"
	ip netns list | grep -q "^$SERVER_NS" || die "namespaces missing - run '$0 up' first"
	info "starting memx_user in $SERVER_NS on $SERVER_IF"
	# veth supports native XDP; memx_user falls back to SKB mode by itself.
	exec ip netns exec "$SERVER_NS" "$HERE/bin/memx_user" -i "$SERVER_IF" "$@"
}

cmd_bench() {
	need_root
	[ -x "$HERE/bin/memx_bench" ] || die "bin/memx_bench not built - run 'make'"
	ip netns list | grep -q "^$CLIENT_NS" || die "namespaces missing - run '$0 up' first"
	info "starting memx_bench in $CLIENT_NS against $SERVER_IP"
	exec ip netns exec "$CLIENT_NS" "$HERE/bin/memx_bench" -s "$SERVER_IP" "$@"
}

cmd_status() {
	need_root
	echo "== namespaces =="; ip netns list || true
	echo; echo "== $SERVER_NS: $SERVER_IF =="
	ip netns exec "$SERVER_NS" ip -details link show "$SERVER_IF" 2>/dev/null || echo "  (absent)"
	echo; echo "== $CLIENT_NS: $CLIENT_IF =="
	ip netns exec "$CLIENT_NS" ip -details link show "$CLIENT_IF" 2>/dev/null || echo "  (absent)"
	echo; echo "== server RX/TX =="
	ip netns exec "$SERVER_NS" ip -s link show "$SERVER_IF" 2>/dev/null || true
	echo; echo "== loaded bpf programs =="
	bpftool prog show 2>/dev/null | grep -A2 xdp || echo "  (none)"
}

cmd_trace() {
	need_root
	cat /sys/kernel/debug/tracing/trace_pipe
}

cmd_down() {
	need_root
	info "tearing down"
	ip netns exec "$SERVER_NS" ip link set "$SERVER_IF" xdp off 2>/dev/null || true
	ip netns del "$CLIENT_NS" 2>/dev/null || true
	ip netns del "$SERVER_NS" 2>/dev/null || true
	ip link del "$CLIENT_IF" 2>/dev/null || true
	info "done"
}

case "${1:-}" in
	up)     shift; cmd_up "$@" ;;
	server) shift; cmd_server "$@" ;;
	bench|client) shift; cmd_bench "$@" ;;
	status) shift; cmd_status "$@" ;;
	trace)  shift; cmd_trace "$@" ;;
	down)   shift; cmd_down "$@" ;;
	*)      sed -n '3,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac

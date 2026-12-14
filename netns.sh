#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "run in a disposable Linux VM as root" >&2; exit 2; }
for cmd in ip wg wg-quick dnsmasq python3 timeout ping; do command -v "$cmd" >/dev/null; done
work=$(mktemp -d)
suffix=${BASHPID}
hub=stand-h$suffix
client=stand-c$suffix
h() { ip netns exec "$hub" "$@"; }
c() { ip netns exec "$client" "$@"; }
children=()
created=()
resolver=
cleanup() {
    for pid in "${children[@]}"; do kill "$pid" 2>/dev/null || true; done
    for ns in "${created[@]}"; do ip netns del "$ns" || true; done
    if [[ -n $resolver ]]; then
        rm -f "$resolver/resolv.conf" "$resolver/nsswitch.conf"
        rmdir "$resolver"
    fi
    rm -rf "$work"
}
trap cleanup EXIT
mkdir "$work/empty"
python3 stand.py build "$work/keys"
for ns in "$hub" "$client"; do
    ip netns add "$ns"
    created+=("$ns")
    ip -n "$ns" link set lo up
done
mkdir -p /etc/netns
mkdir "/etc/netns/$client"
resolver=/etc/netns/$client
printf 'hosts: files dns\n' > "$resolver/nsswitch.conf"
printf 'nameserver 10.80.20.53\noptions timeout:1 attempts:1\n' > "$resolver/resolv.conf"

ip -n "$hub" link add uplink type veth peer name outer netns "$client"
h ip address add 192.0.2.1/30 dev uplink
c ip address add 192.0.2.2/30 dev outer
h ip link set uplink up
c ip link set outer up
h ip address add 10.80.20.53/32 dev lo
h ip address add 10.80.20.15/32 dev lo
h wg-quick up "$work/keys/hub/wgstand.conf"
c wg-quick up "$work/keys/build/wgstand.conf"
[[ -z $(c ip route show default) ]]
ip netns exec "$hub" dnsmasq -k -C /dev/null --user=nobody --group=nogroup \
    --no-hosts --no-resolv --bind-interfaces --listen-address=10.80.20.53 \
    --address=/api.stand.test/10.80.20.15 --pid-file="$work/dns.pid" &
children+=("$!")
ip netns exec "$hub" python3 -m http.server 8080 --bind 10.80.20.15 --directory "$work/empty" &
children+=("$!")
ready=0
for unused in {1..20}; do
    if c timeout 8 python3 stand.py check; then ready=1; break; fi
    sleep 0.2
done
[[ $ready == 1 ]]
c python3 -c 'import urllib.request as u; assert u.build_opener(u.ProxyHandler({})).open("http://api.stand.test:8080/", timeout=3).status == 200'

c timeout 10 python3 packetcheck.py
df_ping() {
    c env LC_ALL=C ping -4 -n -M do -c 1 -W 2 -s "$1" 10.80.20.15
}
df_ping 1352
c ip link set wgstand mtu 1320
df_ping 56
if df_ping 1352 > "$work/mtu.log" 2>&1; then exit 1; fi
cat "$work/mtu.log"
c python3 - <<'PYMTU'
import errno
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_MTU_DISCOVER', 10), 2)
    sock.connect(("10.80.20.15", 8080))
    mtu = sock.getsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_MTU', 14))
    if mtu != 1320:
        raise SystemExit(f"unexpected route MTU {mtu}")
    try:
        sock.send(bytes(1352))
    except OSError as err:
        if err.errno != errno.EMSGSIZE:
            raise
        print(f"EMSGSIZE mtu={mtu}")
    else:
        raise SystemExit("oversized datagram accepted")
PYMTU
df_ping 1292
c ip link set wgstand mtu 1380
df_ping 1352

expect_error() {
    local output
    if output=$(c timeout 8 python3 stand.py check); then return 1; fi
    echo "$output"
    grep -Fq "\"failed\": \"$1\"" <<< "$output"
}
c ip route add 10.80.20.15/32 dev outer
expect_error route_address
c ip route del 10.80.20.15/32 dev outer
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1\n' > "$resolver/resolv.conf"
expect_error dns
printf 'nameserver 10.80.20.53\noptions timeout:1 attempts:1\n' > "$resolver/resolv.conf"
c timeout 8 python3 stand.py check
kill "${children[1]}"
wait "${children[1]}" || true
unset 'children[1]'
expect_error tcp
c wg show wgstand transfer | awk '{ if ($2 > 0 && $3 > 0) ok=1 } END { exit !ok }'
echo "netns ok"

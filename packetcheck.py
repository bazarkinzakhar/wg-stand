import contextlib
import json
import socket
import struct
from collections import Counter

import stand


def classify(packet, port=51820):
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    ihl = (packet[0] & 15) * 4
    if ihl < 20 or len(packet) < ihl + 8 or int.from_bytes(packet[6:8], "big") & 8191:
        return None
    proto = packet[9]
    src, dst = struct.unpack_from("!HH", packet, ihl)
    if proto == 17:
        if 53 in (src, dst):
            return "dns"
        if port in (src, dst) and len(packet) >= ihl + 12:
            message = struct.unpack_from("<I", packet, ihl + 8)[0]
            return {1: "init", 2: "response", 3: "cookie", 4: "data"}.get(message)
    if proto == 6 and 8080 in (src, dst) and len(packet) >= ihl + 20:
        flags = packet[ihl + 13]
        if flags & 2:
            return "synack" if flags & 16 else "syn"
        if flags & 4:
            return "rst"
        return "tcp"
    return None


def take(sock):
    stats = Counter()
    sock.setblocking(False)
    while True:
        try:
            packet, address = sock.recvfrom(96)
        except BlockingIOError:
            return stats
        if address[1] == 0x0800:
            label = classify(packet)
            if label:
                stats[label] += 1


def main():
    if stand.route("192.0.2.1") != "outer" or stand.route("10.80.20.15") != "wgstand":
        raise RuntimeError("expected stand client namespace")
    with contextlib.ExitStack() as stack:
        sockets = {}
        for name in ("outer", "wgstand"):
            sock = stack.enter_context(
                socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
            )
            sock.bind((name, 0))
            sockets[name] = sock
        result = stand.diagnose(stand.load("stand.toml"), "wgstand")
        stats = {name: take(sock) for name, sock in sockets.items()}
    print(json.dumps(stats, sort_keys=True))
    stand.require("failed" not in result, "probe failed")
    inner, outer = stats["wgstand"], stats["outer"]
    stand.require(
        inner["dns"] >= 2 and inner["syn"] and inner["synack"],
        "missing DNS or handshake",
    )
    stand.require(outer["data"] >= 2, "missing outer datagrams")
    stand.require(
        not any(outer[k] for k in ("dns", "syn", "synack", "tcp", "rst")),
        "unexpected plaintext",
    )


if __name__ == "__main__":
    main()

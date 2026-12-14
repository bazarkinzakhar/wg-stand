import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path

import tomllib

V4 = ipaddress.IPv4Address
NET = ipaddress.IPv4Network
PRIVATE = [NET(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def domain(value):
    return (
        len(value) <= 253
        and "." in value
        and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
            for s in value.split(".")
        )
    )


def usable(ip, net):
    return ip in net and (
        net.prefixlen >= 31 or ip not in (net.network_address, net.broadcast_address)
    )


def load(path):
    with open(path, "rb") as f:
        cfg = tomllib.load(f)
    pool = NET(cfg["pool"])
    routes = [NET(cidr) for cidr in cfg["routes"]]
    require(routes and pool.prefixlen <= 30, "empty routes or pool")
    endpoint = V4(cfg["endpoint"])
    require(
        not (endpoint.is_loopback or endpoint.is_multicast or endpoint.is_unspecified),
        "endpoint",
    )
    nets = [pool] + routes
    for i, net in enumerate(nets):
        require(any(net.subnet_of(p) for p in PRIVATE), "non-private prefix")
        require(not any(net.overlaps(n) for n in nets[:i]), "overlapping routes")
        require(endpoint not in net, "recursive route to endpoint")
    for field in ("address", "dns"):
        require(any(usable(V4(cfg[field]), n) for n in routes), field)
    require(
        domain(cfg["zone"])
        and domain(cfg["host"])
        and cfg["host"].endswith("." + cfg["zone"]),
        "split DNS",
    )
    for field in ("port", "service_port", "mtu"):
        require(type(cfg[field]) is int and 1 <= cfg[field] <= 65535, field)
    require(1280 <= cfg["mtu"] <= 1420, "mtu")
    clients = cfg["clients"]
    require(clients and "hub" not in clients, "clients")
    for name in clients:
        require(re.fullmatch("[a-z][a-z0-9_-]{0,23}", name), "client name")
    addresses = [V4(ip) for ip in [cfg["gateway"], *clients.values()]]
    require(all(usable(ip, pool) for ip in addresses), "client outside pool")
    require(len(addresses) == len(set(addresses)), "duplicate address")
    return cfg


def wg(command, key=None):
    return subprocess.check_output(
        ["wg", command], input=key, text=True, timeout=5
    ).strip()


def build(cfg, root, resolved):
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    keys = {name: wg("genkey") for name in ["hub", *cfg["clients"]]}
    public = {name: wg("pubkey", key + "\n") for name, key in keys.items()}

    def write(name, lines):
        folder = root / name
        folder.mkdir(mode=0o700)
        path = folder / "wgstand.conf"
        with path.open("x") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write("\n".join(lines) + "\n")
        if os.geteuid() == 0:
            subprocess.run(
                ["wg-quick", "strip", path], stdout=subprocess.DEVNULL, check=True
            )

    def interface(name, addr):
        return [
            "[Interface]",
            f"PrivateKey = {keys[name]}",
            f"Address = {addr}/32",
            f"MTU = {cfg['mtu']}",
        ]

    hub = interface("hub", cfg["gateway"]) + [f"ListenPort = {cfg['port']}"]
    for name, addr in sorted(cfg["clients"].items()):
        hub += ["", "[Peer]", f"PublicKey = {public[name]}", f"AllowedIPs = {addr}/32"]
        client = interface(name, addr)
        if resolved:
            client += [
                f"PostUp = resolvectl dns %i {cfg['dns']} && resolvectl domain %i '~{cfg['zone']}' && resolvectl default-route %i no",
                "PreDown = resolvectl revert %i",
            ]
        allowed = ", ".join([cfg["gateway"] + "/32"] + cfg["routes"])
        client += [
            "",
            "[Peer]",
            f"PublicKey = {public['hub']}",
            f"Endpoint = {cfg['endpoint']}:{cfg['port']}",
            f"AllowedIPs = {allowed}",
            "PersistentKeepalive = 25",
        ]
        write(name, client)
    write("hub", hub)


def route(ip):
    result = subprocess.check_output(["ip", "-j", "-4", "route", "get", ip], timeout=3)
    return json.loads(result)[0]["dev"]


def resolve(host):
    return sorted(
        {
            row[4][0]
            for row in socket.getaddrinfo(
                host, None, socket.AF_INET, socket.SOCK_STREAM
            )
        }
    )


def handshake(interface):
    result = subprocess.check_output(
        ["wg", "show", interface, "latest-handshakes"], text=True, timeout=3
    )
    rows = result.splitlines()
    require(len(rows) == 1, "expected one peer on client")
    stamp = int(rows[0].split()[1])
    return int(time.time()) - stamp if stamp else None


def diagnose(cfg, interface):
    report = {}

    def check(field, ok, value):
        report[field] = value
        if not ok:
            report["failed"] = field
        return ok

    for key in ("endpoint", "dns", "address"):
        try:
            dev = route(cfg[key])
        except (KeyError, IndexError, subprocess.SubprocessError):
            dev = None
        if not check(
            "route_" + key,
            dev is not None and (dev == interface) == (key != "endpoint"),
            dev,
        ):
            return report
    try:
        answers = resolve(cfg["host"])
    except socket.gaierror:
        answers = []
    check("dns", answers == [cfg["address"]], answers)
    try:
        with socket.create_connection((cfg["address"], cfg["service_port"]), timeout=2):
            reachable = True
    except OSError:
        reachable = False
    if "failed" not in report:
        check("tcp", reachable, reachable)
    else:
        report["tcp"] = reachable
    age = handshake(interface)
    report["handshake_age_s"] = age
    if age is None and "failed" not in report:
        report["failed"] = "handshake"
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=Path("stand.toml"))
    sub = parser.add_subparsers(dest="action", required=True)
    create = sub.add_parser("build")
    create.add_argument("directory", type=Path)
    create.add_argument("--resolved", action="store_true")
    probe = sub.add_parser("check")
    probe.add_argument("--interface", default="wgstand")
    args = parser.parse_args()
    cfg = load(args.config)
    if args.action == "build":
        build(cfg, args.directory, args.resolved)
        return 0
    report = diagnose(cfg, args.interface)
    print(json.dumps(report, sort_keys=True))
    return int("failed" in report)


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())

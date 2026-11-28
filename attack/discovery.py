"""Discover consented lab hosts with an ARP broadcast scan."""
from __future__ import annotations

import argparse
import ipaddress
from dataclasses import asdict, dataclass
from typing import Iterable

from scapy.all import ARP, Ether, conf, get_if_addr, srp  # type: ignore


@dataclass(frozen=True)
class Host:
    ip: str
    mac: str


def default_subnet(interface: str, prefix: int = 24) -> str:
    """Return a conservative local subnet for a selected interface.

    Pass --network explicitly when the lab does not use a /24 network.
    """
    address = ipaddress.ip_address(get_if_addr(interface))
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def discover(network: str, interface: str | None = None, timeout: float = 2.0) -> list[Host]:
    """ARP-scan *network* and return deduplicated live IP/MAC pairs."""
    if interface is None:
        interface = conf.iface
    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
    answered, _ = srp(request, iface=interface, timeout=timeout, verbose=False)
    found = {reply.psrc: Host(ip=reply.psrc, mac=reply.hwsrc.lower()) for _, reply in answered}
    return [found[ip] for ip in sorted(found, key=lambda value: tuple(map(int, value.split("."))))]


def render(hosts: Iterable[Host]) -> None:
    print(f"{'IP address':<18} MAC address")
    for host in hosts:
        print(f"{host.ip:<18} {host.mac}")


def main() -> None:
    parser = argparse.ArgumentParser(description="ARP-discover hosts in the approved lab only.")
    parser.add_argument("--interface", required=True, help="Lab network interface, e.g. en0 or eth0")
    parser.add_argument("--network", help="CIDR to scan; defaults to the interface /24")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--json", action="store_true", dest="as_json")
    arguments = parser.parse_args()
    network = arguments.network or default_subnet(arguments.interface)
    print(f"Scanning approved lab network {network} on {arguments.interface} …")
    hosts = discover(network, arguments.interface, arguments.timeout)
    if arguments.as_json:
        import json
        print(json.dumps([asdict(host) for host in hosts], indent=2))
    else:
        render(hosts)
    print(f"Found {len(hosts)} host(s).")


if __name__ == "__main__":
    main()

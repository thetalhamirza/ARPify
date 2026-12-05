"""Discover consented lab hosts with an ARP broadcast scan."""
from __future__ import annotations

import argparse
import ipaddress
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Iterable

from scapy.all import ARP, Ether, conf, get_if_addr, srp  # type: ignore


@dataclass(frozen=True)
class Host:
    ip: str
    mac: str


MAC_PATTERN = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
MAX_SCAN_WORKERS = 4


def cached_neighbors(network: ipaddress.IPv4Network, interface: str) -> list[Host]:
    """Return valid neighbors already learned by the OS on the selected interface.

    macOS Wi-Fi can expose peers through its ARP table even when a BPF/Scapy
    socket does not receive the corresponding raw ARP replies.
    """
    candidates: list[tuple[list[str], re.Pattern[str]]] = [
        (["arp", "-an"], re.compile(
            r"\((?P<ip>[0-9.]+)\) at (?P<mac>[0-9a-fA-F:]+) on (?P<iface>\S+)"
        )),
        (["ip", "-4", "neigh", "show", "dev", interface], re.compile(
            r"^(?P<ip>[0-9.]+).*\blladdr (?P<mac>[0-9a-fA-F:]+)"
        )),
    ]
    found: dict[str, Host] = {}
    for command, pattern in candidates:
        try:
            result = subprocess.run(
                command, text=True, capture_output=True, check=False, timeout=3,
            )
        except (FileNotFoundError, subprocess.SubprocessError):
            continue
        for line in result.stdout.splitlines():
            match = pattern.search(line)
            if not match or (match.groupdict().get("iface") not in (None, interface)):
                continue
            ip, mac = match.group("ip"), match.group("mac").lower()
            try:
                address = ipaddress.IPv4Address(ip)
            except ipaddress.AddressValueError:
                continue
            if address in network and MAC_PATTERN.fullmatch(mac) and mac != "ff:ff:ff:ff:ff:ff":
                found[ip] = Host(ip=ip, mac=mac)
        if found:
            break
    return list(found.values())


def interface_address(interface: str) -> str:
    """Resolve an interface IPv4 address without relying solely on Scapy's cache."""
    scapy_address = get_if_addr(interface)
    if scapy_address and scapy_address != "0.0.0.0":
        return scapy_address
    try:
        result = subprocess.run(
            ["ifconfig", interface], text=True, capture_output=True, check=True, timeout=3,
        )
        match = re.search(r"^\s*inet\s+(?:addr:)?([0-9.]+)", result.stdout, re.MULTILINE)
        if match and match.group(1) != "0.0.0.0":
            return match.group(1)
    except (FileNotFoundError, subprocess.SubprocessError):
        pass
    try:
        result = subprocess.run(
            ["ip", "-o", "-4", "address", "show", "dev", interface],
            text=True, capture_output=True, check=True, timeout=3,
        )
        match = re.search(r"\binet\s+([0-9.]+)/[0-9]+", result.stdout)
        if match:
            return match.group(1)
    except (FileNotFoundError, subprocess.SubprocessError):
        pass
    raise ValueError(f"No usable IPv4 address is active on {interface}.")


def default_subnet(interface: str, prefix: int = 24) -> str:
    """Return a conservative local subnet for a selected interface.

    Pass --network explicitly when the lab does not use a /24 network.
    """
    address = ipaddress.ip_address(interface_address(interface))
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def discover(
    network: str, interface: str | None = None, timeout: float = 2.0,
    source_ip: str | None = None,
) -> list[Host]:
    """ARP-scan *network* and return deduplicated live IP/MAC pairs."""
    if interface is None:
        interface = conf.iface
    target_network = ipaddress.ip_network(network, strict=False)
    local_ip = ipaddress.ip_address(source_ip or interface_address(str(interface)))
    if local_ip not in target_network:
        raise ValueError(
            f"{target_network} is not the local IPv4 network for {interface} ({local_ip})."
        )
    # Large Wi-Fi subnets lose replies when thousands of ARP requests are sent
    # as one burst. Scan at most a /24 at a time, pace frames slightly, and retry
    # each chunk once. Explicit psrc also avoids stale Scapy route-cache lookups.
    chunk_prefix = max(target_network.prefixlen, 24)
    chunks = (
        list(target_network.subnets(new_prefix=chunk_prefix))
        if target_network.prefixlen < chunk_prefix else [target_network]
    )
    found = {
        host.ip: host for host in cached_neighbors(target_network, str(interface))
        if host.ip != str(local_ip)
    }
    cached_ips = tuple(found)

    def scan_chunk(chunk: ipaddress.IPv4Network) -> list[Host]:
        request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(
            pdst=str(chunk), psrc=str(local_ip),
        )
        answered, _ = srp(
            request, iface=interface, timeout=timeout,
            retry=0 if any(ipaddress.IPv4Address(ip) in chunk for ip in cached_ips) else 1,
            inter=0.002, verbose=False,
        )
        return [Host(ip=reply.psrc, mac=reply.hwsrc.lower()) for _, reply in answered]

    # A /24 or smaller is already sent as one parallel ARP batch. Only larger
    # approved networks benefit from concurrent /24 chunks; cap workers so Wi-Fi
    # and BPF sockets are not flooded.
    if len(chunks) == 1:
        results = [scan_chunk(chunks[0])]
    else:
        with ThreadPoolExecutor(max_workers=min(MAX_SCAN_WORKERS, len(chunks))) as executor:
            results = executor.map(scan_chunk, chunks)
    for hosts in results:
        for host in hosts:
            found[host.ip] = host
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

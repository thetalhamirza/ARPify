"""Capture selected lab traffic to PCAP and a dashboard-friendly JSON event log."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scapy.all import DNS, IP, IPv6, Raw, TCP, UDP, PcapWriter, sniff  # type: ignore

from attack.paths import PCAP_PATH, TRAFFIC_DB_PATH, ensure_log_dir
from attack.traffic_store import add_event, connect


class TrafficCapture:
    def __init__(self, interface: str, bpf_filter: str = "ip or ip6", max_events: int = 500,
                 victim_ip: str | None = None, session_id: str | None = None,
                 pcap_path: Path = PCAP_PATH) -> None:
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.max_events = max_events
        self.victim_ip = victim_ip
        self.session_id = session_id or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.pcap_path = pcap_path
        self._writer: PcapWriter | None = None
        self._database = None
        self._domains: dict[str, list[str]] = {}
        self._domain_errors = 0

    @staticmethod
    def clean_domain(value: Any) -> str:
        if isinstance(value, bytes):
            value = value.decode("utf-8", errors="ignore")
        domain = str(value).strip().rstrip(".").lower()
        if domain.count(":") == 1:
            domain = domain.split(":", 1)[0]
        if not domain or len(domain) > 253:
            return ""
        return domain if all(character.isalnum() or character in ".-_" for character in domain) else ""

    def remember_domain(self, address: Any, domain: Any) -> None:
        address, domain = str(address), self.clean_domain(domain)
        if not domain:
            return
        names = self._domains.setdefault(address, [])
        if domain in names:
            names.remove(domain)
        names.insert(0, domain)
        del names[3:]

    @staticmethod
    def tls_sni(payload: bytes) -> str:
        """Extract SNI from a complete TLS ClientHello record when present."""
        try:
            if len(payload) < 9 or payload[0] != 22 or payload[5] != 1:
                return ""
            record_end = min(len(payload), 5 + int.from_bytes(payload[3:5], "big"))
            position = 9 + 2 + 32
            session_length = payload[position]
            position += 1 + session_length
            cipher_length = int.from_bytes(payload[position:position + 2], "big")
            position += 2 + cipher_length
            compression_length = payload[position]
            position += 1 + compression_length
            extensions_length = int.from_bytes(payload[position:position + 2], "big")
            position += 2
            extensions_end = min(record_end, position + extensions_length)
            while position + 4 <= extensions_end:
                extension_type = int.from_bytes(payload[position:position + 2], "big")
                extension_length = int.from_bytes(payload[position + 2:position + 4], "big")
                position += 4
                extension = payload[position:position + extension_length]
                position += extension_length
                if extension_type == 0 and len(extension) >= 5:
                    name_length = int.from_bytes(extension[3:5], "big")
                    return TrafficCapture.clean_domain(extension[5:5 + name_length])
        except (IndexError, ValueError):
            return ""
        return ""

    def observe_domains(self, packet: Any) -> str:
        """Learn passive DNS/TLS/HTTP domain evidence and return this packet's name."""
        packet_domain = ""
        if packet.haslayer(DNS):
            try:
                dns = packet[DNS]
                questions = dns.qd if isinstance(dns.qd, list) else [dns.qd]
                for question in questions:
                    if question is not None and hasattr(question, "qname"):
                        packet_domain = self.clean_domain(question.qname)
                        if packet_domain:
                            break
                answers = dns.an if isinstance(dns.an, list) else [dns.an]
                if int(dns.qr) == 1:
                    for answer in answers:
                        if answer is not None and hasattr(answer, "type") and int(answer.type) in (1, 28):
                            self.remember_domain(answer.rdata, packet_domain or answer.rrname)
            except (AttributeError, IndexError, TypeError, ValueError):
                # Truncated/malformed DNS must never terminate packet capture.
                pass
        if packet.haslayer(Raw) and (packet.haslayer(IP) or packet.haslayer(IPv6)):
            payload = bytes(packet[Raw].load)
            network = packet[IP] if packet.haslayer(IP) else packet[IPv6]
            remote_ip = network.dst if self.victim_ip and network.src == self.victim_ip else network.src
            if packet.haslayer(TCP) and int(packet[TCP].dport) == 443:
                sni = self.tls_sni(payload)
                if sni:
                    self.remember_domain(remote_ip, sni)
                    packet_domain = sni
            elif packet.haslayer(TCP) and int(packet[TCP].dport) == 80:
                for line in payload.split(b"\r\n"):
                    if line.lower().startswith(b"host:"):
                        host = self.clean_domain(line.split(b":", 1)[1])
                        if host:
                            self.remember_domain(remote_ip, host)
                            packet_domain = host
                        break
        return packet_domain

    @staticmethod
    def event_for(packet: Any, victim_ip: str | None = None, session_id: str = "standalone",
                  domain: str = "") -> dict[str, Any] | None:
        if not packet.haslayer(IP) and not packet.haslayer(IPv6):
            return None
        network_layer = packet[IP] if packet.haslayer(IP) else packet[IPv6]
        protocol = "IP"
        if packet.haslayer(TCP):
            protocol = "TCP"
        elif packet.haslayer(UDP):
            protocol = "UDP"
        elif packet.haslayer(IP) and packet[IP].proto == 1:
            protocol = "ICMP"
        elif packet.haslayer(IPv6) and packet[IPv6].nh == 58:
            protocol = "ICMPv6"
        direction = "other"
        if victim_ip and network_layer.src == victim_ip:
            direction = "sent"
        elif victim_ip and network_layer.dst == victim_ip:
            direction = "received"
        return {"session_id": session_id, "timestamp": datetime.now(timezone.utc).isoformat(), "src": network_layer.src,
                "dst": network_layer.dst, "protocol": protocol, "size": len(packet),
                "direction": direction, "domain": domain, "summary": packet.summary()}

    def handle(self, packet: Any) -> None:
        try:
            observed_domain = self.observe_domains(packet)
        except Exception as error:
            # Domain attribution is optional enrichment; capture must fail open.
            observed_domain = ""
            if self._domain_errors < 3:
                print(f"[capture] Domain attribution skipped for one packet: {error}", flush=True)
            self._domain_errors += 1
        event = self.event_for(packet, self.victim_ip, self.session_id, observed_domain)
        if event is None:
            return
        assert self._writer is not None
        self._writer.write(packet)
        # The PCAP keeps every observable IP packet, but the dashboard database
        # stays focused on the selected victim so unrelated hotspot traffic does
        # not push useful demonstration rows out of view.
        if self.victim_ip and event["direction"] == "other":
            return
        if not event["domain"]:
            remote_ip = event["dst"] if event["direction"] == "sent" else event["src"]
            event["domain"] = ", ".join(self._domains.get(remote_ip, []))
        assert self._database is not None
        add_event(self._database, event)
        print(f"[capture] {event['direction']:<8} {event['protocol']:<6} {event['src']} -> {event['dst']} ({event['size']} bytes)")

    def run(self) -> None:
        ensure_log_dir()
        self._database = connect()
        self.pcap_path.parent.mkdir(parents=True, exist_ok=True)
        self._writer = PcapWriter(str(self.pcap_path), append=True, sync=True)
        print(f"[capture] Writing PCAP to {self.pcap_path} and events to {TRAFFIC_DB_PATH}", flush=True)
        try:
            sniff(iface=self.interface, filter=self.bpf_filter, prn=self.handle, store=False)
            raise RuntimeError("Capture socket stopped unexpectedly.")
        finally:
            self._database.commit()
            self._writer.close()
            self._database.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Capture approved lab traffic.")
    parser.add_argument("--interface", required=True)
    parser.add_argument("--filter", default="ip or ip6", help="BPF filter, such as 'host 192.168.1.20'")
    parser.add_argument("--victim", help="Victim IP, used to label sent/received direction")
    parser.add_argument("--pcap-path", type=Path, default=PCAP_PATH)
    arguments = parser.parse_args()
    TrafficCapture(arguments.interface, arguments.filter, victim_ip=arguments.victim,
                   pcap_path=arguments.pcap_path).run()


if __name__ == "__main__":
    main()

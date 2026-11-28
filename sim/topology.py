"""One-switch, 10-client Mininet topology for the approved CS3001 lab."""
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch
from mininet.topo import Topo

CLIENT_COUNT = 10  # Adjust to add or remove client hosts; gateway and attacker are separate.


class ArpifyTopo(Topo):
    def build(self) -> None:
        switch = self.addSwitch("s1")
        gateway = self.addHost("gw", ip="10.10.0.1/24")
        attacker = self.addHost("attacker", ip="10.10.0.10/24")
        self.addLink(gateway, switch)
        self.addLink(attacker, switch)
        for index in range(1, CLIENT_COUNT + 1):
            client = self.addHost(f"h{index}", ip=f"10.10.0.{20 + index}/24")
            self.addLink(client, switch)


def configure(net: Mininet) -> None:
    for name in [f"h{index}" for index in range(1, CLIENT_COUNT + 1)] + ["attacker"]:
        host = net.get(name)
        host.cmd("ip route replace default via 10.10.0.1")
    gateway = net.get("gw")
    gateway.cmd("sysctl -w net.ipv4.ip_forward=1")
    print("Topology ready: gw=10.10.0.1, attacker=10.10.0.10, clients=10.10.0.21 onward")
    print("Example: attacker python3 attack/discovery.py --interface attacker-eth0 --network 10.10.0.0/24")


def main() -> None:
    net = Mininet(topo=ArpifyTopo(), switch=OVSSwitch, link=TCLink, controller=None, autoSetMacs=True)
    net.start()
    configure(net)
    CLI(net)
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    main()

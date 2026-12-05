# ARPify — CS3001 controlled lab toolkit

ARPify is a course project for demonstrating ARP spoofing, traffic capture, and runtime traffic controls **only in the approved, consented networks described in `AGENTS.md`**. Do not scan, poison, or intercept a network you do not own and operate.

## What is included

- `attack/discovery.py` — finds live hosts with an ARP scan; IPs are never hardcoded.
- `attack/spoofer.py` — poisons one explicitly supplied victim/gateway pair, enables forwarding, and restores ARP entries on exit.
- `attack/intercept.py` — records a Wireshark-readable PCAP and bounded JSON event log.
- `attack/throttle.py` — victim-scoped allow, kbps link limiting, and blocking. It uses PF/dummynet on macOS and NFQUEUE on Linux.
- `attack/lab_runner.py` — launches capture plus spoofing for a pair.
- `dashboard/` — Flask-SocketIO dashboard with a white/black interface.
- `sim/topology.py` — a one-switch Mininet topology with a gateway, attacker, and 10 client hosts.

## Setup

Use Python 3.10+ in the project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

All packet operations must be run with the privileges needed to access the selected lab interface. On macOS, `sudo` will be required for Scapy and IP forwarding.

## First validation: physical hotspot lab

The physical test is intentionally explicit: identify the hotspot interface and the victim/gateway pair first. Never use a broad network beyond your consented mobile-hotspot lab.

1. Join the attacker laptop and the two test phones to the dedicated hotspot. Identify its interface—for example `en0` on macOS or `wlan0` on Linux.

2. Start the dashboard once, with privileges. It now owns discovery, capture, spoofing, and safe session shutdown:

   ```bash
   sudo .venv/bin/python -m dashboard.backend.app
   ```

   The dashboard supports 1,000 simultaneous device sessions by default. Override the limit at launch when needed (valid range: 1–7,000):

   ```bash
   sudo ARPIFY_MAX_DEVICE_SESSIONS=500 .venv/bin/python -m dashboard.backend.app
   ```

   Visit <http://127.0.0.1:5050>. In **Lab setup**, select the hotspot interface from the active-interface list; its IPv4 CIDR is detected automatically. The dashboard only accepts that interface's subnet (or a narrower subnet) for scanning and sessions. Then click **Scan network**. Select the hotspot phone as the gateway, enable **Spoof** independently for one or more owned test devices, and use each row's Allow/Limit/Block controls. Set `ARPIFY_DASHBOARD_PORT` before launch if port 5050 is unavailable.

   Each spoof checkbox starts an independent capture/spoofer. Turning it off requests corrective ARP replies. Sessions automatically expire after 10 minutes by default (`ARPIFY_SESSION_TIMEOUT_SECONDS` can change this), and **Stop all & restore ARP** ends every active session immediately. The dashboard reference-counts the shared IP-forwarding setting and restores its original value after the final device stops. Each device receives distinct PF/dummynet resources and a separate PCAP under `logs/captures/`.

3. Generate a known amount of traffic from a selected victim, such as 10 pings to an owned endpoint. Check its file under `logs/captures/` in Wireshark and use the dashboard's persistent traffic table, including protocol, IP, domain, direction, and time-range filters; pagination; and **Export filtered CSV**. The statistics panel shows per-device upload/download rates, totals, protocol bytes, and a rolling one-minute chart.

### Ten-minute classroom demo

Use **Load demo mode** to seed 15 simulated devices and one minute of synthetic traffic. Demo mode performs no network actions, but mirrors the real controls: enable **Spoof** to start live synthetic traffic for a device, select **View** to isolate that device's feed, then apply Allow, Limit, or Block. Limit keeps each displayed direction below the selected kbps rate, while Block stops new simulated traffic.

### Traffic controls

Starting a lab session automatically starts the platform enforcer. **Allow** removes restrictions, **Limit speed** applies the entered kilobits-per-second rate in each direction, and **Block** denies IPv4 traffic to and from the selected victim. On macOS this uses a scoped `com.apple/arpify` PF anchor plus two dummynet pipes. On Linux it uses victim-scoped NFQUEUE rules and a byte-rate token bucket.

For manual enforcer diagnostics:

```bash
sudo .venv/bin/python -m attack.throttle --enforce \
  --victim 192.168.43.20 --interface en0
```

The enforcer is removed when the session stops. Its rules are limited to the selected interface and victim address. `800 kbps` is approximately `100 KB/s`, applied in each direction.

## Virtual Mininet lab (after physical validation)

Run from the project directory mounted into the privileged Mininet Docker container. The topology creates `gw` (`10.10.0.1`), `attacker` (`10.10.0.10`), and `h1` through `h10` (`10.10.0.21`–`10.10.0.30`) on one switch.

```bash
sudo python3 sim/topology.py
```

From the Mininet CLI, run the modules in the attacker namespace. The current project directory must be available inside the container:

```text
mininet> attacker python3 -m attack.discovery --interface attacker-eth0 --network 10.10.0.0/24
mininet> attacker python3 -m attack.lab_runner --interface attacker-eth0 --victim 10.10.0.21 --gateway 10.10.0.1
```

The dashboard starts the Linux enforcer automatically. Validate limit/block with a controlled transfer and a fixed `ping -c 10`, then compare the results with the PCAP and stored event log.

## Outputs

Runtime data is generated under `logs/`:

- `captures/*.pcap` — per-device/session packet captures for Wireshark.
- `traffic.db` — durable SQLite history for all structured traffic events across reloads and backend restarts.
- Dashboard **Export CSV** — downloads the stored event history for demonstrations and reports.
- `spoofer_state.json` — selected pair and live state.
- `control_state.json` — current allow/limit/block setting and kbps rate.

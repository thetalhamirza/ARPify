# AGENT.md — CS3001 ARP Spoofing Project

## Project
"ARP Spoofing: Attack Simulation and Traffic Interception" — CS3001 course project
(network security coursework, approved proposal).

## Ethical / safety scope (hard constraint)
- All testing happens only on devices we own/operate, on a private network we control, with full consent from everyone involved.
- Never target, scan, or spoof devices outside the controlled test setups described below.
- Keep all code, logs, and docs scoped to these lab setups only.

## Goal
Build a complete, working ARP spoofing toolkit with two demo tracks, a shared attack core, and a live monitoring dashboard — end to end, ready to run and demo.

## Demo tracks
1. **Virtual simulation** — a Mininet topology with 10+ nodes (one switch, multiple hosts, one host acting as gateway). Runs inside a privileged Mininet Docker container on macOS (Docker Desktop), since Mininet needs Linux network namespaces.
   ```
   docker run -it --privileged --net=host iwaseyusuke/mininet
   ```
2. **Physical simulation** — 3 real devices: a laptop (attacker), two phones (victim + second node), all joined to a third phone's mobile hotspot (acting as gateway/network).

Both tracks exercise the same attack core below; the attack code should not care which track it's running in.

## Attack core (shared by both tracks)
- **Victim discovery**: Scapy-based ARP scan of the local subnet, auto-detecting live hosts (no hardcoded IPs).
- **ARP spoofer**: forges ARP replies to poison a victim's cache; IP forwarding enabled on the attacker so this is a genuine MITM, not just passive sniffing.
- **Traffic interception + logging**: intercepted traffic saved to a `.pcap` (Wireshark-readable) plus a structured JSON/CSV log for the dashboard to consume.
- **Throttle/block control**: since victim traffic already flows through the attacker, add packet delay (throttle) or drop (block) logic, toggleable at runtime.

## Live monitoring dashboard
- Flask or FastAPI + WebSockets backend, reading the structured log and spoofer state.
- HTML/CSS/JS frontend on localhost, showing: poisoned ARP entries, packets/sec, a live traffic feed, and a throttle/block toggle control.

## Tools & stack
- Python 3 + Scapy — packet crafting, ARP spoofing, sniffing
- Mininet (via Docker on macOS) — virtual 10+ node topology
- Wireshark — traffic verification
- Flask or FastAPI + WebSockets — dashboard backend
- HTML/CSS/JS — dashboard frontend

## Suggested repo structure
```
/attack
  discovery.py        # ARP scan / host discovery
  spoofer.py           # ARP poisoning + IP forwarding toggle
  intercept.py         # packet capture -> .pcap + structured log
  throttle.py          # delay/drop control, callable at runtime
/sim
  topology.py          # Mininet 10+ node topology script (host count as a constant, easily adjustable)
/dashboard
  /backend
    app.py             # Flask/FastAPI + WebSocket server, reads structured log + spoofer state
  /frontend
    index.html
    app.js
    style.css
/logs
  traffic.pcap
  traffic_log.json
README.md
report/                # final written report
```

## Build order (for the agent to follow autonomously)
1. Scaffold the repo structure above.
2. `sim/topology.py` — Mininet topology with 10+ hosts + 1 gateway (host count adjustable via a constant).
3. `attack/discovery.py` — ARP scan returning live (IP, MAC) pairs on the local subnet.
4. `attack/spoofer.py` — forge ARP replies to poison a chosen victim; enable IP forwarding on the attacker for a real MITM.
5. `attack/intercept.py` — capture intercepted traffic to `.pcap`, plus a structured JSON/CSV log (timestamp, src, dst, protocol, size).
6. `attack/throttle.py` — runtime-toggleable packet delay (throttle) and drop (block).
7. `dashboard/backend/app.py` — WebSocket server streaming packets/sec, poisoned hosts, and throttle/block state; exposes a toggle endpoint.
8. `dashboard/frontend` — localhost page consuming the WebSocket feed, showing the live data and the throttle/block control.
9. Wire everything together and smoke-test the full flow (discovery → spoof → MITM → log → throttle/block → dashboard) inside the Mininet Docker container first, since that's the faster iteration loop.
10. Validate traffic capture completeness against a known test sample (e.g. a fixed ping count or file transfer) to confirm nothing is silently dropped when it shouldn't be.
11. Leave the physical 3-phone-hotspot track as a manual validation step — the same code should work there once the virtual track is solid, but it needs real devices present to test.

## Notes for the agent
- Prefer Scapy's `ARP`/`Ether` layers for crafting/sending packets; use `srp`/`sendp` as appropriate.
- Keep the attack module importable/testable independent of the dashboard (dashboard just reads the structured log + a state file/socket).
- Favor clear, demo-friendly terminal logging alongside the structured log, since this will be shown live in class.
- Ask for direction whenever a design choice isn't specified above (e.g. exact dashboard layout, log file format details) rather than guessing silently.
- I'll be available to answer questions, test on physical devices, and give direction — build iteratively and flag anything blocking.

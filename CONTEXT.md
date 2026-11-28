# ARPify Handoff Context

This file records the work completed in the current agent session so another agent can continue without rediscovering project decisions.

## Project and scope

- Course project: **CS3001 ARP Spoofing: Attack Simulation and Traffic Interception**.
- Hard scope: work only on owned, consented devices in the private physical hotspot lab or the Mininet Docker lab. Do not scan or target external networks.
- The user wants to attempt the physical hotspot lab first, then move to Mininet/Docker. The user will create and launch the Mininet/Docker environment.
- Dashboard visual direction: white background with black accents.

## Repository state

The repository was initially empty except for `AGENTS.md`. The following project structure has been created:

```text
attack/
  __init__.py
  discovery.py
  intercept.py
  lab_runner.py
  paths.py
  spoofer.py
  state.py
  throttle.py
dashboard/
  backend/
    __init__.py
    app.py
  frontend/
    index.html
    app.js
    style.css
logs/
report/
sim/
  topology.py
README.md
requirements.txt
CONTEXT.md
```

## Implemented components

### Attack modules

- `attack/discovery.py`
  - Scapy ARP discovery for an explicitly supplied CIDR/interface.
  - No hardcoded target IPs.
- `attack/spoofer.py`
  - `ArpSpoofer` resolves MAC addresses, enables IP forwarding, poisons an explicitly selected victim/gateway pair, and restores ARP entries on shutdown.
  - Important recent fix: ARP replies now use `Ether(...) / ARP(...)` plus Scapy `sendp()`. The earlier implementation used `send()` with a bare ARP layer, which crashed with `Cannot use iface= with this packet type.`
  - State is written to `logs/spoofer_state.json`.
- `attack/intercept.py`
  - Captures to `logs/traffic.pcap` and durable SQLite storage in `logs/traffic.db`.
  - Captures `ip or ip6`; structured events handle IPv4, IPv6, TCP, UDP, ICMP, and ICMPv6.
  - Events include session ID and `sent`/`received` direction relative to the victim. PCAP keeps all observable IP traffic; SQLite stores only selected-victim rows so unrelated hotspot traffic does not crowd out the demonstration. PCAP and database history persist across sessions.
- `attack/throttle.py`
  - Stores allow/limit/block state and `rate_kbps` (kilobytes per second) in `logs/control_state.json`.
  - macOS enforcement uses a scoped `com.apple/arpify` PF anchor and two dummynet pipes for upload/download. Block rules deny both directions and existing victim PF states are killed when modes change.
  - Linux enforcement queues all forwarded packets with victim source or destination into NFQUEUE and uses a byte-rate token bucket. The earlier victim↔gateway-only match was incorrect because routed internet packets retain the remote IP destination.
- `attack/lab_runner.py`
  - Starts capture and the spoofer together.
  - Defaults capture to all observable `ip or ip6` traffic, rather than a narrow IPv4-only host filter.
  - Accepts `--parent-pid`; a watchdog stops/restores the session if its dashboard parent exits.

### Dashboard

- Flask + Flask-SocketIO backend in `dashboard/backend/app.py`.
- White/black frontend in `dashboard/frontend/`.
- The dashboard serves at `http://127.0.0.1:5000`.
- It has the following controls:
  - Interface and hotspot CIDR inputs.
  - **Scan lab** calls `/api/discover` and populates victim/gateway selectors.
  - **Start lab session** starts `attack.lab_runner` as a managed child process.
  - **Stop and restore** terminates the child; its SIGTERM handler restores ARP state/forwarding.
  - Throttle/block state controls.
- Packet operations require root. The backend immediately rejects Start requests if it was not started with administrator privileges and displays a useful message.
- Dashboard subprocess output goes to `logs/lab_runner.log`.
- On both macOS and Linux, the dashboard starts `attack.throttle --enforce` alongside the runner and refuses control changes if the enforcer is not alive.
- `snapshot()` forces the displayed spoofer state to `stopped` whenever the dashboard-managed lab runner is no longer alive. This prevents stale `spoofer_state.json` from showing a false `running` state.
- Structured events are stored indefinitely in SQLite and survive browser reloads/backend restarts. The UI shows the newest 200 in a scrollable table, has **Pause view** for demonstrations, reports total count, exports all events as CSV, and clears them only after an explicit **Clear logs** action.

### Simulation

- `sim/topology.py` contains an adjustable one-switch Mininet topology.
- `CLIENT_COUNT = 10` creates gateway `gw` at `10.10.0.1`, `attacker` at `10.10.0.10`, and `h1`–`h10` at `10.10.0.21`–`10.10.0.30`.

## Runtime history and diagnosed issues

### Capture regression after SQLite migration (fixed)

After persistent SQLite logging was introduced, `attack/intercept.py` still referenced the removed `TRAFFIC_LOG_PATH` name in its startup message. Every newly started capture thread crashed immediately with `NameError`, while spoofing/enforcement could continue, making the session appear active with zero new packets. The message now uses `TRAFFIC_DB_PATH`. `lab_runner.py` also wraps the capture thread so any future capture exception stops and restores the entire session instead of failing silently.

### Limit input reset by live updates (fixed)

The WebSocket snapshot previously overwrote the KB/s input every second, preventing the user from typing a different value. The frontend now preserves a locally edited value, accepts any positive whole-number KB/s value up to the backend safety bound, and applies it when Enter or **Limit speed** is pressed.

### Passive website/domain attribution

New traffic events include a `domain` column. Capture learns IP-to-domain evidence from observed DNS A/AAAA answers, TLS ClientHello SNI when it is present in a complete packet, and plaintext HTTP Host headers. The SQLite schema migrates existing databases in place, CSV export includes the domain, and the dashboard displays **Website / domain**. Historical rows and traffic using encrypted DNS/ECH or shared CDN IPs may remain `Unknown`; this is intentionally evidence-based rather than reverse-DNS guessing.

### Truncated DNS capture-socket failure and enforcer races (fixed)

A malformed/truncated DNS response with an answer count larger than its decoded answer list caused Scapy's callback to raise `IndexError`; Scapy then closed the BPF capture socket and left PPS at zero. DNS parsing now iterates only decoded records, all domain enrichment fails open per packet, and an unexpected sniff return becomes a runner-level failure instead of silently leaving spoofing active. Logs also revealed multiple enforcer processes applying the same PF anchor concurrently after dashboard restarts. The enforcer now uses a single-instance file lock, watches the dashboard parent PID on macOS, retries transient PF errors with diagnostics, and cleans its anchor/pipes on exit.

Because enforcers created before the lock/watchdog change can remain alive, `LabSession.start()` now searches specifically for legacy `python ... -m attack.throttle ... --enforce` processes, verifies their command lines, terminates them, waits, and only then starts the single current enforcer. The new enforcer's initial allow application also clears the scoped anchor and reserved pipes, so stale PF state cannot win a subsequent race.

Follow-up logs showed that macOS legacy enforcers still survived and each control click was applied four times. The physical macOS path was therefore simplified: the root Flask backend now owns one in-memory `MacPfEnforcer` and calls PF/dummynet synchronously from `/api/control`; it no longer launches a macOS polling child. Before a new session, the dashboard sends TERM then KILL only to command lines matching `attack.throttle`, waits, then initializes the scoped anchor in allow mode. Linux continues to use the external NFQUEUE worker. If direct PF apply fails, the API rolls back to allow and returns the actual error to the frontend.

The traffic table now gives the domain column more width and displays a prominent base domain (for example `nflxvideo.net`) with the full hostname wrapped beneath it. IP addresses use smaller monospace text.

### Rate unit changed to kbps

At the user's request, the limit field and both enforcement paths now use kilobits per second. macOS configures dummynet with `Kbit/s`; Linux converts decimal kilobits to bytes for its token bucket (`kbps * 1000 / 8`). Control state includes `rate_unit: "kbps"`; legacy values written when the field meant KB/s are migrated by multiplying by eight. The default is 800 kbps, approximately 100 KB/s.

The browser continued showing the old `KB/s` label from cached HTML. All dashboard responses now send `no-store/no-cache` headers, static asset versions were bumped, and the live update code explicitly sets `Link limit (kbps)`. A Flask test confirms the served HTML and response headers are correct.

### Multi-device dashboard

Network discovery now renders a paginated device table with at most 10 rows per page. Each non-gateway row has a Spoof checkbox, a kbps field, mutually exclusive Allow/Limit/Block checkboxes, status, and a View selector. Multiple victims can run concurrently. The backend reference-counts shared IP forwarding, launches one spoofer/capture per victim, stores PCAPs separately under `logs/captures/`, and assigns each victim a unique macOS PF anchor/dummynet pipe pair (or Linux NFQUEUE number/control file). The stored-traffic panel calls `/api/logs?victim=...` and shows only the selected device's persisted events and PPS.

The per-row control request previously disabled every button and input in that device row, which unintentionally greyed out the View radio and Spoof checkbox. The pending-state selector is now limited to the Allow/Limit/Block controls, rate field, and Apply button. View and Spoof remain usable and retain their own state rules.

Discovery also performs bounded, parallel reverse-DNS lookups only for addresses already found by the scoped lab ARP scan. A resolved hostname is displayed prominently alongside IP and MAC in the device table, gateway selector, and selected-traffic label. Hostname resolution is best-effort: hotspots and phones often publish no PTR/local DNS name, so unresolved devices continue to display their IP and MAC normally.

Device rows now use the resolved hostname as the device name and explicitly show `Unnamed device` when no local name is advertised. Scapy's bundled MAC database supplies a best-effort manufacturer, and conservative hostname/manufacturer rules supply a labeled OS estimate. Ambiguous Apple hardware is reported as `Apple device (iOS/macOS)` and insufficient evidence is shown as unknown; this is identity enrichment, not active OS fingerprinting.

### Initial dashboard-start failure

`logs/lab_runner.log` showed:

1. `PermissionError` on `logs/traffic.pcap` when the dashboard was run as the regular user while prior files were root-owned.
2. `sysctl: net.inet.ip.forwarding=1: Operation not permitted` because the dashboard/runner was not running as root.

The intended physical-lab launch command is:

```bash
sudo .venv/bin/python -m dashboard.backend.app
```

### Critical spoofer crash

The log later showed the runner resolving the selected pair successfully, then crashing in `poison_once()` because bare ARP frames were sent with `send()`. This prevented actual MITM forwarding and explains why only incidental local UDP traffic was observed. This bug has been fixed with `sendp(Ether(...) / ARP(...))`.

### Website traffic caveat

An ARP attack redirects IPv4 only. Mobile phones commonly prefer IPv6 for website traffic, which can bypass an IPv4 ARP MITM. The capture now logs observable IPv6, but it does not perform NDP/IPv6 spoofing. For a reliable physical demo, use an IPv4-only controlled endpoint or validate full interception in Mininet.

### Traffic-control implementation

The original fixed packet delay was replaced with a real KB/s rate limiter. `100 KB/s` means approximately 800 kbit/s in each direction. macOS PF/dummynet rule syntax and `dnctl` bandwidth syntax were checked locally in no-apply mode; actual shaping still needs a physical root-run retest.

## Verification completed

- Python source files were parsed successfully with Python AST checks.
- Frontend JavaScript passed `node --check`.
- The backend passed an AST/import check, and mocked reverse-DNS tests confirmed resolved names are returned while missing PTR records fail harmlessly.
- Offline Scapy tests confirmed structured capture events classify both synthetic IPv4/TCP and IPv6/TCP frames as TCP.
- SQLite insert/read behavior was tested against a temporary database.
- macOS PF limit/block rules and dummynet `100KByte/s` configuration passed syntax-only checks.
- Offline Scapy test confirmed an Ethernet-wrapped ARP packet serializes successfully.
- No actual network scan, spoof, or packet modification was performed by the agent during verification.

## Current instructions for the user

1. Restart the dashboard to load current code:

   ```bash
   cd "/Users/talhamirza/Documents/Projects/Arpify - CN Project"
   sudo .venv/bin/python -m dashboard.backend.app
   ```

2. Open `http://127.0.0.1:5000`.
3. Enter only the consented hotspot interface/CIDR, scan, select the test phone victim and hotspot gateway, then start the lab session.
4. If it exits unexpectedly, inspect:

   ```bash
   tail -n 80 logs/lab_runner.log
   ```

## Suggested next work

1. Have the user retest the physical lab after the `sendp` fix and inspect `lab_runner.log` if it fails.
2. Confirm whether traffic from the test phone uses IPv4 or IPv6. If it is IPv6-only, use a controlled IPv4 test target for the ARP demo rather than extending scope without user direction.
3. When the user launches Mininet Docker, verify the topology and package availability inside it.
4. Validate macOS PF/dummynet allow/100-KB/s/block behavior on the physical lab, then repeat with Linux NFQUEUE in Mininet.
5. Consider adding dashboard-visible runner/enforcer error output if the user wants more actionable UI diagnostics.

"""Flask-SocketIO dashboard for the local, approved multi-device lab."""
from __future__ import annotations

import atexit
import ipaddress
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, Response, jsonify, request, send_from_directory
from flask_socketio import SocketIO
from scapy.all import conf  # type: ignore

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from attack.discovery import discover  # noqa: E402
from attack.paths import CONTROL_DIR, TRAFFIC_LOG_PATH, ensure_log_dir  # noqa: E402
from attack.spoofer import set_ip_forwarding  # noqa: E402
from attack.state import read_json, write_json  # noqa: E402
from attack.throttle import ControlState, MacPfEnforcer, set_state  # noqa: E402
from attack.traffic_store import (  # noqa: E402
    add_event, available_protocols, clear_events, connect, device_statistics, event_count,
    export_csv, recent_events, traffic_stats,
)

FRONTEND_DIR = PROJECT_ROOT / "dashboard" / "frontend"
app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")
SESSION_TIMEOUT_SECONDS = max(60, int(os.environ.get("ARPIFY_SESSION_TIMEOUT_SECONDS", "600")))
try:
    MAX_DEVICE_SESSIONS = int(os.environ.get("ARPIFY_MAX_DEVICE_SESSIONS", "1000"))
except ValueError as error:
    raise RuntimeError("ARPIFY_MAX_DEVICE_SESSIONS must be a whole number.") from error
if not 1 <= MAX_DEVICE_SESSIONS <= 7000:
    raise RuntimeError("ARPIFY_MAX_DEVICE_SESSIONS must be between 1 and 7000.")
try:
    DASHBOARD_PORT = int(os.environ.get("ARPIFY_DASHBOARD_PORT", "5050"))
except ValueError as error:
    raise RuntimeError("ARPIFY_DASHBOARD_PORT must be a valid TCP port number.") from error
if not 1 <= DASHBOARD_PORT <= 65535:
    raise RuntimeError("ARPIFY_DASHBOARD_PORT must be between 1 and 65535.")
demo_mode = False
DEMO_GATEWAY = "10.10.0.1"
DEMO_DEVICES = {f"10.10.0.{20 + number}" for number in range(1, 16)}


def configured_lab_networks() -> list[ipaddress.IPv4Network]:
    """Read an explicit server-side allowlist; absence is deliberately deny-by-default."""
    values = [item.strip() for item in os.environ.get("ARPIFY_LAB_CIDRS", "").split(",") if item.strip()]
    networks: list[ipaddress.IPv4Network] = []
    for value in values:
        candidate = ipaddress.ip_network(value, strict=False)
        if candidate.version != 4:
            raise ValueError("ARPIFY_LAB_CIDRS may contain IPv4 CIDRs only.")
        networks.append(candidate)
    return networks


def require_allowed_network(
    network: ipaddress.IPv4Network, interface_network: ipaddress.IPv4Network | None = None,
) -> None:
    """Use an explicit allowlist when set; otherwise confine work to the chosen NIC's subnet."""
    allowed = configured_lab_networks() or ([interface_network] if interface_network else [])
    if not allowed:
        raise ValueError("Select an interface with an active IPv4 network first.")
    if not any(network.subnet_of(candidate) for candidate in allowed):
        raise ValueError("That subnet is outside the approved interface/lab network.")


@app.after_request
def disable_dashboard_caching(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@dataclass
class DeviceRuntime:
    victim: str
    mac: str
    gateway: str
    interface: str
    slot: int
    control_path: Path
    ready_path: Path
    process: subprocess.Popen
    mode: str = "allow"
    rate_kbps: int = 800
    mac_enforcer: MacPfEnforcer | None = None
    linux_enforcer: subprocess.Popen | None = None
    started_at: datetime | None = None


class DeviceSessionManager:
    """Own independent spoof/control sessions while sharing host IP forwarding."""

    def __init__(self) -> None:
        self.devices: dict[str, DeviceRuntime] = {}
        self.original_forwarding: str | None = None
        self.lock = threading.RLock()

    @staticmethod
    def _retire_legacy_enforcers() -> None:
        subprocess.run(["pkill", "-TERM", "-f", "attack[.]throttle"],
                       text=True, capture_output=True, check=False)
        time.sleep(0.5)
        subprocess.run(["pkill", "-KILL", "-f", "attack[.]throttle"],
                       text=True, capture_output=True, check=False)

    def _free_slot(self) -> int:
        used = {runtime.slot for runtime in self.devices.values()}
        try:
            return next(slot for slot in range(1, MAX_DEVICE_SESSIONS + 1) if slot not in used)
        except StopIteration as error:
            raise RuntimeError(
                f"The maximum of {MAX_DEVICE_SESSIONS} simultaneous device sessions is active."
            ) from error

    def _enable_forwarding_if_needed(self) -> None:
        if self.devices or self.original_forwarding is not None:
            return
        self._retire_legacy_enforcers()
        self.original_forwarding = set_ip_forwarding(True)

    def _restore_forwarding_if_idle(self) -> None:
        if self.devices or self.original_forwarding is None:
            return
        try:
            set_ip_forwarding(self.original_forwarding == "1")
        finally:
            self.original_forwarding = None

    def _cleanup_runtime(self, runtime: DeviceRuntime) -> None:
        if runtime.mac_enforcer is not None:
            try:
                runtime.mac_enforcer.cleanup()
            except RuntimeError as error:
                print(f"[dashboard] Cleanup warning for {runtime.victim}: {error}", flush=True)
        if runtime.linux_enforcer is not None and runtime.linux_enforcer.poll() is None:
            runtime.linux_enforcer.terminate()
            try:
                runtime.linux_enforcer.wait(timeout=3)
            except subprocess.TimeoutExpired:
                runtime.linux_enforcer.kill()
        if runtime.process.poll() is None:
            runtime.process.terminate()
            try:
                runtime.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                runtime.process.kill()
                runtime.process.wait(timeout=2)
        runtime.ready_path.unlink(missing_ok=True)

    def start(self, interface: str, victim: str, gateway: str, mac: str = "", gateway_mac: str = "") -> dict:
        with self.lock:
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                raise RuntimeError("Restart the dashboard with sudo before starting lab sessions.")
            existing = self.devices.get(victim)
            if existing and existing.process.poll() is None:
                raise RuntimeError(f"{victim} is already being spoofed.")
            if victim == gateway:
                raise ValueError("The gateway cannot also be selected as a victim.")
            self._enable_forwarding_if_needed()
            ensure_log_dir()
            slot = self._free_slot()
            control_path = CONTROL_DIR / f"{victim.replace('.', '-')}.json"
            ready_path = CONTROL_DIR / f"{victim.replace('.', '-')}.ready.json"
            ready_path.unlink(missing_ok=True)
            state = set_state("allow", 800, control_path)
            log_handle = (PROJECT_ROOT / "logs" / "lab_runner.log").open("a", encoding="utf-8")
            command = [sys.executable, "-m", "attack.lab_runner", "--interface", interface,
                       "--victim", victim, "--gateway", gateway, "--parent-pid", str(os.getpid()),
                       "--external-forwarding", "--ready-path", str(ready_path)]
            if re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", mac):
                command.extend(("--victim-mac", mac.lower()))
            if re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", gateway_mac):
                command.extend(("--gateway-mac", gateway_mac.lower()))
            process = subprocess.Popen(command, cwd=PROJECT_ROOT, stdout=log_handle,
                                       stderr=subprocess.STDOUT, start_new_session=True)
            runtime = DeviceRuntime(victim, mac, gateway, interface, slot, control_path, ready_path, process,
                                    started_at=datetime.now(timezone.utc))
            try:
                if platform.system() == "Darwin":
                    runtime.mac_enforcer = MacPfEnforcer(victim, interface, os.getpid(), slot, control_path)
                    runtime.mac_enforcer.enable()
                    runtime.mac_enforcer.apply(state)
                else:
                    command = [sys.executable, "-m", "attack.throttle", "--enforce",
                               "--victim", victim, "--interface", interface, "--slot", str(slot),
                               "--control-path", str(control_path), "--parent-pid", str(os.getpid())]
                    runtime.linux_enforcer = subprocess.Popen(
                        command, cwd=PROJECT_ROOT, stdout=log_handle,
                        stderr=subprocess.STDOUT, start_new_session=True,
                    )
                # A phone can take two 2-second ARP attempts to wake after a scan.
                # Leave enough time for both endpoints before treating startup as failed.
                deadline = time.monotonic() + 12
                ready: dict = {}
                while time.monotonic() < deadline:
                    ready = read_json(ready_path, {})
                    if ready.get("ready") is True:
                        break
                    if ready.get("ready") is False:
                        raise RuntimeError(str(ready.get("error") or "Spoofing could not start."))
                    if process.poll() is not None:
                        raise RuntimeError(f"Spoofing process for {victim} exited during startup.")
                    time.sleep(0.1)
                else:
                    raise RuntimeError("Spoofing startup timed out. Re-scan and confirm the victim and gateway are active.")
                if runtime.linux_enforcer is not None and runtime.linux_enforcer.poll() is not None:
                    raise RuntimeError(f"Traffic control for {victim} exited during startup.")
                self.devices[victim] = runtime
            except Exception:
                self._cleanup_runtime(runtime)
                self._restore_forwarding_if_idle()
                raise
            finally:
                log_handle.close()
            return self._runtime_status(runtime)

    def stop(self, victim: str) -> dict:
        with self.lock:
            runtime = self.devices.pop(victim, None)
            if runtime is None:
                return {"victim": victim, "running": False}
            self._cleanup_runtime(runtime)
            self._restore_forwarding_if_idle()
            return {"victim": victim, "running": False}

    def stop_all(self) -> None:
        with self.lock:
            for runtime in list(self.devices.values()):
                self._cleanup_runtime(runtime)
            self.devices.clear()
            self._restore_forwarding_if_idle()

    def apply_control(self, victim: str, mode: str, rate_kbps: int) -> dict:
        with self.lock:
            runtime = self.devices.get(victim)
            if runtime is None or runtime.process.poll() is not None:
                raise ValueError(f"Start spoofing {victim} before changing its traffic controls.")
            state = set_state(mode, rate_kbps, runtime.control_path)
            try:
                if runtime.mac_enforcer is not None:
                    runtime.mac_enforcer.apply(state)
            except RuntimeError:
                fallback = set_state("allow", rate_kbps, runtime.control_path)
                runtime.mac_enforcer.apply(fallback)
                runtime.mode = "allow"
                raise
            runtime.mode, runtime.rate_kbps = state.mode, state.rate_kbps
            return self._runtime_status(runtime)

    def status(self) -> dict[str, dict]:
        with self.lock:
            now = datetime.now(timezone.utc)
            dead = [victim for victim, runtime in self.devices.items()
                    if runtime.process.poll() is not None or (
                        runtime.started_at and (now - runtime.started_at).total_seconds() >= SESSION_TIMEOUT_SECONDS
                    )]
            for victim in dead:
                runtime = self.devices.pop(victim)
                self._cleanup_runtime(runtime)
            self._restore_forwarding_if_idle()
            return {victim: self._runtime_status(runtime) for victim, runtime in self.devices.items()}

    @staticmethod
    def _runtime_status(runtime: DeviceRuntime) -> dict:
        enforcement = runtime.mac_enforcer is not None or (
            runtime.linux_enforcer is not None and runtime.linux_enforcer.poll() is None
        )
        return {
            "victim": runtime.victim, "mac": runtime.mac, "gateway": runtime.gateway,
            "interface": runtime.interface, "running": runtime.process.poll() is None,
            "enforcement": "active" if enforcement else "unavailable",
            "mode": runtime.mode, "rate_kbps": runtime.rate_kbps,
            "started_at": runtime.started_at.isoformat() if runtime.started_at else None,
            "timeout_seconds": SESSION_TIMEOUT_SECONDS,
        }


manager = DeviceSessionManager()
atexit.register(manager.stop_all)


@dataclass
class DemoDeviceRuntime:
    """A harmless dashboard-only counterpart to a real device session."""

    victim: str
    mac: str
    gateway: str = DEMO_GATEWAY
    mode: str = "allow"
    rate_kbps: int = 800
    started_at: datetime | None = None


class DemoSessionManager:
    """Simulate the real session API without touching interfaces or packet filters."""

    def __init__(self) -> None:
        self.devices: dict[str, DemoDeviceRuntime] = {}
        self.lock = threading.RLock()
        self.tick = 0

    @staticmethod
    def _status(runtime: DemoDeviceRuntime) -> dict:
        return {
            "victim": runtime.victim, "mac": runtime.mac, "gateway": runtime.gateway,
            "interface": "demo", "running": True, "enforcement": "simulated",
            "mode": runtime.mode, "rate_kbps": runtime.rate_kbps,
            "started_at": runtime.started_at.isoformat() if runtime.started_at else None,
            "timeout_seconds": SESSION_TIMEOUT_SECONDS,
        }

    def start(self, victim: str, mac: str = "") -> dict:
        if victim not in DEMO_DEVICES:
            raise ValueError("That address is not a demo device.")
        with self.lock:
            runtime = self.devices.get(victim)
            if runtime is None:
                runtime = DemoDeviceRuntime(
                    victim=victim, mac=mac, started_at=datetime.now(timezone.utc),
                )
                self.devices[victim] = runtime
            return self._status(runtime)

    def stop(self, victim: str) -> dict:
        with self.lock:
            self.devices.pop(victim, None)
        return {"victim": victim, "running": False}

    def stop_all(self) -> None:
        with self.lock:
            self.devices.clear()

    def apply_control(self, victim: str, mode: str, rate_kbps: int) -> dict:
        if mode == "throttle":
            mode = "limit"
        if mode not in {"allow", "limit", "block"}:
            raise ValueError("mode must be allow, limit, or block")
        if rate_kbps < 1 or rate_kbps > 1_000_000:
            raise ValueError("rate_kbps must be between 1 and 1000000 kbps")
        with self.lock:
            runtime = self.devices.get(victim)
            if runtime is None:
                raise ValueError(f"Start spoofing {victim} before changing its traffic controls.")
            runtime.mode, runtime.rate_kbps = mode, rate_kbps
            return self._status(runtime)

    def status(self) -> dict[str, dict]:
        with self.lock:
            return {victim: self._status(runtime) for victim, runtime in self.devices.items()}

    def generate_traffic(self) -> None:
        """Add one second of per-device traffic that reflects the selected control."""
        with self.lock:
            runtimes = list(self.devices.values())
            self.tick += 1
            tick = self.tick
        if not runtimes:
            return
        now = datetime.now(timezone.utc).isoformat()
        protocols = ("TCP", "UDP", "ICMP")
        domains = ("portal.lab.example", "updates.demo.example", "video.lab.example", "")
        with connect() as database:
            for runtime in runtimes:
                if runtime.mode == "block":
                    continue
                device_number = int(runtime.victim.rsplit(".", 1)[1]) - 20
                if runtime.mode == "limit":
                    # Keep both displayed directions safely below the configured kbps ceiling.
                    directional_bytes = max(1, int(runtime.rate_kbps * 1000 / 8 * 0.75))
                    upload_bytes = download_bytes = directional_bytes
                else:
                    upload_bytes = 18_000 + ((tick * 7_919 + device_number * 3_571) % 65_000)
                    download_bytes = 28_000 + ((tick * 11_503 + device_number * 5_113) % 110_000)
                for outgoing, size in ((True, upload_bytes), (False, download_bytes)):
                    add_event(database, {
                        "session_id": f"demo:{runtime.victim}", "timestamp": now,
                        "src": runtime.victim if outgoing else DEMO_GATEWAY,
                        "dst": DEMO_GATEWAY if outgoing else runtime.victim,
                        "protocol": protocols[(tick + device_number + int(outgoing)) % len(protocols)],
                        "size": size, "direction": "sent" if outgoing else "received",
                        "domain": domains[(tick + device_number) % len(domains)],
                        "summary": "Simulated live demo traffic",
                    })


demo_manager = DemoSessionManager()


def valid_ipv4(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"A valid {label} IPv4 address is required.")
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as error:
        raise ValueError(f"A valid {label} IPv4 address is required.") from error


def valid_interface(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", value.strip()):
        raise ValueError("A valid interface name is required.")
    return value.strip()


def interface_ipv4_network(interface: str) -> ipaddress.IPv4Interface:
    """Read an interface's IPv4 address and mask on macOS or Linux."""
    try:
        result = subprocess.run(
            ["ifconfig", interface], text=True, capture_output=True, check=True, timeout=3,
        )
        match = re.search(
            r"^\s*inet\s+(?:addr:)?([0-9.]+).*?\bnetmask\s+(0x[0-9a-fA-F]+|[0-9.]+)",
            result.stdout, re.MULTILINE,
        )
        if match:
            address, mask = match.groups()
            if mask.lower().startswith("0x"):
                mask = str(ipaddress.IPv4Address(int(mask, 16)))
            return ipaddress.IPv4Interface(f"{address}/{mask}")
    except (FileNotFoundError, subprocess.SubprocessError, ValueError):
        pass

    try:
        result = subprocess.run(
            ["ip", "-o", "-4", "address", "show", "dev", interface],
            text=True, capture_output=True, check=True, timeout=3,
        )
        match = re.search(r"\binet\s+([0-9.]+/[0-9]+)", result.stdout)
        if match:
            return ipaddress.IPv4Interface(match.group(1))
    except (FileNotFoundError, subprocess.SubprocessError, ValueError):
        pass
    raise ValueError(f"No IPv4 network is active on {interface}.")


def local_interfaces() -> list[dict[str, str]]:
    """List only currently usable IPv4 interfaces for the setup picker."""
    names: set[str] = set()
    try:
        names.update(name for _, name in socket.if_nameindex())
    except OSError:
        pass
    output = []
    for name in sorted(names):
        try:
            detected = interface_ipv4_network(name)
        except ValueError:
            continue
        if not detected.ip.is_loopback:
            output.append({"name": name, "address": str(detected.ip), "network": str(detected.network)})
    return output


def resolve_hostnames(addresses: list[str], timeout: float = 2.0) -> dict[str, str]:
    """Best-effort local reverse DNS without allowing one device to stall a scan."""
    resolved: dict[str, str] = {}

    def lookup(address: str) -> tuple[str, str]:
        try:
            hostname = socket.gethostbyaddr(address)[0].rstrip(".")
            return address, hostname if hostname != address else ""
        except (OSError, socket.herror, socket.gaierror):
            return address, ""

    executor = ThreadPoolExecutor(max_workers=min(16, max(1, len(addresses))))
    futures = [executor.submit(lookup, address) for address in addresses]
    try:
        for future in as_completed(futures, timeout=timeout):
            address, hostname = future.result()
            if hostname:
                resolved[address] = hostname
    except TimeoutError:
        pass
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return resolved


def device_identity(hostname: str, mac: str) -> dict[str, str]:
    """Return conservative identity hints without active OS fingerprinting."""
    manufacturer = ""
    try:
        short_name, long_name = conf.manufdb.lookup(mac)
        candidate = long_name or short_name
        if candidate and candidate.lower() != mac.lower():
            manufacturer = candidate
    except (AttributeError, KeyError, TypeError, ValueError):
        pass

    text = f"{hostname} {manufacturer}".lower()
    os_hint = ""
    if any(token in text for token in ("iphone", "ipad", "ipod")):
        os_hint = "iOS / iPadOS"
    elif "android" in text:
        os_hint = "Android"
    elif any(token in text for token in ("windows", "desktop-", "win-")):
        os_hint = "Windows"
    elif any(token in text for token in ("ubuntu", "debian", "raspberrypi", "linux")):
        os_hint = "Linux"
    elif any(token in text for token in ("macbook", "imac", "mac-mini", "mac.")):
        os_hint = "macOS"
    elif "apple" in text:
        os_hint = "Apple device (iOS/macOS)"

    locally_administered = bool(int(mac.split(":")[0], 16) & 0x02)
    return {
        "name": hostname,
        "manufacturer": manufacturer,
        "os": os_hint,
        "identity_note": "Private/randomized MAC" if locally_administered else "",
    }


def snapshot() -> dict:
    since = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    packets_per_second, protocols = traffic_stats(since, include_demo=demo_mode)
    devices = demo_manager.status() if demo_mode else manager.status()
    history_since = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
    analytics = device_statistics(
        history_since, include_demo=demo_mode, rate_since_timestamp=since, rate_seconds=1,
    )
    if demo_mode:
        # Reflect controls immediately even if an event from the preceding one-second
        # rate window is still stored. This also guarantees the displayed demo speed
        # never rounds above the selected limit.
        for victim in DEMO_DEVICES:
            rates = analytics["devices"].get(victim)
            runtime = devices.get(victim)
            if rates is None:
                continue
            if runtime is None or runtime["mode"] == "block":
                rates["upload_bps"] = rates["download_bps"] = 0
            elif runtime["mode"] == "limit":
                ceiling = runtime["rate_kbps"] * 1000 / 8 * 0.95
                rates["upload_bps"] = min(rates["upload_bps"], ceiling)
                rates["download_bps"] = min(rates["download_bps"], ceiling)
    return {
        "packets_per_second": packets_per_second,
        "protocols": protocols,
        "devices": devices,
        "active_count": len(devices),
        "analytics": analytics,
        "session_timeout_seconds": SESSION_TIMEOUT_SECONDS,
        "allowlisted_networks": [str(network) for network in configured_lab_networks()],
        "demo_mode": demo_mode,
    }


@app.get("/")
def index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.get("/api/status")
def status():
    return jsonify(snapshot())


@app.get("/api/logs")
def device_logs():
    victim_value = request.args.get("victim", "")
    try:
        victim = valid_ipv4(victim_value, "victim")
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    protocol = request.args.get("protocol", "").strip()
    if len(protocol) > 32:
        return jsonify({"error": "The protocol filter is too long."}), 400
    address = request.args.get("address", "").strip()
    if address:
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            return jsonify({"error": "Enter a valid source or destination IP address."}), 400
    domain = request.args.get("domain", "").strip().lower()
    direction = request.args.get("direction", "").strip()
    if len(domain) > 253 or direction not in ("", "sent", "received", "other"):
        return jsonify({"error": "Invalid stored-traffic filter."}), 400
    start, end = request.args.get("start", "").strip(), request.args.get("end", "").strip()
    for value in (start, end):
        if value:
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return jsonify({"error": "Use an ISO date/time filter."}), 400
    try:
        page = max(1, int(request.args.get("page", "1")))
        page_size = min(200, max(10, int(request.args.get("page_size", "50"))))
    except ValueError:
        return jsonify({"error": "Invalid page number."}), 400
    since = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    pps, protocols = traffic_stats(since, victim, include_demo=demo_mode)
    total = event_count(victim, include_demo=demo_mode)
    filters = {"victim": victim, "protocol": protocol or None, "address": address or None,
               "domain": domain or None, "direction": direction or None, "start": start or None, "end": end or None}
    filtered = event_count(**filters, include_demo=demo_mode)
    return jsonify({
        "victim": victim,
        "events": recent_events(page_size, (page - 1) * page_size, **filters, include_demo=demo_mode),
        "event_count": total, "filtered_count": filtered, "packets_per_second": pps,
        "protocols": protocols, "available_protocols": available_protocols(victim, include_demo=demo_mode),
        "page": page, "page_size": page_size, "pages": max(1, (filtered + page_size - 1) // page_size),
    })


@app.get("/api/network")
def detect_network():
    try:
        interface = valid_interface(request.args.get("interface", ""))
        detected = interface_ipv4_network(interface)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    return jsonify({"interface": interface, "address": str(detected.ip),
                    "network": str(detected.network)})


@app.get("/api/interfaces")
def interfaces():
    return jsonify({"interfaces": local_interfaces()})


@app.post("/api/logs/clear")
def clear_traffic_log():
    write_json(TRAFFIC_LOG_PATH, [])
    clear_events()
    return jsonify({"cleared": True})


@app.get("/api/logs/export.csv")
def download_traffic_log():
    try:
        filters = log_filters(require_victim=False)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    return Response(export_csv(**filters, include_demo=demo_mode), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=arpify-traffic.csv"})


@app.post("/api/discover")
def scan_lab():
    global demo_mode
    body = request.get_json(silent=True) or {}
    interface, network = body.get("interface"), body.get("network")
    try:
        interface = valid_interface(interface)
        demo_mode = False
        demo_manager.stop_all()
        parsed_network = ipaddress.ip_network(str(network), strict=False)
        if parsed_network.version != 4:
            raise ValueError
        detected_interface = interface_ipv4_network(interface)
        require_allowed_network(parsed_network, detected_interface.network)
        discovered = discover(
            str(parsed_network), interface, source_ip=str(detected_interface.ip),
        )
        hostnames = resolve_hostnames([host.ip for host in discovered])
        hosts = []
        for host in discovered:
            hostname = hostnames.get(host.ip, "")
            hosts.append({"ip": host.ip, "mac": host.mac, "hostname": hostname,
                          **device_identity(hostname, host.mac)})
    except ValueError as error:
        return jsonify({"error": str(error) or "Enter an IPv4 CIDR such as 192.168.43.0/24."}), 400
    except Exception as error:
        return jsonify({"error": f"Scan failed: {error}"}), 500
    return jsonify({"hosts": hosts})


@app.post("/api/devices/<victim>/start")
def start_device(victim: str):
    global demo_mode
    body = request.get_json(silent=True) or {}
    try:
        victim = valid_ipv4(victim, "victim")
        if demo_mode:
            return jsonify(demo_manager.start(victim, str(body.get("mac", ""))))
        demo_mode = False
        gateway = valid_ipv4(body.get("gateway"), "gateway")
        interface = str(body.get("interface", "")).strip()
        if not interface or any(character.isspace() for character in interface):
            raise ValueError("A valid interface is required.")
        detected = interface_ipv4_network(interface)
        require_allowed_network(detected.network, detected.network)
        if ipaddress.IPv4Address(victim) not in detected.network or ipaddress.IPv4Address(gateway) not in detected.network:
            raise ValueError("Victim and gateway must be on the approved interface subnet.")
        return jsonify(manager.start(
            interface, victim, gateway, str(body.get("mac", "")), str(body.get("gateway_mac", "")),
        ))
    except (ValueError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 400
    except Exception as error:
        app.logger.exception("Unexpected failure while starting session for %s", victim)
        return jsonify({
            "error": f"Session start failed ({type(error).__name__}): {error or 'see dashboard terminal'}"
        }), 500


@app.post("/api/devices/<victim>/stop")
def stop_device(victim: str):
    try:
        victim = valid_ipv4(victim, "victim")
        if demo_mode and victim in DEMO_DEVICES:
            return jsonify(demo_manager.stop(victim))
        return jsonify(manager.stop(victim))
    except (ValueError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 400
    except Exception as error:
        app.logger.exception("Unexpected failure while stopping session for %s", victim)
        return jsonify({
            "error": f"Session stop failed ({type(error).__name__}): {error or 'see dashboard terminal'}"
        }), 500


@app.post("/api/devices/<victim>/control")
def control_device(victim: str):
    body = request.get_json(silent=True) or {}
    try:
        victim = valid_ipv4(victim, "victim")
        if demo_mode and victim in DEMO_DEVICES:
            return jsonify(demo_manager.apply_control(
                victim, str(body.get("mode", "allow")), int(body.get("rate_kbps", 800))
            ))
        return jsonify(manager.apply_control(
            victim, str(body.get("mode", "allow")), int(body.get("rate_kbps", 800))
        ))
    except (TypeError, ValueError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 400
    except Exception as error:
        app.logger.exception("Unexpected traffic-control failure for %s", victim)
        return jsonify({
            "error": f"Traffic control failed ({type(error).__name__}): {error or 'see dashboard terminal'}"
        }), 500


@app.post("/api/sessions/stop-all")
def stop_all_sessions():
    manager.stop_all()
    demo_manager.stop_all()
    return jsonify({"stopped": True})


def log_filters(require_victim: bool = True) -> dict:
    victim = request.args.get("victim", "").strip()
    if victim:
        victim = valid_ipv4(victim, "victim")
    elif require_victim:
        raise ValueError("A victim is required.")
    address = request.args.get("address", "").strip()
    if address:
        address = valid_ipv4(address, "source or destination")
    direction = request.args.get("direction", "").strip()
    if direction not in ("", "sent", "received", "other"):
        raise ValueError("Invalid direction filter.")
    start, end = request.args.get("start", "").strip(), request.args.get("end", "").strip()
    return {"victim": victim or None, "protocol": request.args.get("protocol", "").strip() or None,
            "address": address or None, "domain": request.args.get("domain", "").strip().lower() or None,
            "direction": direction or None, "start": start or None, "end": end or None}


@app.post("/api/demo")
def seed_demo():
    """Create deterministic, harmless dashboard-only sample data for a classroom demo."""
    global demo_mode
    manager.stop_all()
    demo_manager.stop_all()
    clear_events()
    demo_mode = True
    # Keep seeded history outside the live rate window. Unchecked devices stay at zero.
    base = datetime.now(timezone.utc) - timedelta(seconds=2)
    protocols = ("TCP", "UDP", "ICMP")
    domains = ("portal.lab.example", "updates.demo.example", "video.lab.example", "")
    with connect() as database:
        for second in range(60):
            for number in range(1, 16):
                device = f"10.10.0.{20 + number}"
                outgoing = (second + number) % 3 != 0
                add_event(database, {"session_id": "demo", "timestamp": (base - timedelta(seconds=59-second)).isoformat(),
                    "src": device if outgoing else DEMO_GATEWAY, "dst": DEMO_GATEWAY if outgoing else device,
                    "protocol": protocols[(second + number) % len(protocols)], "size": 128 + ((second * 37 + number * 61) % 1400),
                    "direction": "sent" if outgoing else "received", "domain": domains[(second + number) % len(domains)],
                    "summary": "Seeded dashboard demo event"})
    hosts = [{"ip": f"10.10.0.{20 + number}", "mac": f"02:00:00:00:00:{number:02x}",
              "hostname": f"demo-device-{number:02d}", "name": f"demo-device-{number:02d}",
              "manufacturer": "ARPify demo", "os": "Demo device", "identity_note": "Simulated device",
              "demo": True}
             for number in range(1, 16)]
    return jsonify({"hosts": hosts, "gateway": DEMO_GATEWAY})


def broadcaster() -> None:
    while True:
        if demo_mode:
            demo_manager.generate_traffic()
        socketio.emit("dashboard_update", snapshot())
        socketio.sleep(1)


if __name__ == "__main__":
    ensure_log_dir()
    socketio.start_background_task(broadcaster)
    print(f"Dashboard: http://127.0.0.1:{DASHBOARD_PORT}")
    socketio.run(app, host="127.0.0.1", port=DASHBOARD_PORT, debug=False)

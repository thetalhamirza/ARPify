"""Victim-scoped allow, bandwidth-limit, and block enforcement for the lab."""
from __future__ import annotations

import argparse
import fcntl
import os
import platform
import re
import signal
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from attack.paths import CONTROL_PATH, LOG_DIR, ensure_log_dir
from attack.state import read_json, write_json


@dataclass
class ControlState:
    mode: str = "allow"  # allow, limit, block
    rate_kbps: int = 800  # kilobits per second
    rate_unit: str = "kbps"
    updated_at: float = 0.0


def get_state(path: Path = CONTROL_PATH) -> ControlState:
    value = read_json(path, {})
    if not isinstance(value, dict):
        return ControlState()
    if value.get("mode") == "throttle":
        value = {"mode": "limit", "rate_kbps": 800, "rate_unit": "kbps",
                 "updated_at": value.get("updated_at", 0.0)}
    elif value.get("rate_unit") != "kbps":
        # Migrate states written when rate_kbps actually meant kilobytes/s.
        value = {**value, "rate_kbps": int(value.get("rate_kbps", 100)) * 8,
                 "rate_unit": "kbps"}
    allowed = {key: value[key] for key in ("mode", "rate_kbps", "rate_unit", "updated_at") if key in value}
    try:
        return ControlState(**allowed)
    except (TypeError, ValueError):
        return ControlState()


def set_state(mode: str, rate_kbps: int = 800, path: Path = CONTROL_PATH) -> ControlState:
    if mode == "throttle":
        mode = "limit"
    if mode not in {"allow", "limit", "block"}:
        raise ValueError("mode must be allow, limit, or block")
    if rate_kbps < 1 or rate_kbps > 1_000_000:
        raise ValueError("rate_kbps must be between 1 and 1000000 kbps")
    state = ControlState(mode=mode, rate_kbps=rate_kbps, rate_unit="kbps", updated_at=time.time())
    ensure_log_dir()
    write_json(path, asdict(state))
    return state


class TokenBucket:
    """Aggregate byte-rate limiter for the Linux NFQUEUE path."""
    def __init__(self) -> None:
        self.rate = 0.0
        self.tokens = 0.0
        self.updated = time.monotonic()

    def consume(self, size: int, rate_kbps: int) -> None:
        # Network kbps is decimal kilobits/s; the bucket consumes bytes.
        rate = float(rate_kbps * 1000 / 8)
        now = time.monotonic()
        if rate != self.rate:
            self.rate, self.tokens, self.updated = rate, rate, now
        self.tokens = min(rate, self.tokens + (now - self.updated) * rate)
        self.updated = now
        if self.tokens < size:
            time.sleep((size - self.tokens) / rate)
            self.tokens = 0.0
            self.updated = time.monotonic()
        else:
            self.tokens -= size


class LinuxQueueEnforcer:
    """Enforce controls for every forwarded IPv4 packet to/from the victim."""
    queue_number = 5

    def __init__(self, victim_ip: str, interface: str | None = None, queue_number: int = 5,
                 control_path: Path = CONTROL_PATH) -> None:
        self.victim_ip = victim_ip
        self.interface = interface
        self.queue_number = queue_number
        self.control_path = control_path
        self.bucket = TokenBucket()
        self.rules: list[list[str]] = []

    def install(self) -> None:
        if platform.system() != "Linux":
            raise RuntimeError("Linux NFQUEUE enforcement requested on a non-Linux host.")
        interface_args = ["-i", self.interface] if self.interface else []
        self.rules = [
            [*interface_args, "-s", self.victim_ip, "-j", "NFQUEUE", "--queue-num", str(self.queue_number)],
            [*interface_args, "-d", self.victim_ip, "-j", "NFQUEUE", "--queue-num", str(self.queue_number)],
        ]
        for rule in self.rules:
            subprocess.run(["iptables", "-I", "FORWARD", *rule], check=True)

    def remove(self) -> None:
        for rule in self.rules:
            subprocess.run(["iptables", "-D", "FORWARD", *rule], check=False)

    def run(self) -> None:
        try:
            from netfilterqueue import NetfilterQueue  # type: ignore
        except ImportError as error:
            raise RuntimeError("Install NetfilterQueue to enforce controls on Linux.") from error
        self.install()
        queue = NetfilterQueue()

        def handle(packet: object) -> None:
            state = get_state(self.control_path)
            if state.mode == "block":
                packet.drop()  # type: ignore[attr-defined]
                return
            if state.mode == "limit":
                self.bucket.consume(len(packet.get_payload()), state.rate_kbps)  # type: ignore[attr-defined]
            packet.accept()  # type: ignore[attr-defined]

        try:
            queue.bind(self.queue_number, handle)
            print("[control] Linux NFQUEUE enforcement active for all victim traffic.", flush=True)
            queue.run()
        finally:
            queue.unbind()
            self.remove()


class MacPfEnforcer:
    """Use macOS PF+dummynet to enforce a per-direction victim link rate or block."""
    def __init__(self, victim_ip: str, interface: str, parent_pid: int | None = None,
                 slot: int = 0, control_path: Path = CONTROL_PATH) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.:-]+", interface):
            raise ValueError("Invalid interface name")
        self.victim_ip = victim_ip
        self.interface = interface
        self.parent_pid = parent_pid
        self.slot = slot
        self.control_path = control_path
        self.anchor = "com.apple/arpify" if slot == 0 else f"com.apple/arpify_{slot}"
        self.upload_pipe = 51001 + slot * 2
        self.download_pipe = 51002 + slot * 2
        self.enable_token: str | None = None
        self.running = True
        self.last_signature: tuple[str, int] | None = None

    @staticmethod
    def command(args: list[str], input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
        result = subprocess.run(args, input=input_text, text=True, capture_output=True, check=False)
        if check and result.returncode:
            detail = (result.stderr or result.stdout).strip()
            raise RuntimeError(f"{' '.join(args[:3])} failed: {detail or f'exit {result.returncode}'}")
        return result

    def parent_alive(self) -> bool:
        if not self.parent_pid:
            return True
        try:
            os.kill(self.parent_pid, 0)
            return True
        except ProcessLookupError:
            return False

    def enable(self) -> None:
        result = self.command(["/sbin/pfctl", "-E"])
        match = re.search(r"Token\s*:\s*(\d+)", result.stdout + result.stderr)
        self.enable_token = match.group(1) if match else None

    def load_anchor(self, rules: str) -> None:
        self.command(["/sbin/pfctl", "-a", self.anchor, "-f", "-"], input_text=rules)

    def delete_pipes(self) -> None:
        self.command(["/usr/sbin/dnctl", "-q", "pipe", "delete", str(self.upload_pipe), str(self.download_pipe)], check=False)

    def kill_victim_states(self) -> None:
        self.command(["/sbin/pfctl", "-k", self.victim_ip], check=False)
        self.command(["/sbin/pfctl", "-k", "0.0.0.0/0", "-k", self.victim_ip], check=False)

    def apply(self, state: ControlState) -> None:
        signature = (state.mode, state.rate_kbps)
        if signature == self.last_signature:
            return
        self.load_anchor("")
        self.delete_pipes()
        if state.mode == "limit":
            bandwidth = f"{state.rate_kbps}Kbit/s"
            for pipe in (self.upload_pipe, self.download_pipe):
                self.command(["/usr/sbin/dnctl", "pipe", str(pipe), "config", "bw", bandwidth,
                              "queue", "100KBytes"])
            rules = (
                f"dummynet in quick on {self.interface} inet from {self.victim_ip} to any pipe {self.upload_pipe}\n"
                f"dummynet in quick on {self.interface} inet from any to {self.victim_ip} pipe {self.download_pipe}\n"
            )
            self.load_anchor(rules)
        elif state.mode == "block":
            rules = (
                f"block drop in quick on {self.interface} inet from {self.victim_ip} to any\n"
                f"block drop in quick on {self.interface} inet from any to {self.victim_ip}\n"
                f"block drop out quick on {self.interface} inet from {self.victim_ip} to any\n"
                f"block drop out quick on {self.interface} inet from any to {self.victim_ip}\n"
            )
            self.load_anchor(rules)
        self.kill_victim_states()
        self.last_signature = signature
        print(f"[control] macOS mode={state.mode} rate={state.rate_kbps}kbps", flush=True)

    def cleanup(self) -> None:
        try:
            self.load_anchor("")
        except RuntimeError as error:
            print(f"[control] Cleanup warning: {error}", flush=True)
        self.delete_pipes()
        self.kill_victim_states()
        if self.enable_token:
            self.command(["/sbin/pfctl", "-X", self.enable_token], check=False)

    def run(self) -> None:
        self.enable()
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "running", False))
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "running", False))
        try:
            while self.running and self.parent_alive():
                try:
                    self.apply(get_state(self.control_path))
                except RuntimeError as error:
                    self.last_signature = None
                    print(f"[control] Apply failed; retrying: {error}", flush=True)
                time.sleep(0.25)
        finally:
            self.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description="Enforce victim-specific lab traffic controls.")
    parser.add_argument("--mode", choices=("allow", "limit", "block"), default="allow")
    parser.add_argument("--rate-kbps", type=int, default=800, help="Kilobits per second")
    parser.add_argument("--enforce", action="store_true")
    parser.add_argument("--victim")
    parser.add_argument("--interface")
    parser.add_argument("--parent-pid", type=int)
    parser.add_argument("--slot", type=int, default=0)
    parser.add_argument("--control-path", type=Path, default=CONTROL_PATH)
    arguments = parser.parse_args()
    state = set_state(arguments.mode, arguments.rate_kbps, arguments.control_path)
    print(f"[control] State: {state.mode}, rate={state.rate_kbps}kbps", flush=True)
    if not arguments.enforce:
        return
    if not arguments.victim:
        parser.error("--enforce requires --victim")
    lock_handle = (LOG_DIR / "traffic_enforcer.lock").open("w")
    try:
        fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        raise RuntimeError("Another traffic-control enforcer is already running. Stop the previous lab session first.") from error
    try:
        if platform.system() == "Darwin":
            if not arguments.interface:
                parser.error("macOS enforcement requires --interface")
            MacPfEnforcer(arguments.victim, arguments.interface, arguments.parent_pid,
                          arguments.slot, arguments.control_path).run()
        elif platform.system() == "Linux":
            LinuxQueueEnforcer(arguments.victim, arguments.interface, 5 + arguments.slot,
                               arguments.control_path).run()
        else:
            raise RuntimeError(f"Traffic enforcement is not supported on {platform.system()}.")
    finally:
        lock_handle.close()


if __name__ == "__main__":
    main()

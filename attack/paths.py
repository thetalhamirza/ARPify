"""Centralised project paths so modules work from any current directory."""
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
LOG_DIR = PROJECT_ROOT / "logs"
CAPTURE_DIR = LOG_DIR / "captures"
CONTROL_DIR = LOG_DIR / "controls"
PCAP_PATH = LOG_DIR / "traffic.pcap"
TRAFFIC_LOG_PATH = LOG_DIR / "traffic_log.json"
TRAFFIC_DB_PATH = LOG_DIR / "traffic.db"
STATE_PATH = LOG_DIR / "spoofer_state.json"
CONTROL_PATH = LOG_DIR / "control_state.json"


def ensure_log_dir() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    CAPTURE_DIR.mkdir(parents=True, exist_ok=True)
    CONTROL_DIR.mkdir(parents=True, exist_ok=True)

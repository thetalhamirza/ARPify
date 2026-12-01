"""Durable SQLite storage for captured lab traffic."""
from __future__ import annotations

import csv
import io
import sqlite3
from pathlib import Path
from typing import Any

from attack.paths import TRAFFIC_DB_PATH, ensure_log_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS traffic_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    protocol TEXT NOT NULL,
    size INTEGER NOT NULL,
    direction TEXT NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_timestamp ON traffic_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_session ON traffic_events(session_id, id DESC);
"""


def connect(path: Path = TRAFFIC_DB_PATH) -> sqlite3.Connection:
    ensure_log_dir()
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA)
    columns = {row[1] for row in connection.execute("PRAGMA table_info(traffic_events)")}
    if "domain" not in columns:
        connection.execute("ALTER TABLE traffic_events ADD COLUMN domain TEXT NOT NULL DEFAULT ''")
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=NORMAL")
    return connection


def add_event(connection: sqlite3.Connection, event: dict[str, Any]) -> None:
    connection.execute(
        """INSERT INTO traffic_events
           (session_id, timestamp, src, dst, protocol, size, direction, domain, summary)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (event["session_id"], event["timestamp"], event["src"], event["dst"],
         event["protocol"], event["size"], event["direction"], event.get("domain", ""),
         event["summary"]),
    )
    connection.commit()


def traffic_stats(
    since_timestamp: str, victim: str | None = None, include_demo: bool = False,
) -> tuple[int, dict[str, int]]:
    with connect() as connection:
        demo_clause = "" if include_demo else " AND session_id NOT LIKE 'demo%'"
        if victim:
            rows = connection.execute(
                """SELECT protocol, COUNT(*) AS count FROM traffic_events
                   WHERE timestamp >= ? AND (src = ? OR dst = ?)""" + demo_clause + " GROUP BY protocol",
                (since_timestamp, victim, victim),
            ).fetchall()
        else:
            rows = connection.execute(
                """SELECT protocol, COUNT(*) AS count
                   FROM traffic_events WHERE timestamp >= ?""" + demo_clause + " GROUP BY protocol",
                (since_timestamp,),
            ).fetchall()
    protocols = {str(row["protocol"]): int(row["count"]) for row in rows}
    return sum(protocols.values()), protocols


def device_statistics(
    since_timestamp: str, history_seconds: int = 60, include_demo: bool = False,
    rate_since_timestamp: str | None = None, rate_seconds: int = 1,
) -> dict[str, Any]:
    """Return per-address byte rates, totals, protocols, and chart buckets."""
    with connect() as connection:
        demo_clause = "" if include_demo else " WHERE session_id NOT LIKE 'demo%'"
        recent_where = " WHERE timestamp >= ?" + ("" if include_demo else " AND session_id NOT LIKE 'demo%'")
        totals = connection.execute(
            """SELECT src, dst, SUM(size) AS bytes FROM traffic_events
               """ + demo_clause + " GROUP BY src, dst"
        ).fetchall()
        recent = connection.execute(
            "SELECT src, dst, size, protocol FROM traffic_events" + recent_where,
            (since_timestamp,),
        ).fetchall()
        rate_recent = connection.execute(
            "SELECT src, dst, size FROM traffic_events" + recent_where,
            (rate_since_timestamp or since_timestamp,),
        ).fetchall()
        history = connection.execute(
            """SELECT strftime('%Y-%m-%dT%H:%M:%S', timestamp) AS bucket,
                      SUM(size) AS bytes
               FROM traffic_events
               """ + recent_where + """
               GROUP BY bucket ORDER BY bucket""",
            (since_timestamp,),
        ).fetchall()

    devices: dict[str, dict[str, Any]] = {}
    for row in totals:
        size = int(row["bytes"] or 0)
        for address, key in ((str(row["src"]), "upload_total"), (str(row["dst"]), "download_total")):
            device = devices.setdefault(address, {
                "upload_total": 0, "download_total": 0, "upload_bps": 0,
                "download_bps": 0, "protocols": {},
            })
            device[key] += size
    for row in recent:
        size, protocol = int(row["size"]), str(row["protocol"])
        source = devices.setdefault(str(row["src"]), {"upload_total": 0, "download_total": 0, "upload_bps": 0, "download_bps": 0, "protocols": {}})
        destination = devices.setdefault(str(row["dst"]), {"upload_total": 0, "download_total": 0, "upload_bps": 0, "download_bps": 0, "protocols": {}})
        source["protocols"][protocol] = source["protocols"].get(protocol, 0) + size
        destination["protocols"][protocol] = destination["protocols"].get(protocol, 0) + size
    rate_window = max(1, rate_seconds)
    for row in rate_recent:
        size = int(row["size"])
        source = devices.setdefault(str(row["src"]), {"upload_total": 0, "download_total": 0, "upload_bps": 0, "download_bps": 0, "protocols": {}})
        destination = devices.setdefault(str(row["dst"]), {"upload_total": 0, "download_total": 0, "upload_bps": 0, "download_bps": 0, "protocols": {}})
        source["upload_bps"] += size / rate_window
        destination["download_bps"] += size / rate_window
    return {
        "devices": devices,
        "history": [{"timestamp": str(row["bucket"]) + "Z", "bytes": int(row["bytes"])} for row in history],
    }


def _event_filter(
    victim: str | None = None, protocol: str | None = None, address: str | None = None,
    domain: str | None = None, direction: str | None = None,
    start: str | None = None, end: str | None = None, include_demo: bool = False,
) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    parameters: list[Any] = []
    if not include_demo:
        clauses.append("session_id NOT LIKE 'demo%'")
    if victim:
        clauses.append("(src = ? OR dst = ?)")
        parameters.extend((victim, victim))
    if protocol:
        clauses.append("protocol = ?")
        parameters.append(protocol)
    if address:
        clauses.append("(src = ? OR dst = ?)")
        parameters.extend((address, address))
    if domain:
        clauses.append("domain LIKE ?")
        parameters.append(f"%{domain}%")
    if direction:
        clauses.append("direction = ?")
        parameters.append(direction)
    if start:
        clauses.append("timestamp >= ?")
        parameters.append(start)
    if end:
        clauses.append("timestamp <= ?")
        parameters.append(end)
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), parameters


def recent_events(
    limit: int = 200, offset: int = 0, victim: str | None = None,
    protocol: str | None = None, address: str | None = None, domain: str | None = None,
    direction: str | None = None, start: str | None = None, end: str | None = None,
    include_demo: bool = False,
) -> list[dict[str, Any]]:
    where, parameters = _event_filter(victim, protocol, address, domain, direction, start, end, include_demo)
    parameters.extend((max(1, min(limit, 1000)), max(0, offset)))
    with connect() as connection:
        rows = connection.execute(
            f"SELECT * FROM traffic_events{where} ORDER BY id DESC LIMIT ? OFFSET ?",
            parameters,
        ).fetchall()
    return [dict(row) for row in rows]


def event_count(
    victim: str | None = None, protocol: str | None = None, address: str | None = None,
    domain: str | None = None, direction: str | None = None,
    start: str | None = None, end: str | None = None, include_demo: bool = False,
) -> int:
    where, parameters = _event_filter(victim, protocol, address, domain, direction, start, end, include_demo)
    with connect() as connection:
        return int(connection.execute(
            f"SELECT COUNT(*) FROM traffic_events{where}", parameters,
        ).fetchone()[0])


def available_protocols(victim: str | None = None, include_demo: bool = False) -> list[str]:
    where, parameters = _event_filter(victim, include_demo=include_demo)
    with connect() as connection:
        rows = connection.execute(
            f"SELECT DISTINCT protocol FROM traffic_events{where} ORDER BY protocol", parameters,
        ).fetchall()
    return [str(row["protocol"]) for row in rows]


def clear_events() -> None:
    with connect() as connection:
        connection.execute("DELETE FROM traffic_events")
        connection.commit()


def export_csv(**filters: Any) -> str:
    output = io.StringIO()
    fields = ["id", "session_id", "timestamp", "direction", "protocol", "domain", "src", "dst", "size", "summary"]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    where, parameters = _event_filter(**filters)
    with connect() as connection:
        for row in connection.execute(f"SELECT * FROM traffic_events{where} ORDER BY id", parameters):
            writer.writerow({field: row[field] for field in fields})
    return output.getvalue()

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Iterable

from nyanbox_edge.core.models import BleSighting, LanHost, WifiAp

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS wifi_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    node_id TEXT NOT NULL,
    bssid TEXT NOT NULL,
    ssid TEXT NOT NULL,
    rssi INTEGER NOT NULL,
    frequency_mhz INTEGER NOT NULL,
    channel INTEGER NOT NULL,
    capabilities TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ble_sightings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    node_id TEXT NOT NULL,
    mac TEXT NOT NULL,
    name TEXT NOT NULL,
    rssi INTEGER NOT NULL,
    adv_hex TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS lan_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    node_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    mac TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    open_ports_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS sync_ledger (
    batch_id TEXT PRIMARY KEY,
    source_node TEXT NOT NULL,
    row_count INTEGER NOT NULL,
    sha256_hash TEXT NOT NULL,
    synced_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wifi_ts ON wifi_scans(ts_utc);
CREATE INDEX IF NOT EXISTS idx_ble_ts ON ble_sightings(ts_utc);
CREATE INDEX IF NOT EXISTS idx_lan_ip ON lan_hosts(ip);
"""


class TelemetryDB:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, timeout=30.0)
        self.conn.executescript(SCHEMA_SQL)
        self.conn.commit()

    def insert_wifi_batch(self, rows: Iterable[WifiAp]) -> int:
        payload = [
            (
                r.ts_utc,
                r.node_id,
                r.bssid,
                r.ssid,
                r.rssi,
                r.frequency_mhz,
                r.channel,
                r.capabilities,
            )
            for r in rows
        ]
        if not payload:
            return 0
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO wifi_scans
                    (ts_utc, node_id, bssid, ssid, rssi, frequency_mhz, channel, capabilities)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                payload,
            )
        return len(payload)

    def insert_ble_batch(self, rows: Iterable[BleSighting]) -> int:
        payload = [(r.ts_utc, r.node_id, r.mac, r.name, r.rssi, r.adv_hex) for r in rows]
        if not payload:
            return 0
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO ble_sightings (ts_utc, node_id, mac, name, rssi, adv_hex)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                payload,
            )
        return len(payload)

    def insert_lan_batch(self, rows: Iterable[LanHost]) -> int:
        payload = [
            (r.ts_utc, r.node_id, r.ip, r.mac, r.vendor, json.dumps(r.open_ports))
            for r in rows
        ]
        if not payload:
            return 0
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO lan_hosts (ts_utc, node_id, ip, mac, vendor, open_ports_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                payload,
            )
        return len(payload)

    def close(self) -> None:
        self.conn.close()

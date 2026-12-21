from __future__ import annotations

import csv
from pathlib import Path
import sqlite3

from nyanbox_edge.core.ingest import ingest_once, sha256_file
from nyanbox_edge.ui.console_cli import build_dashboard, export_csv_report


def _make_snapshot(db_path: Path, batch_id: str, rows: list[tuple]) -> Path:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE wifi_scans (
                ts_utc TEXT,
                node_id TEXT,
                bssid TEXT,
                ssid TEXT,
                rssi INTEGER,
                frequency_mhz INTEGER,
                channel INTEGER,
                capabilities TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE sync_ledger (
                batch_id TEXT PRIMARY KEY,
                source_node TEXT,
                row_count INTEGER,
                sha256_hash TEXT,
                synced_at TEXT
            )
            """
        )
        conn.executemany(
            "INSERT INTO wifi_scans VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()

    digest = sha256_file(db_path)
    db_path.with_suffix(".db.sha256").write_text(f"{digest}  {db_path.name}\n", encoding="utf-8")
    return db_path


def test_ingest_dedup_and_quarantine(tmp_path: Path) -> None:
    incoming = tmp_path / "incoming"
    archive = tmp_path / "archive"
    quarantine = tmp_path / "quarantine"
    vault = tmp_path / "master_vault.db"
    incoming.mkdir()

    sample_rows = [
        ("2026-12-21T10:00:00Z", "pixel9a-eva", "aa:bb:cc:dd:ee:01", "LabNet", -50, 2412, 1, "WPA2"),
        ("2026-12-21T10:00:00Z", "pixel9a-eva", "aa:bb:cc:dd:ee:02", "LabNet", -62, 5745, 149, "WPA3"),
    ]
    good = _make_snapshot(incoming / "pixel9a-eva_20261221T100000Z.db", "good", sample_rows)

    bad = _make_snapshot(incoming / "pixel9a-eva_20261221T100500Z.db", "bad", sample_rows)
    bad.with_suffix(".db.sha256").write_text(f"{'0' * 64}  {bad.name}\n", encoding="utf-8")

    first = ingest_once(incoming, vault, archive, quarantine)
    assert first["ingested_files"] == 1
    assert first["quarantined_files"] == 1
    assert first["rows_added"] == 2
    assert (quarantine / f"{bad.name}.reason").exists()
    assert (archive / good.name).exists()

    # Replay the same good snapshot into incoming to verify ledger deduplication.
    _make_snapshot(incoming / good.name, "good", sample_rows)
    second = ingest_once(incoming, vault, archive, quarantine)
    assert second["ingested_files"] == 0
    assert second["skipped_duplicates"] == 1
    assert second["rows_added"] == 0

    csv_out = export_csv_report(vault, tmp_path / "summary.csv", redact=True)
    content = csv_out.read_text(encoding="utf-8")
    assert "LabNet" not in content
    assert "aa:bb:cc:dd:ee:01" not in content
    with csv_out.open(encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    assert rows[0][0] == "section"

    layout = build_dashboard(vault, redact=True)
    assert layout is not None

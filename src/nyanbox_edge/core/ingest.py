from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import time

from nyanbox_edge.core.db import TelemetryDB

EXPECTED_COLUMNS = {
    "ts_utc",
    "node_id",
    "bssid",
    "ssid",
    "rssi",
    "frequency_mhz",
    "channel",
    "capabilities",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_expected_hash(sha_path: Path) -> str:
    lines = [line.strip() for line in sha_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        raise ValueError("Empty SHA-256 sidecar")
    return lines[0].split()[0].lower()


def _quarantine(
    snap: Path,
    sha_file: Path | None,
    quarantine_dir: Path,
    reason: str,
) -> None:
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    target_db = quarantine_dir / snap.name
    if snap.exists():
        shutil.move(str(snap), str(target_db))
    if sha_file and sha_file.exists():
        shutil.move(str(sha_file), str(quarantine_dir / sha_file.name))
    reason_path = quarantine_dir / f"{snap.name}.reason"
    reason_path.write_text(f"{datetime.now(timezone.utc).isoformat()} | {reason}\n", encoding="utf-8")


def _validate_snapshot_schema(src_conn: sqlite3.Connection) -> None:
    cols = {
        row[1]
        for row in src_conn.execute("PRAGMA table_info(wifi_scans)").fetchall()
    }
    missing = EXPECTED_COLUMNS - cols
    if missing:
        raise ValueError(f"wifi_scans missing columns: {sorted(missing)}")


def ingest_once(
    incoming_dir: Path,
    vault_path: Path,
    archive_dir: Path,
    quarantine_dir: Path,
) -> dict[str, object]:
    incoming_dir.mkdir(parents=True, exist_ok=True)
    archive_dir.mkdir(parents=True, exist_ok=True)
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    vault = TelemetryDB(vault_path)
    ingested_files = 0
    quarantined_files = 0
    skipped_duplicates = 0
    rows_added = 0

    try:
        for snap in sorted(incoming_dir.glob("*.db")):
            sha_file = snap.with_suffix(".db.sha256")
            if not sha_file.exists():
                _quarantine(snap, None, quarantine_dir, "missing .db.sha256 sidecar")
                quarantined_files += 1
                continue

            try:
                expected = read_expected_hash(sha_file)
                actual = sha256_file(snap)
            except Exception as exc:
                _quarantine(snap, sha_file, quarantine_dir, f"checksum read error: {exc}")
                quarantined_files += 1
                continue

            if actual != expected:
                _quarantine(
                    snap,
                    sha_file,
                    quarantine_dir,
                    f"sha256 mismatch: expected={expected} actual={actual}",
                )
                quarantined_files += 1
                continue

            batch_id = snap.stem
            already = vault.conn.execute(
                "SELECT 1 FROM sync_ledger WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()

            src_conn = sqlite3.connect(f"file:{snap}?mode=ro", uri=True)
            try:
                _validate_snapshot_schema(src_conn)
                rows = src_conn.execute(
                    """
                    SELECT ts_utc, node_id, bssid, ssid, rssi, frequency_mhz, channel, capabilities
                    FROM wifi_scans
                    """
                ).fetchall()
            except Exception as exc:
                src_conn.close()
                _quarantine(snap, sha_file, quarantine_dir, f"schema/read error: {exc}")
                quarantined_files += 1
                continue
            finally:
                try:
                    src_conn.close()
                except sqlite3.Error:
                    pass

            if already:
                shutil.move(str(snap), str(archive_dir / snap.name))
                shutil.move(str(sha_file), str(archive_dir / sha_file.name))
                skipped_duplicates += 1
                continue

            node_id = batch_id.split("_")[0]
            synced_at = datetime.now(timezone.utc).isoformat()
            with vault.conn:
                vault.conn.executemany(
                    """
                    INSERT INTO wifi_scans
                        (ts_utc, node_id, bssid, ssid, rssi, frequency_mhz, channel, capabilities)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                vault.conn.execute(
                    """
                    INSERT INTO sync_ledger (batch_id, source_node, row_count, sha256_hash, synced_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (batch_id, node_id, len(rows), actual, synced_at),
                )

            shutil.move(str(snap), str(archive_dir / snap.name))
            shutil.move(str(sha_file), str(archive_dir / sha_file.name))
            ingested_files += 1
            rows_added += len(rows)
    finally:
        vault.close()

    return {
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        "ingested_files": ingested_files,
        "skipped_duplicates": skipped_duplicates,
        "quarantined_files": quarantined_files,
        "rows_added": rows_added,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="NyanBox-Edge snapshot ingester")
    base = Path.home() / "nyanbox-edge/data"
    parser.add_argument("--incoming-dir", type=Path, default=base / "incoming")
    parser.add_argument("--vault", type=Path, default=base / "master_vault.db")
    parser.add_argument("--archive-dir", type=Path, default=base / "archive")
    parser.add_argument("--quarantine-dir", type=Path, default=base / "quarantine")
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--interval", type=float, default=30.0)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    def emit(payload: dict[str, object]) -> None:
        if args.json:
            print(json.dumps(payload), flush=True)
        else:
            print(
                f"[INGEST] files={payload['ingested_files']} rows={payload['rows_added']} "
                f"dups={payload['skipped_duplicates']} quarantined={payload['quarantined_files']}",
                flush=True,
            )

    if not args.watch:
        emit(ingest_once(args.incoming_dir, args.vault, args.archive_dir, args.quarantine_dir))
        return

    while True:
        emit(ingest_once(args.incoming_dir, args.vault, args.archive_dir, args.quarantine_dir))
        time.sleep(args.interval)


if __name__ == "__main__":
    main()

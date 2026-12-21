# NyanBox-Edge

Distributed Wi-Fi telemetry pipeline pairing a **Google Pixel 9a** (`pixel9a-eva`, Termux) edge sensor with an **Acer Chromebook** (`supplydimezzz`, Debian/Crostini + `orb_venv`) master vault and Rich TUI console over **Tailscale**.

## Architecture
- **Edge (`pixel9a-eva`):** Captures into WAL-mode `sensor_buffer.db`, checkpoints snapshots into `data/sync_queue/` with basename `.sha256` sidecars, and streams over `tailscale ssh` via `tar`.
- **Console (`supplydimezzz`):** Lands batches in `data/incoming/`, verifies SHA-256 and schema in `ingest.py` (`--watch`, `archive/`, `quarantine/` + `.reason`), deduplicates via `sync_ledger`, and renders `console_cli.py` (`--redact`, `--export-csv`, `rowid DESC`).

## Quick Commands
- Run tests: `PYTHONPATH=src pytest -q`
- One-shot ingest: `PYTHONPATH=src python3 -m nyanbox_edge.core.ingest --json`
- Redacted TUI + CSV: `PYTHONPATH=src python3 -m nyanbox_edge.ui.console_cli --once --redact --export-csv /tmp/summary.csv`

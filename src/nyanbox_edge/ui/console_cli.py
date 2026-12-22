from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import time

from rich.console import Console
from rich.markup import escape
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

HIDDEN_SENTINELS = ("", "<hidden>", "hidden", "<none>")


def _is_hidden_ssid(ssid: str | None) -> bool:
    return (ssid or "").strip().lower() in HIDDEN_SENTINELS


def _mask_bssid(bssid: str | None, redact: bool) -> str:
    val = (bssid or "").strip()
    if not redact:
        return val or "<none>"
    digest = hashlib.sha256(val.lower().encode("utf-8")).hexdigest()[:6]
    return f"mac:{digest}"


def _mask_ssid(ssid: str | None, redact: bool) -> str:
    val = (ssid or "").strip()
    if _is_hidden_ssid(val):
        return "<hidden>"
    if not redact:
        return val
    digest = hashlib.sha256(val.encode("utf-8")).hexdigest()[:6]
    return f"ssid:{digest}"


def _mask_caps(caps: str | None, redact: bool) -> str:
    val = (caps or "").strip() or "<none>"
    return "caps:redacted" if redact else val



DEFAULT_ALIASES_PATH = Path("data/device_aliases.json")


def _load_device_aliases(path: Path = DEFAULT_ALIASES_PATH) -> dict[str, str]:
    if not path.exists():
        return {}
    try:
        import json
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {}
        return {
            str(k).strip().lower(): str(v).strip()
            for k, v in raw.items()
            if str(k).strip() and str(v).strip()
        }
    except Exception:
        return {}


def _apply_alias(value: str, aliases: dict[str, str], enabled: bool) -> str:
    if not enabled or not aliases or not value:
        return value
    key = value.strip().lower()
    label = aliases.get(key)
    if not label:
        return value
    return f"{value} ({label})"

def _fetch_link_status(redact: bool = False) -> str:
    parts: list[str] = []

    if shutil.which("tailscale"):
        try:
            proc = subprocess.run(
                ["tailscale", "status", "--json"],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                payload = json.loads(proc.stdout)
                self_node = payload.get("Self") or {}
                self_name = self_node.get("HostName") or "local"
                peers = payload.get("Peer") or {}
                online_labels: list[str] = []
                for p in peers.values():
                    if not p.get("Online"):
                        continue
                    host = (p.get("HostName") or "").strip() or "peer"
                    ips = p.get("TailscaleIPs") or []
                    ip_tail = ips[0].split(".")[-1] if ips and "." in ips[0] else ""
                    label = f"{host}(.{ip_tail})" if ip_tail else host
                    online_labels.append(label)
                peer_summary = ", ".join(online_labels[:3]) if online_labels else "none-online"
                parts.append(f"TS:{self_name}->[{peer_summary}]")
        except Exception:
            parts.append("TS:err")

    if shutil.which("nmcli"):
        try:
            proc = subprocess.run(
                ["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL", "dev", "wifi"],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    if line.startswith("yes:"):
                        _, ssid, signal = (line.split(":", 2) + ["", ""])[:3]
                        label = _mask_ssid(ssid, redact)
                        sig_text = f" {signal}%" if signal else ""
                        parts.append(f"Wi-Fi:{label}{sig_text}")
                        break
        except Exception:
            pass

    return "  |  ".join(parts) if parts else "Link:local-only"


def _fetch_telemetry(vault_path: Path) -> dict[str, object]:
    conn = sqlite3.connect(f"file:{vault_path}?mode=ro", uri=True)
    try:
        total_rows = conn.execute("SELECT COUNT(*) FROM wifi_scans").fetchone()[0]
        unique_bssids = conn.execute(
            "SELECT COUNT(DISTINCT bssid) FROM wifi_scans"
        ).fetchone()[0]
        hidden_rows = conn.execute(
            """
            SELECT COUNT(*)
            FROM wifi_scans
            WHERE ssid IS NULL
               OR TRIM(ssid) = ''
               OR LOWER(TRIM(ssid)) IN ('<hidden>', 'hidden', '<none>')
            """
        ).fetchone()[0]
        batches = conn.execute("SELECT COUNT(*) FROM sync_ledger").fetchone()[0]

        channels = conn.execute(
            """
            SELECT channel, COUNT(*) AS cnt
            FROM wifi_scans
            GROUP BY channel
            ORDER BY cnt DESC, channel ASC
            LIMIT 10
            """
        ).fetchall()

        strongest = conn.execute(
            """
            SELECT MAX(rssi) AS peak_rssi, channel, bssid, ssid, capabilities
            FROM wifi_scans
            GROUP BY bssid, channel
            ORDER BY peak_rssi DESC
            LIMIT 12
            """
        ).fetchall()

        multi_bssid_ssids = conn.execute(
            """
            SELECT
                ssid,
                COUNT(DISTINCT bssid) AS bssid_count,
                GROUP_CONCAT(DISTINCT channel) AS channels,
                MAX(rssi) AS peak_rssi
            FROM wifi_scans
            WHERE ssid IS NOT NULL
              AND TRIM(ssid) != ''
              AND LOWER(TRIM(ssid)) NOT IN ('<hidden>', 'hidden', '<none>')
            GROUP BY ssid
            HAVING COUNT(DISTINCT bssid) > 1
            ORDER BY bssid_count DESC, peak_rssi DESC
            LIMIT 6
            """
        ).fetchall()

        cap_shifts = conn.execute(
            """
            SELECT
                ssid,
                COUNT(DISTINCT COALESCE(capabilities, '')) AS cap_variants,
                COUNT(DISTINCT bssid) AS bssid_count
            FROM wifi_scans
            WHERE ssid IS NOT NULL
              AND TRIM(ssid) != ''
              AND LOWER(TRIM(ssid)) NOT IN ('<hidden>', 'hidden', '<none>')
            GROUP BY ssid
            HAVING COUNT(DISTINCT COALESCE(capabilities, '')) > 1
            ORDER BY cap_variants DESC, bssid_count DESC
            LIMIT 6
            """
        ).fetchall()

        ledger = conn.execute(
            """
            SELECT batch_id, source_node, row_count, substr(sha256_hash, 1, 12)
            FROM sync_ledger
            ORDER BY rowid DESC
            LIMIT 4
            """
        ).fetchall()
    finally:
        conn.close()

    hidden_pct = (hidden_rows / total_rows * 100.0) if total_rows else 0.0
    return {
        "total_rows": total_rows,
        "unique_bssids": unique_bssids,
        "hidden_rows": hidden_rows,
        "hidden_pct": hidden_pct,
        "batches": batches,
        "channels": channels,
        "strongest": strongest,
        "multi_bssid_ssids": multi_bssid_ssids,
        "cap_shifts": cap_shifts,
        "ledger": ledger,
    }


def export_csv_report(vault_path: Path, output_path: Path, redact: bool = False) -> Path:
    data = _fetch_telemetry(vault_path)
    aliases = aliases if aliases is not None else (_load_device_aliases() if show_aliases else {})
    aliases = aliases if aliases is not None else (_load_device_aliases() if show_aliases else {})
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["section", "key", "metric_1", "metric_2", "metric_3", "detail"])
        writer.writerow(
            [
                "summary",
                "vault_totals",
                data["total_rows"],
                data["unique_bssids"],
                data["batches"],
                f"hidden_pct={data['hidden_pct']:.2f}",
            ]
        )
        for ch, cnt in data["channels"]:
            writer.writerow(["channel", ch, cnt, "", "", ""])
        for rssi, ch, bssid, ssid, caps in data["strongest"]:
            writer.writerow(
                [
                    "strongest_ap",
                    _apply_alias(_apply_alias(_mask_bssid(bssid, redact), aliases, show_aliases), aliases, show_aliases),
                    rssi,
                    ch,
                    "",
                    f"{_mask_ssid(ssid, redact)} | {_mask_caps(caps, redact)}",
                ]
            )
        for ssid, bssid_count, chans, peak_rssi in data["multi_bssid_ssids"]:
            writer.writerow(
                [
                    "anomaly_multi_bssid",
                    _apply_alias(_apply_alias(_mask_ssid(ssid, redact), aliases, show_aliases), aliases, show_aliases),
                    bssid_count,
                    peak_rssi,
                    "",
                    f"channels={chans}",
                ]
            )
        for ssid, cap_variants, bssid_count in data["cap_shifts"]:
            writer.writerow(
                [
                    "anomaly_cap_shift",
                    _apply_alias(_apply_alias(_mask_ssid(ssid, redact), aliases, show_aliases), aliases, show_aliases),
                    cap_variants,
                    bssid_count,
                    "",
                    "",
                ]
            )
    return output_path


def build_dashboard(vault_path: Path, redact: bool = False, aliases: dict[str, str] | None = None, show_aliases: bool = False) -> Layout:
    data = _fetch_telemetry(vault_path)
    link_status = _fetch_link_status(redact=redact)

    layout = Layout()
    layout.split_column(
        Layout(name="header", size=4),
        Layout(name="body"),
        Layout(name="footer", size=10),
    )
    layout["body"].split_row(
        Layout(name="channels", ratio=1),
        Layout(name="strongest", ratio=2),
    )
    layout["footer"].split_row(
        Layout(name="anomalies", ratio=1),
        Layout(name="ledger", ratio=1),
    )

    mode_badge = "[bold red]REDACTED[/bold red]" if redact else "[bold green]LIVE[/bold green]"
    layout["header"].update(
        Panel(
            f"[bold cyan]NYANBOX-EDGE MASTER CONSOLE[/bold cyan] ({mode_badge})  |  "
            f"Rows: [bold green]{data['total_rows']}[/bold green]  |  "
            f"BSSIDs: [bold yellow]{data['unique_bssids']}[/bold yellow]  |  "
            f"Hidden: [bold red]{data['hidden_pct']:.1f}%[/bold red]  |  "
            f"Batches: [bold magenta]{data['batches']}[/bold magenta]\n"
            f"[bold white]Current Link:[/bold white] [cyan]{escape(link_status)}[/cyan]",
            border_style="cyan",
        )
    )

    ch_table = Table(title="Top Channels", expand=True)
    ch_table.add_column("Ch", justify="right", style="cyan")
    ch_table.add_column("Hits", justify="right", style="green")
    ch_table.add_column("Bar", style="blue")
    ch_rows = data["channels"]
    max_cnt = max((r[1] for r in ch_rows), default=1)
    for ch, cnt in ch_rows:
        bar = "#" * max(1, int((cnt / max_cnt) * 18))
        ch_table.add_row(str(ch), str(cnt), bar)
    layout["channels"].update(Panel(ch_table, border_style="blue"))

    ap_table = Table(title="Strongest AP Sightings", expand=True)
    ap_table.add_column("RSSI", justify="right", style="bold green")
    ap_table.add_column("Ch", justify="right", style="cyan")
    ap_table.add_column("BSSID", style="dim")
    ap_table.add_column("SSID")
    for rssi, ch, bssid, ssid, _caps in data["strongest"]:
        ap_table.add_row(
            str(rssi),
            str(ch),
            _apply_alias(_apply_alias(_mask_bssid(bssid, redact), aliases, show_aliases), aliases, show_aliases),
            _apply_alias(_apply_alias(_mask_ssid(ssid, redact), aliases, show_aliases), aliases, show_aliases),
        )
    layout["strongest"].update(Panel(ap_table, border_style="green"))

    anom_table = Table(title="RF Anomalies (Multi-BSSID / Cap Shift)", expand=True)
    anom_table.add_column("Type", style="yellow")
    anom_table.add_column("SSID")
    anom_table.add_column("Detail", style="red")
    added = 0
    for ssid, bssid_count, chans, _peak in data["multi_bssid_ssids"]:
        anom_table.add_row("MULTI-BSSID", _apply_alias(_apply_alias(_mask_ssid(ssid, redact), aliases, show_aliases), aliases, show_aliases), f"{bssid_count} APs ch[{chans}]")
        added += 1
    for ssid, cap_variants, bssid_count in data["cap_shifts"]:
        anom_table.add_row("CAP-SHIFT", _apply_alias(_apply_alias(_mask_ssid(ssid, redact), aliases, show_aliases), aliases, show_aliases), f"{cap_variants} variants / {bssid_count} APs")
        added += 1
    if added == 0:
        anom_table.add_row("CLEAN", "-", "No anomalies flagged")
    layout["anomalies"].update(Panel(anom_table, border_style="red"))

    ledger_table = Table(title="Recent Sync Ledger", expand=True)
    ledger_table.add_column("Batch ID")
    ledger_table.add_column("Node", style="cyan")
    ledger_table.add_column("Rows", justify="right", style="green")
    ledger_table.add_column("SHA-256", style="dim")
    for batch_id, node, row_count, digest in data["ledger"]:
        ledger_table.add_row(batch_id, node, str(row_count), digest)
    layout["ledger"].update(Panel(ledger_table, border_style="magenta"))

    return layout


def main() -> None:
    parser = argparse.ArgumentParser(description="NyanBox-Edge Rich TUI")
    parser.add_argument(
        "--vault",
        type=Path,
        default=Path.home() / "nyanbox-edge/data/master_vault.db",
    )
    parser.add_argument("--refresh", type=float, default=5.0)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--redact", action="store_true", help="Mask SSIDs and BSSIDs")
    parser.add_argument("--aliases", action="store_true", help="Overlay local labels from data/device_aliases.json alongside --redact")
    parser.add_argument(
        "--export-csv",
        type=Path,
        default=None,
        help="Write a CSV summary report and exit (or export alongside render)",
    )
    args = parser.parse_args()

    if args.export_csv is not None:
        out = export_csv_report(args.vault, args.export_csv, redact=args.redact)
        print(f"EXPORTED: {out}")
        if not args.once:
            return

    console = Console()
    if args.once:
        console.print(build_dashboard(args.vault, redact=args.redact, aliases=_load_device_aliases() if args.aliases else {}, show_aliases=args.aliases))
        return

    with Live(
        build_dashboard(args.vault, redact=args.redact, aliases=_load_device_aliases() if args.aliases else {}, show_aliases=args.aliases),
        console=console,
        refresh_per_second=1,
    ) as live:
        while True:
            time.sleep(args.refresh)
            live.update(build_dashboard(args.vault, redact=args.redact, aliases=_load_device_aliases() if args.aliases else {}, show_aliases=args.aliases))


if __name__ == "__main__":
    main()

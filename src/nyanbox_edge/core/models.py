from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class WifiAp:
    ts_utc: str
    node_id: str
    bssid: str
    ssid: str
    rssi: int
    frequency_mhz: int
    channel: int
    capabilities: str = ""


@dataclass(slots=True)
class BleSighting:
    ts_utc: str
    node_id: str
    mac: str
    name: str
    rssi: int
    adv_hex: str = ""


@dataclass(slots=True)
class LanHost:
    ts_utc: str
    node_id: str
    ip: str
    mac: str
    vendor: str = ""
    open_ports: list[int] = field(default_factory=list)

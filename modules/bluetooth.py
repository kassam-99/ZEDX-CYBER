"""Bluetooth adapters: classic + BLE device discovery, MAC spoof, and BLE recon."""
from __future__ import annotations
import re

from core.base import Adapter, Param, Command


class BtScan(Adapter):
    key = "bt.scan"
    name = "Bluetooth Scan"
    category = "Bluetooth"
    tool = "btmgmt"
    description = "Discover nearby Bluetooth (classic + LE) devices with btmgmt."
    needs_root = True
    dangerous = False

    def params(self):
        return [Param("duration", "Duration (s)", "number", default=15,
                      help="How long to run the discovery scan.")]

    def build(self, p, iface):
        dur = str(p.get("duration") or 15)
        # btmgmt find runs a discovery cycle; bound it with timeout so the job ends cleanly.
        return Command(argv=["timeout", dur, "btmgmt", "find"], needs_root=True)

    def parse(self, line):
        m = re.search(r"dev_found:\s*([0-9A-Fa-f:]{17}).*?rssi\s*(-?\d+)", line)
        if m:
            return {"type": "device", "mac": m.group(1), "rssi": m.group(2)}
        n = re.search(r"name\s+(.+)$", line.strip())
        if n:
            return {"type": "name", "name": n.group(1)}
        return None


class BtSpoof(Adapter):
    key = "bt.spoof"
    name = "Bluetooth MAC Spoof"
    category = "Bluetooth"
    tool = "spooftooph"
    description = ("Change the local Bluetooth adapter address with spooftooph "
                   "(authorized testing only)")
    needs_root = True
    dangerous = True

    def params(self):
        return [
            Param("hci", "Adapter", default="hci0", placeholder="hci0"),
            Param("mac", "New BD_ADDR", "mac", required=True, placeholder="AA:BB:CC:DD:EE:FF"),
        ]

    def build(self, p, iface):
        hci = p.get("hci") or "hci0"
        mac = self._req(p, "mac")
        return Command(argv=["spooftooph", "-i", hci, "-a", mac], needs_root=True)


class BleRecon(Adapter):
    key = "bt.ble"
    name = "BLE Recon"
    category = "Bluetooth"
    tool = "bettercap"
    description = "Enumerate BLE devices and their GATT services with bettercap's ble.recon."
    needs_root = True
    dangerous = False

    def params(self):
        return []

    def build(self, p, iface):
        # runs until stopped from the dashboard; ble.show lists what was seen.
        return Command(argv=["bettercap", "-eval", "ble.recon on"], needs_root=True)

    def parse(self, line):
        m = re.search(r"([0-9A-Fa-f:]{17}).*?(-?\d+)\s*dBm", line)
        if m:
            return {"type": "ble", "mac": m.group(1), "rssi": m.group(2)}
        return None

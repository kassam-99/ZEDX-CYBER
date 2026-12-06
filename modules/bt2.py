"""Bluetooth depth adapters: BLE GATT enumeration and L2CAP ping."""
from __future__ import annotations
from core.base import Adapter, Param, Command


class GattEnum(Adapter):
    key = "bt.gatt"
    name = "BLE GATT Enumerate"
    category = "Bluetooth"
    tool = "gatttool"
    description = "List a BLE device's GATT primary services (authorized targets only)"
    needs_root = True
    dangerous = False

    def params(self):
        return [Param("addr", "LE address", "mac", required=True, placeholder="AA:BB:CC:DD:EE:FF")]

    def build(self, p, iface):
        return Command(argv=["gatttool", "-b", self._req(p, "addr"), "--primary"], needs_root=True)


class L2Ping(Adapter):
    key = "bt.l2ping"
    name = "L2CAP Ping"
    category = "Bluetooth"
    tool = "l2ping"
    description = "Reachability / latency ping of a Bluetooth device (authorized targets only)"
    needs_root = True
    dangerous = False

    def params(self):
        return [
            Param("addr", "BD_ADDR", "mac", required=True, placeholder="AA:BB:CC:DD:EE:FF"),
            Param("count", "Count", "number", default=5),
        ]

    def build(self, p, iface):
        return Command(argv=["l2ping", "-c", str(p.get("count") or 5), self._req(p, "addr")],
                       needs_root=True)

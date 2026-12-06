"""Evil-twin / rogue AP via airbase-ng (needs a monitor-mode interface)."""
from __future__ import annotations
from core.base import Adapter, Param, Command


class EvilTwin(Adapter):
    key = "wifi.eviltwin"
    name = "Evil Twin (rogue AP)"
    category = "WiFi"
    tool = "airbase-ng"
    description = ("Stand up a fake access point with a chosen ESSID on the monitor "
                   "interface to lure clients (authorized targets only)")
    needs_interface = True
    needs_monitor = True
    needs_root = True
    dangerous = True

    def params(self):
        return [
            Param("essid", "ESSID", "text", required=True, placeholder="Free WiFi"),
            Param("channel", "Channel", "number", default=6),
        ]

    def build(self, p, iface):
        argv = ["airbase-ng", "-e", self._req(p, "essid"),
                "-c", str(p.get("channel") or 6), self._req({"i": iface}, "i")]
        return Command(argv=argv, needs_root=True)

    def parse(self, line):
        s = line.strip()
        if "Created tap" in s or "associated" in s.lower() or "directed probe" in s:
            return {"type": "eviltwin", "line": s}
        return None

"""Wireshark — packet capture on the Pi via tshark (the Wireshark command-line engine).

Desktop Wireshark is a GUI, so this tab gives you its capture engine instead:

  • Live Capture      — stream one summary line per packet into the results table.
  • Capture to PCAP   — record to a .pcap under /data/pcaps you can download and open in
                        real Wireshark on your laptop.
  • Read PCAP         — replay a saved capture into the results table.

Captures run as root inside the privileged container, so they see the host's interfaces.
Pick the interface in the tool form ('any' = every interface at once).
"""
from __future__ import annotations

import os

from core.base import Adapter, Param, Command

_PCAP_DIR = "/data/pcaps"

_IFACE_OPTS = [
    {"value": "any", "label": "any (all interfaces)"},
    {"value": "eth0", "label": "eth0 (cable)"},
    {"value": "wlan0", "label": "wlan0 (WiFi)"},
]


def _pkt_event(line):
    """Parse a tshark default summary line into a structured packet row for the results table."""
    import re
    s = line.strip()
    if not s:
        return None
    # "  12 1.234567 192.168.1.5 → 142.250.1.1 TCP 66 443 → 51000 [ACK] …"
    m = re.match(r"(\d+)\s+([\d.]+)\s+(\S.*?)\s+(?:→|->)\s+(\S+)\s+(\S+)\s+(\d+)\s+(.*)", s)
    if m:
        return {"type": "pkt", "no": m.group(1), "time": m.group(2), "src": m.group(3),
                "dst": m.group(4), "proto": m.group(5), "len": m.group(6), "info": m.group(7)}
    return None


def _count(p, key, default=0):
    try:
        return int(str(p.get(key, default)).strip() or default)
    except (TypeError, ValueError):
        return default


class LiveCapture(Adapter):
    key = "wireshark.live"
    name = "Live Capture"
    category = "Wireshark"
    description = ("Live packet capture with tshark — one summary line per packet into the results "
                   "table. Choose an interface and (optionally) a capture filter. Analysis only.")
    tool = "tshark"
    needs_interface = False
    needs_root = True
    dangerous = False

    def params(self):
        return [
            Param("iface", "Interface", "select", default="any", options=_IFACE_OPTS,
                  help="Which interface to capture on ('any' = all interfaces)."),
            Param("filter", "Capture filter (BPF)", "text", default="",
                  placeholder="e.g. port 53   or   host 192.168.1.10",
                  help="Optional libpcap/BPF filter. Blank captures everything."),
            Param("count", "Stop after N packets", "number", default="200",
                  help="0 or blank = run until you press ■ stop."),
        ]

    def build(self, p, iface):
        dev = (p.get("iface") or "any").strip() or "any"
        argv = ["tshark", "-i", dev, "-l", "-n"]
        bpf = (p.get("filter") or "").strip()
        if bpf:
            argv += ["-f", bpf]
        n = _count(p, "count", 0)
        if n > 0:
            argv += ["-c", str(n)]
        return Command(argv=argv, needs_root=True)

    def parse(self, line):
        return _pkt_event(line)


class CapturePcap(Adapter):
    key = "wireshark.pcap"
    name = "Capture to PCAP"
    category = "Wireshark"
    description = ("Record to a .pcap file (saved under /data/pcaps) that you can download with the "
                   "⭳ artifact button and open in desktop Wireshark. Runs for the chosen duration.")
    tool = "tshark"
    needs_interface = False
    needs_root = True
    dangerous = False

    def params(self):
        return [
            Param("iface", "Interface", "select", default="any", options=_IFACE_OPTS),
            Param("filter", "Capture filter (BPF)", "text", default="",
                  placeholder="e.g. tcp port 443"),
            Param("seconds", "Duration (seconds)", "number", default="30"),
        ]

    def build(self, p, iface):
        import time as _t
        os.makedirs(_PCAP_DIR, exist_ok=True)
        dev = (p.get("iface") or "any").strip() or "any"
        secs = max(1, _count(p, "seconds", 30))
        out = os.path.join(_PCAP_DIR, f"cap_{dev}_{int(_t.time())}.pcap")
        argv = ["tshark", "-i", dev, "-n", "-w", out, "-a", f"duration:{secs}"]
        bpf = (p.get("filter") or "").strip()
        if bpf:
            argv += ["-f", bpf]
        return Command(argv=argv, needs_root=True, artifact=out)

    def parse(self, line):
        return None


class ReadPcap(Adapter):
    key = "wireshark.read"
    name = "Read PCAP"
    category = "Wireshark"
    description = ("Replay a saved capture (a .pcap in /data/pcaps) into the results table, with an "
                   "optional display filter.")
    tool = "tshark"
    needs_interface = False
    needs_root = False
    dangerous = False

    def params(self):
        return [
            Param("file", "PCAP file", "text", default="", required=True,
                  placeholder="/data/pcaps/cap_any_1733500000.pcap",
                  help="Path to a capture file under /data/pcaps."),
            Param("filter", "Display filter", "text", default="",
                  placeholder="e.g. http   or   dns   or   ip.addr==192.168.1.1",
                  help="Optional Wireshark display filter (-Y). Blank shows every packet."),
        ]

    def build(self, p, iface):
        f = self._req(p, "file").strip()
        argv = ["tshark", "-r", f, "-n"]
        df = (p.get("filter") or "").strip()
        if df:
            argv += ["-Y", df]
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        return _pkt_event(line)

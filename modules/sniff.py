"""Sniffing adapters: capture traffic to pcap and live-decode with tshark."""
import os
from core.base import Adapter, Param, Command

DATA = os.environ.get("ZEDX_DATA", "/data")


class TcpdumpCapture(Adapter):
    key = "sniff.tcpdump"
    name = "Tcpdump Capture"
    category = "Sniff"
    tool = "tcpdump"
    description = ("Capture packets on a LAN or monitor interface to a pcap file, "
                   "with an optional BPF filter (authorized targets only)")
    needs_interface = False
    needs_monitor = False
    needs_root = True
    dangerous = False

    def params(self):
        return [
            Param("iface_lan", "Interface", "interface", default="eth0",
                  help="Wired/managed LAN iface or a monitor iface to capture on"),
            Param("name", "Capture name", required=True,
                  placeholder="session1", help="Output file <DATA>/pcaps/<name>.pcap"),
            Param("bpf", "BPF filter", "text",
                  placeholder="tcp port 80 or udp port 53",
                  help="Optional Berkeley Packet Filter expression"),
        ]

    def build(self, p, iface):
        lan = p.get("iface_lan") or iface or "eth0"
        name = self._req(p, "name")
        pcap = "{0}/pcaps/{1}.pcap".format(DATA, name)
        argv = ["tcpdump", "-i", lan, "-nn", "-s0", "-w", pcap]
        bpf = p.get("bpf")
        if bpf:
            argv += bpf.split()
        return Command(argv=argv, needs_root=True, artifact=pcap)


class TsharkLive(Adapter):
    key = "sniff.tshark"
    name = "Tshark Live"
    category = "Sniff"
    tool = "tshark"
    description = ("Live-decode traffic on an interface with an optional display "
                   "filter, printing selected fields (authorized targets only)")
    needs_interface = False
    needs_monitor = False
    needs_root = True
    dangerous = False

    def params(self):
        return [
            Param("iface_lan", "Interface", "interface", default="eth0",
                  help="Wired/managed LAN iface or a monitor iface to sniff on"),
            Param("display_filter", "Display filter", "text",
                  placeholder="http or dns",
                  help="Optional Wireshark display filter (-Y)"),
        ]

    def build(self, p, iface):
        lan = p.get("iface_lan") or iface or "eth0"
        argv = ["tshark", "-i", lan]
        df = p.get("display_filter")
        if df:
            argv += ["-Y", df]
        argv += ["-T", "fields",
                 "-e", "frame.time", "-e", "ip.src", "-e", "ip.dst",
                 "-e", "_ws.col.Protocol", "-e", "_ws.col.Info",
                 "-E", "separator=,"]
        return Command(argv=argv, needs_root=True)

    def parse(self, line):
        parts = line.strip().split(",")
        if len(parts) < 5:
            return None
        return {"type": "packet", "src": parts[1], "dst": parts[2],
                "proto": parts[3], "info": parts[4]}

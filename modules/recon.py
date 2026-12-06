"""Reconnaissance adapters — host discovery + port/service/OS scanning."""
from __future__ import annotations
import re

from core.base import Adapter, Param, Command


class NmapScan(Adapter):
    key = "recon.nmap"
    name = "Nmap Scan"
    category = "Recon"
    description = "Port, service, and OS fingerprinting of a target host or subnet."
    tool = "nmap"
    needs_root = True

    def params(self):
        return [
            Param("target", "Target / subnet", required=True, placeholder="192.168.1.0/24"),
            Param("type", "Scan type", "select", default="-sS -sV", options=[
                {"value": "-sn", "label": "Ping sweep (live hosts)"},
                {"value": "-sS -sV", "label": "SYN + service versions"},
                {"value": "-sS -sV -O", "label": "SYN + services + OS"},
                {"value": "-sS -sV -p-", "label": "All 65535 ports + services"},
            ]),
            Param("timing", "Timing", "select", default="-T4", options=[
                {"value": f"-T{i}", "label": f"-T{i}"} for i in range(6)
            ]),
        ]

    def build(self, p, iface):
        argv = ["nmap"] + p.get("type", "-sS -sV").split() + [p.get("timing", "-T4"), self._req(p, "target")]
        return Command(argv=argv, needs_root=True)

    def parse(self, line):
        m = re.search(r"Nmap scan report for (\S+)", line)
        if m:
            return {"type": "host", "host": m.group(1)}
        m = re.match(r"(\d+)/(tcp|udp)\s+(\w+)\s+(\S+)", line.strip())
        if m:
            return {"type": "port", "port": m.group(1), "proto": m.group(2),
                    "state": m.group(3), "service": m.group(4)}
        return None


class NetdiscoverScan(Adapter):
    key = "recon.netdiscover"
    name = "Netdiscover (ARP)"
    category = "Recon"
    description = "Passive/active ARP host discovery on the local segment."
    tool = "netdiscover"
    needs_root = True

    def params(self):
        return [Param("range", "Range", placeholder="192.168.1.0/24 (blank = auto)")]

    def build(self, p, iface):
        argv = ["netdiscover", "-P"]           # -P = non-interactive
        if p.get("range"):
            argv += ["-r", p["range"]]
        return Command(argv=argv, needs_root=True)

    def parse(self, line):
        m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f:]{17})\s+\d+\s+\d+\s+(.*)", line)
        if m:
            return {"type": "host", "ip": m.group(1), "mac": m.group(2), "vendor": m.group(3).strip()}
        return None


class ArpScan(Adapter):
    key = "recon.arpscan"
    name = "arp-scan"
    category = "Recon"
    description = "Fast ARP sweep of the connected segment."
    tool = "arp-scan"
    needs_root = True

    def params(self):
        return [Param("target", "Target", "select", default="--localnet", options=[
            {"value": "--localnet", "label": "Local net (auto)"},
            {"value": "custom", "label": "Custom range…"},
        ]), Param("range", "Custom range", placeholder="192.168.1.0/24")]

    def build(self, p, iface):
        if p.get("target") == "custom" and p.get("range"):
            argv = ["arp-scan", p["range"]]
        else:
            argv = ["arp-scan", "--localnet"]
        return Command(argv=argv, needs_root=True)

    def parse(self, line):
        m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f:]{17})\s+(.*)", line.strip())
        if m:
            return {"type": "host", "ip": m.group(1), "mac": m.group(2), "vendor": m.group(3).strip()}
        return None

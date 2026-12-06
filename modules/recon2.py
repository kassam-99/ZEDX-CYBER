"""Extended recon/enumeration adapters for the zedx red-team dashboard.

masscan (fast port sweeps), whatweb / gobuster / nikto (web fingerprinting, content
discovery, vuln checks) and enum4linux (SMB/NetBIOS enumeration). All under "Recon".
"""

from core.base import Adapter, Param, Command
import os
import re

DATA = os.environ.get("ZEDX_DATA", "/data")


class Masscan(Adapter):
    key = "recon.masscan"
    name = "Masscan"
    category = "Recon"
    tool = "masscan"
    description = "High-speed TCP port scanner for large address ranges."
    needs_root = True

    def params(self):
        return [
            Param("target", "Target", required=True, placeholder="10.0.0.0/8"),
            Param("ports", "Ports", default="1-65535", placeholder="1-65535"),
            Param("rate", "Rate (pps)", type="number", default=1000),
        ]

    def build(self, p, iface):
        ports = p.get("ports") or "1-65535"
        rate = p.get("rate") or 1000
        return Command(argv=["masscan", self._req(p, "target"), "-p" + str(ports),
                             "--rate", str(rate)], needs_root=True)

    def parse(self, line):
        m = re.search(r"Discovered open port (\d+)/\w+ on (\S+)", line.strip())
        return {"type": "port", "port": m.group(1), "ip": m.group(2)} if m else None


class Whatweb(Adapter):
    key = "recon.whatweb"
    name = "WhatWeb"
    category = "Recon"
    tool = "whatweb"
    description = "Identify web technologies, frameworks and server software."
    needs_root = False

    def params(self):
        return [Param("url", "URL", required=True, placeholder="http://target/")]

    def build(self, p, iface):
        return Command(argv=["whatweb", self._req(p, "url")], needs_root=False)


class Gobuster(Adapter):
    key = "recon.gobuster"
    name = "Gobuster"
    category = "Recon"
    tool = "gobuster"
    description = "Brute-force web content and directories from a wordlist."
    needs_root = False

    def params(self):
        return [
            Param("url", "URL", required=True, placeholder="http://target/"),
            Param("wordlist", "Wordlist", type="file",
                  default="/usr/share/wordlists/dirb/common.txt"),
        ]

    def build(self, p, iface):
        wordlist = p.get("wordlist") or "/usr/share/wordlists/dirb/common.txt"
        return Command(argv=["gobuster", "dir", "-u", self._req(p, "url"),
                             "-w", wordlist, "-q"], needs_root=False)

    def parse(self, line):
        m = re.search(r"(\S+)\s+\(Status:\s*(\d+)\)", line.strip())
        return {"type": "path", "path": m.group(1), "status": m.group(2)} if m else None


class Nikto(Adapter):
    key = "recon.nikto"
    name = "Nikto"
    category = "Recon"
    tool = "nikto"
    description = "Scan a web server for known vulnerabilities and misconfigs."
    needs_root = False

    def params(self):
        return [Param("host", "Host", required=True, placeholder="http://target/")]

    def build(self, p, iface):
        return Command(argv=["nikto", "-h", self._req(p, "host")], needs_root=False)


class Enum4linux(Adapter):
    key = "recon.enum4linux"
    name = "Enum4linux"
    category = "Recon"
    tool = "enum4linux"
    description = "Enumerate SMB/NetBIOS shares, users and groups on a host."
    needs_root = False

    def params(self):
        return [Param("target", "Target", required=True, placeholder="10.0.0.5")]

    def build(self, p, iface):
        return Command(argv=["enum4linux", "-a", self._req(p, "target")], needs_root=False)

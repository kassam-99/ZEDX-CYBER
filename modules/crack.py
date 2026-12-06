"""Offline cracking adapters for the zedx red-team dashboard.

Recovers WPA/WPA2 passphrases from captured 4-way handshakes and PMKID
material using dictionary attacks. All work here is performed offline
against files already captured under ZEDX_DATA -- no radio interface,
no injection, no privileges required. These adapters are therefore not
marked dangerous and do not need root.

Contract: core.base.Adapter / Param / Command.
"""

from core.base import Adapter, Param, Command
import os
import re

DATA = os.environ.get("ZEDX_DATA", "/data")
DEFAULT_WORDLIST = "/usr/share/wordlists/rockyou.txt"


def _resolve(name, base):
    """Resolve a possibly bare filename under `base`."""
    if not name:
        return name
    if os.path.isabs(name) or "/" in name or "\\" in name:
        return name
    return os.path.join(base, name)


class WifiCrack(Adapter):
    key = "crack.aircrack"
    name = "Aircrack-ng WPA Crack"
    category = "Crack"
    tool = "aircrack-ng"
    description = "Dictionary-crack a captured WPA/WPA2 handshake capture offline with aircrack-ng."
    needs_root = False

    def params(self):
        return [
            Param("capfile", "Capture file", type="file", required=True,
                  placeholder=os.path.join(DATA, "pcaps", "handshake-01.cap"),
                  help="Handshake .cap/.pcap. Bare names resolve under DATA/pcaps."),
            Param("wordlist", "Wordlist", type="file", default=DEFAULT_WORDLIST,
                  placeholder=DEFAULT_WORDLIST, help="Dictionary file passed to aircrack-ng -w."),
            Param("bssid", "BSSID", type="bssid", required=False,
                  placeholder="AA:BB:CC:DD:EE:FF",
                  help="Optional target BSSID (-b) when the capture holds several networks."),
        ]

    def build(self, p, iface):
        capfile = _resolve(self._req(p, "capfile"), os.path.join(DATA, "pcaps"))
        wordlist = p.get("wordlist") or DEFAULT_WORDLIST
        argv = ["aircrack-ng", "-w", wordlist]
        bssid = p.get("bssid")
        if bssid:
            argv += ["-b", bssid]
        argv.append(capfile)
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        m = re.search(r"KEY FOUND!\s*\[\s*(.*?)\s*\]", line)
        if m:
            return {"type": "key", "password": m.group(1)}
        return None


class HashcatWpa(Adapter):
    key = "crack.hashcat"
    name = "Hashcat WPA (22000)"
    category = "Crack"
    tool = "hashcat"
    description = "Dictionary crack of WPA PMKID/EAPOL hashes (mode 22000) with hashcat."
    needs_root = False

    def params(self):
        return [
            Param("hashfile", "Hash file", type="file", required=True,
                  placeholder=os.path.join(DATA, "handshake.hc22000"),
                  help="A .hc22000 file (hcxpcapngtool output). Bare names resolve under DATA."),
            Param("wordlist", "Wordlist", type="file", default=DEFAULT_WORDLIST,
                  placeholder=DEFAULT_WORDLIST, help="Dictionary file passed to hashcat."),
            Param("workload", "Workload profile", type="select", default="3",
                  options=[{"value": "1", "label": "1 - Low"},
                           {"value": "2", "label": "2 - Default"},
                           {"value": "3", "label": "3 - High"},
                           {"value": "4", "label": "4 - Nightmare"}],
                  help="hashcat -w tuning profile."),
        ]

    def build(self, p, iface):
        hashfile = _resolve(self._req(p, "hashfile"), DATA)
        wordlist = p.get("wordlist") or DEFAULT_WORDLIST
        workload = str(p.get("workload") or "3")
        argv = ["hashcat", "-m", "22000", hashfile, wordlist, "-w", workload, "--status"]
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        line = line.strip()
        m = re.match(r"(WPA\*[^:\s]+):(\S+)$", line)
        if m:
            return {"type": "key", "password": m.group(2)}
        if re.match(r"Status\.*\s*:\s*Cracked", line):
            return {"type": "status", "status": "cracked"}
        return None

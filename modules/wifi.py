"""WiFi 802.11 adapters — survey, targeted deauth (a.k.a. "wifi jamming"), handshake &
PMKID capture, WPS. All require the SELECTED interface in monitor mode (the dashboard's
Interface Manager arms it; wlan0/uplink is protected). Cracking is offline (see notes).
"""
from __future__ import annotations
import os
import re
import shlex

from core.base import Adapter, Param, Command

DATA = os.environ.get("ZEDX_DATA", "/data")


class WifiSurvey(Adapter):
    key = "wifi.survey"
    name = "AP / Client Survey"
    category = "WiFi"
    description = "airodump-ng survey of nearby APs and clients on the monitor interface."
    tool = "airodump-ng"
    needs_interface = True
    needs_monitor = True
    needs_root = True

    def params(self):
        return [
            Param("band", "Band", "select", default="bg", options=[
                {"value": "bg", "label": "2.4 GHz"}, {"value": "a", "label": "5 GHz"},
                {"value": "abg", "label": "2.4 + 5 GHz"}]),
            Param("channel", "Lock channel", "number", placeholder="blank = hop"),
        ]

    def build(self, p, iface):
        iface = self._req({"iface": iface}, "iface")
        argv = ["airodump-ng", "--band", p.get("band", "bg")]
        if p.get("channel"):
            argv += ["-c", str(p["channel"])]
        argv += [iface]
        return Command(argv=argv, needs_root=True)


class Deauth(Adapter):
    """Targeted 802.11 deauthentication. This is the 'WiFi jamming' item — CLIENT-SCOPED
    deauth of an AP you own, NOT broadband RF jamming. Small burst count, single target."""
    key = "wifi.deauth"
    name = "Targeted Deauth"
    category = "WiFi"
    description = "Deauthenticate a specific client from your AP (force a reconnect / capture handshake)."
    tool = "aireplay-ng"
    needs_interface = True
    needs_monitor = True
    needs_root = True
    dangerous = True

    def params(self):
        return [
            Param("bssid", "AP BSSID", "bssid", required=True, placeholder="AA:BB:CC:DD:EE:FF"),
            Param("client", "Client MAC", "mac", placeholder="blank = broadcast (all clients)"),
            Param("channel", "Channel", "number",
                  help="The AP's channel. aireplay-ng doesn't tune the radio, so the card is "
                       "locked to this first — otherwise it fails if parked/hopping elsewhere."),
            Param("count", "Deauth rounds", "number", default=5,
                  help="Rounds of deauth to send. 0 = continuous (until you stop it); "
                       "a small burst just forces a reconnect."),
        ]

    def build(self, p, iface):
        bssid = self._req(p, "bssid")
        cnt = p.get("count")
        count = "5" if cnt in (None, "") else str(cnt)   # keep 0 (0 = --deauth 0 = continuous)
        iface = self._req({"i": iface}, "i")
        argv = ["aireplay-ng", "--deauth", count, "-a", bssid]
        if p.get("client"):
            argv += ["-c", p["client"]]
        argv += [iface]
        ch = p.get("channel")
        if ch:
            # aireplay-ng only transmits; lock the card to the AP's channel first or a parked/
            # hopping interface fails with "wlanX is on channel A, but the AP uses channel B".
            cmd = "iw dev {i} set channel {c}; {a}".format(
                i=shlex.quote(iface), c=int(ch),
                a=" ".join(shlex.quote(x) for x in argv))
            return Command(argv=["sh", "-c", cmd], needs_root=True)
        return Command(argv=argv, needs_root=True)

    def parse(self, line):
        if "Sending" in line and "DeAuth" in line:
            return {"type": "deauth", "line": line.strip()}
        return None


class HandshakeCapture(Adapter):
    key = "wifi.handshake"
    name = "Handshake Capture"
    category = "WiFi"
    description = "Lock to an AP's channel and capture the WPA 4-way handshake to a pcap."
    tool = "airodump-ng"
    needs_interface = True
    needs_monitor = True
    needs_root = True

    def params(self):
        return [
            Param("bssid", "AP BSSID", "bssid", required=True),
            Param("channel", "Channel", "number", required=True),
            Param("out", "Capture name", default="handshake"),
        ]

    def build(self, p, iface):
        out = os.path.join(DATA, "pcaps", (p.get("out") or "handshake"))
        argv = ["airodump-ng", "-c", str(self._req(p, "channel")),
                "--bssid", self._req(p, "bssid"), "-w", out, self._req({"i": iface}, "i")]
        return Command(argv=argv, needs_root=True, artifact=out + "-01.cap")

    def parse(self, line):
        if "WPA handshake" in line:
            return {"type": "handshake", "line": line.strip()}
        return None


class PMKIDCapture(Adapter):
    key = "wifi.pmkid"
    name = "PMKID Capture"
    category = "WiFi"
    description = "Clientless PMKID/handshake capture with hcxdumptool, scoped to one BSSID."
    tool = "hcxdumptool"
    needs_interface = True
    needs_monitor = True
    needs_root = True
    dangerous = True

    def params(self):
        return [Param("out", "Output", default="pmkid")]

    def build(self, p, iface):
        out = os.path.join(DATA, "pcaps", (p.get("out") or "pmkid") + ".pcapng")
        # hcxdumptool 6.x uses -o for the pcapng output ( -w was removed )
        argv = ["hcxdumptool", "-i", self._req({"i": iface}, "i"), "-o", out]
        return Command(argv=argv, needs_root=True, artifact=out)


class WPSScan(Adapter):
    key = "wifi.wps"
    name = "WPS Scan (wash)"
    category = "WiFi"
    description = "List WPS-capable APs on the monitor interface."
    tool = "wash"
    needs_interface = True
    needs_monitor = True
    needs_root = True

    def build(self, p, iface):
        return Command(argv=["wash", "-i", self._req({"i": iface}, "i")], needs_root=True)

"""Nearby WiFi networks — a plain managed-mode scan that works on the Pi's built-in wlan0.

Unlike the Live Map (which needs a monitor-capable USB adapter), this just asks the connected
WiFi interface to list the access points it can hear (`iw dev <dev> scan`). No monitor mode,
no extra hardware. It won't show clients or allow attacks — it's reconnaissance only — but it
gives the WiFi tab something useful on the stock Pi. Scanning briefly pauses the WiFi link.
"""
from __future__ import annotations

from core.base import Adapter, Param, Command

# Scans wlan0, flattens iw's multi-line output to one tidy line per AP for the results table.
_SCAN = r'''
import subprocess, re, sys
dev = sys.argv[1] if len(sys.argv) > 1 else "wlan0"
try:
    out = subprocess.run(["iw", "dev", dev, "scan"], capture_output=True, text=True, timeout=40).stdout
except Exception as e:
    print("scan error:", e); sys.exit(1)
cur = {}
n = 0
def flush():
    global n
    if cur.get("bssid"):
        n += 1
        print("AP | %s | ch %s | %s dBm | %s | %s" % (
            cur["bssid"], cur.get("ch", "?"), cur.get("sig", "?"),
            cur.get("sec", "OPEN"), cur.get("ssid", "") or "<hidden>"))
for ln in out.splitlines():
    s = ln.strip()
    m = re.match(r"BSS ([0-9a-fA-F:]{17})", s)
    if m:
        flush(); cur = {"bssid": m.group(1).lower(), "sec": "OPEN"}
    elif s.startswith("signal:"):
        cur["sig"] = s.split()[1]
    elif s.startswith("freq:"):
        try:
            f = int(float(s.split()[1]))
        except Exception:
            f = 0
        if f == 2484: cur["ch"] = "14"
        elif 2412 <= f <= 2472: cur["ch"] = str((f - 2407) // 5)
        elif f >= 5000: cur["ch"] = str((f - 5000) // 5)
    elif s.startswith("SSID:"):
        cur["ssid"] = s[5:].strip()
    elif "RSN:" in s:
        cur["sec"] = "WPA2/3"
    elif "WPA:" in s and cur.get("sec") == "OPEN":
        cur["sec"] = "WPA"
flush()
print("scan complete: %d networks" % n)
'''


class WifiNearby(Adapter):
    key = "wifi.scan"
    name = "Nearby Networks (managed scan)"
    category = "WiFi"
    description = ("List the WiFi access points the Pi can hear using the built-in wlan0 — no "
                  "monitor mode or USB adapter needed. Recon only (no clients, no attacks). "
                  "Scanning briefly pauses the WiFi connection.")
    tool = "iw"
    needs_interface = False
    needs_root = False
    dangerous = False

    def params(self):
        return [
            Param("dev", "WiFi interface", "text", default="wlan0",
                  placeholder="wlan0", help="The connected WiFi interface (usually wlan0)."),
        ]

    def build(self, p, iface):
        dev = (p.get("dev") or "wlan0").strip()
        return Command(argv=["python3", "-u", "-c", _SCAN, dev], needs_root=False)

    def parse(self, line):
        line = line.strip()
        if line.startswith("AP | "):
            parts = [x.strip() for x in line.split("|")]
            if len(parts) >= 6:
                return {"type": "ap", "bssid": parts[1], "channel": parts[2].replace("ch ", ""),
                        "signal": parts[3], "security": parts[4], "essid": parts[5]}
        if line.startswith("scan complete"):
            return {"type": "status", "detail": line}
        return None

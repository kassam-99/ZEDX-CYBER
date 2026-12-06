"""Live WiFi map — runs airodump-ng writing CSV, parses it into a structured AP/client
model, and streams updates to the dashboard over Socket.IO (event: "wifi_map").

One survey at a time. Needs the monitor interface (armed by the Interface Manager; the
uplink is protected there) and root — the container already runs as root. If airodump
exits immediately (e.g. the interface is not in monitor mode) the poller reports the error.
"""
from __future__ import annotations
import glob
import os
import signal
import subprocess
import threading
import time
from datetime import datetime

from core.settings import Settings

LOOT = os.path.join(Settings.DATA_DIR, "loot")
PREFIX = os.path.join(LOOT, "livemap")
PCAPS = os.path.join(Settings.DATA_DIR, "pcaps")

_OUI = None


def _int(v):
    try:
        return int(v)
    except (ValueError, TypeError):
        return None


def _load_oui() -> dict:
    global _OUI
    if _OUI is None:
        _OUI = {}
        # Wireshark manuf (current, ~52k): "<prefix[/mask]>\t<short>\t<long>"
        try:
            with open("/usr/share/wireshark/manuf", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line or line[0] == "#":
                        continue
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) < 2:
                        continue
                    pfx = parts[0].split("/")[0].replace(":", "").replace("-", "").upper()
                    if len(pfx) < 6 or pfx[:6] in _OUI:
                        continue
                    name = parts[2].strip() if len(parts) >= 3 and parts[2].strip() else parts[1].strip()
                    if name:
                        _OUI[pfx[:6]] = name
        except OSError:
            pass
        # nmap fallback for anything manuf missed
        try:
            with open("/usr/share/nmap/nmap-mac-prefixes", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    p = line.split(None, 1)
                    if len(p) == 2 and len(p[0]) == 6 and p[0].upper() not in _OUI:
                        _OUI[p[0].upper()] = p[1]
        except OSError:
            pass
    return _OUI


def _vendor(mac: str) -> str:
    if not mac or len(mac) < 8:
        return ""
    return _load_oui().get(mac.replace(":", "")[:6].upper(), "")


def _age(last_str: str):
    """Seconds since a device/AP was last seen, from airodump's 'Last time seen' (local time)."""
    try:
        return max(0, int(time.time() - datetime.strptime(last_str.strip(), "%Y-%m-%d %H:%M:%S").timestamp()))
    except (ValueError, AttributeError):
        return None


def _has_capture(bssid: str) -> bool:
    b = "cap-" + bssid.replace(":", "").lower()
    try:
        return any(f.lower().startswith(b) for f in os.listdir(PCAPS))
    except OSError:
        return False


class WifiMap:
    def __init__(self, socketio):
        self.sio = socketio
        self.proc = None
        self.iface = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def status(self) -> dict:
        return {"running": bool(self.proc and self.proc.poll() is None), "iface": self.iface}

    def start(self, iface: str, band: str = "bg", channel=None) -> dict:
        with self._lock:
            if not iface:
                return {"ok": False, "error": "select a monitor interface first"}
            if self.proc and self.proc.poll() is None:
                return {"ok": False, "error": "a survey is already running"}
            os.makedirs(LOOT, exist_ok=True)
            for f in glob.glob(PREFIX + "-*"):
                try:
                    os.remove(f)
                except OSError:
                    pass
            argv = ["airodump-ng", "--band", band, "--write", PREFIX,
                    "--output-format", "csv", "--write-interval", "1"]
            if channel:
                argv += ["-c", str(channel)]
            argv += [iface]
            try:
                self.proc = subprocess.Popen(
                    argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            except FileNotFoundError:
                return {"ok": False, "error": "airodump-ng not found"}
            self.iface = iface
            self._stop.clear()
            self.sio.start_background_task(self._poll)
            return {"ok": True}

    def stop(self) -> dict:
        with self._lock:
            self._stop.set()
            if self.proc:
                try:
                    self.proc.send_signal(signal.SIGINT)
                    self.proc.wait(timeout=3)
                except Exception:  # noqa: BLE001
                    try:
                        self.proc.kill()
                    except Exception:  # noqa: BLE001
                        pass
            self.proc = None
        return {"ok": True}

    def _poll(self):
        while not self._stop.is_set():
            if self.proc and self.proc.poll() is not None:
                err = ""
                try:
                    err = (self.proc.stderr.read() or "").strip()[-300:]
                except Exception:  # noqa: BLE001
                    pass
                self.sio.emit("wifi_map", {
                    "running": False,
                    "error": err or "airodump-ng exited — is the interface in monitor mode?"})
                return
            data = self._parse()
            if data is not None:
                data["running"] = True
                self.sio.emit("wifi_map", data)
            self.sio.sleep(2)

    def _parse(self):
        files = sorted(glob.glob(PREFIX + "-*.csv"))
        if not files:
            return {"aps": [], "clients": []}
        try:
            raw = open(files[-1], encoding="utf-8", errors="replace").read()
        except OSError:
            return None
        aps, clients, section = [], [], None
        for line in raw.splitlines():
            s = line.strip()
            if not s:
                continue
            if s.startswith("BSSID,"):
                section = "ap"; continue
            if s.startswith("Station MAC,"):
                section = "client"; continue
            parts = [p.strip() for p in line.split(",")]
            # AP row: BSSID,first,last,channel,speed,Privacy,Cipher,Auth,Power,#beacons,...,ESSID,Key
            if section == "ap" and len(parts) >= 14 and len(parts[0]) == 17:
                aps.append({
                    "bssid": parts[0], "channel": parts[3], "privacy": parts[5],
                    "power": _int(parts[8]), "essid": parts[13] or "(hidden)",
                    "vendor": _vendor(parts[0]), "age": _age(parts[2]),
                    "captured": _has_capture(parts[0])})
            # Client row: MAC,first,last,Power,#packets,BSSID,Probed ESSIDs...
            elif section == "client" and len(parts) >= 6 and len(parts[0]) == 17:
                assoc = parts[5]
                if assoc in ("(not associated) ", "(not associated)", "", "00:00:00:00:00:00"):
                    assoc = None
                clients.append({
                    "mac": parts[0], "power": _int(parts[3]), "bssid": assoc,
                    "probes": ",".join(p for p in parts[6:] if p).strip(),
                    "vendor": _vendor(parts[0]), "age": _age(parts[2])})
        return {"aps": aps, "clients": clients}

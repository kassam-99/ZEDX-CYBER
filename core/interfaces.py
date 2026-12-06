"""zedx Interface Manager — the headline feature: WiFi card selection.

Enumerates every wireless interface with its driver/chipset, monitor- and injection-
capability, current mode/channel/MAC, and — critically — flags the interface that holds the
default route as the *uplink* and refuses to disrupt it (so putting a card into monitor
mode can never strand a remote box over its own SSH link).

All privileged actions shell out; on a host without root the read-only enumeration still
works. Designed for Linux (Raspberry Pi / Parrot); uses `iw`, `ip`, and /sys.
"""
from __future__ import annotations
import os
import re
import subprocess


def _run(argv: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


class UplinkProtected(Exception):
    """Raised when an action would disrupt the interface carrying the default route."""


class InterfaceManager:
    def __init__(self, sudo: bool = True):
        # when the process is not already root, prefix privileged commands with sudo -n
        self.priv = ["sudo", "-n"] if (sudo and os.geteuid() != 0) else []
        self._injection_cache: dict[str, bool] = {}

    # ---------- discovery ----------
    def _wireless_ifaces(self) -> list[str]:
        base = "/sys/class/net"
        out = []
        for name in sorted(os.listdir(base)):
            if os.path.isdir(os.path.join(base, name, "wireless")) or \
               os.path.isdir(os.path.join(base, name, "phy80211")):
                out.append(name)
        return out

    def uplink(self) -> str | None:
        rc, out, _ = _run(["ip", "route", "get", "1.1.1.1"])
        m = re.search(r"dev (\w+)", out)
        return m.group(1) if m else None

    def _driver(self, iface: str) -> str:
        link = f"/sys/class/net/{iface}/device/driver"
        return os.path.basename(os.readlink(link)) if os.path.islink(link) else ""

    def _phy(self, iface: str) -> str | None:
        rc, out, _ = _run(["iw", "dev", iface, "info"])
        m = re.search(r"wiphy (\d+)", out)
        return f"phy{m.group(1)}" if m else None

    def _mac(self, iface: str) -> str:
        try:
            return open(f"/sys/class/net/{iface}/address").read().strip()
        except OSError:
            return ""

    def _mode_channel(self, iface: str) -> tuple[str, str | None]:
        rc, out, _ = _run(["iw", "dev", iface, "info"])
        mode = (re.search(r"type (\w+)", out) or [None, None])[1]
        ch = re.search(r"channel (\d+)", out)
        return mode or "?", (ch.group(1) if ch else None)

    def _monitor_capable(self, phy: str | None) -> bool:
        if not phy:
            return False
        rc, out, _ = _run(["iw", "phy", phy, "info"])
        block = re.search(r"Supported interface modes:(.*?)(?:\n\s*\w|\Z)", out, re.S)
        return bool(block and re.search(r"\*\s*monitor", block.group(1)))

    def list(self) -> list[dict]:
        uplink = self.uplink()
        result = []
        for iface in self._wireless_ifaces():
            phy = self._phy(iface)
            mode, ch = self._mode_channel(iface)
            result.append({
                "name": iface,
                "driver": self._driver(iface),
                "phy": phy,
                "mac": self._mac(iface),
                "mode": mode,
                "channel": ch,
                "monitor_capable": self._monitor_capable(phy),
                "injection": self._injection_cache.get(iface),   # None until tested
                "is_uplink": iface == uplink,
                "up": self._is_up(iface),
            })
        return result

    def _is_up(self, iface: str) -> bool:
        try:
            return "up" in open(f"/sys/class/net/{iface}/operstate").read()
        except OSError:
            return False

    # ---------- guards ----------
    def _guard_uplink(self, iface: str, force: bool = False):
        if not force and iface == self.uplink():
            raise UplinkProtected(
                f"{iface} carries the default route (your remote/SSH uplink). "
                f"Switching it to monitor mode would strand the host. Pass force=True to override."
            )

    # ---------- privileged actions ----------
    def set_monitor(self, iface: str, channel: int | None = None, force: bool = False) -> dict:
        self._guard_uplink(iface, force)
        # take the card away from NetworkManager first, then flip mode (no airmon check-kill,
        # which would tear down the uplink's manager too).
        _run(self.priv + ["nmcli", "device", "set", iface, "managed", "no"])
        _run(self.priv + ["ip", "link", "set", iface, "down"])
        rc, _, err = _run(self.priv + ["iw", "dev", iface, "set", "type", "monitor"])
        _run(self.priv + ["ip", "link", "set", iface, "up"])
        if channel:
            _run(self.priv + ["iw", "dev", iface, "set", "channel", str(channel)])
        mode, ch = self._mode_channel(iface)
        return {"ok": rc == 0 and mode == "monitor", "mode": mode, "channel": ch, "error": err.strip() or None}

    def set_managed(self, iface: str) -> dict:
        _run(self.priv + ["ip", "link", "set", iface, "down"])
        rc, _, err = _run(self.priv + ["iw", "dev", iface, "set", "type", "managed"])
        _run(self.priv + ["ip", "link", "set", iface, "up"])
        _run(self.priv + ["nmcli", "device", "set", iface, "managed", "yes"])
        mode, ch = self._mode_channel(iface)
        return {"ok": rc == 0, "mode": mode, "error": err.strip() or None}

    def set_channel(self, iface: str, channel: int) -> dict:
        rc, _, err = _run(self.priv + ["iw", "dev", iface, "set", "channel", str(channel)])
        return {"ok": rc == 0, "channel": channel, "error": err.strip() or None}

    def set_mac(self, iface: str, mac: str | None = None, force: bool = False) -> dict:
        self._guard_uplink(iface, force)
        _run(self.priv + ["ip", "link", "set", iface, "down"])
        if mac:
            rc, out, err = _run(self.priv + ["macchanger", "--mac", mac, iface])
        else:
            rc, out, err = _run(self.priv + ["macchanger", "-r", iface])   # random
        _run(self.priv + ["ip", "link", "set", iface, "up"])
        return {"ok": rc == 0, "mac": self._mac(iface), "output": out.strip(), "error": err.strip() or None}

    def injection_test(self, iface: str) -> dict:
        """Bounded aireplay-ng --test; caches the result on the card."""
        rc, out, err = _run(self.priv + ["timeout", "15", "aireplay-ng", "--test", iface], timeout=20)
        works = "Injection is working" in (out + err)
        self._injection_cache[iface] = works
        summary = next((l for l in (out + err).splitlines() if "Injection" in l or "APs" in l), "")
        return {"ok": works, "summary": summary.strip(), "raw": (out + err)[-600:]}

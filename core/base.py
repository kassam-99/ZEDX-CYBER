"""zedx adapter contract.

Every capability the dashboard can run (recon, sniff, deauth, arp/dns spoof, mitm,
tcp-hijack, sherlock, bluetooth, ...) is an `Adapter` subclass. An adapter declares its
metadata + parameters and, given the user's params and the selected wireless interface,
builds a `Command` (an argv the engine runs as a subprocess). Optionally it parses stdout
lines into structured events for the UI.

This keeps CLI tools (aircrack-ng, bettercap, nmap, sherlock, ...) and any native scripts
behind one uniform interface, so the dashboard, engine, and registry treat them alike.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Param:
    key: str
    label: str
    type: str = "text"            # text | number | select | checkbox | interface | mac | bssid | file
    default: Any = None
    required: bool = False
    options: list = field(default_factory=list)   # for type=select
    placeholder: str = ""
    help: str = ""

    def to_dict(self) -> dict:
        return {
            "key": self.key, "label": self.label, "type": self.type,
            "default": self.default, "required": self.required,
            "options": self.options, "placeholder": self.placeholder, "help": self.help,
        }


@dataclass
class Command:
    argv: list                    # e.g. ["airodump-ng", "-c", "6", "wlan1"]
    needs_root: bool = True
    cwd: str | None = None
    env: dict | None = None
    # when the tool writes results to a file, name it so the engine can offer it for download
    artifact: str | None = None


class Adapter:
    """Base class for every capability. Subclass and set the class attributes + override
    params() and build(). parse() is optional."""

    key: str = ""                 # unique id, e.g. "wifi.deauth"
    name: str = ""                # display name
    category: str = ""            # WiFi | Recon | Sniff | MITM | OSINT | Bluetooth
    description: str = ""
    tool: str = ""                # underlying binary, for an availability check (e.g. "aireplay-ng")
    needs_interface: bool = False # requires a selected wireless interface
    needs_monitor: bool = False   # that interface must be in monitor mode
    needs_root: bool = True
    dangerous: bool = False       # attack action -> UI requires an explicit confirmation
    disabled: bool = False        # e.g. DoS/DDoS: present in code but never surfaced

    def params(self) -> list[Param]:
        return []

    def build(self, p: dict, iface: str | None) -> Command:
        raise NotImplementedError

    def parse(self, line: str) -> dict | None:
        """Optional: turn one stdout line into a structured event ({type, ...}) for the UI."""
        return None

    # ---- helpers ----
    def meta(self) -> dict:
        return {
            "key": self.key, "name": self.name, "category": self.category,
            "description": self.description, "tool": self.tool,
            "needs_interface": self.needs_interface, "needs_monitor": self.needs_monitor,
            "needs_root": self.needs_root, "dangerous": self.dangerous,
            "params": [p.to_dict() for p in self.params()],
        }

    @staticmethod
    def _req(p: dict, key: str):
        v = p.get(key)
        if v in (None, ""):
            raise ValueError(f"missing required parameter: {key}")
        return v

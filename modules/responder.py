"""Responder — LLMNR/NBT-NS/MDNS poisoning to capture NetNTLM hashes on a LAN."""
from __future__ import annotations
from core.base import Adapter, Param, Command


class Responder(Adapter):
    key = "mitm.responder"
    name = "Responder (LLMNR/NBT-NS)"
    category = "MITM"
    tool = "responder"
    description = ("Poison LLMNR/NBT-NS/MDNS to capture NetNTLM hashes on the LAN "
                   "(authorized targets only)")
    needs_root = True
    dangerous = True

    def params(self):
        return [
            Param("iface_lan", "LAN interface", default="eth0", placeholder="eth0",
                  help="Wired/managed interface on the target LAN (not a monitor iface)"),
            Param("analyze", "Analyze only (passive)", "checkbox", default=False,
                  help="Observe without answering — safe recon of who's asking"),
            Param("wpad", "Serve WPAD", "checkbox", default=True),
        ]

    def build(self, p, iface):
        lan = p.get("iface_lan") or "eth0"
        argv = ["responder", "-I", lan]
        if p.get("analyze"):
            argv.append("-A")
        if p.get("wpad"):
            argv.append("-w")
        return Command(argv=argv, needs_root=True)

    def parse(self, line):
        s = line.strip()
        if "NTLMv" in s or "Hash" in s or "Captured" in s:
            return {"type": "cred", "line": s}
        return None

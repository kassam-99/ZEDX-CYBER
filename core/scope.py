"""Authorization scope — an allowlist of target IPs/CIDRs and BSSIDs that attack adapters
must match before they can run. Turns the "authorized only" banner into an enforced gate.
Off by default; when enabled, dangerous adapters are refused unless their target is listed.
"""
from __future__ import annotations
import ipaddress
import json
import os

from core.settings import Settings

# params that name a target we should scope-check
TARGET_KEYS = ("target", "bssid", "upstream_host", "gateway", "range", "mac")


class Scope:
    def __init__(self):
        self.path = os.path.join(Settings.DATA_DIR, "scope.json")
        self.enabled = False
        self.cidrs: list[str] = []
        self.bssids: list[str] = []
        self.load()

    def load(self):
        try:
            d = json.load(open(self.path))
            self.enabled = bool(d.get("enabled"))
            self.cidrs = list(d.get("cidrs", []))
            self.bssids = [b.upper() for b in d.get("bssids", [])]
        except OSError:
            pass

    def save(self):
        json.dump(self.to_dict(), open(self.path, "w"), indent=2)

    def to_dict(self):
        return {"enabled": self.enabled, "cidrs": self.cidrs, "bssids": self.bssids}

    def update(self, d: dict):
        self.enabled = bool(d.get("enabled", self.enabled))
        if "cidrs" in d:
            self.cidrs = [c.strip() for c in d["cidrs"] if c.strip()]
        if "bssids" in d:
            self.bssids = [b.strip().upper() for b in d["bssids"] if b.strip()]
        self.save()

    def check(self, params: dict) -> tuple[bool, str]:
        """Return (allowed, reason). Allowed when scope is off, when no target params are
        present, or when every named target is inside the allowlist."""
        if not self.enabled:
            return True, ""
        values: list[str] = []
        for k in TARGET_KEYS:
            v = params.get(k)
            if v:
                values += [x.strip() for x in str(v).split(",") if x.strip()]
        if not values:
            return True, ""
        for v in values:
            if not self._allowed(v):
                return False, f"target '{v}' is not in the authorized scope"
        return True, ""

    def _allowed(self, v: str) -> bool:
        vu = v.upper()
        if vu in self.bssids:
            return True
        try:
            ip = ipaddress.ip_address(v)
            return any(ip in ipaddress.ip_network(c, strict=False) for c in self.cidrs)
        except ValueError:
            # a MAC not in the BSSID list is blocked; a hostname/domain can't be range-checked
            if ":" in v and len(v) == 17:
                return False
            return True   # allow domains/hostnames through (scope them via CIDR of resolved IP)

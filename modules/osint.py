"""OSINT adapters for the zedx red-team dashboard (Sherlock username enumeration)."""
from core.base import Adapter, Param, Command
import os
import re

DATA = os.environ.get("ZEDX_DATA", "/data")


class Sherlock(Adapter):
    key = "osint.sherlock"
    name = "Sherlock Username Search"
    category = "OSINT"
    tool = "sherlock"
    description = "Hunt a username across social networks and report the accounts that were found."
    needs_root = False
    needs_interface = False
    needs_monitor = False
    dangerous = False

    def params(self):
        return [
            Param("username", "Username", required=True,
                  placeholder="johndoe",
                  help="The handle to search for across sites."),
            Param("nsfw", "Include NSFW sites", "checkbox", default=False),
            Param("timeout", "Timeout (s)", "number", default=15,
                  help="Per-site request timeout in seconds."),
        ]

    def build(self, p, iface):
        username = self._req(p, "username")
        timeout = p.get("timeout", 15)
        argv = ["sherlock", username,
                "--print-found",
                "--timeout", str(timeout),
                "--folderoutput", DATA + "/loot"]
        if p.get("nsfw"):
            argv.append("--nsfw")
        return Command(argv=argv, needs_root=False, artifact=DATA + "/loot")

    def parse(self, line):
        m = re.match(r"\[\+\]\s+(.+?):\s+(https?://\S+)", line.strip())
        return {"type": "hit", "site": m.group(1), "url": m.group(2)} if m else None

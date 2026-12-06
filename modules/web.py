"""Web reconnaissance adapters — fingerprinting, content discovery and vulnerability scanning.

All run unprivileged against a target URL/host and respect the dashboard's authorization scope
(domains/hosts are gated by core.scope like every other target). Tools ship with the zedx image:
whatweb, gobuster, dirb, nikto.
"""
from __future__ import annotations
import re

from core.base import Adapter, Param, Command

CATEGORY = "Web"

# Wordlists confirmed present inside the zedx container (installed by the dirb package).
_WORDLISTS = [
    {"value": "/usr/share/dirb/wordlists/common.txt", "label": "dirb common (4.6k — fast)"},
    {"value": "/usr/share/dirb/wordlists/big.txt", "label": "dirb big (20k — thorough)"},
]


class WhatWeb(Adapter):
    key = "web.whatweb"
    name = "WhatWeb Fingerprint"
    category = CATEGORY
    description = "Identify web server, CMS, frameworks, JS libraries and plugins behind a URL."
    tool = "whatweb"
    needs_root = False
    dangerous = False

    def params(self):
        return [
            Param("url", "Target URL", required=True, placeholder="http://192.168.1.10 or example.com"),
            Param("aggression", "Aggression", "select", default="3", options=[
                {"value": "1", "label": "1 — stealthy (single request)"},
                {"value": "3", "label": "3 — aggressive (follow-up requests)"},
                {"value": "4", "label": "4 — heavy (every plugin)"},
            ]),
            Param("useragent", "User-Agent", placeholder="(optional) custom UA string"),
        ]

    def build(self, p, iface):
        argv = ["whatweb", "--color=never", "-a", p.get("aggression", "3")]
        if p.get("useragent"):
            argv += ["--user-agent", p["useragent"]]
        argv.append(self._req(p, "url"))
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        line = line.strip()
        if not line.startswith("http"):
            return None
        m = re.match(r"(\S+)\s+\[(\d{3})[^\]]*\]\s*(.*)", line)
        if not m:
            return None
        parts = [x.strip() for x in m.group(3).split(",") if x.strip()]
        return {"type": "fingerprint", "url": m.group(1), "status": m.group(2),
                "tech": ", ".join(parts)}


class GobusterDir(Adapter):
    key = "web.gobuster"
    name = "Directory Brute (gobuster)"
    category = CATEGORY
    description = "Fast threaded brute-force of directories and files from a wordlist."
    tool = "gobuster"
    needs_root = False
    dangerous = True

    def params(self):
        return [
            Param("url", "Target URL", required=True, placeholder="http://192.168.1.10"),
            Param("wordlist", "Wordlist", "select", default=_WORDLISTS[0]["value"], options=_WORDLISTS),
            Param("extensions", "Extensions", placeholder="php,txt,html,bak (optional)"),
            Param("threads", "Threads", "number", default=30),
            Param("status", "Only these status codes", placeholder="e.g. 200,301,403 (blank = all but 404)"),
            Param("follow", "Follow redirects", "checkbox", default=False),
        ]

    def build(self, p, iface):
        argv = ["gobuster", "dir", "-u", self._req(p, "url"),
                "-w", p.get("wordlist") or _WORDLISTS[0]["value"],
                "-t", str(p.get("threads") or 30), "-k", "-q", "--no-color", "--no-error"]
        if p.get("extensions"):
            argv += ["-x", p["extensions"]]
        if p.get("status"):
            argv += ["-s", str(p["status"]), "-b", ""]
        if p.get("follow"):
            argv.append("-r")
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        m = re.search(r"(/\S*)\s+\(Status:\s*(\d+)\)(?:\s+\[Size:\s*(\d+)\])?", line)
        if m:
            return {"type": "path", "path": m.group(1), "status": m.group(2), "size": m.group(3) or ""}
        return None


class Dirb(Adapter):
    key = "web.dirb"
    name = "Content Discovery (dirb)"
    category = CATEGORY
    description = "Recursive content discovery — crawls into discovered directories. Deeper, slower."
    tool = "dirb"
    needs_root = False
    dangerous = True

    def params(self):
        return [
            Param("url", "Target URL", required=True, placeholder="http://192.168.1.10/"),
            Param("wordlist", "Wordlist", "select", default=_WORDLISTS[0]["value"], options=_WORDLISTS),
            Param("extensions", "Extensions", placeholder=".php,.html (optional)"),
            Param("nonrecursive", "Top level only (no recursion)", "checkbox", default=False),
        ]

    def build(self, p, iface):
        argv = ["dirb", self._req(p, "url"), p.get("wordlist") or _WORDLISTS[0]["value"], "-S", "-w"]
        if p.get("extensions"):
            argv += ["-X", p["extensions"]]
        if p.get("nonrecursive"):
            argv.append("-r")
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        m = re.search(r"\+ (\S+) \(CODE:(\d+)\|SIZE:(\d+)\)", line)
        if m:
            return {"type": "path", "url": m.group(1), "status": m.group(2), "size": m.group(3)}
        m = re.search(r"==> DIRECTORY:\s*(\S+)", line)
        if m:
            return {"type": "dir", "url": m.group(1)}
        return None


class Nikto(Adapter):
    key = "web.nikto"
    name = "Web Vuln Scan (nikto)"
    category = CATEGORY
    description = "Scan a web server for known vulnerabilities, misconfigurations and risky files."
    tool = "nikto"
    needs_root = False
    dangerous = True

    def params(self):
        return [
            Param("host", "Target host/URL", required=True, placeholder="http://192.168.1.10"),
            Param("port", "Port", "number", default=80),
            Param("ssl", "Use SSL/TLS", "checkbox", default=False),
            Param("tuning", "Scan tuning", "select", default="", options=[
                {"value": "", "label": "Default (all checks)"},
                {"value": "1", "label": "1 — interesting files"},
                {"value": "2", "label": "2 — misconfig / default files"},
                {"value": "3", "label": "3 — information disclosure"},
                {"value": "b", "label": "b — software identification"},
                {"value": "x6", "label": "Exclude DoS checks"},
            ]),
            Param("maxtime", "Max run time", placeholder="e.g. 120s or 5m (optional)"),
        ]

    def build(self, p, iface):
        argv = ["nikto", "-host", self._req(p, "host"), "-nointeractive", "-ask", "no"]
        if p.get("port"):
            argv += ["-port", str(p["port"])]
        if p.get("ssl"):
            argv.append("-ssl")
        if p.get("tuning"):
            argv += ["-Tuning", str(p["tuning"])]
        if p.get("maxtime"):
            argv += ["-maxtime", str(p["maxtime"])]
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        s = line.strip()
        if s.startswith("+ ") and len(s) > 3:
            return {"type": "finding", "text": s[2:].strip()}
        return None

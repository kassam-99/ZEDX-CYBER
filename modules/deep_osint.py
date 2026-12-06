"""OpenOSINT adapters — a zedx tab that drives the OpenOSINT engine running on this Pi.

OpenOSINT (MIT) runs as a sibling container, published on the host loopback
(default http://127.0.0.1:8080; override with OPENOSINT_URL). Because zedx uses host
networking it reaches that loopback directly. Each adapter POSTs to `/api/run/<tool>` with
{"input": <target>} and streams the returned text output into the UI.

Contract verified against openosint/web_server.py @ 6bfd34b:
  POST /api/run/<tool>  body {"input": str, "timeout": int}
  -> {"status":"ok","output":"<multiline text>","tool":...,"elapsed":...}
  -> {"status":"error", ...}  or  {"status":"error","key_required":true,"missing_keys":[...]}

We wire only the keyless tools (no API key, work even in OpenOSINT's restricted mode) that
zedx does not already have:
  search_email   (holehe)     -> which sites an email is registered at
  search_domain  (sublist3r)  -> passive subdomain enumeration
  generate_dorks              -> Google/Shodan dork suggestions

The tab appears as soon as this file is present (the registry auto-discovers it under the new
"OpenOSINT" category). Actions return a clear message if the container is not reachable.
"""
from __future__ import annotations
import os

from core.base import Adapter, Param, Command

CATEGORY = "OSINT"   # merged into the existing OSINT tab (alongside Sherlock)


def _base_url() -> str:
    return os.environ.get("OPENOSINT_URL", "http://127.0.0.1:8080").rstrip("/")


# Dependency-free runner executed via `python3 -c`. Calls the OpenOSINT API and prints one
# tab-prefixed line per output line so the base class's line-oriented parse() can structure it.
# Kept as a single argv element => no shell, no escaping issues.
_RUNNER = r"""
import sys, json, re, urllib.request, urllib.error
_ANSI = re.compile('\x1b\\[[0-9;?]*[A-Za-z]')
base, tool, target, timeout = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
url = base + '/api/run/' + tool
print('META\tPOST ' + url + '  input=' + target, flush=True)
req = urllib.request.Request(
    url, data=json.dumps({'input': target, 'timeout': int(timeout)}).encode(),
    headers={'Content-Type': 'application/json'}, method='POST')
try:
    with urllib.request.urlopen(req, timeout=timeout + 20) as r:
        data = json.loads(r.read().decode('utf-8', 'replace'))
except urllib.error.HTTPError as e:
    body = ''
    try: body = e.read().decode('utf-8', 'replace')[:400]
    except Exception: pass
    print('ERR\tHTTP ' + str(e.code) + ' from OpenOSINT: ' + body, flush=True); sys.exit(2)
except urllib.error.URLError as e:
    print('ERR\tCannot reach OpenOSINT at ' + base + ' (' + str(getattr(e, 'reason', e)) +
          '). Is the openosint container running on this Pi?', flush=True); sys.exit(2)
except Exception as e:
    print('ERR\t' + type(e).__name__ + ': ' + str(e), flush=True); sys.exit(2)
if isinstance(data, dict) and (data.get('status') == 'error' or data.get('key_required')):
    msg = data.get('error') or data.get('output') or 'error'
    if data.get('missing_keys'):
        msg = str(msg) + ' (missing: ' + ', '.join(data['missing_keys']) + ')'
    print('ERR\t' + str(msg), flush=True); sys.exit(0)
out = data.get('output') if isinstance(data, dict) else None
if isinstance(out, str):
    lines = [ln for ln in _ANSI.sub('', out).splitlines() if ln.strip()]
    for ln in lines:
        print('HIT\t' + ln, flush=True)
    print('META\t' + str(len(lines)) + ' line(s) in ' + str(data.get('elapsed', '?')) + 's', flush=True)
elif out is not None:
    print('HIT\t' + json.dumps(out), flush=True)
else:
    print('HIT\t' + json.dumps(data)[:2000], flush=True)  # unknown shape: show raw, hide nothing
"""


class _OpenOsintBase(Adapter):
    """Shared plumbing: run one keyless OpenOSINT tool over HTTP and parse its output lines."""
    category = CATEGORY
    tool = "python3"          # availability check; the real dependency is the OpenOSINT container
    needs_root = False
    needs_interface = False
    needs_monitor = False
    dangerous = False         # passive: contacts third-party providers, never the target's own infra

    openosint_tool: str = ""
    target_key: str = "input"

    def build(self, p: dict, iface):
        target = self._req(p, self.target_key)
        timeout = str(p.get("timeout", 90))
        argv = ["python3", "-u", "-c", _RUNNER, _base_url(), self.openosint_tool, str(target), timeout]
        return Command(argv=argv, needs_root=False)

    def parse(self, line: str):
        line = line.rstrip("\n")
        if line.startswith("HIT\t"):
            return {"type": "hit", "result": line[4:]}
        if line.startswith("ERR\t"):
            return {"type": "error", "message": line[4:]}
        return None  # META lines stay in the console only


class OpenOsintEmail(_OpenOsintBase):
    key = "openosint.email"
    name = "Email → Registered Accounts (holehe)"
    description = "Find which online services an email address is registered at (OpenOSINT/holehe). Keyless."
    openosint_tool = "search_email"
    target_key = "email"

    def params(self):
        return [
            Param("email", "Email address", required=True, placeholder="john.doe@example.com"),
            Param("timeout", "Timeout (s)", "number", default=120,
                  help="holehe fans out to ~120 sites; give it room."),
        ]


class OpenOsintSubdomains(_OpenOsintBase):
    key = "openosint.subdomains"
    name = "Domain → Subdomains (sublist3r)"
    description = "Passive subdomain enumeration for a domain (OpenOSINT/sublist3r). No scanning of the target. Keyless."
    openosint_tool = "search_domain"
    target_key = "domain"

    def params(self):
        return [
            Param("domain", "Domain", required=True, placeholder="example.com"),
            Param("timeout", "Timeout (s)", "number", default=120),
        ]


class OpenOsintDorks(_OpenOsintBase):
    key = "openosint.dorks"
    name = "Target → Google/Shodan Dorks"
    description = "Generate ready-to-run search dorks for a name, domain, or email (OpenOSINT). Keyless."
    openosint_tool = "generate_dorks"
    target_key = "target"

    def params(self):
        return [
            Param("target", "Target", required=True, placeholder='example.com  /  "Jane Doe"'),
            Param("timeout", "Timeout (s)", "number", default=30),
        ]

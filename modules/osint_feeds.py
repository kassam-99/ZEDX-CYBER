"""OSINT situational-awareness feeds for the zedx dashboard — the live, keyless public APIs
behind the osiris intelligence platform, surfaced as OSINT capabilities.

Each adapter runs a small python3 runner that queries one public API and streams results
into the UI. All keyless. HTTP goes out from the container (host networking).

Feeds: aviation (adsb.lol), seismic (USGS), events (NASA EONET), space (NOAA SWPC),
cve (NVD), crypto (blockstream / Blockscout), sanctions (OpenSanctions).
"""
from __future__ import annotations

from core.base import Adapter, Param, Command

_FEED_RUNNER = r"""
import sys, json, urllib.request, urllib.parse
feed = sys.argv[1]
query = (sys.argv[2] if len(sys.argv) > 2 else "").strip()

def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "zedx-osint/1.0", "Accept": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "replace"))

def hit(*a):
    print("HIT\t" + "  ".join("" if x is None else str(x) for x in a), flush=True)

def meta(m):
    print("META\t" + m, flush=True)

try:
    if feed == "aviation":
        p = (query or "25.2,55.3,150").split(",")
        lat, lon = p[0].strip(), p[1].strip()
        dist = (p[2].strip() if len(p) > 2 else "150")
        d = get("https://api.adsb.lol/v2/lat/%s/lon/%s/dist/%s" % (lat, lon, dist))
        ac = d.get("ac") or []
        meta("%d aircraft within %s nm of %s,%s" % (len(ac), dist, lat, lon))
        for a in ac[:40]:
            hit((a.get("flight") or a.get("r") or a.get("hex") or "?").strip(),
                "type=" + str(a.get("t") or "?"), "alt=" + str(a.get("alt_baro")),
                "gs=" + str(a.get("gs")), "sq=" + str(a.get("squawk") or ""))

    elif feed == "seismic":
        mag = query or "2.5"
        d = get("https://earthquake.usgs.gov/fdsnws/event/1/query?format=geojson&minmagnitude=%s&orderby=time&limit=25" % urllib.parse.quote(mag))
        feats = d.get("features", [])
        meta("%d quakes >= M%s (most recent first)" % (len(feats), mag))
        for f in feats:
            pr = f["properties"]
            hit("M%.1f" % (pr.get("mag") or 0), pr.get("place"))

    elif feed == "events":
        d = get("https://eonet.gsfc.nasa.gov/api/v3/events?limit=25&status=open")
        evs = d.get("events", [])
        meta("%d open natural events" % len(evs))
        for e in evs:
            cats = ",".join(c["title"] for c in e.get("categories", []))
            hit(cats, e.get("title"))

    elif feed == "space":
        d = get("https://services.swpc.noaa.gov/products/noaa-scales.json")
        cur = d.get("0", {})
        hit("R (radio blackouts)", cur.get("R", {}).get("Scale"), cur.get("R", {}).get("Text"))
        hit("S (solar radiation)", cur.get("S", {}).get("Scale"), cur.get("S", {}).get("Text"))
        hit("G (geomagnetic storm)", cur.get("G", {}).get("Scale"), cur.get("G", {}).get("Text"))
        try:
            k = get("https://services.swpc.noaa.gov/products/noaa-planetary-k-index.json")
            if len(k) > 1:
                hit("Planetary Kp (latest)", k[-1][1], "at " + k[-1][0])
        except Exception:
            pass

    elif feed == "cve":
        if not query:
            print("ERR\tenter a product/keyword, e.g. 'apache log4j'", flush=True)
        else:
            d = get("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=%s&resultsPerPage=10" % urllib.parse.quote(query))
            vs = d.get("vulnerabilities", [])
            meta("%d CVEs for '%s'" % (len(vs), query))
            for v in vs:
                c = v["cve"]
                desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
                score = ""
                for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    m = c.get("metrics", {}).get(k)
                    if m:
                        score = "CVSS " + str(m[0]["cvssData"]["baseScore"]); break
                hit(c["id"], score, desc[:90])

    elif feed == "crypto":
        addr = query
        if not addr:
            print("ERR\tenter a BTC or ETH (0x...) address", flush=True)
        elif addr.lower().startswith("0x"):
            d = get("https://eth.blockscout.com/api/v2/addresses/%s" % urllib.parse.quote(addr))
            bal = int(d.get("coin_balance") or 0) / 1e18
            hit(addr, "balance=%.6f ETH" % bal, "txs=" + str(d.get("transactions_count") or "?"),
                ("SANCTIONED" if d.get("is_scam") else ""))
        else:
            d = get("https://blockstream.info/api/address/%s" % urllib.parse.quote(addr))
            cs = d.get("chain_stats", {})
            bal = (cs.get("funded_txo_sum", 0) - cs.get("spent_txo_sum", 0)) / 1e8
            hit(addr, "balance=%.8f BTC" % bal, "txs=" + str(cs.get("tx_count")),
                "received=%.8f" % (cs.get("funded_txo_sum", 0) / 1e8))

    elif feed == "sanctions":
        import os
        key = os.environ.get("OPENSANCTIONS_API_KEY", "").strip()
        if not query:
            print("ERR\tenter a person / org / vessel name", flush=True)
        elif not key:
            print("ERR\tOpenSanctions needs a free API key. Get one at opensanctions.org, then set "
                  "OPENSANCTIONS_API_KEY in the zedx .env.", flush=True)
        else:
            req = urllib.request.Request(
                "https://api.opensanctions.org/search/default?q=%s&limit=10" % urllib.parse.quote(query),
                headers={"Authorization": "ApiKey " + key, "User-Agent": "zedx-osint/1.0", "Accept": "application/json"})
            d = json.loads(urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "replace"))
            rs = d.get("results", [])
            meta("%d OpenSanctions matches for '%s'" % (len(rs), query))
            for r in rs:
                hit(r.get("caption"), r.get("schema"), "score=%.2f" % (r.get("score") or 0),
                    ",".join((r.get("datasets") or [])[:2]))
    elif feed == "ghdb":
        import re, html
        parts = [p.strip() for p in query.split("|")]
        term = parts[0].lower()
        target = parts[1] if len(parts) > 1 and parts[1] else ""
        CATS = {  # keyword -> GHDB category id
            "camera": 13, "webcam": 13, "cam": 13, "device": 13, "devices": 13, "iot": 13, "printer": 13, "dvr": 13,
            "password": 9, "passwords": 9, "passwd": 9, "creds": 9,
            "login": 12, "logins": 12, "portal": 12, "admin": 12,
            "username": 2, "usernames": 2, "user": 2,
            "directory": 3, "directories": 3, "dir": 3, "index": 3,
            "error": 7, "errors": 7,
            "file": 8, "files": 8, "juicy": 8, "config": 8, "backup": 8,
            "foothold": 1, "footholds": 1,
            "server": 4, "webserver": 4, "detection": 4,
            "vuln": 6, "vulnerable": 6, "vulnerability": 6,
            "shopping": 10, "payment": 10, "shop": 10,
            "network": 11, "snmp": 11,
            "advisory": 14, "advisories": 14,
        }
        cat = int(term) if (term.isdigit() and 1 <= int(term) <= 14) else CATS.get(term)
        if cat is None:
            print("ERR\tpick a category: camera, password, login, username, directory, error, files, "
                  "vulnerable, server, network, shopping, advisory (or 1-14). Optionally add '| domain'.", flush=True)
        else:
            u = "https://www.exploit-db.com/google-hacking-database?draw=1&start=0&length=100&category=%d" % cat
            req = urllib.request.Request(u, headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "X-Requested-With": "XMLHttpRequest", "Accept": "application/json, text/javascript, */*"})
            d = json.loads(urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "replace"))
            rows = d.get("data", [])
            catname = (rows[0].get("category", {}).get("cat_title", "") if rows else "cat %d" % cat)
            dorks = []
            for r in rows:
                m = re.search(r">([^<]+)</a>", r.get("url_title", ""))
                if m:
                    dorks.append(html.unescape(m.group(1)))
            if term and not term.isdigit():   # narrow within the category by the typed word, if it helps
                filt = [x for x in dorks if term in x.lower()]
                if filt:
                    dorks = filt
            dorks = dorks[:30]
            meta("%d GHDB dorks · %s%s — run each Google link (authorized recon only)"
                 % (len(dorks), catname, " · scoped to " + target if target else ""))
            for dork in dorks:
                q = dork + ((" site:" + target) if target else "")
                hit(dork)
                hit("   ↳ https://www.google.com/search?q=%s" % urllib.parse.quote(q))
    else:
        print("ERR\tunknown feed: " + feed, flush=True)
    print("META\tdone", flush=True)
except urllib.error.HTTPError as e:
    body = ""
    try: body = e.read().decode("utf-8", "replace")[:200]
    except Exception: pass
    print("ERR\tHTTP %s from the source API. %s" % (e.code, body), flush=True)
except Exception as e:
    print("ERR\t%s: %s" % (type(e).__name__, e), flush=True)
"""


class _FeedBase(Adapter):
    category = "OSINT"
    tool = "python3"
    needs_root = False
    needs_interface = False
    needs_monitor = False
    dangerous = False
    feed = ""
    input_key = "query"

    def build(self, p, iface):
        q = str(p.get(self.input_key, "") or "")
        return Command(argv=["python3", "-u", "-c", _FEED_RUNNER, self.feed, q], needs_root=False)

    def parse(self, line: str):
        line = line.rstrip("\n")
        if line.startswith("HIT\t"):
            return {"type": "hit", "result": line[4:]}
        if line.startswith("ERR\t"):
            return {"type": "error", "message": line[4:]}
        return None


class AviationFeed(_FeedBase):
    key = "osint.aviation"
    name = "Aviation — Live Flights"
    feed = "aviation"
    input_key = "area"
    description = "Live aircraft near a point via adsb.lol (commercial/private/military). Keyless."

    def params(self):
        return [Param("area", "lat,lon,radius(nm)", default="25.2,55.3,150",
                      help="Center point + radius in nautical miles. Default = Dubai.")]


class SeismicFeed(_FeedBase):
    key = "osint.seismic"
    name = "Seismic — Earthquakes (USGS)"
    feed = "seismic"
    input_key = "mag"
    description = "Most recent earthquakes worldwide at/above a magnitude, via the USGS API. Keyless."

    def params(self):
        return [Param("mag", "Min magnitude", "number", default=2.5)]


class EventsFeed(_FeedBase):
    key = "osint.events"
    name = "Natural Events (NASA EONET)"
    feed = "events"
    description = "Open natural events (fires, storms, volcanoes, floods) from NASA EONET. Keyless."


class SpaceFeed(_FeedBase):
    key = "osint.space"
    name = "Space Weather (NOAA SWPC)"
    feed = "space"
    description = "Current space-weather scales (radio/solar/geomagnetic) + planetary Kp. Keyless."


class CveFeed(_FeedBase):
    key = "osint.cve"
    name = "CVE / Cyber Threats (NVD)"
    feed = "cve"
    input_key = "keyword"
    description = "Search the NVD for CVEs by product/keyword, with CVSS scores. Keyless."

    def params(self):
        return [Param("keyword", "Product / keyword", required=True, placeholder="apache log4j")]


class CryptoFeed(_FeedBase):
    key = "osint.crypto"
    name = "Crypto Wallet Trace (BTC/ETH)"
    feed = "crypto"
    input_key = "address"
    description = "Balance + activity for a BTC (blockstream) or ETH 0x… (Blockscout) address. Keyless."

    def params(self):
        return [Param("address", "Wallet address", required=True, placeholder="bc1q… or 0x…")]


class SanctionsFeed(_FeedBase):
    key = "osint.sanctions"
    name = "Sanctions / SDN Search (OpenSanctions)"
    feed = "sanctions"
    input_key = "name"
    description = "Search persons/orgs/vessels against OpenSanctions (OFAC SDN + more)."

    def params(self):
        return [Param("name", "Person / Org / Vessel", required=True, placeholder="name to screen")]


class GhdbDork(_FeedBase):
    key = "osint.ghdb"
    name = "Google Dorking (GHDB)"
    feed = "ghdb"
    input_key = "query"
    description = ("Search the live Google Hacking Database (exploit-db) and get ready-to-run Google "
                   "dork URLs. Format: 'keyword' or 'keyword | target-domain'. Authorized recon only.")

    def params(self):
        return [Param("query", "Keyword  [ | target domain ]", required=True,
                      placeholder="camera   ·   password | example.com")]

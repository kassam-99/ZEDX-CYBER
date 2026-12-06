"""OSINT situational-awareness intel for the zedx dashboard — the remaining osiris domains.

  CCTV     — live public traffic cameras (TfL JamCams, keyless) with snapshot URLs
  Fires    — NASA FIRMS active fire hotspots (needs a free MAP_KEY)
  Maritime — 39 major global ports + 10 strategic chokepoints (curated reference)
  Conflict — active conflict zones (curated reference)
  News     — 24/7 global broadcaster live streams (curated links)

Reference feeds print a static curated list; CCTV/Fires query live APIs. Category: OSINT.
"""
from __future__ import annotations

from core.base import Adapter, Param, Command

_INTEL_RUNNER = r"""
import sys, os, json, urllib.request, urllib.parse
feed = sys.argv[1]
query = (sys.argv[2] if len(sys.argv) > 2 else "").strip()

def hit(*a): print("HIT\t" + "  ".join("" if x is None else str(x) for x in a), flush=True)
def meta(m): print("META\t" + m, flush=True)

PORTS = [
 "Shanghai (CN)","Singapore (SG)","Ningbo-Zhoushan (CN)","Shenzhen (CN)","Guangzhou (CN)",
 "Busan (KR)","Qingdao (CN)","Hong Kong (CN)","Tianjin (CN)","Rotterdam (NL)",
 "Jebel Ali / Dubai (AE)","Port Klang (MY)","Antwerp-Bruges (BE)","Xiamen (CN)","Kaohsiung (TW)",
 "Los Angeles (US)","Long Beach (US)","Hamburg (DE)","Tanjung Pelepas (MY)","Laem Chabang (TH)",
 "New York/New Jersey (US)","Colombo (LK)","Ho Chi Minh / Cai Mep (VN)","Jeddah (SA)","Piraeus (GR)",
 "Valencia (ES)","Algeciras (ES)","Mumbai / JNPT (IN)","Felixstowe (GB)","Tokyo (JP)",
 "Yokohama (JP)","Le Havre (FR)","Santos (BR)","Durban (ZA)","Salalah (OM)",
 "Tanger Med (MA)","Gioia Tauro (IT)","Savannah (US)","Balboa / Panama (PA)",
]
CHOKES = [
 "Strait of Hormuz | ~20-25% of seaborne oil; Persian Gulf exit",
 "Strait of Malacca | Asia's busiest; ~25% of traded goods, China oil imports",
 "Suez Canal | Europe-Asia; ~12% of global trade",
 "Bab-el-Mandeb | Red Sea entrance to Suez; Houthi threat area",
 "Panama Canal | Atlantic-Pacific; drought-sensitive",
 "Turkish Straits (Bosphorus/Dardanelles) | Black Sea grain & Russian oil",
 "Strait of Gibraltar | Mediterranean-Atlantic gateway",
 "Cape of Good Hope | main Suez bypass route",
 "Danish Straits | Baltic exit; Russian crude",
 "Taiwan Strait | ~20% of container traffic; flashpoint",
]
CONFLICT = [
 "Ukraine - Russia full-scale war",
 "Israel - Gaza / Hamas",
 "Sudan - SAF vs RSF civil war",
 "Myanmar - junta vs resistance / ethnic armies",
 "Sahel - Mali / Burkina Faso / Niger jihadist insurgency",
 "DR Congo (east) - M23 & armed groups",
 "Syria - post-Assad transition instability",
 "Yemen - Houthi conflict & Red Sea attacks",
 "Ethiopia - Amhara (Fano) & Tigray tensions",
 "Somalia - al-Shabaab insurgency",
 "Haiti - gang control of Port-au-Prince",
 "Lake Chad Basin - Boko Haram / ISWAP",
 "Armenia - Azerbaijan / Nagorno-Karabakh aftermath",
]
NEWS = [
 ("Al Jazeera English","https://www.youtube.com/@aljazeeraenglish/live"),
 ("BBC News","https://www.youtube.com/@BBCNews/live"),
 ("Sky News","https://www.youtube.com/@SkyNews/live"),
 ("DW News","https://www.youtube.com/@dwnews/live"),
 ("France 24 English","https://www.youtube.com/@FRANCE24English/live"),
 ("Euronews","https://www.youtube.com/@euronews/live"),
 ("CNBC","https://www.youtube.com/@CNBC/live"),
 ("Bloomberg Television","https://www.youtube.com/@markets/live"),
 ("ABC News (US)","https://www.youtube.com/@ABCNews/live"),
 ("NBC News","https://www.youtube.com/@NBCNews/live"),
 ("CBS News","https://www.youtube.com/@CBSNews/live"),
 ("Reuters","https://www.youtube.com/@Reuters/live"),
 ("TRT World","https://www.youtube.com/@trtworld/live"),
 ("CGTN","https://www.youtube.com/@CGTN/live"),
 ("Africanews","https://www.youtube.com/@africanews/live"),
 ("i24NEWS English","https://www.youtube.com/@i24newsEN/live"),
 ("Al Arabiya","https://www.youtube.com/@AlArabiya/live"),
 ("NASA TV","https://www.youtube.com/@NASA/live"),
 ("C-SPAN","https://www.youtube.com/@CSPAN/live"),
 ("Channel News Asia","https://www.youtube.com/@channelnewsasia/live"),
 ("GB News","https://www.youtube.com/@GBNewsOnline/live"),
 ("ABC News (Australia)","https://www.youtube.com/@abcnewsaustralia/live"),
 ("WION","https://www.youtube.com/@WION/live"),
 ("Times Now","https://www.youtube.com/@TimesNow/live"),
 ("Al Jazeera Arabic","https://www.youtube.com/@aljazeera/live"),
]

def match(text):
    return not query or query.lower() in text.lower()

try:
    if feed == "maritime":
        ports = [p for p in PORTS if match(p)]
        chokes = [c for c in CHOKES if match(c)]
        meta("%d ports, %d chokepoints" % (len(ports), len(chokes)))
        print("META\t--- Strategic chokepoints ---", flush=True)
        for c in chokes:
            name, _, sig = c.partition("|")
            hit("CHOKEPOINT", name.strip(), sig.strip())
        print("META\t--- Major ports (by throughput) ---", flush=True)
        for p in ports:
            hit("PORT", p)

    elif feed == "conflict":
        rows = [c for c in CONFLICT if match(c)]
        meta("%d active conflict zones" % len(rows))
        for c in rows:
            hit(c)

    elif feed == "news":
        rows = [n for n in NEWS if match(n[0])]
        meta("%d live news streams" % len(rows))
        for name, url in rows:
            hit(name, url)

    elif feed == "cctv":
        country = query.strip().lower()
        # UK / London keyless via TfL; any other country via Windy public-webcams API (free key)
        if country in ("", "uk", "gb", "london", "england", "united kingdom"):
            d = json.loads(urllib.request.urlopen(urllib.request.Request(
                "https://api.tfl.gov.uk/Place/Type/JamCam",
                headers={"User-Agent": "zedx-osint/1.0"}), timeout=25).read().decode("utf-8", "replace"))
            cams = []
            for c in d:
                img = ""
                for ap in c.get("additionalProperties", []):
                    if ap.get("key") == "imageUrl":
                        img = ap.get("value"); break
                cams.append((c.get("commonName", ""), c.get("lat"), c.get("lon"), img))
            meta("%d TfL London traffic cameras (keyless). Try 'us' (Caltrans, keyless) or another country "
                 "code (de, jp… need a free WINDY_API_KEY)." % len(cams))
            for nm, la, lo, img in cams[:50]:
                hit(nm, "%s,%s" % (la, lo), img)
        elif country in ("us", "usa", "ca", "california"):
            n = 0
            for dist in ("d07", "d04", "d11", "d12"):   # LA, Bay Area, San Diego, Orange County
                try:
                    cd = json.loads(urllib.request.urlopen(urllib.request.Request(
                        "https://cwwp2.dot.ca.gov/data/%s/cctv/cctvStatus%s.json" % (dist, dist.upper()),
                        headers={"User-Agent": "zedx-osint/1.0"}), timeout=25).read().decode("utf-8", "replace"))
                except Exception:  # noqa: BLE001
                    continue
                for r in cd.get("data", []):
                    c = r.get("cctv", {}); loc = c.get("location", {})
                    img = ((c.get("imageData", {}) or {}).get("static", {}) or {}).get("currentImageURL", "")
                    if img and n < 60:
                        hit(loc.get("locationName"), "%s,%s" % (loc.get("latitude"), loc.get("longitude")), img)
                        n += 1
            meta("%d Caltrans (California) public traffic cameras — keyless" % n)
        else:
            key = os.environ.get("WINDY_API_KEY", "").strip()
            if not key:
                print("ERR\tGlobal country CCTV needs a free Windy Webcams key: api.windy.com/keys -> "
                      "set WINDY_API_KEY in the zedx .env. (uk = TfL, us = Caltrans, both keyless.)", flush=True)
            else:
                iso = country.upper()[:2]
                req = urllib.request.Request(
                    "https://api.windy.com/webcams/api/v3/webcams?limit=40&countries=%s&include=images,location,urls" % iso,
                    headers={"x-windy-api-key": key, "User-Agent": "zedx-osint/1.0"})
                d = json.loads(urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "replace"))
                wc = d.get("webcams", [])
                meta("%d Windy public webcams in %s" % (len(wc), iso))
                for w in wc:
                    loc = w.get("location", {})
                    img = ((w.get("images", {}) or {}).get("current", {}) or {}).get("preview", "")
                    hit(w.get("title"), "%s,%s" % (loc.get("latitude"), loc.get("longitude")), img)

    elif feed == "fires":
        key = os.environ.get("NASA_FIRMS_KEY", "").strip()
        if not key:
            print("ERR\tNASA FIRMS needs a free MAP_KEY. Get one at firms.modaps.eosdis.nasa.gov/api/, "
                  "then set NASA_FIRMS_KEY in the zedx .env. (Wildfires are also in the 'Natural Events' feed.)",
                  flush=True)
        else:
            area = query or "world"
            url = "https://firms.modaps.eosdis.nasa.gov/api/area/csv/%s/VIIRS_SNPP_NRT/%s/1" % (key, urllib.parse.quote(area))
            txt = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "zedx-osint/1.0"}), timeout=25).read().decode("utf-8", "replace")
            lines = [l for l in txt.splitlines() if l.strip()]
            meta("%d active fire detections (VIIRS, last 24h)" % max(0, len(lines) - 1))
            for l in lines[1:41]:
                f = l.split(",")
                if len(f) >= 3:
                    hit("fire", "lat=%s lon=%s" % (f[0], f[1]), "bright=%s" % f[2])
    else:
        print("ERR\tunknown feed: " + feed, flush=True)
    print("META\tdone", flush=True)
except urllib.error.HTTPError as e:
    print("ERR\tHTTP %s from source" % e.code, flush=True)
except Exception as e:
    print("ERR\t%s: %s" % (type(e).__name__, e), flush=True)
"""


class _IntelBase(Adapter):
    category = "OSINT"
    tool = "python3"
    needs_root = False
    needs_interface = False
    needs_monitor = False
    dangerous = False
    feed = ""
    input_key = "filter"
    input_label = "Filter (optional)"
    input_required = False
    input_placeholder = ""

    def params(self):
        return [Param(self.input_key, self.input_label, required=self.input_required,
                      placeholder=self.input_placeholder)]

    def build(self, p, iface):
        q = str(p.get(self.input_key, "") or "")
        return Command(argv=["python3", "-u", "-c", _INTEL_RUNNER, self.feed, q], needs_root=False)

    def parse(self, line: str):
        line = line.rstrip("\n")
        if line.startswith("HIT\t"):
            return {"type": "hit", "result": line[4:]}
        if line.startswith("ERR\t"):
            return {"type": "error", "message": line[4:]}
        return None


class MaritimeIntel(_IntelBase):
    key = "osint.maritime"
    name = "Maritime — Ports & Chokepoints"
    feed = "maritime"
    input_label = "Filter (port/chokepoint/country)"
    input_placeholder = "e.g. Dubai, Hormuz, CN"
    description = "39 major global ports + 10 strategic maritime chokepoints (curated naval intel)."


class ConflictIntel(_IntelBase):
    key = "osint.conflict"
    name = "Conflict Zones"
    feed = "conflict"
    input_label = "Filter (optional)"
    input_placeholder = "e.g. Sudan"
    description = "Active armed-conflict zones worldwide (curated OSINT intel)."


class NewsIntel(_IntelBase):
    key = "osint.news"
    name = "News — 24/7 Live Streams"
    feed = "news"
    input_label = "Filter (broadcaster)"
    input_placeholder = "e.g. BBC"
    description = "25+ global broadcaster 24/7 live news streams (YouTube live links)."


class CctvIntel(_IntelBase):
    key = "osint.cctv"
    name = "CCTV — Public Cameras by Country"
    feed = "cctv"
    input_key = "country"
    input_label = "Country (uk / us = keyless, else ISO code)"
    input_placeholder = "uk, us, de, fr, jp, ae…"
    description = "Public cameras by country: TfL (UK) & Caltrans (US) keyless, or Windy webcams (global, free key). Snapshot URLs included."


class FiresIntel(_IntelBase):
    key = "osint.fires"
    name = "Fires — Active Hotspots (FIRMS)"
    feed = "fires"
    input_label = "Area (country ISO3 or 'world')"
    input_placeholder = "e.g. USA, AUS, world"
    description = "NASA FIRMS active-fire satellite hotspots (needs a free MAP_KEY)."

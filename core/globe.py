"""Geo point layers for the zedx 3D globe. Fetched server-side (no browser CORS) and returned
as {lat,lng,label,color,size} for globe.gl. Layers: quakes, flights, fires, cameras, events.
All keyless except fires (NASA FIRMS MAP_KEY)."""
from __future__ import annotations
import json
import os
import urllib.request


def _get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "zedx-globe/1.0", "Accept": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "replace"))


def points(layer: str, arg: str = "") -> dict:
    pts = []
    try:
        if layer == "quakes":
            d = _get("https://earthquake.usgs.gov/fdsnws/event/1/query?format=geojson&minmagnitude=%s&orderby=time&limit=250"
                     % (arg or "2.5"))
            for f in d.get("features", []):
                c = f["geometry"]["coordinates"]; p = f["properties"]
                m = p.get("mag") or 1
                pts.append({"lat": c[1], "lng": c[0], "label": "M%.1f %s" % (m, p.get("place") or ""),
                            "color": "#ff5d6c", "size": max(0.05, m / 10.0)})

        elif layer == "flights":
            parts = (arg or "25.2,55.3,400").split(",")
            lat, lon = parts[0].strip(), parts[1].strip()
            dist = parts[2].strip() if len(parts) > 2 else "400"
            d = _get("https://api.adsb.lol/v2/lat/%s/lon/%s/dist/%s" % (lat, lon, dist))
            for a in (d.get("ac") or []):
                if a.get("lat") is not None and a.get("lon") is not None:
                    pts.append({"lat": a["lat"], "lng": a["lon"],
                                "label": (a.get("flight") or a.get("hex") or "?").strip() + " " + str(a.get("t") or ""),
                                "color": "#31d0aa", "size": 0.12})

        elif layer == "cameras":
            country = (arg or "uk").strip().lower()
            if country in ("us", "usa", "ca", "california", "cal"):
                for dist in ("d07", "d04", "d11", "d12"):   # LA, Bay Area, San Diego, Orange County
                    try:
                        cd = _get("https://cwwp2.dot.ca.gov/data/%s/cctv/cctvStatus%s.json" % (dist, dist.upper()))
                    except Exception:  # noqa: BLE001
                        continue
                    for r in cd.get("data", []):
                        c = r.get("cctv", {}); loc = c.get("location", {})
                        img = ((c.get("imageData", {}) or {}).get("static", {}) or {}).get("currentImageURL", "")
                        try:
                            la = float(loc.get("latitude")); lo = float(loc.get("longitude"))
                        except (TypeError, ValueError):
                            continue
                        if img:
                            pts.append({"lat": la, "lng": lo, "label": loc.get("locationName", ""),
                                        "color": "#3aa0ff", "size": 0.06, "url": img})
            else:
                d = _get("https://api.tfl.gov.uk/Place/Type/JamCam")
                for c in d:
                    if c.get("lat") is None or c.get("lon") is None:
                        continue
                    img = ""
                    for ap in c.get("additionalProperties", []):
                        if ap.get("key") == "imageUrl":
                            img = ap.get("value"); break
                    pts.append({"lat": c["lat"], "lng": c["lon"], "label": c.get("commonName", ""),
                                "color": "#3aa0ff", "size": 0.06, "url": img})

        elif layer == "events":
            d = _get("https://eonet.gsfc.nasa.gov/api/v3/events?limit=150&status=open")
            for e in d.get("events", []):
                g = e.get("geometry", [])
                if g and g[-1].get("coordinates") and len(g[-1]["coordinates"]) >= 2:
                    co = g[-1]["coordinates"]
                    pts.append({"lat": co[1], "lng": co[0], "label": e.get("title", ""),
                                "color": "#ffb454", "size": 0.14})

        elif layer == "fires":
            key = os.environ.get("NASA_FIRMS_KEY", "").strip()
            if not key:
                return {"points": [], "count": 0, "note": "set NASA_FIRMS_KEY for the fires layer"}
            area = arg or "world"
            txt = urllib.request.urlopen(urllib.request.Request(
                "https://firms.modaps.eosdis.nasa.gov/api/area/csv/%s/VIIRS_SNPP_NRT/%s/1" % (key, area),
                headers={"User-Agent": "zedx-globe/1.0"}), timeout=25).read().decode("utf-8", "replace")
            for line in txt.splitlines()[1:801]:
                f = line.split(",")
                if len(f) >= 2:
                    try:
                        pts.append({"lat": float(f[0]), "lng": float(f[1]), "label": "fire",
                                    "color": "#ff7a1a", "size": 0.08})
                    except ValueError:
                        pass
        else:
            return {"error": "unknown layer: " + layer, "points": []}
    except Exception as ex:  # noqa: BLE001
        return {"error": "%s: %s" % (type(ex).__name__, ex), "points": []}
    return {"points": pts, "count": len(pts)}

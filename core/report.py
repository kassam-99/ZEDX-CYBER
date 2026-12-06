"""Report generation — turn a job's parsed events into a downloadable CSV / JSON / HTML
report. (PDF is left to the browser's print-to-PDF on the HTML report.)"""
from __future__ import annotations
import csv
import html
import io
import json
import time


def _cols(events: list[dict]) -> list[str]:
    keys: list[str] = []
    for e in events:
        for k in e:
            if k not in keys:
                keys.append(k)
    return keys


def build(job, events: list[dict], fmt: str = "json") -> tuple[bytes, str, str]:
    """Return (data, mimetype, filename)."""
    base = f"zedx_job{job['id'] if isinstance(job, dict) else job.id}"
    jid = job["id"] if isinstance(job, dict) else job.id
    name = job["name"] if isinstance(job, dict) else job.name

    if fmt == "json":
        data = json.dumps({"job": jid, "name": name, "events": events}, indent=2)
        return data.encode(), "application/json", base + ".json"

    if fmt == "csv":
        buf = io.StringIO()
        cols = _cols(events) or ["value"]
        w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for e in events:
            w.writerow(e)
        return buf.getvalue().encode(), "text/csv", base + ".csv"

    # html
    cols = _cols(events)
    head = "".join(f"<th>{html.escape(c)}</th>" for c in cols)
    body = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(e.get(c, '')))}</td>" for c in cols) + "</tr>"
        for e in events
    )
    doc = f"""<!doctype html><meta charset=utf-8><title>{html.escape(name)} — zedx report</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#111}}
h1{{font-size:1.2rem}} .meta{{color:#666;font-size:.85rem;margin-bottom:1rem}}
table{{border-collapse:collapse;width:100%;font-size:.85rem}}
th,td{{border:1px solid #ddd;padding:4px 8px;text-align:left}}
th{{background:#f3f4f6}} tr:nth-child(even){{background:#fafafa}}</style>
<h1>zedx report — {html.escape(name)}</h1>
<div class=meta>job #{jid} · {len(events)} findings · generated {time.strftime('%Y-%m-%d %H:%M')}
· authorized testing only</div>
<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"""
    return doc.encode(), "text/html", base + ".html"

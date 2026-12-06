"""SQLite persistence — job history + their parsed events, so past runs and artifacts can
be browsed and re-downloaded after the in-memory engine forgets them."""
from __future__ import annotations
import json
import os
import sqlite3
import threading

from core.settings import Settings


class Store:
    def __init__(self):
        os.makedirs(Settings.DATA_DIR, exist_ok=True)
        self.path = os.path.join(Settings.DATA_DIR, "zedx.db")
        self._lock = threading.Lock()
        self._init()

    def _conn(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        return c

    def _init(self):
        with self._conn() as c:
            c.execute("""create table if not exists jobs(
                id integer primary key, adapter text, name text, argv text,
                status text, started real, ended real, returncode integer,
                artifact text, lines integer, events text)""")

    def save_job(self, job):
        with self._lock, self._conn() as c:
            c.execute("""insert or replace into jobs
                (id,adapter,name,argv,status,started,ended,returncode,artifact,lines,events)
                values(?,?,?,?,?,?,?,?,?,?,?)""",
                      (job.id, job.adapter_key, job.name, json.dumps(job.argv), job.status,
                       job.started, job.ended, job.returncode, job.cmd.artifact,
                       len(job.log), json.dumps(job.events[-1000:])))

    def history(self, limit: int = 100) -> list[dict]:
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "select id,adapter,name,status,started,ended,returncode,artifact,lines "
                "from jobs order by id desc limit ?", (limit,))]

    def get(self, jid: int) -> dict | None:
        with self._conn() as c:
            r = c.execute("select * from jobs where id=?", (jid,)).fetchone()
            if not r:
                return None
            d = dict(r)
            d["events"] = json.loads(d.get("events") or "[]")
            d["argv"] = json.loads(d.get("argv") or "[]")
            return d

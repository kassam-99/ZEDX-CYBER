"""zedx job engine — runs an adapter's Command as a subprocess, streams its stdout line by
line to a sink (for the dashboard's live console) while buffering it on the Job, and
supports stop / list / status. One reader thread per running job.
"""
from __future__ import annotations
import os
import signal
import subprocess
import threading
import time
import itertools
from collections import deque
from typing import Callable

from .base import Command


class Job:
    _ids = itertools.count(1)

    def __init__(self, adapter_key: str, name: str, cmd: Command):
        self.id = next(Job._ids)
        self.adapter_key = adapter_key
        self.name = name
        self.cmd = cmd
        self.argv = cmd.argv
        self.status = "starting"          # starting | running | stopped | done | error
        self.started = time.time()
        self.ended: float | None = None
        self.pid: int | None = None
        self.returncode: int | None = None
        self.log: deque[str] = deque(maxlen=5000)
        self.events: list[dict] = []      # structured parse() results
        self._proc: subprocess.Popen | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id, "adapter": self.adapter_key, "name": self.name,
            "argv": self.argv, "status": self.status, "pid": self.pid,
            "started": self.started, "ended": self.ended, "returncode": self.returncode,
            "artifact": self.cmd.artifact, "lines": len(self.log),
        }


class Engine:
    def __init__(self):
        self.jobs: dict[int, Job] = {}
        self._lock = threading.Lock()

    def start(self, adapter, params: dict, iface: str | None,
              sink: Callable[[int, str, dict | None], None] | None = None,
              sudo: bool = True) -> Job:
        cmd = adapter.build(params, iface)
        argv = list(cmd.argv)
        if cmd.needs_root and os.geteuid() != 0 and sudo:
            argv = ["sudo", "-n"] + argv
        job = Job(adapter.key, adapter.name, cmd)
        with self._lock:
            self.jobs[job.id] = job
        t = threading.Thread(target=self._run, args=(job, argv, adapter, sink), daemon=True)
        t.start()
        return job

    def _run(self, job: Job, argv: list, adapter, sink):
        try:
            job._proc = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, cwd=job.cmd.cwd, env=job.cmd.env,
                preexec_fn=os.setsid,   # own process group so we can kill children
            )
        except Exception as e:  # noqa: BLE001
            job.status = "error"
            job.log.append(f"[zedx] failed to start: {e}")
            job.ended = time.time()
            if sink:
                sink(job.id, f"[zedx] failed to start: {e}", {"type": "error"})
            return
        job.pid = job._proc.pid
        job.status = "running"
        for line in job._proc.stdout:              # type: ignore[union-attr]
            line = line.rstrip("\n")
            job.log.append(line)
            ev = None
            try:
                ev = adapter.parse(line)
            except Exception:  # noqa: BLE001
                ev = None
            if ev:
                job.events.append(ev)
            if sink:
                sink(job.id, line, ev)
        job.returncode = job._proc.wait()
        if job.status != "stopped":
            job.status = "done" if job.returncode == 0 else "error"
        job.ended = time.time()
        if sink:
            sink(job.id, f"[zedx] exited ({job.returncode})", {"type": "status", "status": job.status})

    def stop(self, job_id: int) -> bool:
        job = self.jobs.get(job_id)
        if not job or not job._proc or job._proc.poll() is not None:
            return False
        job.status = "stopped"
        try:
            os.killpg(os.getpgid(job._proc.pid), signal.SIGTERM)
            time.sleep(0.5)
            if job._proc.poll() is None:
                os.killpg(os.getpgid(job._proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        return True

    def stop_all(self):
        for jid in list(self.jobs):
            self.stop(jid)

    def list(self) -> list[dict]:
        return [j.to_dict() for j in sorted(self.jobs.values(), key=lambda j: j.id, reverse=True)]

    def get(self, job_id: int) -> Job | None:
        return self.jobs.get(job_id)

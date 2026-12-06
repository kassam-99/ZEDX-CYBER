"""zedx dashboard — Flask + Flask-SocketIO backend.

Ties the Registry (capabilities), InterfaceManager (WiFi-card selection) and Engine (live
job runner) together and serves the single-page UI. Job stdout is streamed to the browser
over Socket.IO. Auth is session-based with a hashed password (no more admin/admin123).
"""
from __future__ import annotations
import os
import sys
import functools

# make `core` and `modules` importable when run from anywhere / in Docker
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from flask import (Flask, request, jsonify, session, redirect, url_for,  # noqa: E402
                   render_template, send_file, abort)
from flask_socketio import SocketIO                                       # noqa: E402
from werkzeug.security import generate_password_hash, check_password_hash # noqa: E402

from core.settings import Settings          # noqa: E402
from core.registry import Registry          # noqa: E402
from core.interfaces import InterfaceManager, UplinkProtected  # noqa: E402
from core.engine import Engine              # noqa: E402
from core.scope import Scope                 # noqa: E402
from core.store import Store                 # noqa: E402
from core.wifi_map import WifiMap             # noqa: E402
from core import report as reporter          # noqa: E402
from core import notify                      # noqa: E402
from core import ai                          # noqa: E402
from core import assistant                   # noqa: E402

Settings.ensure_dirs()

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = Settings.SECRET_KEY
# allow large uploads: wordlists (rockyou ~133 MB) and crack targets
app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024 * 1024  # 3 GB
# The Socket.IO channel carries the root-shell PTY + live job stream, authed by the session
# cookie. Default to "*" (same-origin always works) but allow pinning allowed origins via
# ZEDX_CORS_ORIGINS=comma,separated to block cross-site connection hijack of that channel.
_cors = os.environ.get("ZEDX_CORS_ORIGINS", "*").strip()
_cors_origins = "*" if _cors in ("", "*") else [o.strip() for o in _cors.split(",") if o.strip()]
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins=_cors_origins)

registry = Registry().load()
ifm = InterfaceManager(sudo=Settings.USE_SUDO)
engine = Engine()
scope = Scope()
store = Store()
wifimap = WifiMap(socketio)

ADMIN_HASH = Settings.ADMIN_HASH or generate_password_hash("zedx")

# ---------------------------------------------------------------- persisted runtime settings
# A small JSON store under /data lets the Settings tab change AI / notify / password at runtime
# without recreating the container. core.ai and core.notify read these from env lazily, so
# setting os.environ here takes effect on the next call. The admin password hash is kept in a
# separate root-only file so it survives restarts.
import json as _json  # noqa: E402

_SETTINGS_FILE = os.path.join(Settings.DATA_DIR, "zedx_settings.json")
_HASH_FILE = os.path.join(Settings.DATA_DIR, ".admin_hash")
_ENV_KEYS = {           # settings key -> env var it maps onto
    "ai_provider": "ZEDX_AI_PROVIDER",
    "ai_model": "ZEDX_AI_MODEL",
    "ai_key": "ZEDX_AI_KEY",                       # legacy single key (anthropic) — still honoured
    "ai_key_anthropic": "ZEDX_AI_KEY_ANTHROPIC",
    "ai_key_gemini": "ZEDX_AI_KEY_GEMINI",
    "ai_key_openai": "ZEDX_AI_KEY_OPENAI",
    "ai_key_grok": "ZEDX_AI_KEY_GROK",
    "tg_token": "ZEDX_TG_TOKEN",
    "tg_chat": "ZEDX_TG_CHAT",
    "webhook": "ZEDX_WEBHOOK",
}
# secrets: only overwrite when a non-empty value is supplied (blank in the UI = keep what's stored)
_SECRET_KEYS = ("ai_key", "ai_key_anthropic", "ai_key_gemini", "ai_key_openai",
                "ai_key_grok", "tg_token", "webhook")


def _read_settings() -> dict:
    try:
        return _json.load(open(_SETTINGS_FILE))
    except (OSError, ValueError):
        return {}


def _apply_settings(d: dict) -> None:
    for k, env in _ENV_KEYS.items():
        if d.get(k):
            os.environ[env] = str(d[k])


def _load_runtime_settings() -> None:
    global ADMIN_HASH
    _apply_settings(_read_settings())
    try:
        h = open(_HASH_FILE).read().strip()
        if h:
            ADMIN_HASH = h
    except OSError:
        pass


_load_runtime_settings()


# ---------------------------------------------------------------- auth
def login_required(fn):
    @functools.wraps(fn)
    def wrap(*a, **k):
        if Settings.REQUIRE_AUTH and not session.get("user"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "unauthenticated"}), 401
            return redirect(url_for("login"))
        return fn(*a, **k)
    return wrap


# ---------------------------------------------------------------- login brute-force guard
# Block a client IP after too many failed logins and append every attempt to an audit log.
# State is in-memory (clears on restart); tunable via env. We key on request.remote_addr —
# NOT the spoofable X-Forwarded-For — so an attacker can neither evade the block nor lock out
# a third party by forging a header. Tune: ZEDX_LOGIN_MAX_FAILS / ZEDX_LOGIN_LOCKOUT (seconds).
import threading as _lg_threading   # noqa: E402
import time as _lg_time             # noqa: E402

_LOGIN_MAX_FAILS = int(os.environ.get("ZEDX_LOGIN_MAX_FAILS", "3"))
_LOGIN_LOCKOUT = int(os.environ.get("ZEDX_LOGIN_LOCKOUT", "900"))     # lockout window, 15 min
_LOGIN_WINDOW = int(os.environ.get("ZEDX_LOGIN_WINDOW", "900"))       # stale fails reset after this
_AUTH_LOG = os.path.join(Settings.DATA_DIR, "auth.log")
_login_lock = _lg_threading.Lock()
_login_attempts = {}                 # ip -> {"fails": int, "first": ts, "until": ts}


def _audit_login(ip, user, result, extra=""):
    line = "%s ip=%s user=%s result=%s %s" % (
        _lg_time.strftime("%Y-%m-%dT%H:%M:%S"), ip, (user or "-")[:40], result, extra)
    try:
        with open(_AUTH_LOG, "a") as f:
            f.write(line.rstrip() + "\n")
    except OSError:
        pass
    try:
        app.logger.warning("[auth] %s", line.rstrip())
    except Exception:  # noqa: BLE001
        pass


def _login_blocked_for(ip):
    """Seconds of lockout remaining for this ip (0 = not blocked)."""
    now = _lg_time.time()
    with _login_lock:
        st = _login_attempts.get(ip)
        if not st:
            return 0
        if st["until"] > now:
            return int(st["until"] - now)
        if now - st["first"] > _LOGIN_WINDOW:
            _login_attempts.pop(ip, None)
        return 0


def _login_record(ip, success):
    """Record an attempt; return the running fail count (0 on success)."""
    now = _lg_time.time()
    with _login_lock:
        if success:
            _login_attempts.pop(ip, None)
            return 0
        st = _login_attempts.get(ip)
        if not st or now - st["first"] > _LOGIN_WINDOW:
            st = {"fails": 0, "first": now, "until": 0}
        st["fails"] += 1
        if st["fails"] >= _LOGIN_MAX_FAILS:
            st["until"] = now + _LOGIN_LOCKOUT
        _login_attempts[ip] = st
        return st["fails"]


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    ip = request.remote_addr or "?"
    if request.method == "POST":
        remaining = _login_blocked_for(ip)
        if remaining > 0:
            _audit_login(ip, request.form.get("username", ""), "BLOCKED", "retry_in=%ds" % remaining)
            return render_template(
                "login.html",
                error="Too many failed attempts — locked out. Try again in %d min." % max(1, remaining // 60)), 429
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        if u == Settings.ADMIN_USER and check_password_hash(ADMIN_HASH, p):
            _login_record(ip, True)
            _audit_login(ip, u, "OK")
            session["user"] = u
            return redirect(url_for("index"))
        fails = _login_record(ip, False)
        if fails >= _LOGIN_MAX_FAILS:
            _audit_login(ip, u, "FAIL", "fails=%d LOCKED_OUT_FOR=%ds" % (fails, _LOGIN_LOCKOUT))
            try:
                if notify.enabled():
                    notify.send("zedx security: IP %s locked out after %d failed logins" % (ip, fails))
            except Exception:  # noqa: BLE001
                pass
            error = "Too many failed attempts — locked out for %d min." % max(1, _LOGIN_LOCKOUT // 60)
        else:
            _audit_login(ip, u, "FAIL", "fails=%d/%d" % (fails, _LOGIN_MAX_FAILS))
            error = "Invalid credentials."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    return render_template("index.html", user=session.get("user"))


# ---------------------------------------------------------------- interfaces API
@app.route("/api/interfaces")
@login_required
def api_interfaces():
    return jsonify({"interfaces": ifm.list(), "uplink": ifm.uplink()})


@app.route("/api/interfaces/<iface>/<action>", methods=["POST"])
@login_required
def api_iface_action(iface, action):
    body = request.get_json(silent=True) or {}
    force = bool(body.get("force"))
    try:
        if action == "monitor":
            return jsonify(ifm.set_monitor(iface, body.get("channel"), force=force))
        if action == "managed":
            return jsonify(ifm.set_managed(iface))
        if action == "channel":
            return jsonify(ifm.set_channel(iface, int(body["channel"])))
        if action == "mac":
            return jsonify(ifm.set_mac(iface, body.get("mac"), force=force))
        if action == "inject-test":
            return jsonify(ifm.injection_test(iface))
        return jsonify({"error": f"unknown action {action}"}), 400
    except UplinkProtected as e:
        return jsonify({"error": str(e), "uplink_protected": True}), 409
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------- 3d globe layers
@app.route("/api/globe/<layer>")
@login_required
def api_globe(layer):
    from core import globe as globemod
    return jsonify(globemod.points(layer, request.args.get("arg", "")))


# ---------------------------------------------------------------- wifi live map
@app.route("/api/wifi/survey/<action>", methods=["POST"])
@login_required
def api_wifi_survey(action):
    body = request.get_json(silent=True) or {}
    if action == "start":
        return jsonify(wifimap.start(body.get("iface") or "",
                                     body.get("band", "bg"), body.get("channel") or None))
    if action == "stop":
        return jsonify(wifimap.stop())
    if action == "status":
        return jsonify(wifimap.status())
    return jsonify({"error": f"unknown action {action}"}), 400


# ---------------------------------------------------------------- catalog + jobs
@app.route("/api/catalog")
@login_required
def api_catalog():
    # never cache: tool availability changes when packages are installed, and a stale
    # cached copy is what makes the browser keep showing red dots after a fix.
    resp = jsonify(registry.catalog())
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _sink(job_id, line, event):
    socketio.emit("job_line", {"job": job_id, "line": line, "event": event})
    # on completion: persist to history + fire notifications (best-effort)
    if event and event.get("type") == "status":
        job = engine.get(job_id)
        if job:
            try:
                store.save_job(job)
            except Exception:  # noqa: BLE001
                pass
            if notify.enabled():
                notify.send(f"zedx: job #{job.id} {job.name} → {event.get('status')} "
                            f"({len(job.events)} findings)")


@app.route("/api/run", methods=["POST"])
@login_required
def api_run():
    body = request.get_json(force=True)
    adapter = registry.get(body.get("key", ""))
    if not adapter:
        return jsonify({"error": "unknown capability"}), 404
    if adapter.dangerous and not body.get("confirm"):
        return jsonify({"error": "this action requires confirm=true", "dangerous": True}), 428
    params = body.get("params", {})
    if adapter.dangerous:
        ok, reason = scope.check(params)
        if not ok:
            return jsonify({"error": f"blocked by authorization scope: {reason}",
                            "scope_blocked": True}), 403
    try:
        job = engine.start(adapter, params, body.get("iface"),
                           sink=_sink, sudo=Settings.USE_SUDO)
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": str(e)}), 400
    return jsonify(job.to_dict())


@app.route("/api/jobs")
@login_required
def api_jobs():
    return jsonify(engine.list())


@app.route("/api/job/<int:jid>/stop", methods=["POST"])
@login_required
def api_job_stop(jid):
    return jsonify({"stopped": engine.stop(jid)})


@app.route("/api/job/<int:jid>/log")
@login_required
def api_job_log(jid):
    job = engine.get(jid)
    if not job:
        abort(404)
    return jsonify({"lines": list(job.log), "events": job.events, "status": job.status})


@app.route("/api/job/<int:jid>/artifact")
@login_required
def api_job_artifact(jid):
    job = engine.get(jid)
    if not job or not job.cmd.artifact or not os.path.exists(job.cmd.artifact):
        abort(404)
    return send_file(job.cmd.artifact, as_attachment=True)


@app.route("/api/system")
@login_required
def api_system():
    import psutil
    return jsonify({
        "cpu": psutil.cpu_percent(interval=None),
        "mem": psutil.virtual_memory().percent,
        "disk": psutil.disk_usage("/").percent,
        "jobs_running": sum(1 for j in engine.jobs.values() if j.status == "running"),
        "ai": ai.available(), "notify": notify.enabled(), "scope": scope.enabled,
    })


# ---------------------------------------------------------------- history
@app.route("/api/history")
@login_required
def api_history():
    return jsonify(store.history(150))


# ---------------------------------------------------------------- reports
@app.route("/api/job/<int:jid>/report")
@login_required
def api_report(jid):
    fmt = request.args.get("fmt", "html")
    job = engine.get(jid)
    events = job.events if job else (store.get(jid) or {}).get("events", [])
    ref = job or store.get(jid)
    if not ref:
        abort(404)
    data, mime, fname = reporter.build(ref, events, fmt)
    from flask import Response
    return Response(data, mimetype=mime,
                    headers={"Content-Disposition": f"attachment; filename={fname}"})


# ---------------------------------------------------------------- AI analysis
@app.route("/api/job/<int:jid>/analyze", methods=["POST"])
@login_required
def api_analyze(jid):
    job = engine.get(jid)
    if not job:
        d = store.get(jid)
        if not d:
            abort(404)
        return jsonify(ai.analyze(d["name"], d["events"], []))
    return jsonify(ai.analyze(job.name, job.events, list(job.log)))


# ================================================================ AI assistant (agentic chat)
# A full conversational brain over the dashboard: it can read live state, list + run (non-attack)
# capabilities, read job history/results, and search the web — via core.assistant's tool loop.
# Chats are persisted (create / rename / delete / group) under the data dir.
import threading as _th        # noqa: E402
import uuid as _uuid           # noqa: E402

_CHATS_FILE = os.path.join(Settings.DATA_DIR, "ai_chats.json")
_chats_lock = _th.Lock()


def _chats_load() -> dict:
    try:
        return _json.load(open(_CHATS_FILE))
    except (OSError, ValueError):
        return {"chats": {}}


def _chats_save(d: dict) -> None:
    with open(_CHATS_FILE, "w") as f:
        _json.dump(d, f, indent=2)
    try:
        os.chmod(_CHATS_FILE, 0o600)
    except OSError:
        pass


def _chat_summary(c: dict) -> dict:
    return {"id": c["id"], "title": c.get("title", "New chat"), "group": c.get("group", "General"),
            "created": c.get("created"), "updated": c.get("updated"),
            "count": len(c.get("messages", []))}


# ---- tool implementations the assistant can call (bound to this process's registry/engine/store)
def _tool_dashboard_state():
    import psutil
    temp = _rdint("/sys/class/thermal/thermal_zone0/temp")
    return {
        "host": (_rd("/proc/device-tree/model") or "Raspberry Pi").replace("\x00", ""),
        "cpu_percent": psutil.cpu_percent(interval=None),
        "mem_percent": psutil.virtual_memory().percent,
        "disk_root_percent": psutil.disk_usage("/").percent,
        "temp_c": round(temp / 1000, 1) if temp is not None else None,
        "interfaces": ifm.list(),
        "bluetooth": _bt_devices(),
        "sdr": _sdr_devices(),
        "scope": scope.to_dict(),
        "jobs_running": [j for j in engine.list() if j["status"] == "running"],
        "categories": sorted(registry.catalog().keys()),
        "ai": {"provider": ai._provider(), "model": ai._model()},
    }


def _tool_list_capabilities(category=None):
    out = {}
    for cat, tools in registry.catalog().items():
        if category and cat.lower() != str(category).lower():
            continue
        out[cat] = [{"key": t["key"], "name": t["name"], "available": t["available"],
                     "dangerous": t.get("dangerous", False),
                     "params": [{"key": p["key"], "type": p["type"], "label": p["label"],
                                 "required": p.get("required", False),
                                 "default": p.get("default")} for p in t.get("params", [])]}
                    for t in tools]
    return out or {"(none)": "no category matched '%s'" % category}


def _tool_history(limit=20):
    try:
        limit = min(int(limit), 100)
    except (TypeError, ValueError):
        limit = 20
    return store.history(limit)


def _tool_job_results(job_id):
    try:
        jid = int(job_id)
    except (TypeError, ValueError):
        return "(job_id must be an integer)"
    job = engine.get(jid)
    if job:
        return {"id": jid, "name": job.name, "status": job.status,
                "events": job.events[-200:], "log_tail": list(job.log)[-40:]}
    d = store.get(jid)
    if not d:
        return f"(no job #{jid})"
    return {"id": jid, "name": d["name"], "status": d["status"],
            "events": (d.get("events") or [])[-200:]}


def _tool_run_capability(key, params=None, iface=None):
    adapter = registry.get(key)
    if not adapter:
        return f"(unknown capability key: {key}) — call list_capabilities for valid keys."
    if adapter.dangerous or adapter.category == "Crack":
        return (f"REFUSED: '{adapter.name}' is an attack / offline-cracking tool, so I will not "
                f"launch it. Tell the operator to open the {adapter.category} tab, select it, set a "
                f"target inside the authorization scope, and run it with confirmation.")
    try:
        job = engine.start(adapter, params or {}, iface, sink=_sink, sudo=Settings.USE_SUDO)
    except Exception as e:  # noqa: BLE001
        return f"(failed to start {adapter.name}: {e})"
    import time as _t
    deadline = _t.time() + 22
    while _t.time() < deadline and job.status in ("starting", "running"):
        _t.sleep(0.4)
    res = {"job_id": job.id, "name": job.name, "status": job.status,
           "events": job.events[-120:], "log_tail": list(job.log)[-30:]}
    if job.status in ("starting", "running"):
        res["note"] = f"still running — call get_job_results({job.id}) in a bit for the rest."
    return res


_TOOL_IMPLS = {
    "get_dashboard_state": _tool_dashboard_state,
    "list_capabilities": _tool_list_capabilities,
    "get_history": _tool_history,
    "get_job_results": _tool_job_results,
    "run_capability": _tool_run_capability,
    "web_search": assistant.web_search,
}


def _assistant_system() -> str:
    try:
        ifaces = ifm.list()
    except Exception:  # noqa: BLE001
        ifaces = []
    if_txt = ", ".join(
        "%s[%s%s]" % (i.get("name"), i.get("mode", "?"),
                      ",uplink" if i.get("is_uplink") else ("" if i.get("monitor_capable") else ",nomon"))
        for i in ifaces) or "none"
    cats = ", ".join(sorted(registry.catalog().keys()))
    host = (_rd("/proc/device-tree/model") or "Raspberry Pi").replace("\x00", "")
    return (
        "You are zedx, the AI operator embedded in a Raspberry Pi red-team / network dashboard. "
        "You assist an AUTHORIZED operator running reconnaissance and analysis on their own lab and "
        "network. You can see and drive the whole dashboard through tools: get_dashboard_state, "
        "list_capabilities, get_history, get_job_results, run_capability, and web_search.\n\n"
        f"THE BOX: {host}. Tabs/categories: {cats}. Interfaces: {if_txt}. The built-in wlan0 is the "
        "internet uplink and cannot do monitor mode, so WiFi attacks and the Live Map need a USB "
        "monitor-capable adapter; a managed 'Nearby Networks' scan works on wlan0. There is a "
        "Wireshark tab (tshark capture) and a Bluetooth controller (hci0); there is no SDR unless "
        "get_dashboard_state shows one.\n\n"
        "HOW TO WORK: prefer calling a tool over guessing; ground yourself with get_dashboard_state "
        "or list_capabilities before acting. Use run_capability to actually run recon/analysis and "
        "report what came back (reference job ids). Use web_search for CVEs, MAC/OUI vendors, "
        "default credentials, exploit notes, or anything current. Be concise and practical; answer "
        "in GitHub-flavoured markdown.\n\n"
        "SAFETY: never launch attack/dangerous tools (deauth, spoofing, cracking, MITM, flooding). "
        "run_capability refuses them. When an attack is warranted, explain it and hand it back to "
        "the operator to run from the tab with confirmation. Respect the authorization scope.")


@app.route("/api/chats", methods=["GET", "POST"])
@login_required
def api_chats():
    import time as _t
    with _chats_lock:
        d = _chats_load()
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            cid = "c_" + _uuid.uuid4().hex[:10]
            c = {"id": cid, "title": (body.get("title") or "New chat").strip()[:80] or "New chat",
                 "group": (body.get("group") or "General").strip()[:40] or "General",
                 "created": _t.time(), "updated": _t.time(), "messages": []}
            d.setdefault("chats", {})[cid] = c
            _chats_save(d)
            return jsonify(_chat_summary(c))
        chats = sorted(d.get("chats", {}).values(), key=lambda x: x.get("updated", 0), reverse=True)
        return jsonify({"chats": [_chat_summary(c) for c in chats]})


@app.route("/api/chats/<cid>")
@login_required
def api_chat_get(cid):
    c = _chats_load().get("chats", {}).get(cid)
    if not c:
        abort(404)
    return jsonify(c)


@app.route("/api/chats/<cid>/update", methods=["POST"])
@login_required
def api_chat_update(cid):
    import time as _t
    with _chats_lock:
        d = _chats_load()
        c = d.get("chats", {}).get(cid)
        if not c:
            abort(404)
        body = request.get_json(force=True) or {}
        if "title" in body:
            c["title"] = (body.get("title") or "").strip()[:80] or c["title"]
        if "group" in body:
            c["group"] = (body.get("group") or "General").strip()[:40] or "General"
        c["updated"] = _t.time()
        _chats_save(d)
        return jsonify(_chat_summary(c))


@app.route("/api/chats/<cid>/delete", methods=["POST"])
@login_required
def api_chat_delete(cid):
    with _chats_lock:
        d = _chats_load()
        if d.get("chats", {}).pop(cid, None) is None:
            abort(404)
        _chats_save(d)
    return jsonify({"ok": True})


@app.route("/api/chats/<cid>/send", methods=["POST"])
@login_required
def api_chat_send(cid):
    import time as _t
    with _chats_lock:
        d = _chats_load()
        c = d.get("chats", {}).get(cid)
        if not c:
            abort(404)
        body = request.get_json(force=True) or {}
        text = (body.get("content") or "").strip()
        if not text:
            return jsonify({"error": "empty message"}), 400
        history = list(c.get("messages", []))[-20:]
        c.setdefault("messages", []).append({"role": "user", "content": text, "ts": _t.time()})
        if c.get("title", "New chat") in ("New chat", "") and \
           sum(1 for m in c["messages"] if m["role"] == "user") == 1:
            c["title"] = text[:48]
        _chats_save(d)                      # persist the user turn before the (slow) model call
    res = assistant.run_agent(_assistant_system(), history, text, _TOOL_IMPLS)
    reply = res.get("reply") or res.get("error") or "(no reply)"
    with _chats_lock:
        d = _chats_load()
        c = d.get("chats", {}).get(cid)
        if c:
            c.setdefault("messages", []).append(
                {"role": "assistant", "content": reply, "ts": _t.time(),
                 "steps": res.get("steps", []), "model": res.get("model"), "ok": res.get("ok", True)})
            c["updated"] = _t.time()
            _chats_save(d)
    return jsonify({"ok": res.get("ok", True), "reply": reply, "steps": res.get("steps", []),
                    "model": res.get("model"), "provider": res.get("provider"),
                    "title": (c or {}).get("title")})


# ---------------------------------------------------------------- artifacts browser
@app.route("/api/artifacts")
@login_required
def api_artifacts():
    out = []
    for sub in ("pcaps", "reports", "loot", ""):
        d = os.path.join(Settings.DATA_DIR, sub)
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            p = os.path.join(d, f)
            if os.path.isfile(p):
                out.append({"name": (sub + "/" + f) if sub else f,
                            "size": os.path.getsize(p), "mtime": os.path.getmtime(p)})
    return jsonify(out)


@app.route("/api/artifact")
@login_required
def api_artifact_dl():
    rel = request.args.get("f", "")
    # confine to DATA_DIR (match on a path boundary so /data-x can't pass the /data prefix test)
    full = os.path.realpath(os.path.join(Settings.DATA_DIR, rel))
    rbase = os.path.realpath(Settings.DATA_DIR)
    if not (full == rbase or full.startswith(rbase + os.sep)) or not os.path.isfile(full):
        abort(404)
    return send_file(full, as_attachment=True)


# ---------------------------------------------------------------- scope
@app.route("/api/scope", methods=["GET", "POST"])
@login_required
def api_scope():
    if request.method == "POST":
        scope.update(request.get_json(force=True))
    return jsonify(scope.to_dict())


# ---------------------------------------------------------------- PI system tab
import glob as _glob          # noqa: E402
import subprocess as _sp      # noqa: E402
import re as _re              # noqa: E402


def _rd(path):
    try:
        return open(path).read().strip()
    except OSError:
        return None


def _rdint(path):
    v = _rd(path)
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _hwmon(name):
    """Return the /sys/class/hwmon/hwmonN dir whose `name` file matches, else None."""
    for d in _glob.glob("/sys/class/hwmon/hwmon*"):
        if _rd(os.path.join(d, "name")) == name:
            return d
    return None


def _fan_state():
    hw = _hwmon("pwmfan")
    out = {"present": bool(hw), "rpm": None, "pwm": None, "percent": None,
           "mode": None, "cur_state": None, "max_state": None}
    if hw:
        out["rpm"] = _rdint(os.path.join(hw, "fan1_input"))
        pwm = _rdint(os.path.join(hw, "pwm1"))
        out["pwm"] = pwm
        out["percent"] = round(pwm / 255 * 100) if pwm is not None else None
        en = _rdint(os.path.join(hw, "pwm1_enable"))
        out["mode"] = {0: "off", 1: "manual", 2: "auto"}.get(en, en)
    out["cur_state"] = _rdint("/sys/class/thermal/cooling_device0/cur_state")
    out["max_state"] = _rdint("/sys/class/thermal/cooling_device0/max_state")
    return out


@app.route("/api/pi")
@login_required
def api_pi():
    import psutil
    import time as _t
    vm = psutil.virtual_memory()
    try:
        load1, load5, load15 = os.getloadavg()
    except OSError:
        load1 = load5 = load15 = 0.0
    temp = _rdint("/sys/class/thermal/thermal_zone0/temp")
    disks = []
    for mnt in ("/", "/data"):
        try:
            du = psutil.disk_usage(mnt)
            disks.append({"mount": mnt, "total": du.total, "used": du.used,
                          "free": du.free, "percent": du.percent})
        except OSError:
            pass
    # usb devices (lsusb), drop the always-present root hubs for a cleaner list
    usb = []
    try:
        for ln in _sp.run(["lsusb"], capture_output=True, text=True, timeout=5).stdout.splitlines():
            if "root hub" not in ln.lower():
                usb.append(ln.strip())
    except Exception:  # noqa: BLE001
        pass
    serial_ports = sorted(_glob.glob("/dev/ttyUSB*") + _glob.glob("/dev/ttyACM*"))
    net = {}
    try:
        for ifn, addrs in psutil.net_if_addrs().items():
            ips = [a.address for a in addrs if a.family == 2]   # AF_INET (IPv4) only
            if ips and ifn != "lo":
                net[ifn] = ips
    except Exception:  # noqa: BLE001
        pass
    data = {
        "host": {
            "model": (_rd("/proc/device-tree/model") or "Raspberry Pi").replace("\x00", ""),
            "kernel": _rd("/proc/version") or "",
            "hostname": _rd("/proc/sys/kernel/hostname") or "",
            "uptime": int(_t.time() - psutil.boot_time()),
        },
        "cpu": {
            "percent": psutil.cpu_percent(interval=None),
            "per_core": psutil.cpu_percent(interval=None, percpu=True),
            "cores": psutil.cpu_count(),
            "freq_cur": (_rdint("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq") or 0) // 1000,
            "freq_max": (_rdint("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq") or 0) // 1000,
            "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
        },
        "temp_c": round(temp / 1000, 1) if temp is not None else None,
        "undervolt": bool(_rdint(os.path.join(_hwmon("rpi_volt") or "", "in0_lcrit_alarm")) or 0)
                     if _hwmon("rpi_volt") else False,
        "mem": {"total": vm.total, "available": vm.available, "used": vm.used, "percent": vm.percent},
        "disks": disks,
        "fan": _fan_state(),
        "usb": usb,
        "serial_ports": serial_ports,
        "net": net,
    }
    return jsonify(data)


@app.route("/api/pi/fan", methods=["POST"])
@login_required
def api_pi_fan():
    body = request.get_json(silent=True) or {}
    hw = _hwmon("pwmfan")
    if not hw:
        return jsonify({"error": "no pwm fan found"}), 404
    try:
        if body.get("mode") == "auto":
            open(os.path.join(hw, "pwm1_enable"), "w").write("2")
        else:
            pct = max(0, min(100, int(body.get("percent", 0))))
            open(os.path.join(hw, "pwm1_enable"), "w").write("1")
            open(os.path.join(hw, "pwm1"), "w").write(str(round(pct / 100 * 255)))
    except OSError as e:
        return jsonify({"error": f"fan write failed: {e}"}), 500
    import time as _t
    _t.sleep(0.4)
    return jsonify({"ok": True, "fan": _fan_state()})


# ------------------------------------------------- device pickers (WiFi / Bluetooth / Radio tabs)
def _bt_devices():
    """Bluetooth controllers the box can see (hciN), via hciconfig, falling back to sysfs."""
    out = []
    try:
        txt = _sp.run(["hciconfig"], capture_output=True, text=True, timeout=5).stdout
    except Exception:  # noqa: BLE001
        txt = ""
    cur = None
    for ln in txt.splitlines():
        m = _re.match(r"(hci\d+):", ln)
        if m:
            cur = {"name": m.group(1), "addr": "", "up": False}
            out.append(cur)
        elif cur:
            ma = _re.search(r"BD Address:\s*([0-9A-Fa-f:]{17})", ln)
            if ma:
                cur["addr"] = ma.group(1)
            if "UP RUNNING" in ln:
                cur["up"] = True
    if not out:                                        # sysfs fallback
        for d in sorted(_glob.glob("/sys/class/bluetooth/hci*")):
            out.append({"name": os.path.basename(d),
                        "addr": _rd(os.path.join(d, "address")) or "", "up": True})
    return out


def _sdr_devices():
    """Software-defined radios on USB (RTL-SDR, HackRF, Airspy, …) — read from lsusb, non-blocking."""
    out = []
    try:
        for ln in _sp.run(["lsusb"], capture_output=True, text=True, timeout=5).stdout.splitlines():
            low = ln.lower()
            if any(k in low for k in ("rtl2832", "rtl2838", "0bda:2838", "0bda:2832", "hackrf",
                                      "airspy", "nesdr", "bladerf", "limesdr", "rtl-sdr")):
                out.append({"name": ln.split(": ", 1)[-1].strip() if ": " in ln else ln.strip()})
    except Exception:  # noqa: BLE001
        pass
    return out


@app.route("/api/devices")
@login_required
def api_devices():
    """Compatible hardware per wireless tab, so the UI can show a picker: WiFi NICs, BT controllers,
    SDR dongles. The UI uses the chosen device as the active adapter for that tab's tools."""
    wifi = []
    try:
        for i in ifm.list():
            wifi.append({"name": i.get("name"), "driver": i.get("driver", ""),
                         "mac": i.get("mac", ""), "mode": i.get("mode", ""),
                         "monitor": bool(i.get("monitor_capable")), "uplink": bool(i.get("is_uplink"))})
    except Exception:  # noqa: BLE001
        pass
    return jsonify({"wifi": wifi, "bluetooth": _bt_devices(), "sdr": _sdr_devices()})


# ---------------------------------------------------------------- settings tab
def _settings_view() -> dict:
    """Current settings with secrets masked — safe to send to the browser.

    AI is multi-provider now: `ai_providers` is the catalogue (labels + model lists per provider),
    `ai_key_set` is a {provider: bool} map of which have a key, and `ai_provider` / `ai_model` are
    the active choices.
    """
    keyset = {}
    for pid in ai.PROVIDERS:
        has = bool(os.environ.get(ai.key_env(pid)))
        if pid == "anthropic" and not has:
            has = bool(os.environ.get("ZEDX_AI_KEY"))     # legacy single key
        keyset[pid] = has
    return {
        "ai_provider": ai._provider(),
        "ai_model": ai._model(),
        "ai_providers": ai.providers_view(),
        "ai_key_set": keyset,
        "ai_available": ai.available(),
        "tg_token_set": bool(os.environ.get("ZEDX_TG_TOKEN")),
        "tg_chat": os.environ.get("ZEDX_TG_CHAT", ""),
        "webhook_set": bool(os.environ.get("ZEDX_WEBHOOK")),
        "require_auth": Settings.REQUIRE_AUTH,
        "admin_user": Settings.ADMIN_USER,
        "bind": f"{Settings.HOST}:{Settings.PORT}",
        "data_dir": Settings.DATA_DIR,
        "notify_enabled": notify.enabled(),
        "scope_enabled": scope.enabled,
    }


@app.route("/api/settings", methods=["GET", "POST"])
@login_required
def api_settings():
    if request.method == "POST":
        body = request.get_json(force=True) or {}
        stored = _read_settings()
        # only overwrite a secret when a non-empty value is supplied; blank = leave as-is
        for k in _ENV_KEYS:
            if k in body:
                v = (body.get(k) or "").strip()
                if v == "" and k in _SECRET_KEYS:
                    continue
                stored[k] = v
        try:
            with open(_SETTINGS_FILE, "w") as f:
                _json.dump(stored, f, indent=2)
            os.chmod(_SETTINGS_FILE, 0o600)
        except OSError as e:
            return jsonify({"error": f"could not save: {e}"}), 500
        _apply_settings(stored)
    return jsonify(_settings_view())


@app.route("/api/settings/password", methods=["POST"])
@login_required
def api_settings_password():
    global ADMIN_HASH
    body = request.get_json(force=True) or {}
    cur = body.get("current", "")
    new = body.get("new", "")
    if not check_password_hash(ADMIN_HASH, cur):
        return jsonify({"error": "current password is wrong"}), 403
    if len(new) < 6:
        return jsonify({"error": "new password must be at least 6 characters"}), 400
    h = generate_password_hash(new)
    try:
        with open(_HASH_FILE, "w") as f:
            f.write(h)
        os.chmod(_HASH_FILE, 0o600)
    except OSError as e:
        return jsonify({"error": f"could not persist password: {e}"}), 500
    ADMIN_HASH = h
    return jsonify({"ok": True})


@app.route("/api/settings/notify-test", methods=["POST"])
@login_required
def api_settings_notify_test():
    if not notify.enabled():
        return jsonify({"error": "notifications not configured"}), 400
    notify.send("zedx: test notification ✓ — the dashboard can reach you.")
    return jsonify({"ok": True})


# ---------------------------------------------------------------- file uploads + wordlists
# Crack targets (pdf/zip/rar) and wordlists are uploaded from the browser and stored under the
# data dir. Wordlists live in categories (sub-folders) and can be renamed / moved / deleted /
# previewed / fetched-by-URL. Every path is realpath-confined to its base dir.
_UPLOAD_DIR = os.path.join(Settings.DATA_DIR, "uploads")
_WORDLIST_DIR = os.path.join(Settings.DATA_DIR, "wordlists")
for _d in (_UPLOAD_DIR, _WORDLIST_DIR):
    try:
        os.makedirs(_d, exist_ok=True)
    except OSError:
        pass

# system wordlists shipped with the tools — read-only, offered alongside managed lists
_SYSTEM_WORDLISTS = ("/usr/share/john/password.lst", "/usr/share/wordlists/rockyou.txt",
                     "/usr/share/dict/words")
_WL_LINES = {}          # path -> (mtime, size, lines) — cache so big lists aren't recounted
_WL_FETCH = {}          # name -> status dict for an in-flight URL download


def _safe_name(name: str) -> str:
    base = os.path.basename(str(name or "")).strip().replace("\x00", "")
    base = _re.sub(r"[^A-Za-z0-9 ._()\-]+", "_", base).strip(" ._") or "file"
    return base[:120]


def _safe_cat(cat: str) -> str:
    c = _re.sub(r"[^A-Za-z0-9 ._\-]+", "_", str(cat or "custom")).strip(" ._") or "custom"
    return c[:48]


def _under(base: str, rel: str):
    """Realpath-confine `rel` under `base`; return the absolute path or None if it escapes."""
    full = os.path.realpath(os.path.join(base, rel or ""))
    rbase = os.path.realpath(base)
    if full == rbase or full.startswith(rbase + os.sep):
        return full
    return None


def _wl_count_lines(path, size, mtime):
    c = _WL_LINES.get(path)
    if c and c[0] == mtime and c[1] == size:
        return c[2]
    lines = None
    try:
        if size <= 400 * 1024 * 1024:               # only count lists up to 400 MB
            n = 0
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    n += chunk.count(b"\n")
            lines = n
    except OSError:
        lines = None
    _WL_LINES[path] = (mtime, size, lines)
    return lines


@app.route("/api/upload", methods=["POST"])
@login_required
def api_upload():
    """Generic upload for crack targets etc. -> /data/uploads/<safe>; returns its path."""
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"error": "no file"}), 400
    name = _safe_name(f.filename)
    dest = _under(_UPLOAD_DIR, name)
    if not dest:
        return jsonify({"error": "bad name"}), 400
    try:
        os.makedirs(_UPLOAD_DIR, exist_ok=True)
        f.save(dest)
    except OSError as e:
        return jsonify({"error": "save failed: %s" % e}), 500
    return jsonify({"ok": True, "name": name, "path": dest, "size": os.path.getsize(dest)})


def _wordlist_items():
    items, cats = [], {}
    for root, _dirs, files in os.walk(_WORDLIST_DIR):
        for fn in files:
            if fn.endswith(".part"):
                continue
            p = os.path.join(root, fn)
            try:
                st = os.stat(p)
            except OSError:
                continue
            rel = os.path.relpath(p, _WORDLIST_DIR).replace("\\", "/")
            cat = rel.split("/", 1)[0] if "/" in rel else "uncategorized"
            it = {"name": fn, "rel": rel, "category": cat, "path": p, "size": st.st_size,
                  "mtime": st.st_mtime, "lines": _wl_count_lines(p, st.st_size, st.st_mtime)}
            items.append(it)
            cats.setdefault(cat, []).append(it)
    sysl = []
    for sp in _SYSTEM_WORDLISTS:
        if os.path.isfile(sp):
            try:
                st = os.stat(sp)
            except OSError:
                continue
            sysl.append({"name": os.path.basename(sp), "path": sp, "category": "system",
                         "size": st.st_size, "mtime": st.st_mtime, "system": True,
                         "lines": _wl_count_lines(sp, st.st_size, st.st_mtime)})
    return items, cats, sysl


@app.route("/api/wordlists")
@login_required
def api_wordlists():
    items, cats, sysl = _wordlist_items()
    return jsonify({"dir": _WORDLIST_DIR, "items": items, "categories": cats,
                    "system": sysl, "count": len(items),
                    "fetching": [v for v in _WL_FETCH.values() if not v.get("done")]})


@app.route("/api/wordlists/upload", methods=["POST"])
@login_required
def api_wordlists_upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"error": "no file"}), 400
    cat = _safe_cat(request.form.get("category", "custom"))
    name = _safe_name(f.filename)
    cdir = _under(_WORDLIST_DIR, cat)
    dest = _under(cdir, name) if cdir else None
    if not dest:
        return jsonify({"error": "bad category/name"}), 400
    try:
        os.makedirs(cdir, exist_ok=True)
        f.save(dest)
    except OSError as e:
        return jsonify({"error": "save failed: %s" % e}), 500
    return jsonify({"ok": True, "name": name, "category": cat, "path": dest,
                    "size": os.path.getsize(dest)})


@app.route("/api/wordlists/rename", methods=["POST"])
@login_required
def api_wordlists_rename():
    b = request.get_json(silent=True) or {}
    src = _under(_WORDLIST_DIR, b.get("rel", ""))
    if not src or not os.path.isfile(src):
        return jsonify({"error": "not found"}), 404
    dest = _under(os.path.dirname(src), _safe_name(b.get("newname", "")))
    if not dest:
        return jsonify({"error": "bad name"}), 400
    try:
        os.rename(src, dest)
    except OSError as e:
        return jsonify({"error": "%s" % e}), 500
    return jsonify({"ok": True})


@app.route("/api/wordlists/recategorize", methods=["POST"])
@login_required
def api_wordlists_recat():
    b = request.get_json(silent=True) or {}
    src = _under(_WORDLIST_DIR, b.get("rel", ""))
    if not src or not os.path.isfile(src):
        return jsonify({"error": "not found"}), 404
    cat = _safe_cat(b.get("category", "custom"))
    cdir = _under(_WORDLIST_DIR, cat)
    dest = _under(cdir, os.path.basename(src)) if cdir else None
    if not dest:
        return jsonify({"error": "bad category"}), 400
    try:
        os.makedirs(cdir, exist_ok=True)
        os.rename(src, dest)
        sdir = os.path.dirname(src)              # tidy up a now-empty source category
        if sdir not in (cdir, os.path.realpath(_WORDLIST_DIR)) and not os.listdir(sdir):
            os.rmdir(sdir)
    except OSError as e:
        return jsonify({"error": "%s" % e}), 500
    return jsonify({"ok": True, "category": cat})


@app.route("/api/wordlists/delete", methods=["POST"])
@login_required
def api_wordlists_delete():
    b = request.get_json(silent=True) or {}
    src = _under(_WORDLIST_DIR, b.get("rel", ""))
    if not src or not os.path.isfile(src):
        return jsonify({"error": "not found"}), 404
    try:
        os.remove(src)
        d = os.path.dirname(src)                     # tidy up a now-empty category folder
        if d != os.path.realpath(_WORDLIST_DIR) and not os.listdir(d):
            os.rmdir(d)
    except OSError as e:
        return jsonify({"error": "%s" % e}), 500
    return jsonify({"ok": True})


@app.route("/api/wordlists/preview")
@login_required
def api_wordlists_preview():
    """First N lines of a managed or system wordlist, to check its contents."""
    path = request.args.get("path", "")
    if path and path in _SYSTEM_WORDLISTS and os.path.isfile(path):
        target = path
    else:
        target = _under(_WORDLIST_DIR, request.args.get("rel", ""))
    if not target or not os.path.isfile(target):
        return jsonify({"error": "not found"}), 404
    try:
        n = max(1, min(200, int(request.args.get("lines", 40))))
    except (TypeError, ValueError):
        n = 40
    out = []
    try:
        with open(target, "r", encoding="utf-8", errors="replace") as f:
            for i, ln in enumerate(f):
                if i >= n:
                    break
                out.append(ln.rstrip("\n"))
    except OSError as e:
        return jsonify({"error": "%s" % e}), 500
    return jsonify({"lines": out, "shown": len(out)})


def _wl_fetch_worker(url, dest, name):
    import urllib.request
    st = _WL_FETCH[name]
    tmp = dest + ".part"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "zedx-dashboard/1.0"})
        with urllib.request.urlopen(req, timeout=30) as r:
            total = r.headers.get("Content-Length")
            st["total"] = int(total) if total and total.isdigit() else None
            cap = 2 * 1024 * 1024 * 1024                # 2 GB hard cap
            with open(tmp, "wb") as out:
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
                    st["bytes"] += len(chunk)
                    if st["bytes"] > cap:
                        raise ValueError("exceeded 2 GB cap")
        os.replace(tmp, dest)
        st["done"] = True
    except Exception as e:  # noqa: BLE001
        st["error"] = str(e)
        st["done"] = True
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass


@app.route("/api/wordlists/fetch", methods=["POST"])
@login_required
def api_wordlists_fetch():
    """Download a wordlist by URL into a category, in the background (poll /api/wordlists)."""
    b = request.get_json(silent=True) or {}
    url = (b.get("url") or "").strip()
    if not url.lower().startswith(("http://", "https://")):
        return jsonify({"error": "url must be http(s)"}), 400
    cat = _safe_cat(b.get("category", "downloaded"))
    name = _safe_name(b.get("name") or url.rsplit("/", 1)[-1] or "wordlist.txt")
    cdir = _under(_WORDLIST_DIR, cat)
    dest = _under(cdir, name) if cdir else None
    if not dest:
        return jsonify({"error": "bad category/name"}), 400
    os.makedirs(cdir, exist_ok=True)
    _WL_FETCH[name] = {"bytes": 0, "total": None, "done": False, "error": None,
                       "url": url, "name": name, "category": cat}
    _th.Thread(target=_wl_fetch_worker, args=(url, dest, name), daemon=True).start()
    return jsonify({"ok": True, "name": name, "category": cat})


# ---------------------------------------------------------------- interactive shell (PTY)
# A real root shell on the Pi, streamed to an xterm.js terminal over Socket.IO. One PTY per
# connected socket; gated on the login session. The container is privileged, so this is a
# root shell on the host's kernel namespaces — reachable only by an authenticated operator.
import pty            # noqa: E402
import fcntl          # noqa: E402
import termios        # noqa: E402
import struct         # noqa: E402
import select as _sel  # noqa: E402
import signal as _sig  # noqa: E402

_shells = {}          # socket sid -> {"master": fd, "pid": pid}


def _set_winsize(fd, rows, cols):
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    except OSError:
        pass


def _shell_kill(sid):
    s = _shells.pop(sid, None)
    if not s:
        return
    try:
        os.kill(s["pid"], _sig.SIGKILL)
    except OSError:
        pass
    try:
        os.waitpid(s["pid"], 0)
    except OSError:
        pass
    try:
        os.close(s["master"])
    except OSError:
        pass


def _shell_reader(sid, master):
    while sid in _shells:
        try:
            r, _, _ = _sel.select([master], [], [], 0.3)
        except (OSError, ValueError):
            break
        if r:
            try:
                data = os.read(master, 8192)
            except OSError:
                break
            if not data:
                break
            socketio.emit("shell_output", data.decode("utf-8", "replace"), to=sid)
    socketio.emit("shell_exit", "", to=sid)
    _shell_kill(sid)


@socketio.on("shell_start")
def _on_shell_start(data=None):
    if Settings.REQUIRE_AUTH and not session.get("user"):
        return
    sid = request.sid
    if sid in _shells:
        return
    pid, master = pty.fork()
    if pid == 0:                                   # child → become an interactive bash
        os.environ["TERM"] = "xterm-256color"
        try:
            os.chdir(os.path.expanduser("~"))
        except OSError:
            pass
        os.execvp("bash", ["bash"])
        os._exit(1)
    _shells[sid] = {"master": master, "pid": pid}  # parent keeps the master end
    if data and data.get("cols"):
        _set_winsize(master, int(data.get("rows", 24)), int(data.get("cols", 80)))
    socketio.start_background_task(_shell_reader, sid, master)


@socketio.on("shell_input")
def _on_shell_input(data):
    if Settings.REQUIRE_AUTH and not session.get("user"):
        return
    s = _shells.get(request.sid)
    if s:
        try:
            os.write(s["master"], data.encode() if isinstance(data, str) else data)
        except OSError:
            pass


@socketio.on("shell_resize")
def _on_shell_resize(data):
    s = _shells.get(request.sid)
    if s and data:
        _set_winsize(s["master"], int(data.get("rows", 24)), int(data.get("cols", 80)))


@socketio.on("shell_stop")
def _on_shell_stop():
    _shell_kill(request.sid)


@socketio.on("disconnect")
def _on_disconnect():
    _shell_kill(request.sid)


if __name__ == "__main__":
    kw = dict(host=Settings.HOST, port=Settings.PORT, allow_unsafe_werkzeug=True)
    cert, keyf = os.environ.get("ZEDX_TLS_CERT"), os.environ.get("ZEDX_TLS_KEY")
    scheme = "http"
    if cert and keyf and os.path.exists(cert) and os.path.exists(keyf):
        kw["ssl_context"] = (cert, keyf)
        scheme = "https"
    print(f"[zedx] {scheme}://{Settings.HOST}:{Settings.PORT}  (auth: {Settings.ADMIN_USER})")
    socketio.run(app, **kw)

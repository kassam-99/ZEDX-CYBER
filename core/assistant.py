"""zedx AI assistant — an agentic, provider-agnostic chat brain for the dashboard.

Unlike the one-shot `ai.analyze`, this drives a tool-calling loop: the model can look at the
live state of the box, list and run (non-attack) capabilities, read job history + results, and
search the public web — then answer in the operator's chat. It speaks whatever provider is
selected in Settings (Gemini / Claude / OpenAI / Grok) via `core.ai`.

The tool *implementations* live in the dashboard (app.py) where the registry / engine / store
are; this module owns the protocol: the tool schema, the per-provider request loop, and the
keyless web_search helper. app.py passes in a {name: callable} map of tool implementations.

Safety: the model is never given a way to launch attack/dangerous capabilities. run_capability
(implemented in app.py) refuses them; the system prompt tells the model to hand those back to
the human to run + confirm in the relevant tab.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from . import ai

MAX_STEPS = 4               # model round-trips per turn (keeps worst-case latency bounded)
_TOOL_RESULT_CAP = 6000     # chars; keep tool output from blowing up the context


# ----------------------------------------------------------------- tool schema
def tool_schema() -> list[dict]:
    """OpenAI-style function schema. Converted to Anthropic shape on the fly for Claude."""
    return [
        _fn("get_dashboard_state",
            "Live state of the zedx box: CPU/mem/disk/temperature, network interfaces (which is "
            "the internet uplink, which can do monitor mode), detected Bluetooth controllers and "
            "SDR/radio dongles, the authorization scope, and jobs running now. Call this first to "
            "ground yourself before answering about the box.",
            {}),
        _fn("list_capabilities",
            "List the dashboard's capability tools, grouped like the tabs (WiFi, Recon, Sniff, "
            "Bluetooth, Radio, Wireshark, OSINT, Crack, MITM, ESP32, Web...). Each shows its key, "
            "whether the underlying tool is installed, whether it is an attack/dangerous tool, and "
            "its parameters. Use the key with run_capability.",
            {"category": {"type": "string", "description": "optional category filter, e.g. 'Recon'"}}),
        _fn("get_history",
            "Recent jobs the operator has run (id, name, status, when). See what happened before.",
            {"limit": {"type": "integer", "description": "max rows, default 20"}}),
        _fn("get_job_results",
            "Structured findings + recent output lines + status for one job id.",
            {"job_id": {"type": "integer"}}, required=["job_id"]),
        _fn("run_capability",
            "Run a NON-ATTACK capability and return its results. Pass the tool 'key' (from "
            "list_capabilities) plus its params as an object, and 'iface' if it needs an "
            "interface/device. Refuses attack/dangerous tools — for those, tell the operator to run "
            "them from the tab and confirm. Quick tools return results inline; long ones return a "
            "job id to read later with get_job_results.",
            {"key": {"type": "string"},
             "params": {"type": "object", "description": "the tool's parameters"},
             "iface": {"type": "string", "description": "active interface/device, if required"}},
            required=["key"]),
        _fn("web_search",
            "Search the public web; returns titles, snippets and URLs. Use for CVEs, vendor/OUI "
            "lookups, default credentials, exploit notes, how-tos, or anything current.",
            {"query": {"type": "string"}}, required=["query"]),
    ]


def _fn(name, desc, props, required=None):
    return {"type": "function", "function": {
        "name": name, "description": desc,
        "parameters": {"type": "object", "properties": props, "required": required or []}}}


# ----------------------------------------------------------------- web search (multi-source, keyless)
# Reliable general web search from a headless box is hard: Bing/Mojeek block server IPs or return
# bot pages, and Gemini's Google-Search grounding is quota-gated on the free plan. So web_search
# tries, in order: (1) Gemini grounding (Google-quality, uses the saved Gemini key, when quota is
# available), (2) DuckDuckGo Instant Answer API (great for tools/protocols/entities — the common
# recon lookups), (3) Wikipedia search. It returns a clear, terminal message when nothing is
# reachable, so the model answers from its own knowledge instead of retrying in a loop.
_SEARCH_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/124.0 Safari/537.36")


def _jget(url: str, ua: str = _SEARCH_UA, timeout: int = 8):
    req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "replace"))


def _search_gemini_grounding(q: str) -> str:
    key = ai._key("gemini")
    if not key:
        return ""
    url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash:generateContent"
    body = {"contents": [{"parts": [{"text": "Search the web and answer with specifics plus the "
                                             "source URLs for: " + q}]}],
            "tools": [{"google_search": {}}]}
    try:
        resp = _post(url, {"x-goog-api-key": key}, body, timeout=12)
        c = resp["candidates"][0]
        txt = "".join(p.get("text", "") for p in c["content"]["parts"]).strip()
        if not txt:
            return ""
        gm = c.get("groundingMetadata", {}) or {}
        src = [ch.get("web", {}).get("uri", "") for ch in gm.get("groundingChunks", []) if ch.get("web")]
        out = "(Google, via Gemini grounding)\n" + txt
        if src:
            out += "\n\nSources:\n" + "\n".join("- " + s for s in src[:6])
        return out
    except Exception:  # noqa: BLE001  (429/quota, network, shape) -> fall through
        return ""


def _search_ddg_ia(q: str) -> str:
    try:
        d = _jget("https://api.duckduckgo.com/?q=" + urllib.parse.quote(q) +
                  "&format=json&no_html=1&skip_disambig=1")
    except Exception:  # noqa: BLE001
        return ""
    ab = (d.get("AbstractText") or d.get("Answer") or "").strip()
    url = d.get("AbstractURL") or ""
    rel = [t.get("Text", "") for t in d.get("RelatedTopics", [])
           if isinstance(t, dict) and t.get("Text")][:4]
    if not ab and not rel:
        return ""
    s = "(DuckDuckGo)\n"
    if ab:
        s += ab + (("\n" + url) if url else "")
    if rel:
        s += ("\n" if ab else "") + "Related: " + "; ".join(rel)
    return s.strip()


def _search_wikipedia(q: str, n: int = 3) -> str:
    import re
    try:
        w = _jget("https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=" +
                  urllib.parse.quote(q) + "&format=json&srlimit=%d" % n,
                  ua="zedx-dashboard/1.0 (red-team lab assistant; keyless lookup)")
    except Exception:  # noqa: BLE001
        return ""
    hits = w.get("query", {}).get("search", [])
    if not hits:
        return ""
    lines = []
    for h in hits:
        sn = re.sub(r"<[^>]+>", "", h.get("snippet", "")).replace("&quot;", '"').strip()
        slug = urllib.parse.quote(h["title"].replace(" ", "_"))
        lines.append("- %s: %s (https://en.wikipedia.org/wiki/%s)" % (h["title"], sn[:150], slug))
    return "(Wikipedia)\n" + "\n".join(lines)


def web_search(query: str, n: int = 6) -> str:
    q = (query or "").strip()
    if not q:
        return "web_search: empty query."
    g = _search_gemini_grounding(q)
    if g:
        return "Web results for '%s':\n\n%s" % (q, g)
    parts = []
    for fn in (_search_ddg_ia, lambda s: _search_wikipedia(s, n=3)):
        try:
            r = fn(q)
        except Exception:  # noqa: BLE001
            r = ""
        if r:
            parts.append(r)
    if parts:
        return "Web results for '%s':\n\n%s" % (q, "\n\n".join(parts))
    return ("web_search: no keyless source returned results for '%s' from this box (search engines "
            "block server IPs and Gemini grounding quota is exhausted on the current plan). Do NOT "
            "retry the same query — answer from your own knowledge if you can, and tell the operator "
            "that full web search needs a search API key (e.g. Tavily/Brave/Google CSE) or Gemini "
            "grounding billing enabled." % q)


# ----------------------------------------------------------------- agent loop
def run_agent(system: str, history: list[dict], user_text: str, tool_impls: dict,
              max_steps: int = MAX_STEPS) -> dict:
    """Run one assistant turn. `history` is prior [{role, content}] (user/assistant text only).
    Returns {ok, reply, steps, provider, model, error}."""
    prov_id = ai._provider()
    prov = ai.PROVIDERS[prov_id]
    key = ai._key(prov_id)
    model = ai._model()
    if not key:
        return {"ok": False, "error": f"AI disabled — add an API key for {prov['label']} in Settings.",
                "reply": "", "steps": [], "provider": prov_id, "model": model}
    hist = [{"role": m["role"], "content": m.get("content", "")} for m in history
            if m.get("role") in ("user", "assistant") and m.get("content")]
    try:
        if prov["kind"] == "anthropic":
            reply, steps = _agent_anthropic(prov, key, model, system, hist, user_text, tool_impls, max_steps)
        else:
            reply, steps = _agent_openai(prov, key, model, system, hist, user_text, tool_impls, max_steps)
        return {"ok": True, "reply": reply, "steps": steps, "provider": prov_id, "model": model}
    except Exception as e:  # noqa: BLE001
        msg = str(e)
        if "429" in msg or "Too Many Requests" in msg or "RESOURCE_EXHAUSTED" in msg:
            err = (f"{prov['label']} is rate-limiting (free-tier quota). Wait ~30–60s and send again, "
                   f"or pick a lighter model / another provider in Settings.")
        else:
            err = f"assistant failed ({prov['label']} / {model}): {e}"
        return {"ok": False, "error": err, "reply": "", "steps": [], "provider": prov_id, "model": model}


def _post(url: str, headers: dict, payload: dict, timeout: int = 55) -> dict:
    data = json.dumps(payload).encode()

    def once():
        req = urllib.request.Request(url, data=data, headers={**headers, "content-type": "application/json"})
        return json.loads(urllib.request.urlopen(req, timeout=timeout).read())
    try:
        return once()
    except urllib.error.HTTPError as e:
        if e.code == 429:                 # free-tier burst — one short backoff + retry
            time.sleep(4)
            return once()
        raise


def _exec(name: str, args: dict, tool_impls: dict):
    fn = tool_impls.get(name)
    if not fn:
        return f"(no such tool: {name})"
    try:
        res = fn(**args) if isinstance(args, dict) else fn(args)
    except TypeError:
        res = fn(args)
    except Exception as e:  # noqa: BLE001
        return f"(tool {name} error: {e})"
    if not isinstance(res, str):
        res = json.dumps(res, default=str)
    return res[:_TOOL_RESULT_CAP]


def _agent_openai(prov, key, model, system, hist, user_text, tool_impls, max_steps):
    msgs = [{"role": "system", "content": system}] + hist + [{"role": "user", "content": user_text}]
    tools = tool_schema()
    headers = {"Authorization": "Bearer " + key}
    steps, last = [], None
    for _ in range(max_steps):
        payload = {"model": model, "messages": msgs, "tools": tools}
        payload[prov.get("token_param", "max_tokens")] = 2048
        resp = _post(prov["endpoint"], headers, payload)
        last = resp["choices"][0]["message"]
        tcs = last.get("tool_calls") or []
        if not tcs:
            return (last.get("content") or "").strip(), steps
        msgs.append({"role": "assistant", "content": last.get("content") or "", "tool_calls": tcs})
        for tc in tcs:
            fn = tc["function"]["name"]
            try:
                args = json.loads(tc["function"].get("arguments") or "{}")
            except ValueError:
                args = {}
            result = _exec(fn, args, tool_impls)
            steps.append({"tool": fn, "args": args, "result": result[:800]})
            msgs.append({"role": "tool", "tool_call_id": tc.get("id", fn), "name": fn, "content": result})
    return ((last.get("content") if last else "") or
            "(stopped after the tool-step limit — ask me to continue)").strip(), steps


def _agent_anthropic(prov, key, model, system, hist, user_text, tool_impls, max_steps):
    tools = [{"name": t["function"]["name"], "description": t["function"]["description"],
              "input_schema": t["function"]["parameters"]} for t in tool_schema()]
    msgs = [{"role": m["role"], "content": m["content"]} for m in hist]
    msgs.append({"role": "user", "content": user_text})
    headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
    steps, text = [], ""
    for _ in range(max_steps):
        payload = {"model": model, "max_tokens": 2048, "system": system, "messages": msgs, "tools": tools}
        resp = _post(prov["endpoint"], headers, payload)
        blocks = resp.get("content", [])
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text").strip()
        tus = [b for b in blocks if b.get("type") == "tool_use"]
        if not tus:
            return text, steps
        msgs.append({"role": "assistant", "content": blocks})
        results = []
        for tu in tus:
            result = _exec(tu["name"], tu.get("input", {}) or {}, tool_impls)
            steps.append({"tool": tu["name"], "args": tu.get("input", {}), "result": result[:800]})
            results.append({"type": "tool_result", "tool_use_id": tu["id"], "content": result})
        msgs.append({"role": "user", "content": results})
    return text or "(stopped after the tool-step limit — ask me to continue)", steps

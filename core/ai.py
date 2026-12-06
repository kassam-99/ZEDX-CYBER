"""Optional AI analysis — summarize a job's findings via a choice of providers.

Supported: Claude (Anthropic Messages API), Gemini (Google), OpenAI, and Grok (xAI). All but
Anthropic speak the OpenAI-compatible /chat/completions shape, so there are just two callers.
Each provider has its own saved API key; the active provider + model are chosen in Settings and
applied to the environment at runtime, so no restart is needed to switch.
"""
from __future__ import annotations
import json
import os
import urllib.request

# kind: "anthropic" (Messages API) or "openai" (OpenAI-compatible chat/completions)
PROVIDERS = {
    "anthropic": {
        "label": "Claude (Anthropic)",
        "kind": "anthropic",
        "endpoint": "https://api.anthropic.com/v1/messages",
        "key_hint": "sk-ant-…",
        "token_param": "max_tokens",
        "default_model": "claude-sonnet-5-5",
        "models": ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"],
    },
    "gemini": {
        "label": "Gemini (Google)",
        "kind": "openai",
        "endpoint": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        "key_hint": "Google AI / Cloud API key (AIza… or AQ.…)",
        "token_param": "max_tokens",
        "default_model": "gemini-3.5-flash",
        "models": ["gemini-3.5-flash", "gemini-3.5-flash-lite", "gemini-3.8-flash",
                   "gemini-3.1-flash-lite", "gemini-2.5-pro", "gemini-2.5-flash"],
    },
    "openai": {
        "label": "OpenAI (GPT)",
        "kind": "openai",
        "endpoint": "https://api.openai.com/v1/chat/completions",
        "key_hint": "sk-…",
        "token_param": "max_completion_tokens",
        "default_model": "gpt-5-mini",
        "models": ["gpt-5", "gpt-5-mini", "gpt-4.1", "gpt-4o", "o4-mini"],
    },
    "grok": {
        "label": "Grok (xAI)",
        "kind": "openai",
        "endpoint": "https://api.x.ai/v1/chat/completions",
        "key_hint": "xai-…",
        "token_param": "max_tokens",
        "default_model": "grok-3",
        "models": ["grok-4", "grok-3", "grok-3-mini", "grok-2"],
    },
}


def key_env(provider: str) -> str:
    return "ZEDX_AI_KEY_" + provider.upper()


def _provider() -> str:
    p = os.environ.get("ZEDX_AI_PROVIDER", "anthropic")
    return p if p in PROVIDERS else "anthropic"


def _key(provider: str) -> str:
    k = os.environ.get(key_env(provider), "")
    if not k and provider == "anthropic":        # back-compat with the old single key
        k = os.environ.get("ZEDX_AI_KEY", "")
    return k


def _model() -> str:
    return os.environ.get("ZEDX_AI_MODEL") or PROVIDERS[_provider()]["default_model"]


def available() -> bool:
    return bool(_key(_provider()))


def providers_view() -> dict:
    """Provider catalogue for the Settings UI — labels, model lists, hints. No secrets."""
    return {pid: {"label": p["label"], "models": p["models"],
                  "default_model": p["default_model"], "key_hint": p["key_hint"]}
            for pid, p in PROVIDERS.items()}


def _prompt(name: str, events: list, log_tail: list) -> str:
    findings = json.dumps(events[:200]) if events else "\n".join(log_tail[-60:])
    return ("You are a penetration-testing assistant. The operator ran the tool "
            f"'{name}' on their AUTHORIZED lab. Given its results below, produce a short "
            "markdown brief: (1) what was found, (2) notable risks / weak spots, (3) concrete "
            "next steps. Be concise and practical.\n\nRESULTS:\n" + findings)


def analyze(name: str, events: list[dict], log_tail: list[str]) -> dict:
    prov = _provider()
    key = _key(prov)
    if not key:
        return {"ok": False, "error": f"AI disabled — add an API key for "
                f"{PROVIDERS[prov]['label']} in Settings."}
    model = _model()
    prompt = _prompt(name, events, log_tail)
    try:
        if PROVIDERS[prov]["kind"] == "anthropic":
            text = _call_anthropic(PROVIDERS[prov], key, model, prompt)
        else:
            text = _call_openai(PROVIDERS[prov], key, model, prompt)
        return {"ok": True, "text": text, "provider": prov, "model": model}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"AI request failed ({PROVIDERS[prov]['label']} / {model}): {e}"}


def _call_anthropic(p: dict, key: str, model: str, prompt: str) -> str:
    body = json.dumps({"model": model, "max_tokens": 1024,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(p["endpoint"], data=body, headers={
        "x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    resp = json.loads(urllib.request.urlopen(req, timeout=60).read())
    return "".join(b.get("text", "") for b in resp.get("content", []))


def _call_openai(p: dict, key: str, model: str, prompt: str) -> str:
    payload = {"model": model, "messages": [{"role": "user", "content": prompt}]}
    # headroom: some Gemini/GPT models spend part of the budget on hidden reasoning tokens
    payload[p.get("token_param", "max_tokens")] = 2048
    req = urllib.request.Request(p["endpoint"], data=json.dumps(payload).encode(), headers={
        "Authorization": "Bearer " + key, "content-type": "application/json"})
    resp = json.loads(urllib.request.urlopen(req, timeout=60).read())
    return resp["choices"][0]["message"]["content"]

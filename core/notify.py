"""Notifications — ping Telegram and/or a webhook when a job finishes or a finding lands.
Configured via env (ZEDX_TG_TOKEN + ZEDX_TG_CHAT, and/or ZEDX_WEBHOOK). No-ops if unset."""
from __future__ import annotations
import json
import os
import urllib.parse
import urllib.request


def enabled() -> bool:
    return bool((os.environ.get("ZEDX_TG_TOKEN") and os.environ.get("ZEDX_TG_CHAT"))
                or os.environ.get("ZEDX_WEBHOOK"))


def send(text: str) -> None:
    tok = os.environ.get("ZEDX_TG_TOKEN")
    chat = os.environ.get("ZEDX_TG_CHAT")
    hook = os.environ.get("ZEDX_WEBHOOK")
    try:
        if tok and chat:
            url = f"https://api.telegram.org/bot{tok}/sendMessage"
            data = urllib.parse.urlencode({"chat_id": chat, "text": text[:4000]}).encode()
            urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=8).read()
        if hook:
            req = urllib.request.Request(hook, data=json.dumps({"text": text}).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=8).read()
    except Exception:  # noqa: BLE001  — notifications are best-effort
        pass

"""zedx settings — env-overridable config."""
from __future__ import annotations
import os


def _bool(v: str, default: bool) -> bool:
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


class Settings:
    HOST = os.environ.get("ZEDX_HOST", "127.0.0.1")      # bind localhost by default; SSH-tunnel to reach
    PORT = int(os.environ.get("ZEDX_PORT", "5000"))
    SECRET_KEY = os.environ.get("ZEDX_SECRET", "change-me-in-.env")
    DATA_DIR = os.environ.get("ZEDX_DATA", os.path.join(os.path.dirname(os.path.dirname(__file__)), "data"))
    USE_SUDO = _bool(os.environ.get("ZEDX_SUDO"), True)  # prefix privileged cmds with sudo -n
    # auth: username -> werkzeug password hash. Set via .env; default admin/(hash of 'zedx').
    ADMIN_USER = os.environ.get("ZEDX_USER", "admin")
    ADMIN_HASH = os.environ.get("ZEDX_PASS_HASH", "")    # pbkdf2 hash; if empty, app generates one at boot
    REQUIRE_AUTH = _bool(os.environ.get("ZEDX_REQUIRE_AUTH"), True)

    @classmethod
    def ensure_dirs(cls):
        for sub in ("", "pcaps", "reports", "loot"):
            os.makedirs(os.path.join(cls.DATA_DIR, sub), exist_ok=True)

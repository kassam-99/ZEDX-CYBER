#!/bin/sh
# zedx entrypoint — ensure data dirs, generate a session secret if none provided,
# generate a default password hash if none set, then exec the dashboard.
set -e

mkdir -p "${ZEDX_DATA:-/data}"/pcaps "${ZEDX_DATA:-/data}"/reports "${ZEDX_DATA:-/data}"/loot

if [ -z "$ZEDX_SECRET" ] || [ "$ZEDX_SECRET" = "change-me" ]; then
  export ZEDX_SECRET="$(python -c 'import secrets;print(secrets.token_hex(24))')"
fi

# If no password hash supplied, derive one from ZEDX_PASSWORD (default 'zedx') and print it
# once so the operator can pin it in .env.
if [ -z "$ZEDX_PASS_HASH" ]; then
  PW="${ZEDX_PASSWORD:-zedx}"
  export ZEDX_PASS_HASH="$(python -c "from werkzeug.security import generate_password_hash as g;print(g('$PW'))")"
  echo "[zedx] login: ${ZEDX_USER:-admin} / ${PW}   (set ZEDX_PASS_HASH in .env to pin)"
fi

exec "$@"

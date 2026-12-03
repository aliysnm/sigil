#!/usr/bin/env bash
set -euo pipefail

CONTAINER="${SANDBOX_CONTAINER_NAME:-sigil-sandbox}"
PASSWORD_FILE="${VNC_PASSWORD_FILE:-/etc/sigil/vnc_password}"
BIND_HOST="${VNC_BIND_HOST:-127.0.0.1}"
RELAY_SCRIPT="${SIGIL_VNC_RELAY:-/opt/sigil/sandbox/vnc_relay.py}"
TARGET_IP=""
RELAY_PID=""

cleanup() {
  if [ -n "$RELAY_PID" ]; then
    kill "$RELAY_PID" 2>/dev/null || true
  fi
  exit 0
}
trap cleanup TERM INT

while true; do
  IP=$(docker inspect -f '{{if .State.Running}}{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}{{end}}' "$CONTAINER" 2>/dev/null || true)
  if [ -n "$IP" ]; then
    if [ -s "$PASSWORD_FILE" ] && ! docker exec "$CONTAINER" test -s /root/.vnc/passwd; then
      head -c 8 "$PASSWORD_FILE" | docker exec -i "$CONTAINER" sh -c 'mkdir -p -m 700 /root/.vnc && x11vnc -storepasswd "$(cat)" /root/.vnc/passwd >/dev/null 2>&1'
    fi
    if ! docker exec "$CONTAINER" pgrep -x x11vnc >/dev/null 2>&1; then
      docker exec -d "$CONTAINER" x11vnc -display :99 -desktop Chrome -forever -shared -rfbauth /root/.vnc/passwd -rfbport 5900 -localhost -quiet -o /tmp/x11vnc.log
    fi
    if ! docker exec "$CONTAINER" pgrep -f '[w]ebsockify' >/dev/null 2>&1; then
      docker exec -d "$CONTAINER" /usr/bin/python3 -m websockify --web /usr/share/novnc 0.0.0.0:6080 127.0.0.1:5900
    fi
    if [ "$IP" != "$TARGET_IP" ] || ! kill -0 "$RELAY_PID" 2>/dev/null; then
      [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null || true
      /usr/bin/python3 "$RELAY_SCRIPT" "$BIND_HOST" 6080 "$IP" 6080 &
      RELAY_PID=$!
      TARGET_IP=$IP
    fi
  fi
  sleep 30 &
  wait $!
done

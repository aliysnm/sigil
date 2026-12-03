#!/usr/bin/env bash
set -euo pipefail

export DISPLAY=:99
mkdir -p /workspace/Downloads /workspace/Documents /workspace/temp/screenshots /root/.vnc

if [ ! -s /root/.vnc/passwd ]; then
  printf '%s' "${NOVNC_PASSWORD:-changeme}" | head -c 8 | x11vnc -storepasswd "$(cat)" /root/.vnc/passwd >/dev/null 2>&1 || true
fi

Xvfb :99 -screen 0 1280x800x24 -ac +extension GLX +render -noreset >/tmp/xvfb.log 2>&1 &
sleep 1

x11vnc -display :99 -desktop Chrome -forever -shared -rfbauth /root/.vnc/passwd -rfbport 5900 -localhost -quiet -o /tmp/x11vnc.log &
python3 -m websockify --web /usr/share/novnc 0.0.0.0:6080 127.0.0.1:5900 >/tmp/novnc.log 2>&1 &

exec python3 /opt/sigil/browser_daemon.py

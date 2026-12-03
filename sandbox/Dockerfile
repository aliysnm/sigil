FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV DISPLAY=:99

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    gnupg \
    xvfb \
    x11vnc \
    novnc \
    websockify \
    xdotool \
    wmctrl \
    scrot \
    ffmpeg \
    fonts-liberation \
    python3 \
    python3-pip \
    python3-venv \
    && curl -fsSL https://dl.google.com/linux/linux_signing_key.pub | gpg --dearmor -o /usr/share/keyrings/google-chrome.gpg \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] http://dl.google.com/linux/chrome/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list \
    && apt-get update && apt-get install -y --no-install-recommends google-chrome-stable \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir --break-system-packages --ignore-installed \
    selenium>=4.25.0 \
    httpx>=0.27.0 \
    pillow>=10.4.0 \
    requests>=2.32.0 \
    beautifulsoup4>=4.12.0 \
    python-docx>=1.1.0 \
    openpyxl>=3.1.0 \
    python-pptx>=1.0.0 \
    yt-dlp>=2024.10.0

WORKDIR /opt/sigil
COPY browser_daemon.py /opt/sigil/browser_daemon.py
COPY osint_scan.py /opt/sigil/osint_scan.py
COPY entrypoint.sh /opt/sigil/entrypoint.sh
RUN chmod +x /opt/sigil/entrypoint.sh /opt/sigil/browser_daemon.py /opt/sigil/osint_scan.py \
    && mkdir -p /workspace /etc/opt/chrome/policies/managed

EXPOSE 6080 8765

ENTRYPOINT ["/opt/sigil/entrypoint.sh"]

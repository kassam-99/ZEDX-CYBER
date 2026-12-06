# zedx — self-contained red-team dashboard image (arm64/amd64).
# Bundles the Python app + every CLI tool the adapters shell out to, so the whole
# platform runs from one container. Runs as root (needs raw sockets / interface control).
FROM python:3.11-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    ZEDX_DATA=/data \
    ZEDX_SUDO=false \
    PYTHONUNBUFFERED=1

# preseed debconf so tshark/macchanger don't prompt during build
RUN echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections \
 && echo "macchanger macchanger/automatically_run boolean false" | debconf-set-selections \
 && apt-get update && apt-get install -y --no-install-recommends \
      aircrack-ng tcpdump tshark nmap arp-scan netdiscover \
      ettercap-text-only dsniff macchanger iw wireless-tools \
      hcxtools hcxdumptool reaver bettercap bluez mitmproxy \
      masscan hashcat rtl-433 rtl-sdr multimon-ng \
      iproute2 procps ca-certificates sudo git openssl dirb zip qpdf \
 && rm -rf /var/lib/apt/lists/*

# best-effort extras that may not be in the base repo (don't fail the build if absent)
RUN apt-get update && for p in gobuster whatweb; do \
      apt-get install -y --no-install-recommends "$p" || echo "[zedx] skip $p (not in repo)"; \
    done && rm -rf /var/lib/apt/lists/*

# nikto / enum4linux / spooftooph are NOT in Debian bookworm — install from source.
#  - nikto, enum4linux: perl scripts + a PATH wrapper (backed by smbclient/samba tools)
#  - spooftooph: compiled; upstream makefile lists libs before sources (modern ld rejects
#    that) and needs ncurses headers, so we compile the sources directly here.
RUN apt-get update && apt-get install -y --no-install-recommends \
      smbclient samba-common-bin libnet-ssleay-perl libxml-writer-perl \
      gcc libc6-dev libbluetooth-dev libncurses-dev \
 && git clone --depth 1 https://github.com/sullo/nikto /opt/nikto \
 && printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto \
 && chmod +x /usr/local/bin/nikto \
 && git clone --depth 1 https://github.com/CiscoCXSecurity/enum4linux /opt/enum4linux \
 && printf '#!/bin/sh\nexec perl /opt/enum4linux/enum4linux.pl "$@"\n' > /usr/local/bin/enum4linux \
 && chmod +x /usr/local/bin/enum4linux \
 && git clone --depth 1 https://gitlab.com/kalilinux/packages/spooftooph.git /opt/spooftooph \
 && gcc /opt/spooftooph/dev_class.c /opt/spooftooph/namelist.c /opt/spooftooph/spooftooph.c \
        /opt/spooftooph/bdaddr.c /opt/spooftooph/oui.c \
        -o /usr/local/bin/spooftooph -lbluetooth -lncurses -pthread \
 && rm -rf /var/lib/apt/lists/*

# Responder is not packaged in Debian — clone it and expose a `responder` wrapper
RUN git clone --depth 1 https://github.com/lgandx/Responder.git /opt/Responder 2>/dev/null \
 && printf '#!/bin/sh\nexec python3 /opt/Responder/Responder.py "$@"\n' > /usr/local/bin/responder \
 && chmod +x /usr/local/bin/responder || echo "[zedx] responder clone skipped"

# John the Ripper *jumbo* — Debian only ships core john, which lacks zip2john/rar2john/pdf2john
# and can't crack PKZIP/RAR/PDF. Build jumbo from source and expose its tools on PATH so the
# Crack tab's ZIP / RAR / PDF adapters work. (pdf2john is a perl script -> a wrapper on PATH.)
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential libssl-dev zlib1g-dev libbz2-dev libgmp-dev pkg-config \
 && git clone --depth 1 https://github.com/openwall/john /opt/john-jumbo \
 && cd /opt/john-jumbo/src && ./configure && make -s -j"$(nproc)" \
 && printf '#!/bin/sh\nexec /opt/john-jumbo/run/john "$@"\n' > /usr/local/bin/john && chmod +x /usr/local/bin/john \
 && printf '#!/bin/sh\nexec /opt/john-jumbo/run/zip2john "$@"\n' > /usr/local/bin/zip2john && chmod +x /usr/local/bin/zip2john \
 && printf '#!/bin/sh\nexec /opt/john-jumbo/run/rar2john "$@"\n' > /usr/local/bin/rar2john && chmod +x /usr/local/bin/rar2john \
 && printf '#!/bin/sh\nexec perl /opt/john-jumbo/run/pdf2john.pl "$@"\n' > /usr/local/bin/pdf2john \
 && chmod +x /usr/local/bin/pdf2john \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt ./
# app deps (tiny, pure-python) then sherlock in its own step so its resolver can't
# interfere with the app's; mitmproxy comes from apt above (avoids pip backtracking).
RUN pip install --no-cache-dir -r requirements.txt \
 && pip install --no-cache-dir sherlock-project

COPY . .
RUN mkdir -p /data/pcaps /data/reports /data/loot /data/uploads /data/wordlists /data/crack

EXPOSE 5000
ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["python", "dashboard/app.py"]

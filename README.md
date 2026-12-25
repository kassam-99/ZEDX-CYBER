# ZEDX Cyber

**A unified, Dockerized red-team platform with a real-time web dashboard** — WiFi, Bluetooth,
RF/SDR, recon, OSINT, MITM, traffic capture, and password cracking, all driven from one console
and purpose-built for a Raspberry Pi 5 (runs on any Debian/aarch64 or x86-64 Linux host).

Every tool is an **adapter** that the engine runs as a real process and streams back live over
Socket.IO. 65 capabilities across 11 categories, an in-browser root shell, a live WiFi map, an
agentic AI assistant, and a built-in brute-force **login guard**.

> ### ⚠ Authorized use only
> ZEDX Cyber is for **authorized security testing, research, and education** — on networks,
> devices, and accounts you own or have **explicit written permission** to assess. Many tools
> here (deauth, evil-twin, ARP/DNS poisoning, Responder, MITM) are actively intrusive and may be
> **illegal** to use without consent. You are solely responsible for staying within the law and
> your rules of engagement. The authors accept no liability — see [LICENSE](LICENSE). Denial-of-
> service tooling is **intentionally excluded** from this edition.

---

## 📸 Screenshots (live testing)

| | |
|---|---|
| **Login** — session auth + brute-force guard | ![login](docs/screenshots/01-login.png) |
| **Crack** — ZIP/RAR/PDF + WPA cracking | ![crack](docs/screenshots/03-crack-archives.png) |
| **Wordlists** — upload / categorise / preview | ![wordlists](docs/screenshots/04-wordlists.png) |
| **Assistant** — agentic AI over the whole box | ![assistant](docs/screenshots/05-assistant.png) |
| **WiFi Live Map** — APs, clients, actions | ![wifimap](docs/screenshots/06-wifi-live-map.png) |
| **Recon** — nmap / masscan / netdiscover … | ![recon](docs/screenshots/07-recon.png) |
| **Shell** — live root terminal (xterm.js) | ![shell](docs/screenshots/08-shell.png) |

---

## What's inside

| Category | Capabilities |
|---|---|
| **WiFi** (7) | AP/Client Survey · Nearby scan · Handshake Capture · PMKID Capture · WPS Scan (wash) · Targeted Deauth · Evil Twin (rogue AP) |
| **Bluetooth** (5) | Scan · BLE Recon · BLE GATT Enumerate · L2CAP Ping · MAC Spoof |
| **Radio / SDR** (3) | rtl_433 decoder · rtl_power sweep · multimon-ng decoder |
| **Recon** (8) | Nmap · Masscan · Netdiscover · arp-scan · Gobuster · Nikto · WhatWeb · Enum4linux |
| **Web** (4) | Directory brute (gobuster) · Content discovery (dirb) · Vuln scan (nikto) · WhatWeb fingerprint |
| **MITM** (7) | ARP Poisoning · DNS Poisoning · Bettercap full MITM · Mitmproxy transparent capture · Ettercap filter hijack · TCP Hijack · Responder (LLMNR/NBT-NS) |
| **Sniff / Wireshark** (5) | Tcpdump capture · Tshark live · Capture-to-PCAP · Live capture · Read PCAP |
| **Crack** (5) | ZIP / RAR / PDF password crack (John jumbo) · Aircrack-ng WPA · Hashcat WPA (22000) |
| **OSINT** (17) | Sherlock · subdomains (sublist3r) · email→accounts (holehe) · Google dorking (GHDB) · Shodan dorks · CVE/NVD · OpenSanctions · crypto wallet trace · flights · maritime · CCTV · earthquakes · fires · space weather · natural events · conflict zones · live news |
| **ESP32** (4) | Chip detect · Flash firmware · Erase · Serial monitor |

Plus dashboard tabs: **Overview**, **Interfaces** (WiFi adapter / monitor-mode / MAC-spoof manager),
**WiFi Live Map**, **Live Feeds**, **PI** (system management), **Shell** (interactive root
terminal), **Wordlists**, **Settings**, and **✦ Assistant** (agentic AI chat that can read the
box's state and run recon/analysis tools — it refuses to launch attacks and hands those back to
the operator).

## Security model

- **Session auth** with a PBKDF2-hashed password (no plaintext, no `admin/admin123`).
- **Login guard** — an IP is locked out after **3 failed logins** (configurable) and **every
  attempt is written to an audit log** (`data/auth.log`); a lockout fires a security alert via the
  notify channel if one is configured. Keyed on the socket peer IP, not a spoofable header.
- **Authorization scope** — attack tools (marked `*`) can be hard-gated to an allow-list of CIDRs
  / BSSIDs; anything off-list is refused by the engine.
- **DoS / DDoS is disabled by policy** — the module is a stub that refuses to run and is never
  surfaced in the UI.

## Architecture

```
core/        engine (process start/stop/stream) · adapter base · registry (auto-discovery) ·
             settings · interfaces (WiFi card manager) · scope · store · notify · ai · assistant
modules/     one file per tool family — each defines Adapter subclasses (wifi, bluetooth, radio,
             recon, web, mitm, sniff, crack, crack_archives, osint*, wireshark, esp32, …)
dashboard/   app.py (Flask + Flask-SocketIO) · templates/ · static/ (vanilla JS + xterm.js)
docker/      Dockerfile (bakes in the system toolchain + John jumbo) · entrypoint.sh
docker-compose.yml · requirements.txt · .env.example
```

An **adapter** declares its params and returns a `Command`; the **engine** runs it with
`shell=False`, streams stdout line-by-line over Socket.IO, and each line is parsed into structured
results. One adapter instance is reused across jobs, so `parse()` is stateless.

## Requirements

**Runtime (Python, from [`requirements.txt`](requirements.txt)):**

| Library | Role |
|---|---|
| **Flask** ≥ 3.0 | web framework / routing / sessions |
| **Flask-SocketIO** ≥ 5.3 | real-time channel — live job output, root-shell PTY, WiFi map |
| **Werkzeug** (ships with Flask) | PBKDF2 password hashing |
| **psutil** ≥ 5.9 | CPU / memory / disk / process stats |
| **esptool** | ESP32 flashing & chip detection |

Python **3.11+**. The dashboard imports only the above (all pure-python wheels — fast, reliable
image builds); everything offensive is a **system binary** the adapters shell out to.

**Frontend (via CDN, no build step):** Socket.IO client 4.7 · xterm.js 5.5 + addon-fit ·
Google Fonts (Orbitron / Share Tech Mono / JetBrains Mono / Rajdhani) · vanilla JavaScript.

**Packaging:** Docker + Docker Compose (Debian/aarch64 base image).

**System toolchain baked into the image (not pip):**
`aircrack-ng` · `hcxdumptool`/`hcxtools` · `wash` · `bettercap` · `ettercap` · `mitmproxy` ·
`responder` · `dsniff`/`arpspoof` · `nmap` · `masscan` · `netdiscover` · `arp-scan` · `gobuster` ·
`nikto` · `whatweb` · `dirb` · `enum4linux` · `tcpdump` · `tshark`/`wireshark` · `sherlock` ·
`sublist3r` · `holehe` · `rtl-sdr` (`rtl_433`, `rtl_power`) · `multimon-ng` · `bluez`
(`hcitool`, `gatttool`, `l2ping`) · **John the Ripper jumbo** (`zip2john`/`rar2john`/`pdf2john`) ·
`hashcat` · `qpdf` · `zip`.

**Hardware (optional, per feature):** a WiFi adapter that supports **monitor mode + injection**
(for WiFi attacks), an RTL-SDR dongle (Radio), a BlueZ-compatible Bluetooth adapter, an ESP32 over
USB. Recon/OSINT/crack work with none of these.

## Hardware

The reference setup is a Raspberry Pi 5 with up to three USB radios. Any arm64 or amd64 Linux host with Docker works too, and every radio is optional.

![ZEDX Cyber on a Raspberry Pi 5 with the optional USB radios](docs/hardware_setup.png)

### Parts

<table>
  <tr>
    <td align="center" valign="top" width="33%"><img src="docs/components/raspberry_pi_5.jpg" width="250" alt="Raspberry Pi 5"><br><b>Raspberry Pi 5</b><br>Runs the container</td>
    <td align="center" valign="top" width="33%"><img src="docs/components/usb_wifi.jpg" width="250" alt="USB Wi-Fi adapter with antenna"><br><b>USB Wi-Fi adapter</b><br>Wi-Fi tab. Needs monitor mode and injection</td>
    <td align="center" valign="top" width="33%"><img src="docs/components/rtl_sdr.jpg" width="250" alt="RTL-SDR receiver"><br><b>RTL-SDR receiver</b><br>Radio tab: <code>rtl_433</code>, <code>rtl_power</code>, <code>multimon-ng</code></td>
  </tr>
  <tr>
    <td align="center" valign="top" width="33%"><img src="docs/components/esp32.jpg" width="250" alt="ESP32 dev board"><br><b>ESP32 dev board</b><br>ESP32 tab: detect, flash, erase, serial monitor</td>
    <td align="center" valign="top" width="33%"><img src="docs/components/usb_bluetooth.jpg" width="250" alt="USB Bluetooth adapter"><br><b>USB Bluetooth adapter</b><br>Bluetooth tab, if the host has no Bluetooth of its own</td>
    <td align="center" valign="top" width="33%"><img src="docs/components/hackrf.jpg" width="250" alt="HackRF One"><br><b>HackRF One</b><br>The dashboard detects it, but the image has no SoapySDR driver for it</td>
  </tr>
</table>

The photos show the type of part, not this exact build. Credits: [docs/CREDITS.md](docs/CREDITS.md).

### Why a second Wi-Fi card

The card that carries your connection stays protected: the Interface Manager refuses to put it into monitor mode.
Plug in a second adapter for the Wi-Fi tab. Check that it supports monitor mode with `iw list`.

### Schematic

![Power, network and USB connections of the Raspberry Pi 5](docs/schematic_hardware.svg)

## Install & run

```bash
git clone https://github.com/kassam-99/ZEDX-CYBER.git
cd ZEDX-CYBER
cp .env.example .env            # set ZEDX_USER, ZEDX_PASSWORD, ZEDX_SECRET
docker compose up -d --build    # first build compiles John jumbo (~10–15 min on a Pi)
```

Open `http://<host>:5000` and log in. **Recommended:** keep it on localhost / Tailscale / an SSH
tunnel — do not expose port 5000 to the public internet.

### Configuration (`.env`)

| Variable | Meaning |
|---|---|
| `ZEDX_USER` / `ZEDX_PASSWORD` | dashboard login (password → PBKDF2 hash on first boot) |
| `ZEDX_SECRET` | Flask session secret (`openssl rand -hex 24`) |
| `ZEDX_LOGIN_MAX_FAILS` | failed logins before lockout (default **3**) |
| `ZEDX_LOGIN_LOCKOUT` | lockout seconds (default **900** = 15 min) |
| `ZEDX_CORS_ORIGINS` | pin Socket.IO origins (default `*`) |
| `ZEDX_AI_PROVIDER` / `ZEDX_AI_MODEL` / `ZEDX_AI_KEY_*` | Assistant AI provider + key |

## Usage

1. **Interfaces** tab → put your WiFi card into monitor mode, pick it as the active adapter.
2. Choose a category tab → pick a tool on the left rail → fill the form → **▶ run**.
3. Watch live output in **console**; structured hits appear under **results**; export **report**
   (HTML/CSV). Click **✦ analyze** for an AI summary.
4. **Crack**: upload a locked ZIP/RAR/PDF, pick a wordlist, run — the chain `*2john → john →
   john --show` recovers the password and reports it inline.
5. **Wordlists**: upload / fetch-by-URL / categorise / rename / preview / delete dictionaries.

## Editions

- **ZEDX Cyber** (this repo, public) — the open edition.
- **Red Rose** (private) — the full upstream build and canonical development repo; additionally
  ships the policy-disabled DoS/DDoS module. ZEDX Cyber is the sanctioned public cut.

## License

[MIT](LICENSE) — no warranty. Use responsibly and legally. See the authorized-use notice above.

---

Built by **Kassam Dakhlalah** - Robotics & AI Developer, Dubai UAE. 
Portfolio: **[kassam-dakhlalah.com](https://kassam-dakhlalah.com)** | [CV](https://kassam-dakhlalah.com/assets/Kassam-Dakhlalah-CV.pdf)

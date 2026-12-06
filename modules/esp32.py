"""ESP32 / ESP8266 adapters — flash firmware and talk to an ESP over USB serial, straight
from the Pi.  All of these drive `esptool` (chip info / flash / erase) or a tiny pyserial
reader (serial monitor); both ship with the `esptool` pip package.  The Pi's privileged,
host-networked container sees the USB serial device (/dev/ttyUSB* or /dev/ttyACM*) the moment
you plug the board in, so these run with no extra wiring.

Drop a firmware .bin under  data/firmware/  (that's /data/firmware inside the container, and
it shows up in the Artifacts panel) and point "Flash Firmware" at it.
"""
from __future__ import annotations
import re

from core.base import Adapter, Param, Command

CATEGORY = "ESP32"

# Common USB-serial device nodes an ESP board shows up as. Free text, but these cover ~all cases.
_PORTS = [
    {"value": "/dev/ttyUSB0", "label": "/dev/ttyUSB0 (CP2102 / CH340 — most dev boards)"},
    {"value": "/dev/ttyUSB1", "label": "/dev/ttyUSB1"},
    {"value": "/dev/ttyACM0", "label": "/dev/ttyACM0 (native USB — ESP32-S2/S3/C3)"},
    {"value": "/dev/ttyACM1", "label": "/dev/ttyACM1"},
]
_BAUDS = [
    {"value": "460800", "label": "460800 (fast — default)"},
    {"value": "921600", "label": "921600 (fastest — short cables)"},
    {"value": "230400", "label": "230400"},
    {"value": "115200", "label": "115200 (safe / long cables)"},
]
_CHIPS = [
    {"value": "auto", "label": "auto-detect"},
    {"value": "esp32", "label": "esp32"},
    {"value": "esp32s2", "label": "esp32-s2"},
    {"value": "esp32s3", "label": "esp32-s3"},
    {"value": "esp32c3", "label": "esp32-c3"},
    {"value": "esp32c6", "label": "esp32-c6"},
    {"value": "esp8266", "label": "esp8266"},
]


def _port(p):
    return p.get("port") or "/dev/ttyUSB0"


class ChipInfo(Adapter):
    key = "esp32.info"
    name = "Chip Info / Detect"
    category = CATEGORY
    description = ("Read the connected ESP's chip type, MAC address, crystal and flash size. "
                  "Run this first to confirm the board and port are right before flashing.")
    tool = "esptool"
    needs_root = False
    dangerous = False

    def params(self):
        return [
            Param("port", "Serial port", "select", default=_PORTS[0]["value"], options=_PORTS),
            Param("baud", "Baud", "select", default="115200", options=_BAUDS),
        ]

    def build(self, p, iface):
        argv = ["esptool", "--port", _port(p), "--baud", str(p.get("baud") or "115200"), "flash_id"]
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        s = line.strip()
        m = re.match(r"Chip is (.+)", s)
        if m:
            return {"type": "chip", "field": "chip", "value": m.group(1)}
        m = re.match(r"MAC:\s*(.+)", s)
        if m:
            return {"type": "chip", "field": "mac", "value": m.group(1)}
        m = re.match(r"(Crystal is .+|Detected flash size:.+|Flash size:.+|Features:.+)", s)
        if m:
            return {"type": "chip", "field": "info", "value": m.group(1)}
        return None


class FlashFirmware(Adapter):
    key = "esp32.flash"
    name = "Flash Firmware"
    category = CATEGORY
    description = ("Write a firmware .bin to the ESP's flash with esptool write_flash. Put the "
                  ".bin under data/firmware/ first. Use offset 0x0 for a single merged image, "
                  "or 0x10000 for an app built against the usual bootloader/partition layout.")
    tool = "esptool"
    needs_root = False
    dangerous = True

    def params(self):
        return [
            Param("port", "Serial port", "select", default=_PORTS[0]["value"], options=_PORTS),
            Param("baud", "Baud", "select", default=_BAUDS[0]["value"], options=_BAUDS),
            Param("chip", "Chip", "select", default="auto", options=_CHIPS),
            Param("addr", "Flash offset", "select", default="0x0", options=[
                {"value": "0x0", "label": "0x0 — single merged image"},
                {"value": "0x1000", "label": "0x1000 — bootloader (ESP32)"},
                {"value": "0x0 (c3/s3)", "label": "0x0 — bootloader (ESP32-C3/S3/S2)"},
                {"value": "0x8000", "label": "0x8000 — partition table"},
                {"value": "0x10000", "label": "0x10000 — application"},
            ]),
            Param("file", "Firmware .bin path", "text", default="/data/firmware/firmware.bin",
                  required=True, placeholder="/data/firmware/your-build.bin"),
            Param("erase_all", "Erase whole flash first", "checkbox", default=False),
            Param("no_stub", "Disable stub loader (use if upload fails)", "checkbox", default=False),
        ]

    def build(self, p, iface):
        argv = ["esptool", "--port", _port(p), "--baud", str(p.get("baud") or "460800")]
        chip = p.get("chip")
        if chip and chip != "auto":
            argv += ["--chip", chip]
        if p.get("no_stub"):
            argv.append("--no-stub")
        argv.append("write_flash")
        if p.get("erase_all"):
            argv.append("--erase-all")
        addr = (p.get("addr") or "0x0").split()[0]   # strip the "(c3/s3)" hint if present
        argv += [addr, self._req(p, "file")]
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        s = line.strip()
        m = re.search(r"\((\d+)\s*%\)", s)
        if m:
            return {"type": "progress", "percent": m.group(1), "detail": s}
        if "Hash of data verified" in s:
            return {"type": "ok", "detail": "flash verified"}
        if s.startswith("Wrote ") or "Leaving..." in s or "Hard resetting" in s:
            return {"type": "ok", "detail": s}
        return None


class EraseFlash(Adapter):
    key = "esp32.erase"
    name = "Erase Flash"
    category = CATEGORY
    description = "Completely wipe the ESP's flash (esptool erase_flash). Clears all firmware and data."
    tool = "esptool"
    needs_root = False
    dangerous = True

    def params(self):
        return [
            Param("port", "Serial port", "select", default=_PORTS[0]["value"], options=_PORTS),
            Param("baud", "Baud", "select", default="115200", options=_BAUDS),
        ]

    def build(self, p, iface):
        argv = ["esptool", "--port", _port(p), "--baud", str(p.get("baud") or "115200"), "erase_flash"]
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        s = line.strip()
        if "Chip erase completed" in s or "Erasing flash" in s or "Hard resetting" in s:
            return {"type": "ok", "detail": s}
        return None


# A compact pyserial reader: open the port, print every decoded line. Runs until stopped from
# the console (the engine SIGTERMs the process group). Passed as a single -c argument.
_MON = (
    "import sys,serial;"
    "p=sys.argv[1];b=int(sys.argv[2]);"
    "s=serial.Serial(p,b,timeout=1);"
    "print('[monitor] '+p+' @ '+str(b)+' baud — press stop to end',flush=True);"
    "buf=b''\n"
    "while True:\n"
    " d=s.read(256)\n"
    " if not d: continue\n"
    " buf+=d\n"
    " while b'\\n' in buf:\n"
    "  ln,buf=buf.split(b'\\n',1);print(ln.decode('utf-8','replace').rstrip('\\r'),flush=True)\n"
)


class SerialMonitor(Adapter):
    key = "esp32.monitor"
    name = "Serial Monitor"
    category = CATEGORY
    description = ("Live serial console — stream everything the ESP prints (Serial.println, boot "
                  "log, panics). Press stop to end. Uses pyserial (ships with esptool).")
    tool = "esptool"   # proxy availability: if esptool is installed, pyserial is too
    needs_root = False
    dangerous = False

    def params(self):
        return [
            Param("port", "Serial port", "select", default=_PORTS[0]["value"], options=_PORTS),
            Param("baud", "Baud", "select", default="115200", options=_BAUDS),
        ]

    def build(self, p, iface):
        argv = ["python3", "-u", "-c", _MON, _port(p), str(p.get("baud") or "115200")]
        return Command(argv=argv, needs_root=False)

    def parse(self, line):
        return None

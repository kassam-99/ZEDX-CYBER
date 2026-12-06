"""SDR / RF decoding adapters for the zedx red-team dashboard.

These adapters drive software-defined-radio tooling to sniff and decode over-the-air
signals. Every command in this module requires an RTL-SDR or HackRF dongle physically
plugged into the host; without a supported device the underlying binaries fail to start.
Artifacts (sweeps, captures) are written under DATA=os.environ.get("ZEDX_DATA","/data").
"""

from core.base import Adapter, Param, Command
import os

DATA = os.environ.get("ZEDX_DATA", "/data")


class Rtl433(Adapter):
    key = "radio.rtl433"
    name = "rtl_433 Decoder"
    category = "Radio"
    tool = "rtl_433"
    description = ("Decode ISM-band (433/868/915 MHz) devices such as weather stations, "
                   "TPMS and remotes with rtl_433. Requires an RTL-SDR/HackRF dongle plugged in.")
    needs_root = True

    def params(self):
        return [
            Param("frequency", "Frequency", default="433.92M", placeholder="433.92M",
                  help="Tuner center frequency"),
            Param("duration", "Duration (s)", type="number", required=False,
                  placeholder="60", help="Optional run time; omit to run until stopped"),
        ]

    def build(self, p, iface):
        argv = ["rtl_433", "-f", self._req(p, "frequency")]
        duration = p.get("duration")
        if duration not in (None, ""):
            argv += ["-T", str(duration)]
        return Command(argv=argv, needs_root=True)

    def parse(self, line):
        s = line.strip()
        return {"type": "signal", "line": s} if "model" in s else None


class RtlPower(Adapter):
    key = "radio.rtlpower"
    name = "rtl_power Sweep"
    category = "Radio"
    tool = "rtl_power"
    description = ("Sweep a frequency range and log power levels to a CSV for spectrum "
                   "analysis with rtl_power. Requires an RTL-SDR/HackRF dongle plugged in.")
    needs_root = True

    def params(self):
        return [
            Param("range", "Frequency Range", default="24M:1766M:1M",
                  placeholder="24M:1766M:1M", help="start:stop:bin_size"),
            Param("out", "Output CSV", default="sweep.csv", placeholder="sweep.csv",
                  help="Written under the data directory"),
        ]

    def build(self, p, iface):
        out = os.path.join(DATA, self._req(p, "out"))
        return Command(argv=["rtl_power", "-f", self._req(p, "range"), "-1", out],
                       needs_root=True, artifact=out)


class MultimonNG(Adapter):
    key = "radio.multimon"
    name = "multimon-ng Decoder"
    category = "Radio"
    tool = "multimon-ng"
    description = ("Pipe an rtl_fm demodulated stream into multimon-ng to decode digital "
                   "modes such as POCSAG (pager), APRS, FLEX, DTMF and morse. "
                   "Requires an RTL-SDR/HackRF dongle plugged in.")
    needs_root = True

    def params(self):
        return [Param("freq", "Frequency", default="433.92M", placeholder="433.92M",
                      help="rtl_fm tuner frequency")]

    def build(self, p, iface):
        freq = self._req(p, "freq")
        pipeline = "rtl_fm -f {} -s 22050 - | multimon-ng -t raw -".format(freq)
        return Command(argv=["sh", "-c", pipeline], needs_root=True)

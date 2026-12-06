"""Offline password cracking for encrypted files — PDF, ZIP and RAR.

Each adapter runs the matching John-the-Ripper *2john extractor (zip2john / rar2john /
pdf2john) to pull the password hash out of the file, then runs `john` against it with a
wordlist (dictionary) or a time-boxed incremental brute force. Everything is offline work
against a file the operator already has under ZEDX_DATA — no radio, no network, no privileges
— so these are not marked dangerous and do not need root (the container is root anyway).

Target files reach the box three ways: uploaded from the browser (→ /data/uploads), dropped
into /data by the Shell/SSH, or produced by another tool. Wordlists are managed in the
Wordlists tab (→ /data/wordlists) or taken from the system lists that ship with John.

Contract: core.base.Adapter / Param / Command.
"""
from core.base import Adapter, Param, Command
import os
import re
import shutil

DATA = os.environ.get("ZEDX_DATA", "/data")
WL_DIR = os.path.join(DATA, "wordlists")
UPLOAD_DIR = os.path.join(DATA, "uploads")
CRACK_DIR = os.path.join(DATA, "crack")
POT = os.path.join(CRACK_DIR, "john.pot")

# wordlists John ships with / common locations, newest-first preference for the default
_SYSTEM_WORDLISTS = (
    os.path.join(WL_DIR, "rockyou.txt"),
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/john/password.lst",
)


def default_wordlist() -> str:
    for c in _SYSTEM_WORDLISTS:
        if os.path.isfile(c):
            return c
    return "/usr/share/john/password.lst"


def _resolve_target(name: str) -> str:
    """Resolve the target file path. Absolute / explicit paths pass through; a bare filename is
    looked for under uploads, then loot, then the data root, so the picker and manual entry agree."""
    if not name:
        return name
    if os.path.isabs(name) or "/" in name or "\\" in name:
        return name
    for base in (UPLOAD_DIR, os.path.join(DATA, "loot"), DATA):
        p = os.path.join(base, name)
        if os.path.exists(p):
            return p
    return os.path.join(UPLOAD_DIR, name)


def _find_extractor(candidates):
    """First usable *2john command for a type. candidates: list of (kind, value) where kind is
    'bin' (a command on PATH) or 'perl'/'py' (a script file run via perl/python3)."""
    for kind, val in candidates:
        if kind == "bin" and shutil.which(val):
            return val
        if kind == "perl" and os.path.isfile(val) and shutil.which("perl"):
            return "perl " + val
        if kind == "py" and os.path.isfile(val) and shutil.which("python3"):
            return "python3 " + val
    return None


def _q(s) -> str:
    """POSIX single-quote escaping for safe embedding in the shell pipeline."""
    return "'" + str(s).replace("'", "'\\''") + "'"


class _ArchiveCrack(Adapter):
    """Shared base: build the `*2john → john → john --show` pipeline for one file type."""
    category = "Crack"
    tool = "john"            # availability = John the Ripper present (ships the extractors too)
    needs_root = False
    ext = ""                 # file extension / label, e.g. "zip"
    extractor_candidates = []  # passed to _find_extractor

    def _extractor(self):
        return _find_extractor(self.extractor_candidates)

    def params(self):
        return [
            Param("file", "Target file", type="file", required=True,
                  placeholder="upload, or /data/uploads/secret.%s" % self.ext,
                  help="The password-protected %s. Upload it here, or drop it in /data and give the path."
                       % self.ext.upper()),
            Param("wordlist", "Wordlist", type="wordlist", default=default_wordlist(),
                  help="Dictionary for the attack. Upload / organise lists in the Wordlists tab."),
            Param("mode", "Attack", type="select", default="wordlist",
                  options=[{"value": "wordlist", "label": "Dictionary (wordlist)"},
                           {"value": "inc", "label": "Brute force (incremental, time-boxed)"}],
                  help="Dictionary tries each word in the list; brute force tries generated "
                       "combinations until the time limit."),
            Param("maxmin", "Brute-force minutes", type="number", default=10,
                  help="Brute-force only: stop after this many minutes (1–600)."),
        ]

    def build(self, p, iface):
        target = _resolve_target(self._req(p, "file"))
        wl = (p.get("wordlist") or "").strip() or default_wordlist()
        mode = (p.get("mode") or "wordlist").strip().lower()
        try:
            maxmin = max(1, min(600, int(float(p.get("maxmin") or 10))))
        except (TypeError, ValueError):
            maxmin = 10
        ex = self._extractor()
        if not ex:
            raise ValueError(
                "no %s2john extractor found — install John the Ripper jumbo "
                "(apt-get install john)." % self.ext)
        os.makedirs(os.path.join(CRACK_DIR, "hashes"), exist_ok=True)
        ident = os.path.basename(target)
        hashfile = os.path.join(CRACK_DIR, "hashes", "%s.%s.hash" % (ident, self.ext))

        errfile = hashfile + ".2john.err"       # per-target, under CRACK_DIR (not shared /tmp)
        if mode == "inc":
            crack = "john --pot=%s --incremental --max-run-time=%d %s" % (
                _q(POT), maxmin * 60, _q(hashfile))
            # static label — no user input in this echo
            attack_line = 'echo "[*] attack: brute force (incremental), %d min cap"' % maxmin
        else:
            crack = "john --pot=%s --wordlist=%s %s" % (_q(POT), _q(wl), _q(hashfile))
            # print the wordlist path via printf with a *quoted arg* so no shell metachars
            # in the path (backtick/$/backslash) are ever interpreted
            attack_line = "printf '[*] attack: dictionary — wordlist %%s\\n' %s" % _q(wl)

        # john --show prints "<ident>:<password>:..." for a cracked entry; field 2 is the
        # password. We echo it on a stable ZEDXPW= line so parse() stays stateless (the
        # registry reuses one adapter instance across jobs, so no per-instance parse state).
        awk = r"""awk -F: 'NR==1 && NF>=2 {print "ZEDXPW=" $2} /password hash/ {print}'"""
        lines = [
            "set -u",
            "T=%s" % _q(target),
            "H=%s" % _q(hashfile),
            "E=%s" % _q(errfile),
            'if [ ! -f "$T" ]; then echo "ERROR: target file not found: $T"; exit 3; fi',
            'echo "[*] %s — extracting hash from $T"' % self.name,
            '%s "$T" > "$H" 2>"$E" || true' % ex,
            'if [ ! -s "$H" ]; then echo "ERROR: no hash extracted — the file may not be '
            'encrypted, or is an unsupported %s variant"; sed -n 1,3p "$E" 2>/dev/null; '
            'exit 2; fi' % self.ext.upper(),
            'echo "[*] hash: $(head -c 140 "$H")"',
            attack_line,
            "%s || true" % crack,
            'echo "[*] result (john --show):"',
            'john --pot=%s --show "$H" 2>/dev/null | %s' % (_q(POT), awk),
            'echo "[*] done"',
        ]
        script = "\n".join(lines) + "\n"
        return Command(argv=["bash", "-lc", script], needs_root=False, cwd=CRACK_DIR)

    def parse(self, line):
        line = line.rstrip()
        m = re.match(r"ZEDXPW=(.+)$", line)
        if m:
            return {"type": "key", "password": m.group(1)}
        m = re.search(r"(\d+)\s+password hash(?:es)?\s+cracked", line)
        if m:
            n = int(m.group(1))
            return {"type": "status", "status": "cracked" if n >= 1 else "not cracked", "count": n}
        return None


class ZipCrack(_ArchiveCrack):
    key = "crack.zip"
    name = "ZIP Password Crack"
    ext = "zip"
    tool = "zip2john"        # availability tracks the extractor, not core john
    description = "Recover a password-protected ZIP archive offline (zip2john → John the Ripper)."
    extractor_candidates = [("bin", "zip2john")]


class RarCrack(_ArchiveCrack):
    key = "crack.rar"
    name = "RAR Password Crack"
    ext = "rar"
    tool = "rar2john"
    description = "Recover a password-protected RAR archive offline (rar2john → John the Ripper)."
    extractor_candidates = [("bin", "rar2john")]


class PdfCrack(_ArchiveCrack):
    key = "crack.pdf"
    name = "PDF Password Crack"
    ext = "pdf"
    tool = "pdf2john"
    description = "Recover a PDF open/user password offline (pdf2john → John the Ripper)."
    extractor_candidates = [
        ("bin", "pdf2john"),
        ("perl", "/usr/share/john/pdf2john.pl"),
        ("py", "/usr/share/john/pdf2john.py"),
    ]

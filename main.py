#!/usr/bin/env python3
"""
Keylogger Detection Tool - defensive, blue-team endpoint triage CLI.

Detects *indicators* of keystroke-logging / spyware on a host you own or are
authorized to assess. It contains NO input-capture code. Findings are
heuristic signals, not proof of compromise.

Usage:
    python main.py scan [--json report.json] [-i] [--min-risk medium]
    python main.py allow --pid 1234 --note "AutoHotkey, verified"
"""
from __future__ import annotations

import argparse
import csv
import difflib
import hashlib
import io
import ipaddress
import json
import os
import platform
import plistlib
import re
import socket
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:
    import psutil
except ImportError:  # pragma: no cover
    sys.exit("Missing dependency: psutil  ->  pip install -r requirements.txt")
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.prompt import Confirm, Prompt
    from rich.table import Table
except ImportError:  # pragma: no cover
    sys.exit("Missing dependency: rich  ->  pip install -r requirements.txt")

try:
    import pefile  # optional (Windows PE import inspection)
except ImportError:
    pefile = None
try:
    import winreg  # Windows only
except ImportError:
    winreg = None

VERSION = "1.0.0"
IS_WIN = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"
IS_LINUX = platform.system() == "Linux"
console = Console()

LEVELS = ["None", "Low", "Medium", "High", "Critical"]
LEVEL_STYLE = {"None": "dim", "Low": "green", "Medium": "yellow",
               "High": "dark_orange", "Critical": "bold red"}
DEFAULT_ALLOWLIST = Path(__file__).resolve().parent / "allowlist.json"

# ---------------------------------------------------------------- heuristics data
WIN_SYSTEM_NAMES = {
    "svchost", "lsass", "csrss", "winlogon", "services", "explorer", "smss",
    "wininit", "spoolsv", "taskhostw", "dwm", "conhost", "ctfmon", "rundll32",
    "searchindexer", "sihost", "fontdrvhost", "runtimebroker", "dllhost",
    "wmiprvse", "audiodg", "msedge", "chrome", "firefox",
}
UNIX_SYSTEM_NAMES = {
    "systemd", "sshd", "cron", "crond", "dbus-daemon", "rsyslogd", "udevd",
    "networkmanager", "gnome-shell", "xorg", "login", "agetty", "polkitd",
    "launchd", "loginwindow", "cfprefsd", "windowserver", "kernel_task",
}
LEGIT_NAMES = WIN_SYSTEM_NAMES | UNIX_SYSTEM_NAMES  # attackers imitate either family
# Names that must live under the OS directory; used for masquerade detection.
MASQ_NAMES = ({"svchost", "lsass", "csrss", "winlogon", "services", "smss",
               "wininit", "spoolsv", "taskhostw", "dwm", "conhost", "sihost"}
              if IS_WIN else {"systemd", "sshd", "cron", "crond", "dbus-daemon",
                              "rsyslogd", "launchd", "loginwindow"})
UNIX_SYSTEM_DIRS = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/snap",
                    "/system", "/library/apple", "/applications")
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "@": "a", "!": "i"})
HIDDEN_DIR_OK = {".local", ".cargo", ".rustup", ".nvm", ".pyenv", ".npm", ".vscode",
                 ".vscode-server", ".mozilla", ".var", ".steam", ".dotnet",
                 ".sdkman", ".config", ".cache", ".rbenv", ".asdf", ".conda"}

HOOK_APIS = {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
             "GetKeyboardState", "RegisterRawInputDevices", "GetRawInputData"}
INPUT_LIB_HINTS = ("user32.dll", "hid.dll", "dinput8.dll", "xinput") if IS_WIN else \
                  ("libxtst", "libevdev", "libinput")
BAD_PORTS = {4444, 5555, 1337, 31337, 6666, 6667, 6697, 9001, 9050, 8888, 1234, 12345, 54321}
COMMON_PORTS = {80, 443, 8080, 8443, 53, 853, 123, 25, 465, 587, 993, 995, 143, 110, 22, 5228}

SUSPICIOUS_CMD_RE = re.compile(
    r"(powershell.*(-enc|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden|downloadstring|"
    r"invoke-expression|\biex\b|frombase64string)|mshta|regsvr32.*(http|scrobj)|"
    r"rundll32.*javascript|certutil.*-urlcache|bitsadmin.*/transfer|base64\s+-d|"
    r"(curl|wget)[^|]*\|\s*(ba|z)?sh|\bnc\b.*\s-e\b|python[0-9.]*\s+-c\b|LD_PRELOAD|"
    r"\beval\s+\$\()", re.I)
KEYLOG_RE = re.compile(r"(keylog|logkeys|pynput|xinput\s+test|\bevtest\b|\bshowkey\b|keyboardhook)", re.I)

PROTECTED_NAMES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe",
    "init", "systemd", "launchd", "loginwindow", "kernel_task", "sshd", "dbus-daemon",
    "xorg", "gnome-shell", "windowserver",
}


# ---------------------------------------------------------------- data classes
@dataclass
class Flag:
    code: str
    desc: str
    points: int


@dataclass
class ProcResult:
    pid: int
    ppid: int | None
    name: str
    exe: str | None
    cmdline: list[str]
    username: str | None
    create_time: float | None
    flags: list[Flag] = field(default_factory=list)
    net_status: str = "none"
    connections: list[str] = field(default_factory=list)
    sha256: str | None = None
    score: int = 0
    level: str = "None"

    def recompute(self) -> None:
        self.score = min(100, sum(f.points for f in self.flags))
        self.level = level_for(self.score)


@dataclass
class PersistEntry:
    source: str
    location: str
    name: str
    command: str
    flags: list[Flag] = field(default_factory=list)
    score: int = 0
    level: str = "None"

    def recompute(self) -> None:
        self.score = min(100, sum(f.points for f in self.flags))
        self.level = level_for(self.score)


def level_for(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low" if score >= 1 else "None"


# ---------------------------------------------------------------- helpers
def is_admin() -> bool:
    try:
        if IS_WIN:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def norm(p: str) -> str:
    p = p.replace(" (deleted)", "")
    return os.path.normcase(os.path.normpath(p))


def norm_text(s: str) -> str:
    s = os.path.expandvars(s)
    return s.lower().replace("/", "\\") if IS_WIN else s


def sha256_file(path: str, limit: int = 200 * 1024 * 1024) -> str | None:
    try:
        if os.path.getsize(path) > limit:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def suspicious_roots() -> list[tuple[str, str, int]]:
    roots: list[tuple[str, str, int]] = []

    def add(p: str | None, label: str, pts: int) -> None:
        if p:
            roots.append((norm(p), label, pts))

    if IS_WIN:
        for var in ("TEMP", "TMP"):
            add(os.environ.get(var), "temp directory", 30)
        local = os.environ.get("LOCALAPPDATA")
        if local:
            add(os.path.join(local, "Temp"), "temp directory", 30)
        add(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp"), "temp directory", 30)
        add(os.environ.get("APPDATA"), "%APPDATA% (roaming profile)", 20)
        add(os.environ.get("PROGRAMDATA"), "%PROGRAMDATA%", 15)
        add(r"C:\Users\Public", "public profile directory", 25)
    else:
        for p in ("/tmp", "/var/tmp", "/dev/shm", "/run/shm", "/private/tmp"):
            add(p, "temp / memory-backed directory", 30)
    return roots


ROOTS = suspicious_roots()


def classify_path(exe: str) -> list[Flag]:
    flags: list[Flag] = []
    n = norm(exe)
    best = None
    for prefix, label, pts in ROOTS:
        if n.startswith(prefix + os.sep) and (best is None or pts > best[1]):
            best = (label, pts)
    if best:
        flags.append(Flag("unusual_dir", f"Runs from {best[0]}", best[1]))
    return flags


def typosquat(name: str) -> str | None:
    base = name.lower()
    base = base[:-4] if base.endswith(".exe") else base
    if not base or base in LEGIT_NAMES or base.startswith("systemd-"):
        return None
    leet = base.translate(LEET)
    if leet in LEGIT_NAMES and leet != base:
        return f"Name '{name}' imitates '{leet}' via character substitution"
    if len(base) >= 5:
        for legit in LEGIT_NAMES:
            if len(legit) >= 5 and base[0] == legit[0] and \
                    difflib.SequenceMatcher(None, base, legit).ratio() >= 0.88:
                return f"Name '{name}' is nearly identical to '{legit}'"
    return None


def is_hidden(exe: str) -> bool:
    try:
        if IS_WIN:
            import ctypes
            attrs = ctypes.windll.kernel32.GetFileAttributesW(exe)
            return attrs != -1 and bool(attrs & 0x2)
        parts = Path(exe).parts[1:]
        if parts and parts[-1].startswith("."):
            return True
        return any(p.startswith(".") and p not in HIDDEN_DIR_OK for p in parts[:-1])
    except Exception:
        return False


def masquerading(name: str, exe: str) -> bool:
    base = name.lower()
    base = base[:-4] if base.endswith(".exe") else base
    if base not in MASQ_NAMES:
        return False
    n = norm(exe)
    if IS_WIN:
        return not n.startswith(norm(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep)
    return not n.lower().startswith(UNIX_SYSTEM_DIRS)


def is_external(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


def extract_exe(cmd: str) -> str | None:
    cmd = os.path.expandvars(cmd.strip())
    if not cmd:
        return None
    if cmd[0] in "\"'":
        end = cmd.find(cmd[0], 1)
        return cmd[1:end] if end > 0 else cmd[1:]
    if IS_WIN:
        m = re.match(r"(?i)^(.*?\.(?:exe|bat|cmd|com|scr|vbs|js|ps1|dll))\b", cmd)
        if m:
            return m.group(1)
    return cmd.split()[0]


def analyze_command(cmd: str) -> list[Flag]:
    """Heuristics shared by every persistence mechanism."""
    flags: list[Flag] = []
    text = norm_text(cmd)
    best = None
    for prefix, label, pts in ROOTS:
        if prefix + os.sep in (text if not IS_WIN else text) and (best is None or pts > best[1]):
            best = (label, pts)
    if best:
        flags.append(Flag("unusual_dir", f"Launches content from {best[0]}", best[1]))
    if SUSPICIOUS_CMD_RE.search(cmd):
        flags.append(Flag("suspicious_cmd", "Obfuscated / download-and-run / LOLBin style command", 30))
    if KEYLOG_RE.search(cmd):
        flags.append(Flag("keylog_keyword", "Command references a keylogging tool or library", 40))
    exe = extract_exe(cmd)
    if exe:
        ts = typosquat(os.path.basename(exe))
        if ts:
            flags.append(Flag("typosquat", ts, 40))
        if os.path.isabs(exe) and not os.path.exists(exe):
            flags.append(Flag("target_missing", "Autostart target does not exist on disk", 10))
    return flags


# ---------------------------------------------------------------- allowlist
class Allowlist:
    def __init__(self, path: Path):
        self.path = path
        self.entries: list[dict] = []
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                self.entries = list(data.get("trusted", []))
            except (OSError, json.JSONDecodeError) as exc:
                console.print(f"[red]Could not read allowlist {path}: {exc}[/red]")

    def matches(self, name: str, exe: str | None, sha: str | None = None) -> bool:
        for e in self.entries:
            if not (e.get("name") or e.get("path") or e.get("sha256")):
                continue
            if e.get("name") and e["name"].lower() != (name or "").lower():
                continue
            if e.get("path") and (not exe or norm(e["path"]) != norm(exe)):
                continue
            if e.get("sha256"):
                sha = sha or (sha256_file(exe) if exe else None)
                if not sha or sha.lower() != e["sha256"].lower():
                    continue
            return True
        return False

    def add(self, name: str, exe: str | None, sha: str | None, note: str, name_only: bool) -> dict:
        entry = {"name": name, "note": note,
                 "added": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        if not name_only:
            if exe:
                entry["path"] = exe
            if sha:
                entry["sha256"] = sha
        self.entries.append(entry)
        self.save()
        return entry

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "trusted": self.entries}, fh, indent=2)
        os.replace(tmp, self.path)


# ---------------------------------------------------------------- scanner
class Scanner:
    def __init__(self, allowlist: Allowlist, check_signatures: bool = False,
                 no_network: bool = False):
        self.allow = allowlist
        self.check_sigs = check_signatures and IS_WIN
        self.no_network = no_network
        self.warnings: list[str] = []
        self.denied = 0
        self.skipped_allowlisted = 0
        self._pe_cache: dict[str, set[str]] = {}
        self.conns: dict[int, list] | None = None

    def warn(self, msg: str) -> None:
        if msg not in self.warnings:
            self.warnings.append(msg)

    # ---- network
    def load_connections(self) -> None:
        if self.no_network:
            return
        try:
            by_pid: dict[int, list] = {}
            for c in psutil.net_connections(kind="inet"):
                if c.pid:
                    by_pid.setdefault(c.pid, []).append(c)
            self.conns = by_pid
        except (psutil.AccessDenied, PermissionError):
            self.conns = None
            self.warn("System-wide socket table is not accessible without elevated privileges; "
                      "falling back to per-process queries (coverage reduced).")

    def proc_conns(self, proc: psutil.Process) -> list:
        if self.no_network:
            return []
        if self.conns is not None:
            return self.conns.get(proc.pid, [])
        try:
            fn = getattr(proc, "net_connections", None) or proc.connections
            return fn(kind="inet")
        except (psutil.AccessDenied, psutil.NoSuchProcess, PermissionError):
            return []

    # ---- input-API signals
    def pe_hook_apis(self, exe: str) -> set[str]:
        if not (IS_WIN and pefile):
            return set()
        key = norm(exe)
        if key in self._pe_cache:
            return self._pe_cache[key]
        found: set[str] = set()
        try:
            if os.path.getsize(exe) < 150 * 1024 * 1024:
                pe = pefile.PE(exe, fast_load=True)
                pe.parse_data_directories(
                    directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
                for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                    for imp in entry.imports:
                        if imp.name and imp.name.decode("ascii", "ignore") in HOOK_APIS:
                            found.add(imp.name.decode("ascii", "ignore"))
                pe.close()
        except Exception:
            pass
        self._pe_cache[key] = found
        return found

    @staticmethod
    def linux_input_fds(pid: int) -> list[str]:
        # psutil.open_files() omits character devices, so read /proc directly.
        out = []
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                try:
                    tgt = os.readlink(f"/proc/{pid}/fd/{fd}")
                except OSError:
                    continue
                if tgt.startswith("/dev/input/"):
                    out.append(tgt)
        except (PermissionError, FileNotFoundError, ProcessLookupError):
            pass
        return sorted(set(out))

    @staticmethod
    def loaded_input_libs(proc: psutil.Process) -> list[str]:
        try:
            paths = {os.path.basename(m.path).lower() for m in proc.memory_maps(grouped=True)}
        except (psutil.AccessDenied, psutil.NoSuchProcess, NotImplementedError, OSError):
            return []
        return sorted(p for p in paths if any(h in p for h in INPUT_LIB_HINTS))

    def signature_status(self, exe: str) -> str | None:
        try:
            esc = exe.replace("'", "''")
            out = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 f"(Get-AuthenticodeSignature -LiteralPath '{esc}').Status"],
                capture_output=True, text=True, timeout=20)
            return out.stdout.strip() or None
        except Exception:
            return None

    # ---- per-process analysis
    def analyze(self, proc: psutil.Process, persist_map: dict[str, int]) -> ProcResult | None:
        try:
            info = proc.as_dict(attrs=["pid", "ppid", "name", "exe", "cmdline", "username",
                                       "create_time"], ad_value=None)
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return None
        name = info["name"] or f"pid-{proc.pid}"
        exe = info["exe"]
        r = ProcResult(info["pid"], info["ppid"], name, exe, info["cmdline"] or [],
                       info["username"], info["create_time"])
        if not exe:
            # kernel threads / protected processes: nothing to inspect
            if info["cmdline"] or IS_WIN:
                self.denied += 1
            return r
        try:
            if self.allow.entries and self.allow.matches(name, exe):
                self.skipped_allowlisted += 1
                return None

            if exe.endswith(" (deleted)"):
                r.flags.append(Flag("exe_deleted", "Executable was deleted from disk while running", 35))
            r.flags += classify_path(exe)
            ts = typosquat(name)
            if ts:
                r.flags.append(Flag("typosquat", ts, 40))
            if masquerading(name, exe):
                r.flags.append(Flag("masquerade", "System-process name running outside the OS directory", 45))
            if is_hidden(exe):
                r.flags.append(Flag("hidden", "Executable or its directory is hidden", 15))

            # low-level input access
            if IS_LINUX:
                fds = self.linux_input_fds(proc.pid)
                if fds:
                    r.flags.append(Flag("input_device", f"Holds raw input device open ({', '.join(fds[:3])})", 35))
            apis = self.pe_hook_apis(exe)
            if apis:
                r.flags.append(Flag("hook_api", f"Imports input-capture APIs: {', '.join(sorted(apis))}", 25))
            elif r.flags:  # weak signal only worth checking on already-suspicious procs
                libs = self.loaded_input_libs(proc)
                if libs:
                    r.flags.append(Flag("input_lib", f"Loads input libraries ({', '.join(libs[:3])})", 5))

            # network correlation (only escalates already-suspicious processes)
            ext: list[str] = []
            local = 0
            for c in self.proc_conns(proc):
                if c.raddr and c.status in ("ESTABLISHED", "SYN_SENT", "NONE"):
                    ip, port = c.raddr.ip, c.raddr.port
                    if is_external(ip):
                        ext.append(f"{ip}:{port}")
                    else:
                        local += 1
            r.connections = sorted(set(ext))
            if ext:
                r.net_status = f"EXTERNAL x{len(ext)} -> {ext[0]}"
            elif local:
                r.net_status = "local only"
            has_other = any(f.points >= 5 for f in r.flags)
            if ext and has_other:
                r.flags.append(Flag("ext_conn", f"Active outbound connection to external IP ({ext[0]})", 15))
                ports = {int(e.rsplit(":", 1)[1]) for e in ext}
                if ports & BAD_PORTS:
                    r.flags.append(Flag("bad_port", "Connection to port commonly used by RATs/C2/IRC", 25))
                elif ports - COMMON_PORTS:
                    r.flags.append(Flag("odd_port", "Connection to non-standard remote port", 8))
                if any(f.code in ("input_device", "hook_api") for f in r.flags):
                    r.flags.append(Flag("exfil_correlation",
                                        "Monitors input AND talks to an external host", 30))

            # persistence correlation
            if persist_map.get(norm(exe), 0) > 0:
                r.flags.append(Flag("persistence_linked", "Executable is registered for autostart by a flagged entry", 20))

            # optional Authenticode check on already-suspicious processes (slow)
            if self.check_sigs and sum(f.points for f in r.flags) >= 15:
                st = self.signature_status(exe)
                if st and st != "Valid":
                    r.flags.append(Flag("unsigned", f"Authenticode status: {st}", 20))
            if r.flags:
                r.sha256 = sha256_file(exe)
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            self.denied += 1
        r.recompute()
        return r

    def scan_processes(self, persist: list[PersistEntry]) -> list[ProcResult]:
        pmap: dict[str, int] = {}
        for p in persist:
            if not p.command:
                continue
            cands = set(re.findall(r"[A-Za-z]:\\[^\s\"';|&>]+|/[^\s\"';|&>]+", os.path.expandvars(p.command)))
            first = extract_exe(p.command)
            if first:
                cands.add(first)
            for c in cands:
                key = norm(c)
                pmap[key] = max(pmap.get(key, 0), p.score)
        self.load_connections()
        me = os.getpid()
        results = []
        for proc in psutil.process_iter():
            if proc.pid == me:
                continue
            res = self.analyze(proc, pmap)
            if res:
                results.append(res)
        if IS_MAC:
            self.warn("macOS: no reliable user-space check for event taps; input-API signals are unavailable.")
        if IS_WIN and not pefile:
            self.warn("Optional package 'pefile' not installed: PE import-table (hook API) inspection disabled.")
        return sorted(results, key=lambda x: (-x.score, x.pid))

    # ---- persistence
    def scan_persistence(self) -> list[PersistEntry]:
        entries: list[PersistEntry] = []

        def add(source: str, location: str, name: str, command: str,
                extra: list[Flag] | None = None) -> None:
            e = PersistEntry(source, location, name, command.strip())
            e.flags = (analyze_command(command) if command else []) + (extra or [])
            e.recompute()
            entries.append(e)

        if IS_WIN:
            self._persist_windows(add)
        else:
            self._persist_unix(add)
        return sorted(entries, key=lambda e: -e.score)

    def _persist_windows(self, add) -> None:
        if winreg:
            keys = [(winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
                    (winreg.HKEY_CURRENT_USER, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                    (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
                    (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                    (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")]
            for hive, hname, sub in keys:
                try:
                    with winreg.OpenKey(hive, sub) as k:
                        i = 0
                        while True:
                            try:
                                n, v, _ = winreg.EnumValue(k, i)
                            except OSError:
                                break
                            add("Registry Run key", f"{hname}\\{sub}", n, str(v))
                            i += 1
                except OSError:
                    continue
        folders = [os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"),
                   os.path.join(os.environ.get("PROGRAMDATA", ""), r"Microsoft\Windows\Start Menu\Programs\StartUp")]
        for folder in folders:
            try:
                for item in Path(folder).iterdir():
                    if item.name.lower() != "desktop.ini":
                        add("Startup folder", folder, item.name, str(item))
            except OSError:
                continue
        try:
            out = subprocess.run(["schtasks", "/query", "/fo", "CSV", "/v"], capture_output=True,
                                 text=True, timeout=45, errors="replace")
            rows = list(csv.reader(io.StringIO(out.stdout)))
            hdr = next((r for r in rows if r and r[0].strip('"') and len(r) > 8), None)
            t_idx = hdr.index("TaskName") if hdr and "TaskName" in hdr else 1
            c_idx = hdr.index("Task To Run") if hdr and "Task To Run" in hdr else 8
            for row in rows:
                if len(row) <= max(t_idx, c_idx) or row[t_idx] == "TaskName":
                    continue
                tname, cmd = row[t_idx], row[c_idx]
                if tname.lower().startswith("\\microsoft\\") or cmd in ("N/A", ""):
                    continue
                add("Scheduled task", "Task Scheduler", tname, cmd)
        except (OSError, subprocess.SubprocessError):
            self.warn("Could not enumerate scheduled tasks (schtasks unavailable or denied).")

    def _persist_unix(self, add) -> None:
        home = Path.home()
        # cron
        try:
            out = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10)
            if out.returncode == 0:
                self._cron_lines(out.stdout, "user crontab", add, system=False)
        except (OSError, subprocess.SubprocessError):
            pass
        cron_files = [Path("/etc/crontab")] + (list(Path("/etc/cron.d").glob("*")) if Path("/etc/cron.d").is_dir() else [])
        for f in cron_files:
            try:
                self._cron_lines(f.read_text(errors="replace"), str(f), add, system=True)
            except OSError:
                continue
        # shell rc injections
        for rc in (".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile", ".zshenv"):
            f = home / rc
            try:
                for i, line in enumerate(f.read_text(errors="replace").splitlines(), 1):
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    extra = []
                    if re.search(r"\bnohup\b|\bdisown\b|/dev/(tcp|udp)/", s):
                        extra.append(Flag("bg_exec", "Backgrounded / network-redirect command in shell rc", 20))
                    if analyze_command(s) or extra:
                        add("Shell rc file", f"{f}:{i}", rc, s, extra)
            except OSError:
                continue
        # systemd user services, XDG autostart, launch agents
        for d, pat, src in [(home / ".config/systemd/user", "*.service", "systemd user service"),
                            (home / ".config/autostart", "*.desktop", "XDG autostart")]:
            if d.is_dir():
                for f in d.glob(pat):
                    try:
                        txt = f.read_text(errors="replace")
                    except OSError:
                        continue
                    m = re.search(r"^(?:ExecStart|Exec)=(.+)$", txt, re.M)
                    add(src, str(f), f.name, m.group(1) if m else "")
        if IS_MAC:
            for d in (home / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")):
                if d.is_dir():
                    for f in d.glob("*.plist"):
                        try:
                            pl = plistlib.loads(f.read_bytes())
                        except Exception:
                            continue
                        args = pl.get("ProgramArguments") or [pl.get("Program", "")]
                        add("Launch agent/daemon", str(f), pl.get("Label", f.name), " ".join(map(str, args)))

    @staticmethod
    def _cron_lines(text: str, where: str, add, system: bool) -> None:
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or re.match(r"^[A-Za-z_]+=", s):
                continue
            if s.startswith("@"):
                fields, cmd = s.split(None, 1) if len(s.split(None, 1)) == 2 else (s, "")
                extra = [Flag("reboot", "Runs at every boot (@reboot)", 5)] if fields == "@reboot" else []
                if system:  # system crontabs carry a user field
                    cmd = cmd.split(None, 1)[-1] if " " in cmd else cmd
            else:
                n = 6 if system else 5
                parts = s.split(None, n)
                if len(parts) <= n:
                    continue
                fields, cmd, extra = " ".join(parts[:5]), parts[n], []
            add("Cron job", where, fields[:24], cmd, extra)


# ---------------------------------------------------------------- rendering
def risk_text(level: str, score: int) -> str:
    return f"[{LEVEL_STYLE[level]}]{level} ({score})[/]"


def render_processes(results: list[ProcResult]) -> None:
    t = Table(title="Process Inspection", show_lines=True, expand=True)
    for col, kw in [("PID", {"justify": "right", "no_wrap": True}), ("Process", {}),
                    ("Executable Path", {"overflow": "fold"}), ("PPID", {"justify": "right"}),
                    ("Network", {}), ("Risk", {"no_wrap": True}), ("Heuristic Flags", {})]:
        t.add_column(col, **kw)
    for r in results:
        t.add_row(str(r.pid), r.name, r.exe or "[dim]n/a[/]", str(r.ppid or ""),
                  ("[red]" + r.net_status + "[/]") if r.net_status.startswith("EXTERNAL") else r.net_status,
                  risk_text(r.level, r.score),
                  "\n".join(f"- {f.desc}" for f in r.flags) or "[dim]-[/]")
    console.print(t)


def render_persistence(entries: list[PersistEntry]) -> None:
    t = Table(title="Persistence Audit", show_lines=True, expand=True)
    for col in ("Mechanism", "Location", "Name", "Command", "Risk", "Flags"):
        t.add_column(col, overflow="fold")
    for e in entries:
        t.add_row(e.source, e.location, e.name, e.command[:200], risk_text(e.level, e.score),
                  "\n".join(f"- {f.desc}" for f in e.flags) or "[dim]-[/]")
    console.print(t)


def render_detail(r: ProcResult) -> None:
    created = datetime.fromtimestamp(r.create_time).isoformat(" ", "seconds") if r.create_time else "n/a"
    body = (f"[bold]PID:[/] {r.pid}   [bold]PPID:[/] {r.ppid}   [bold]User:[/] {r.username}\n"
            f"[bold]Started:[/] {created}\n[bold]Exe:[/] {r.exe}\n"
            f"[bold]Cmdline:[/] {' '.join(r.cmdline)[:500]}\n[bold]SHA-256:[/] {r.sha256 or 'n/a'}\n"
            f"[bold]External peers:[/] {', '.join(r.connections) or 'none'}\n\n"
            + "\n".join(f"[{LEVEL_STYLE[level_for(f.points)]}]+{f.points:<3}[/] {f.desc}" for f in r.flags))
    console.print(Panel(body, title=f"{r.name} - {risk_text(r.level, r.score)}", expand=False))


# ---------------------------------------------------------------- actions
def terminate_process(r: ProcResult) -> None:
    """Terminate only after layered, explicit confirmation."""
    if r.pid in (0, 1, 4, os.getpid(), os.getppid()) or r.name.lower() in PROTECTED_NAMES:
        console.print(f"[bold red]Refused:[/] {r.name} (PID {r.pid}) is a protected/critical process.")
        return
    try:
        p = psutil.Process(r.pid)
        if p.name() != r.name or (r.create_time and abs(p.create_time() - r.create_time) > 1):
            console.print("[red]PID no longer matches the scanned process (PID reuse?). Re-scan first.[/red]")
            return
    except psutil.NoSuchProcess:
        console.print("[yellow]Process already exited.[/yellow]")
        return
    except psutil.AccessDenied:
        console.print("[red]Access denied. Re-run with Administrator/root privileges.[/red]")
        return
    render_detail(r)
    console.print("[bold yellow]Warning:[/] Terminating a process can cause data loss or instability. "
                  "Termination does NOT remove persistence entries or the binary.")
    if not Confirm.ask(f"Terminate {r.name} (PID {r.pid})?", default=False):
        return
    if Prompt.ask(f"Type the PID ({r.pid}) to confirm").strip() != str(r.pid):
        console.print("Confirmation mismatch - cancelled.")
        return
    try:
        p.terminate()
        p.wait(timeout=5)
        console.print("[green]Process terminated.[/green]")
    except psutil.TimeoutExpired:
        console.print("[yellow]Process ignored terminate().[/yellow]")
        if Confirm.ask("Force kill (SIGKILL / TerminateProcess)?", default=False):
            try:
                p.kill()
                console.print("[green]Process killed.[/green]")
            except psutil.Error as exc:
                console.print(f"[red]Kill failed: {exc}[/red]")
    except psutil.Error as exc:
        console.print(f"[red]Failed: {exc}[/red]")


def build_report(results, persist, scanner: Scanner, admin: bool) -> dict:
    counts = {lv: 0 for lv in LEVELS[1:]}
    for item in [*results, *persist]:
        if item.level in counts:
            counts[item.level] += 1
    return {
        "tool": "keylogger-detector", "version": VERSION,
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": {"hostname": socket.gethostname(), "platform": platform.platform(),
                 "python": platform.python_version(), "elevated": admin},
        "summary": {"processes_scanned_flagged": len([r for r in results if r.score]),
                    "persistence_entries": len(persist), "risk_counts": counts,
                    "allowlisted_skipped": scanner.skipped_allowlisted,
                    "access_denied": scanner.denied},
        "warnings": scanner.warnings,
        "processes": [{**{k: v for k, v in asdict(r).items() if k != "flags"},
                       "flags": [asdict(f) for f in r.flags]} for r in results if r.score],
        "persistence": [{**{k: v for k, v in asdict(e).items() if k != "flags"},
                         "flags": [asdict(f) for f in e.flags]} for e in persist],
        "disclaimer": "Heuristic indicators only; verify findings before acting.",
    }


def export_report(report: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    try:
        os.chmod(path, 0o600)  # reports contain command lines
    except OSError:
        pass
    console.print(f"[green]Report written to {path}[/green]")


# ---------------------------------------------------------------- commands
def cmd_scan(args) -> int:
    console.print(Panel.fit(f"[bold]Keylogger Detection Tool[/] v{VERSION}\n"
                            "Defensive endpoint triage - run only on systems you own or are authorized to assess.",
                            border_style="cyan"))
    admin = is_admin()
    if not admin:
        console.print("[yellow]Not running as Administrator/root: other users' and system processes, "
                      "their input-device handles and some sockets will be invisible. "
                      "Results may be incomplete.[/yellow]")
    allow = Allowlist(Path(args.allowlist))
    scanner = Scanner(allow, args.check_signatures, args.no_network)
    with console.status("Auditing persistence mechanisms..."):
        persist = [] if args.skip_persistence else scanner.scan_persistence()
    with console.status("Analyzing running processes..."):
        results = scanner.scan_processes(persist)

    min_rank = LEVELS.index(args.min_risk.capitalize())
    shown_p = [r for r in results if (args.all or r.score) and LEVELS.index(r.level) >= min_rank]
    shown_e = [e for e in persist if (args.all or e.score) and LEVELS.index(e.level) >= min_rank]

    def refresh() -> None:
        if shown_p:
            render_processes(shown_p)
        else:
            console.print("[green]No processes met the reporting threshold.[/green]")
        if not args.skip_persistence:
            render_persistence(shown_e) if shown_e else console.print(
                "[green]No suspicious persistence entries found.[/green]")

    refresh()
    if scanner.denied:
        console.print(f"[yellow]{scanner.denied} process(es) could not be fully inspected (access denied).[/yellow]")
    for w in scanner.warnings:
        console.print(f"[yellow]Note:[/] {w}")
    console.print(f"[dim]Allowlisted entries skipped: {scanner.skipped_allowlisted}[/dim]")

    report = build_report(results, persist, scanner, admin)
    if args.json:
        export_report(report, Path(args.json))

    if args.interactive:
        by_pid = {r.pid: r for r in results}
        while True:
            raw = Prompt.ask("\n[bold]Action[/] - [cyan]d[/] <pid> details | [cyan]t[/] <pid> terminate | "
                             "[cyan]a[/] <pid> allowlist | [cyan]e[/] export | [cyan]r[/] redraw | [cyan]q[/] quit",
                             default="q").split()
            if not raw:
                continue
            act, pid = raw[0].lower(), (int(raw[1]) if len(raw) > 1 and raw[1].isdigit() else None)
            if act == "q":
                break
            if act == "r":
                refresh()
            elif act == "e":
                export_report(report, Path(Prompt.ask("Output path", default="keylogger_report.json")))
            elif act in ("d", "t", "a") and pid in by_pid:
                r = by_pid[pid]
                if act == "d":
                    render_detail(r)
                elif act == "t":
                    terminate_process(r)
                else:
                    if not r.exe:
                        console.print("[red]No executable path known; cannot allowlist safely.[/red]")
                        continue
                    if Confirm.ask(f"Mark {r.name} ({r.exe}) as trusted? Only do this for verified software", default=False):
                        allow.add(r.name, r.exe, r.sha256 or sha256_file(r.exe), "added interactively", False)
                        shown_p[:] = [x for x in shown_p if x.pid != pid]
                        console.print(f"[green]Added to {allow.path}[/green]")
            else:
                console.print("[red]Unknown action or PID not in results.[/red]")

    worst = max([LEVELS.index(x.level) for x in [*results, *persist]] or [0])
    return 2 if worst >= LEVELS.index("High") else 0


def cmd_allow(args) -> int:
    allow = Allowlist(Path(args.allowlist))
    try:
        p = psutil.Process(args.pid)
        exe, name = p.exe(), p.name()
    except psutil.NoSuchProcess:
        console.print("[red]No such process.[/red]")
        return 1
    except psutil.AccessDenied:
        console.print("[red]Access denied reading that process.[/red]")
        return 1
    sha = sha256_file(exe)
    entry = allow.add(name, exe, sha, args.note or "", args.name_only)
    if args.name_only:
        console.print("[yellow]Name-only entries match any binary with this name; prefer path+hash.[/yellow]")
    console.print(f"[green]Added to {allow.path}:[/green] {json.dumps(entry)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("scan", "allow", "-h", "--help", "--version"):
        argv.insert(0, "scan")
    ap = argparse.ArgumentParser(prog="keylogger-detector",
                                 description="Defensive keylogger/spyware indicator scanner.")
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd")
    sc = sub.add_parser("scan", help="Scan processes, network and persistence")
    sc.add_argument("--allowlist", default=str(DEFAULT_ALLOWLIST), help="Path to allowlist JSON")
    sc.add_argument("--json", metavar="FILE", help="Export forensic report to JSON")
    sc.add_argument("--min-risk", default="low", choices=["low", "medium", "high", "critical"])
    sc.add_argument("--all", action="store_true", help="Show all processes/entries, even score 0")
    sc.add_argument("-i", "--interactive", action="store_true", help="Interactive review menu")
    sc.add_argument("--skip-persistence", action="store_true")
    sc.add_argument("--no-network", action="store_true")
    sc.add_argument("--check-signatures", action="store_true",
                    help="Windows: verify Authenticode signature of flagged processes (slow)")
    al = sub.add_parser("allow", help="Add a running process to the allowlist")
    al.add_argument("--pid", type=int, required=True)
    al.add_argument("--note", default="")
    al.add_argument("--name-only", action="store_true", help="Trust by name only (less safe)")
    al.add_argument("--allowlist", default=str(DEFAULT_ALLOWLIST))
    args = ap.parse_args(argv)
    try:
        return cmd_scan(args) if args.cmd == "scan" else cmd_allow(args)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/yellow]")
        return 130


if __name__ == "__main__":
    sys.exit(main())

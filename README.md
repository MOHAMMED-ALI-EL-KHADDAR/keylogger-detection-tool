# Keylogger Detection Tool

Defensive, cross-platform (Windows / Linux / macOS) CLI for **blue-team endpoint triage**. It looks for *indicators* of keystroke logging and spyware by correlating process anomalies, input-API access, outbound network activity and persistence mechanisms. It contains **no input-capture code**.

> Use only on systems you own or are explicitly authorized to assess. Output is heuristic: a flag is a lead to investigate, not proof of compromise, and a clean scan is not proof of absence.

## Install

```bash
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```
Python 3.10+. `pefile` (Windows) is optional but enables hook-API detection.

## Usage

```bash
python main.py scan                               # scan, show anything with risk >= Low
python main.py scan --min-risk high               # only High/Critical
python main.py scan --json report.json            # export forensic report
python main.py scan -i                            # interactive review (details / allowlist / terminate)
python main.py scan --all                         # include score-0 processes
python main.py scan --skip-persistence --no-network
python main.py scan --check-signatures            # Windows: Authenticode check on flagged procs (slow)
python main.py allow --pid 4242 --note "AutoHotkey, verified"   # trust by name+path+SHA-256
```

**Exit codes:** `0` nothing High/Critical, `2` at least one High/Critical finding (useful in scripts), `130` interrupted.

## Risk scoring

Flags add points per process (cap 100): **Low** 1-24, **Medium** 25-49, **High** 50-79, **Critical** 80+.

| Flag | Pts | Meaning |
|---|---|---|
| `typosquat` | 40 | Name imitates a system process (`svch0st.exe`, `winlog0n.exe`) via leetspeak or near-identical spelling |
| `masquerade` | 45 | System-process name (`svchost`, `lsass`, `sshd`...) running outside the OS directory |
| `unusual_dir` | 15-30 | Runs from temp / `%APPDATA%` / `%PROGRAMDATA%` / Public / `/tmp` / `/dev/shm` |
| `exe_deleted` | 35 | Binary deleted from disk while still running (Linux) |
| `hidden` | 15 | Hidden file attribute (Windows) or dot-file/dot-directory (Unix) |
| `input_device` | 35 | Process holds `/dev/input/*` open (Linux) |
| `hook_api` | 25 | PE imports `SetWindowsHookEx*`, `GetAsyncKeyState`, `GetKeyboardState`, `RegisterRawInputDevices`, `GetRawInputData` (Windows + pefile) |
| `input_lib` | 5 | Loads input libraries; only checked on already-suspicious processes |
| `ext_conn` / `odd_port` / `bad_port` | 15 / 8 / 25 | Outbound connection to a public IP / non-standard port / port common in RAT/C2/IRC use |
| `exfil_correlation` | 30 | Input monitoring **and** external connection in the same process |
| `persistence_linked` | 20 | Binary is referenced by a flagged autostart entry |
| `unsigned` | 20 | Authenticode status not `Valid` (`--check-signatures`) |

Network flags only apply to processes that already have another flag. Otherwise every browser would score.

## Detection heuristics

### API hooking / input access
User-space keyloggers commonly use a small set of OS facilities:
- **Windows:** global low-level hooks (`SetWindowsHookEx` with `WH_KEYBOARD_LL`/`WH_KEYBOARD`), polling (`GetAsyncKeyState`, `GetKeyboardState`), or Raw Input (`RegisterRawInputDevices`, `GetRawInputData`). The tool reads each running executable's PE **import table**. Nearly all GUI programs load `user32.dll`, so a loaded module alone is only a 5-point hint.
- **Linux:** reading `/dev/input/event*` (requires root or the `input` group). The tool inspects `/proc/<pid>/fd` directly, because `psutil.open_files()` skips character devices.
- **macOS:** event taps are gated by privacy permissions and are not reliably visible from user space; this tool does not score them. Use the persistence and process heuristics there, and review *System Settings > Privacy & Security > Input Monitoring*.

Limits: dynamically resolved APIs (`GetProcAddress`), packed binaries, injected threads, X11/Wayland-level capture, and kernel/firmware loggers evade import inspection. Hardware loggers are out of scope.

### Behavioral correlation
A process that is (a) in an unusual location or impersonating a system name **and** (b) able to observe input **and** (c) connected to a public IP is far more notable than any one signal. The `exfil_correlation` flag encodes (b)+(c); the other flags contribute to (a). Sockets come from `psutil.net_connections(kind="inet")`, with a per-process fallback when privileges are lacking.

### Persistence vectors audited
| OS | Locations |
|---|---|
| Windows | `HKCU`/`HKLM` `...\Windows\CurrentVersion\Run` and `RunOnce` (+ WOW6432Node), user and all-users Startup folders, Scheduled Tasks (`schtasks`; `\Microsoft\` tasks skipped) |
| Linux | user crontab, `/etc/crontab`, `/etc/cron.d`, `~/.bashrc` `~/.zshrc` `~/.profile` `~/.bash_profile` `~/.zprofile` `~/.zshenv`, `~/.config/systemd/user/*.service`, `~/.config/autostart/*.desktop` |
| macOS | cron and shell rc files as above, `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons` |

Autostart commands are flagged for unusual directories, obfuscation / download-and-run patterns (encoded PowerShell, `mshta`, `curl | sh`, `LD_PRELOAD`...), keylogging tool keywords, typosquatted targets, and missing targets. Shell rc files only report lines that trip a heuristic.

Relevant MITRE ATT&CK techniques: [T1056.001 Keylogging](https://attack.mitre.org/techniques/T1056/001/), [T1547.001 Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/), [T1053 Scheduled Task/Job](https://attack.mitre.org/techniques/T1053/), [T1546.004 Unix Shell Configuration Modification](https://attack.mitre.org/techniques/T1546/004/), [T1543 Create or Modify System Process](https://attack.mitre.org/techniques/T1543/), [T1036.005 Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/).

## Privileges

Run as **Administrator** (Windows) or **root** (`sudo`) for full visibility. Without elevation:
- other users' and protected processes return `AccessDenied` (counted and reported, never fatal);
- `/dev/input` handles of other users' processes are invisible (Linux);
- the system-wide socket table may be unavailable (macOS typically requires root).

The tool prints a warning when not elevated. It is **read-only** except for the optional, confirmed `terminate` action and writing the allowlist/report files.

## False-positive management

Legitimate AutoHotkey scripts, game overlays, screen readers, remote-support tools and accessibility software legitimately hook input. Verify them, then allowlist:

```bash
python main.py allow --pid <PID> --note "why this is trusted"
```
Entries live in `allowlist.json` (next to `main.py`, or `--allowlist PATH`); see `allowlist.example.json`. An entry matches when **all** fields it specifies match: `name`, `path`, `sha256`.

- Prefer **path + SHA-256** (default). A software update changes the hash, so re-verify and re-add.
- `--name-only` is accepted but weak: malware can copy a trusted name.
- Allowlisted processes are skipped entirely (count shown in the summary), so keep the file tight and under change control.
- Use `--min-risk medium` to cut noise from single weak signals.

## Safe termination

In `-i` mode: `t <pid>` shows the full detail, then requires **(1)** a yes/no confirmation and **(2)** typing the PID. It refuses PID 0/1/4, itself, its parent, and a list of critical OS processes; it re-checks name and start time to avoid PID-reuse mistakes; `kill()` needs a separate confirmation. Terminating does not remove persistence or the binary. Preserve evidence (report, hash, copy of the binary) first.

## JSON report

`--json` writes `generated_utc`, host info (incl. whether elevated), summary counts, warnings, flagged `processes` (PID, PPID, exe, cmdline, user, SHA-256, flags with points) and all `persistence` entries. File mode is set to `0600` on Unix because command lines can contain secrets.

## Limitations

- User-space, point-in-time snapshot; a rootkit can hide from the same APIs this tool uses.
- Typosquat detection compares against a built-in list of common system process names, not a full catalog.
- Signature verification is Windows-only and opt-in.
- Scheduled-task parsing uses `schtasks` CSV output; non-English Windows may fall back to column positions.

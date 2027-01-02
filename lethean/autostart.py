"""Auto-run on OS login (v0.4.42): the server starts with the OS user session.

Owner rules (2026-12-22, README -> "Auto-run on OS login"):
  * honest status + ONE enable/disable button;
  * every artifact is a plain, inspectable file in the user's home folder —
    open it, read it, delete it; nothing hidden, nothing privileged;
  * all three OSes first-class, Linux first (owner daily-drives Fedora):
      - Linux  XDG autostart  ~/.config/autostart/lethean.desktop   (default)
               systemd USER   ~/.config/systemd/user/lethean.service (headless mode)
      - macOS  LaunchAgent    ~/Library/LaunchAgents/com.lethean.server.plist
      - Windows Run key       HKCU\\...\\Run  + a generated .cmd launcher in the data dir
  * owner-selectable behaviour: "also open a browser tab on start" vs
    "start the server quietly" (LTHEAN_OPEN_BROWSER=1/0 — run.py does the
    opening; headless systemd mode is always quiet, there is no desktop);
  * machine setting: stored like privacy consent (profile 'global'), never
    per-profile, and reversible in one click.

Design notes:
  * Status = artifact existence. No daemons are probed, no PIDs tracked — the
    OS decides what actually starts at login; this module only manages files.
  * All content builders are PURE (paths + env in, text out) so regressions
    can verify them without touching a real home folder; every path resolver
    takes an injectable `home`/`data_dir` for the same reason.
  * Enabling never starts the server: if an instance is already running, a
    second one would hit the B21 instance lock and exit — that is the intended,
    harmless behaviour, and the Settings card says so out loud.
"""
import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

# ------------------------------------------------------------------ platform

def platform_key() -> str:
    p = sys.platform
    if p.startswith("linux"):
        return "linux"
    if p == "darwin":
        return "macos"
    if p in ("win32", "cygwin"):
        return "windows"
    return "other"


def options(pk: str | None = None) -> dict:
    """What this platform supports — drives the Settings UI honestly."""
    pk = pk or platform_key()
    if pk == "linux":
        return {"supported": True, "modes": ["xdg", "systemd"],
                "default_mode": "xdg",
                "systemd_available": bool(shutil.which("systemctl"))}
    if pk == "macos":
        return {"supported": True, "modes": ["launchd"], "default_mode": "launchd",
                "systemd_available": False}
    if pk == "windows":
        return {"supported": True, "modes": ["runkey"], "default_mode": "runkey",
                "systemd_available": False}
    return {"supported": False, "modes": [], "default_mode": None,
            "systemd_available": False}


# ------------------------------------------------------- what the entry runs

ENV_PASSTHROUGH = ("PORT", "LTHEAN_DATA_DIR", "LTHEAN_BROWSER", "LTHEAN_UA",
                   "LTHEAN_NO_KEYRING")


def launch_env(open_browser: bool) -> dict:
    """The environment the artifact must reproduce: the settings that change
    what the server does, plus the browser-opening switch. Only variables that
    are actually set are carried — the artifact never invents configuration."""
    env = {k: os.environ[k] for k in ENV_PASSTHROUGH if os.environ.get(k)}
    env["LTHEAN_OPEN_BROWSER"] = "1" if open_browser else "0"
    return env


def python_and_script() -> tuple[str, str, str]:
    """(python executable, run.py path, project root) — the exact command the
    artifact will run. sys.executable is what the current server runs on."""
    root = Path(__file__).resolve().parent.parent
    py = sys.executable or "python3"
    return py, str(root / "run.py"), str(root)


# ------------------------------------------------------------------- Linux

def xdg_desktop_path(home=None) -> Path:
    return Path(home) / ".config" / "autostart" / "lethean.desktop"


def systemd_unit_path(home=None) -> Path:
    return Path(home) / ".config" / "systemd" / "user" / "lethean.service"


def _q(s: str) -> str:
    """Quote a path for desktop-entry / shell use (spaces survive)."""
    return '"' + str(s).replace('"', '\\"') + '"'


def xdg_desktop_content(py: str, script: str, root: str, env: dict) -> str:
    lines = [
        "[Desktop Entry]",
        "Type=Application",
        "Name=Lethean",
        "Comment=Lethean privacy server",
        "Exec=" + _q(py) + " " + _q(script),
        "Path=" + _q(root),
    ]
    for k, v in sorted(env.items()):
        lines.append("Environment=" + _q(f"{k}={v}"))
    lines += ["Terminal=false", "X-GNOME-Autostart-enabled=true", ""]
    return "\n".join(lines)


def systemd_unit_content(py: str, script: str, root: str, env: dict) -> str:
    lines = [
        "[Unit]",
        "Description=Lethean privacy server",
        "After=network.target",
        "",
        "[Service]",
        "Type=simple",
        "WorkingDirectory=" + root,
    ]
    for k, v in sorted(env.items()):
        # headless mode is always quiet: force the switch regardless of the
        # saved preference — there is no desktop session to open a tab on.
        if k == "LTHEAN_OPEN_BROWSER":
            v = "0"
        lines.append(f"Environment={k}={v}")
    lines += [
        "ExecStart=" + py + " " + script,
        "Restart=on-failure",
        "RestartSec=5",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ]
    return "\n".join(lines)


# ------------------------------------------------------------------- macOS

PLIST_LABEL = "com.lethean.server"


def launchd_plist_path(home=None) -> Path:
    return Path(home) / "Library" / "LaunchAgents" / (PLIST_LABEL + ".plist")


def launchd_plist_content(py: str, script: str, root: str, env: dict) -> str:
    from xml.sax.saxutils import escape
    env_xml = "".join(f"<key>{escape(k)}</key><string>{escape(str(v))}</string>"
                      for k, v in sorted(env.items()))
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>Label</key><string>{PLIST_LABEL}</string>
<key>ProgramArguments</key>
<array><string>{escape(py)}</string><string>{escape(script)}</string></array>
<key>WorkingDirectory</key><string>{escape(root)}</string>
<key>EnvironmentVariables</key>
<dict>{env_xml}</dict>
<key>RunAtLoad</key><true/>
</dict>
</plist>
"""


# ----------------------------------------------------------------- Windows

RUNKEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUNKEY_NAME = "Lethean"


def runkey_launcher_path(data_dir) -> Path:
    return Path(data_dir) / "autostart" / "start-lethean.cmd"


def runkey_launcher_content(py: str, script: str, root: str, env: dict) -> str:
    lines = ["@echo off", "cd /d " + _q(root)]
    for k, v in sorted(env.items()):
        lines.append(f'set "{k}={v}"')
    lines.append(f'{_q(py)} {_q(script)}')
    lines.append("")
    return "\r\n".join(lines)


# ------------------------------------------------------------------ status

def status(home=None, data_dir=None) -> dict:
    pk = platform_key()
    opt = options(pk)
    out = {"os": pk, **opt, "enabled": False, "mode": None, "artifact": None,
           "command": None, "notes": []}
    py, script, root = python_and_script()
    out["command"] = f"{py} {script}"
    if not opt["supported"]:
        out["notes"].append("unsupported-platform")
        return out
    home = Path(home) if home else Path.home()
    if pk == "linux":
        if xdg_desktop_path(home).exists():
            out.update(enabled=True, mode="xdg", artifact=str(xdg_desktop_path(home)))
        elif systemd_unit_path(home).exists():
            out.update(enabled=True, mode="systemd", artifact=str(systemd_unit_path(home)))
            if not shutil.which("systemctl"):
                out["notes"].append("systemd-missing")
    elif pk == "macos":
        p = launchd_plist_path(home)
        if p.exists():
            out.update(enabled=True, mode="launchd", artifact=str(p))
    elif pk == "windows":
        p = runkey_launcher_path(data_dir or Path("lethean-data"))
        if p.exists():
            out.update(enabled=True, mode="runkey", artifact=str(p))
    return out


# ----------------------------------------------------------------- actions

def _systemctl(args: list[str]) -> tuple[bool, str]:
    if not shutil.which("systemctl"):
        return False, "systemctl not available"
    try:
        r = subprocess.run(["systemctl", "--user", *args],
                           capture_output=True, text=True, timeout=15)
        return r.returncode == 0, (r.stderr or r.stdout).strip()[:300]
    except Exception as e:  # noqa: BLE001 — honest failure, never a crash
        return False, str(e)[:300]


def enable(mode: str | None = None, open_browser: bool | None = None,
           home=None, data_dir=None, saved: dict | None = None) -> dict:
    """Write the artifact for the chosen mode (default: the saved/OS default).
    Removes any OTHER artifact of this platform first, so there is always at
    most one. Never starts the server. Returns the new status + notes."""
    pk = platform_key()
    opt = options(pk)
    if not opt["supported"]:
        raise ValueError(f"auto-run is not supported on {pk}")
    saved = saved or {}
    mode = mode or saved.get("mode") or opt["default_mode"]
    if mode not in opt["modes"]:
        raise ValueError(f"unknown mode {mode!r} for {pk}")
    open_browser = bool(open_browser if open_browser is not None
                        else saved.get("open_browser", False))
    if mode == "systemd":
        open_browser = False  # headless is always quiet (unit forces it too)
    home = Path(home) if home else Path.home()
    py, script, root = python_and_script()
    env = launch_env(open_browser)
    notes = []
    _remove_artifacts(pk, home, data_dir)
    if pk == "linux":
        if mode == "xdg":
            p = xdg_desktop_path(home)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(xdg_desktop_content(py, script, root, env), encoding="utf-8")
        else:
            p = systemd_unit_path(home)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(systemd_unit_content(py, script, root, env), encoding="utf-8")
            ok, msg = _systemctl(["daemon-reload"])
            if not ok:
                notes.append(f"daemon-reload: {msg}")
            ok, msg = _systemctl(["enable", "lethean.service"])
            if not ok:
                notes.append("enable-service: " + msg)
            else:
                notes.append("service-enabled (starts at next login; the server "
                             "was NOT started now — an already-running instance "
                             "keeps serving)")
    elif pk == "macos":
        p = launchd_plist_path(home)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(launchd_plist_content(py, script, root, env), encoding="utf-8")
        ET.parse(p)  # fail loudly here rather than at login time
    else:  # windows
        dd = Path(data_dir) if data_dir else Path("lethean-data")
        p = runkey_launcher_path(dd)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(runkey_launcher_content(py, script, root, env), encoding="utf-8")
        try:
            import winreg  # noqa: PLC0415 — Windows only
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNKEY_PATH, 0,
                                winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, RUNKEY_NAME, 0, winreg.REG_SZ, f'"{p}"')
        except ImportError:
            notes.append("registry-write-skipped (not on Windows)")
    st = status(home, data_dir)
    st["notes"] = notes
    st["saved"] = {"mode": mode, "open_browser": open_browser}
    return st


def _remove_artifacts(pk: str, home, data_dir=None) -> list[str]:
    removed = []
    home = Path(home) if home else Path.home()
    paths = []
    if pk == "linux":
        paths = [xdg_desktop_path(home), systemd_unit_path(home)]
    elif pk == "macos":
        paths = [launchd_plist_path(home)]
    elif pk == "windows":
        paths = [runkey_launcher_path(data_dir or Path("lethean-data"))]
    for p in paths:
        try:
            p.unlink(missing_ok=True)
            removed.append(str(p))
        except OSError:
            pass
    if pk == "linux" and systemd_unit_path(home).parent.exists():
        _systemctl(["disable", "lethean.service"])
    if pk == "windows":
        try:
            import winreg  # noqa: PLC0415
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNKEY_PATH, 0,
                                winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, RUNKEY_NAME)
        except (ImportError, OSError):
            pass
    return removed


def disable(home=None, data_dir=None) -> dict:
    pk = platform_key()
    removed = _remove_artifacts(pk, Path(home) if home else Path.home(), data_dir)
    st = status(home, data_dir)
    st["notes"] = [f"removed: {r}" for r in removed]
    return st


# ---------------------------------------------------- browser-tab behaviour

def open_browser_when_ready(port: int, host: str = "127.0.0.1") -> None:
    """LTHEAN_OPEN_BROWSER=1 (set by the autostart artifact): wait for the
    server to answer, then open the app in the default browser. Daemon thread —
    never blocks or crashes the server; a quiet failure is fine (the user can
    always open the tab themselves)."""
    import threading
    import urllib.request
    import webbrowser

    url = f"http://{host if host not in ('0.0.0.0', '::') else '127.0.0.1'}:{port}"

    def _wait_then_open():
        for _ in range(75):  # ~15s at 200ms — cold starts included
            try:
                urllib.request.urlopen(url + "/api/version", timeout=1)
                webbrowser.open(url)
                return
            except Exception:  # noqa: BLE001 — not up yet (or no browser)
                time.sleep(0.2)

    threading.Thread(target=_wait_then_open, daemon=True,
                     name="lethean-open-browser").start()

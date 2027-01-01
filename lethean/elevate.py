"""Elevated probe helper — run by the OS privilege-escalator, never by users.

`python -m lethean.elevate TOKEN PORT` is what pkexec (Linux), doas/sudo
(BSD), osascript-with-administrator-privileges (macOS) and PowerShell
Start-Process -Verb RunAs (Windows UAC) execute when the user clicks the
"elevate" button in the This-device card. It:

  1. runs the FIXED probe in lethean.devinfo.ports_full() — every listening
     port with all process names (needs root/Admin to see other users'),
  2. POSTs the JSON result back to the already-running unprivileged server at
     127.0.0.1:PORT/api/network/elevated-result, carrying the one-shot TOKEN
     the server generated for this request,
  3. exits.

Design constraints (owner: open source only, no proprietary tools, app must
not run elevated):
  * The elevated command contains NO user input — token is hex, port is an
    int, the probe function is fixed in this codebase. Nothing is interpolated
    into a shell beyond our own quoted argv (see server._elevate_launch).
  * The result endpoint only accepts the exact token it issued, once, from
    127.0.0.1 — a random local process cannot forge or replay results.
  * If escalation is unavailable or the user cancels the OS prompt, the
    server times out and keeps showing the honest unprivileged data.
  * stdlib only (urllib) — the elevated process must not depend on the venv's
    httpx being importable under a different interpreter.
"""
from __future__ import annotations

import json
import sys
import urllib.request


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: python -m lethean.elevate TOKEN PORT", file=sys.stderr)
        return 2
    token, port_s = argv[1], argv[2]
    if not token or not port_s.isdigit():
        print("bad token/port", file=sys.stderr)
        return 2
    payload: dict = {"token": token}
    try:
        from lethean import devinfo
        payload["ports"] = devinfo.ports_full()
    except Exception as e:  # noqa: BLE001 — report the failure honestly
        payload["error"] = f"{type(e).__name__}: {e}"[:300]
    req = urllib.request.Request(
        f"http://127.0.0.1:{int(port_s)}/api/network/elevated-result",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST")
    try:
        urllib.request.urlopen(req, timeout=10)
        return 0
    except Exception as e:  # noqa: BLE001
        print(f"could not deliver result to the app: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

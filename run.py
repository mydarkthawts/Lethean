"""Entry point: python run.py  (or: PORT=9000 python run.py)"""
import atexit
import os
import signal

# B21: claim the data-dir instance lock BEFORE importing lethean.server —
# importing it constructs the module-level Store, which immediately unseals
# the DB and replaces the shared .live.db work copy. A lock taken after that
# would arrive too late: the stomp has already happened. The OS releases the
# flock when this process dies (even SIGKILL), so a crashed instance never
# blocks the next start — there is no stale-lock cleanup. Multiple PROFILES
# live inside the one store and are unaffected; only a second PROCESS on the
# same data dir is refused (clear message, exit 1, no data file touched).
from lethean import DEFAULT_PORT  # noqa: E402  — single defining port constant
from lethean.instance_lock import acquire_instance_lock  # noqa: E402

_instance_lock_fd = acquire_instance_lock()  # SystemExit(1) on refusal

import uvicorn  # noqa: E402
from lethean.server import store  # noqa: E402


def _ensure_watch_browser():
    """Owner rule (2026-12-30): dependencies must be ready in the first go — no
    feature may wall the user behind a manual install mid-flow. playwright is a
    hard requirement now; its Chromium build downloads once, here, in the
    background, and every attempt lands in the activity trail (Settings → Logs).
    Quiet when the engine is already present; the daemon thread never blocks
    startup and a failure only ever costs the watch features their window until
    the next start."""
    import subprocess
    import sys
    import threading

    def _run():
        try:
            r = subprocess.run([sys.executable, "-m", "playwright", "install", "chromium"],
                               capture_output=True, text=True, timeout=1800)
        except Exception as e:  # noqa: BLE001 — a broken check must never break the app
            try:
                store.add_activity("system", "CHECK", "/watch-browser", 500)
            except Exception:  # noqa: BLE001
                pass
            print(f"[startup] watch-browser check error: {e}")
            return
        try:
            store.add_activity("system", "CHECK", "/watch-browser",
                               200 if r.returncode == 0 else 500)
        except Exception:  # noqa: BLE001
            pass
        out = (r.stdout or "") + (r.stderr or "")
        if r.returncode != 0:
            tail = [ln for ln in out.splitlines() if ln.strip()]
            print(f"[startup] watch browser engine missing: "
                  f"{tail[-1] if tail else 'unknown error'} — watch/prefill/verify "
                  "windows need it; reinstall requirements if this persists")
        elif "ownload" in out:
            print("[startup] watch browser engine installed (one-time download)")

    threading.Thread(target=_run, daemon=True, name="watch-browser-setup").start()


_ensure_watch_browser()


def _auto_lock():
    """On exit, seal the database back to disk if it was left unlocked."""
    try:
        if store.is_unlocked():
            store.lock()
    except Exception as e:  # noqa: BLE001 — best effort on shutdown
        print(f"[shutdown] auto-lock failed: {e}")


atexit.register(_auto_lock)


# S6: SIGTERM during startup — before uvicorn installs its own graceful-shutdown
# handler (which ends in the same atexit lock) — must still seal the work copy.
def _on_term(_signum, _frame):
    _auto_lock()
    os._exit(0)


signal.signal(signal.SIGTERM, _on_term)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", str(DEFAULT_PORT)))
    # v0.4.42 auto-run: the OS-login artifact sets LTHEAN_OPEN_BROWSER=1 when
    # the owner chose "also open a browser tab on start" — wait for the server
    # to answer, then open the app. Daemon thread; quiet failure is fine.
    if os.environ.get("LTHEAN_OPEN_BROWSER") == "1":
        from lethean.autostart import open_browser_when_ready
        open_browser_when_ready(port)
    # S5 fix (2026-12-17, decision D1: loopback-only): the UI has NO authentication,
    # so binding beyond loopback would expose /api/nuke, /api/export and deletion jobs
    # to the network. The server also enforces a loopback Host allowlist (S3).
    # Only set HOST to a non-loopback value behind your own auth/reverse proxy.
    host = os.environ.get("HOST", "127.0.0.1")
    print(f"\n  Lethean is running:  http://{host}:{port}\n")
    uvicorn.run("lethean.server:app", host=host, port=port, log_level="warning")

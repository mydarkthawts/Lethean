"""Visible-browser handoff sessions (owner-approved 2026-12-24, round 23).

When a webflow connector meets a challenge wall or a login wall, the flow
cannot continue headless and the owner must pass the control themselves.
Instead of the paste-the-cookie ritual, a VISIBLE browser window opens on the
host (the same fallback chain as every other browser moment: bundled Chromium
-> system Chrome -> Firefox); the owner passes the captcha / login / 2FA with
their own hand — the control is never circumvented — and then the session's
cookies are harvested into the connector config so the automated flow can
continue headless. Watching is the default because a window nobody can see
cannot be passed; users who never want a window keep the cookie-paste path.

Threading rule (learned the hard way, round 23): playwright's sync API is
bound to the thread that created it (greenlets), so the worker thread owns
the browser and every touch on it — harvest included — happens there. The UI
thread only posts commands ("harvest", "close") into a queue the worker
polls and answers; nothing browser-shaped ever crosses threads.

Sessions are in-process only: nothing about the harvested cookie leaves this
machine except through the connector's own probes/flows.
"""
from __future__ import annotations

import threading
import time
import uuid

from .brokers_browser import _launch
from .webflow import CHALLENGE_RE

_SESSIONS: dict[str, dict] = {}
_LOCK = threading.Lock()
_TIMEOUT_S = 600   # generous: humans read, type 2FA, argue with captchas
_CMD_WAIT_S = 20   # how long the UI thread waits for the worker to answer


def _set(sid: str, **kw):
    with _LOCK:
        if sid in _SESSIONS:
            _SESSIONS[sid].update(kw)


def get(sid: str) -> dict | None:
    with _LOCK:
        s = _SESSIONS.get(sid)
        return dict(s) if s else None


def _cmd(sid: str, cmd: str):
    """Post a command for the worker thread and wait for its answer."""
    with _LOCK:
        s = _SESSIONS.get(sid)
        if not s:
            return None
        s["cmd"] = cmd
        s["cmd_result"] = None
    for _ in range(_CMD_WAIT_S * 4):
        with _LOCK:
            s = _SESSIONS.get(sid)
            if not s:
                return {"err": "session closed"}
            res = s.get("cmd_result")
        if res is not None:
            return res
        time.sleep(0.25)
    return {"err": "handoff worker did not answer in time"}


def _worker(sid: str, url: str, headed: bool):
    """Own thread + own playwright instance; the owner interacts in the window."""
    browser = None
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = _launch(pw, headless=not headed)
            ctx = browser.new_context()
            page = ctx.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=30000)
            _set(sid, status="waiting", started=time.time())
            deadline = time.time() + _TIMEOUT_S
            while time.time() < deadline:
                with _LOCK:
                    s = _SESSIONS.get(sid)
                    st = s.get("status") if s else None
                    cmd = s.get("cmd") if s else None
                if st != "waiting":
                    break  # harvested or cancelled from the UI thread
                if cmd == "harvest":
                    try:
                        jars = [c for c in ctx.cookies() if c.get("value")]
                        if not jars:
                            raise RuntimeError(
                                "handoff session holds no cookies yet — finish "
                                "the login/challenge in the window first")
                        header = "; ".join(f"{c['name']}={c['value']}"
                                           for c in jars)
                        _set(sid, cmd=None, cmd_result={"ok": header})
                    except Exception as e:  # noqa: BLE001 — honest failure
                        _set(sid, cmd=None, cmd_result={"err": str(e)[:200]})
                elif cmd == "close":
                    try:
                        browser.close()
                    except Exception:  # noqa: BLE001
                        pass
                    _set(sid, cmd=None, cmd_result={"ok": "closed"})
                    break
                time.sleep(0.5)
                body = ""
                try:
                    body = page.content()[:20000]
                except Exception:  # noqa: BLE001 — window closed mid-poll
                    break
                if not CHALLENGE_RE.search(body):
                    _set(sid, ready=True)  # wall cleared: harvest is safe now
            else:
                _set(sid, status="timeout")
    except Exception as e:  # noqa: BLE001 — honest failure, never a crash
        _set(sid, status="failed", detail=f"{type(e).__name__}: {str(e)[:160]}")
    finally:
        if browser is not None:
            try:
                browser.close()
            except Exception:  # noqa: BLE001
                pass


def start(platform: str, url: str, headed: bool = True) -> dict:
    with _LOCK:
        sid = uuid.uuid4().hex[:12]
        _SESSIONS[sid] = {"platform": platform, "url": url, "headed": headed,
                          "status": "starting", "ready": False, "detail": "",
                          "cmd": None, "cmd_result": None}
    threading.Thread(target=_worker, args=(sid, url, headed),
                     daemon=True, name=f"handoff-{sid}").start()
    return {"id": sid, **dict(_SESSIONS[sid])}


def harvest(sid: str) -> str:
    """Cookie header of the handoff session, computed on the worker thread."""
    res = _cmd(sid, "harvest")
    if res is None:
        raise RuntimeError("no such handoff session")
    if res.get("err"):
        raise RuntimeError(res["err"])
    return res["ok"]


def close(sid: str, status: str):
    """Ask the worker to close the browser (its thread), then drop the session."""
    if not get(sid):
        return None
    _cmd(sid, "close")
    with _LOCK:
        return _SESSIONS.pop(sid, None)

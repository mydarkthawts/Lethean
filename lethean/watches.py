"""Persistent visible-browser watch windows — one lifecycle for two callers.

Roadmap #5 (brokers) and #1 (adults tier-3) both need the same thing: a
VISIBLE in-app Chromium on a page, carrying the app's outbound identity, that
stays open until the owner closes it (or the process exits). Keeping the
sessions in one module means one place to audit the lifecycle: identity
context, banner dismissal, the caller's fill hook, the owning thread that
closes the browser, and the exit-time join.

Sessions are in-memory (one per key) and die with the process — nothing here
is written to disk, so backups never carry them.
"""
from __future__ import annotations

import threading
import time

WATCH_SESSIONS: dict[str, dict] = {}


def is_open(key: str) -> bool:
    return bool((WATCH_SESSIONS.get(key) or {}).get("alive"))


def ensure_open(key: str, url: str, prepare) -> tuple[dict, bool]:
    """Open a visible window on `url` (or return the live one). `prepare(page,
    sess)` runs in the owning thread after goto + banner dismissal — it may
    store a fill report in sess["autofill"]. Never submits anything: the
    final click always stays a human. Returns (session, already_open)."""
    sess = WATCH_SESSIONS.get(key)
    if sess and sess.get("alive"):
        return sess, True
    sess = {"alive": True, "error": None, "thread": None, "autofill": None,
            "steps": []}
    WATCH_SESSIONS[key] = sess

    def _run():
        from playwright.sync_api import sync_playwright
        try:
            with sync_playwright() as pw:
                from .brokers_browser import _launch, _dismiss_banners
                from .browser import user_agent
                browser = _launch(pw, False)
                # same outbound identity as a real submit (naming regression guard)
                ctx = browser.new_context(user_agent=user_agent(),
                                          viewport={"width": 1366, "height": 900},
                                          locale="en-US")
                page = ctx.new_page()
                page.set_default_timeout(20_000)
                step(sess, "launched")
                page.goto(url, wait_until="domcontentloaded", timeout=45000)
                step(sess, "loaded")
                _dismiss_banners(page)
                step(sess, "banners")
                try:
                    prepare(page, sess)
                except Exception as e:  # noqa: BLE001 — the window stays usable
                    sess["autofill"] = {"found": False, "reason": str(e)[:200]}
                rep = sess.get("autofill")
                if rep is not None:
                    step(sess, "autofill",
                         found=bool(rep.get("found")),
                         inputs=rep.get("inputs"),
                         reason=rep.get("reason"))
                while sess.get("alive"):
                    time.sleep(0.4)
                browser.close()
        except Exception as e:  # window died on its own — status surfaces it
            sess["alive"] = False
            sess["error"] = str(e)[:200]

    sess["thread"] = threading.Thread(target=_run, daemon=True)
    sess["thread"].start()
    return sess, False


def step(sess: dict, ev: str, **detail) -> None:
    """Append one event to the session's live timeline (roadmap: broker-watch
    live automation preview). Pure in-memory; the UI polls status() and renders
    the steps as they happen. Events are data — the UI owns their wording."""
    sess.setdefault("steps", []).append({"ev": ev, "t": round(time.time(), 1),
                                         **detail})


def close(key: str) -> None:
    """Idempotent: the owning thread closes the browser within ~0.4 s."""
    sess = WATCH_SESSIONS.get(key)
    if sess:
        sess["alive"] = False


def status(key: str) -> dict:
    sess = WATCH_SESSIONS.get(key) or {}
    return {"open": bool(sess.get("alive")), "error": sess.get("error"),
            "autofill": sess.get("autofill"), "captcha": sess.get("captcha"),
            "steps": list(sess.get("steps") or [])}


def cleanup() -> None:
    """App-exit hook: stop every window and give the owning threads a beat to
    close their browsers so no visible Chromium outlives the process."""
    for s in list(WATCH_SESSIONS.values()):
        s["alive"] = False
    for s in list(WATCH_SESSIONS.values()):
        th = s.get("thread")
        if th is not None and th.is_alive():
            th.join(timeout=3)

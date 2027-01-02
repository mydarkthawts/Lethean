"""lethean/assist_browser.py — the app-wide bot-wall contingency ladder (round 63).

ONE place owns the two-phase fallback every scraper shares:

  phase 1  HEADLESS real-browser retry — silent and fast; passes
           fingerprint-style walls.
  phase 2  VISIBLE assist — when phase 1 still sees a wall, a persistent-profile
           VISIBLE window opens and waits for the user to clear the check (the
           round-24 pattern: a manual-intervention fallback). Clearances live in
           lethean-data/browsers/assist — clear a check once and later scans
           never meet it again.

Consumers (roadmap #1 policy: NO scraper may silently headless-fail):
  * platforms/searchengines.py — SERP queries, incl. browser-only engines
  * footprint.py               — engine web_search fallback
  * any future scraper — call BrowserAssist.fetch(), don't reinvent the ladder

Why this module exists (owner reports, rounds 60-63):
  * round 60 shipped a headless-only retry whose progress messages promised a
    window that never appeared.
  * round 62 added the visible window but its wall detection was regex-on-
    content only: it matched bare `recaptcha` script references (false wall on
    cleared pages) and missed status-code walls (Ecosia's 403 "Ecosia Firewall").
  * round 62's poll loop treated ANY page.content() exception as "window
    closed" — but after the user clears a check the page REDIRECTS, and
    Playwright raises transient errors mid-navigation. The scan gave up at the
    exact moment the user succeeded.
  * the one-assist-per-SCAN budget meant one engine's timeout denied every
    other engine its window (ecosia never popped up after google timed out).

This module fixes all four: multi-signal wall detection (URL markers + challenge
phrases + HTTP status), navigation-tolerant polling, per-engine one-shot budget,
and the window persists across engines within a scan.

Guards (app-wide, identical everywhere):
  LTHEAN_NO_BROWSER_FALLBACK=1  -> the ladder is disabled entirely (offline harness)
  LTHEAN_HEADLESS=1             -> phase 2 suppressed (round-50 rule: automation
                                   and test runs never flash a window)
  LTHEAN_ASSIST_WAIT=N          -> phase-2 fuse in seconds (default 120)
  LTHEAN_ASSIST_DEBUG=1         -> dumps every polled url+html to
                                   /tmp/lethean-assist-debug/ for diagnosis
                                   (this is how a cleared page's real shape gets
                                   captured — the owner clears, we learn)
"""
from __future__ import annotations

import os
import re
import time
from urllib.parse import urlparse

# -- wall detection ------------------------------------------------------------
# URL markers: definitive challenge paths. google's /sorry/ is THE case in point:
# the URL says wall even if a cleared redirect hasn't landed yet.
_WALL_URL_MARKERS = ("/sorry/", "/recaptcha/", "/challenge-platform",
                     "/cdn-cgi/challenge", "/account/login/captcha")
# Challenge phrases a real SERP never emits. Deliberately EXCLUDES bare
# "recaptcha"/"grecaptcha" (script references survive on cleared pages — the
# round-62 false-wall source) and bare "captcha" (help articles mention it).
_WALL_PHRASE_RE = re.compile(
    r"unusual traffic|detected unusual|verify you are human|are you a robot|"
    r"i'm not a robot|i am not a robot|checking your browser|just a moment|"
    r"cf-chl|challenge-platform|turnstile|please enable javascript|"
    r"attention required|ecosia firewall|access denied from your|"
    r"this page is blocked|security checkpoint",
    re.I)


def is_wall(url: str = "", html: str = "", status: int | None = None) -> bool:
    """Multi-signal wall test. ANY signal is a wall:
      * HTTP status >= 400 (Ecosia's 403 firewall page, Cloudflare 403s, ...)
      * a challenge URL path (/sorry/, /recaptcha/, cdn-cgi/challenge, ...)
      * a challenge phrase in the body
    A cleared page that still carries recaptcha SCRIPTS is not a wall."""
    if status is not None and status >= 400:
        return True
    u = (url or "").lower()
    if any(m in u for m in _WALL_URL_MARKERS):
        return True
    return bool(html and _WALL_PHRASE_RE.search(html))


# httpx-side error strings worth escalating (same vocabulary the SE connector
# classifies, minus its CSE-specific carve-out which stays there).
_WALL_ERROR_RE = re.compile(
    r"HTTP (?:401|403|429|503)|captcha|challenge|unusual traffic|"
    r"bot check|js-only|javascript is required|access denied|forbidden",
    re.I)


def is_wall_error(msg: str) -> bool:
    """Does this fetch error look like a bot wall worth a browser retry?"""
    return bool(msg and _WALL_ERROR_RE.search(msg))


# -- the ladder ------------------------------------------------------------------
_ASSIST_POLL_S = 3
_SETTLE_MS = 2000       # round 64: let a just-cleared SERP finish rendering
_NO_INTERACTION_CAP_S = 20  # round 64: cap on pages with NOTHING to clear by hand
_DEBUG_DIR = "/tmp/lethean-assist-debug"
# A challenge the user can actually act on: captcha/turnstile iframe, checkbox,
# button or form. Cloudflare's non-interactive "Just a moment..." spinner has
# none of these (owner live scan, round 64: ecosia burned the full 120 s fuse on
# a page with zero interactive elements — nothing to clear, ever).
_INTERACTIVE_RE = re.compile(
    r'<iframe[^>]+(captcha|recaptcha|challenge|turnstile)|type=["\']?checkbox'
    r'|<button|<form|g-recaptcha|h-captcha|cf-turnstile|hcaptcha', re.I)


class _WindowClosed(Exception):
    pass


class _Timeout(Exception):
    pass


class BrowserAssist:
    """Two-phase bot-wall contingency, owned in ONE place for the whole app.

    Usage (any scraper):

        assist = BrowserAssist()
        try:
            rows = assist.fetch(url, parse_fn, engine="google")
        except RuntimeError as e:
            ...honest degradation (the caller decides the note)...
        finally:
            assist.close()   # at scan end

    `parse_fn(html, url)` returns the caller's result rows. One instance per
    scan; the visible browser (once opened) is reused across engines/queries so
    a cleared clearance carries, and scan-end close() shuts it down.
    """

    def __init__(self):
        self._pw = None
        self._headless = None      # phase-1 browser
        self._hpage = None         # phase-1 page
        self._ctx = None           # phase-2 persistent context
        self._vpage = None         # phase-2 visible page
        self._window_open = False  # a visible browser exists and is usable
        self._window_closed_by_user = False
        self._failed_engines: set[str] = set()  # one assist per engine per scan

    # -- public ----------------------------------------------------------------
    def fetch(self, url: str, parse_fn, *, engine: str | None = None,
              progress=None) -> list:
        """Two-phase fetch. Returns parse_fn(html, url). Raises RuntimeError
        when the wall persists (callers degrade honestly)."""
        if os.environ.get("LTHEAN_NO_BROWSER_FALLBACK") == "1":
            raise RuntimeError("browser fallback disabled in this run")
        key = engine or (urlparse(url).netloc or "browser")
        # phase 2 already open? reuse it — clearances from earlier engines carry
        if self._window_open:
            return self._fetch_visible(key, url, parse_fn, progress)
        if key in self._failed_engines or self._window_closed_by_user:
            raise RuntimeError(self._skip_reason(key))
        # phase 1: headless
        page = self._headless_page()
        resp = page.goto(url, timeout=30_000, wait_until="domcontentloaded")
        status = getattr(resp, "status", None)
        page.wait_for_timeout(1500)  # let the SERP settle (lazy results)
        html = page.content()
        if not is_wall(page.url, html, status):
            return parse_fn(html, page.url)
        # headless still walled -> escalate (unless suppressed / already failed)
        if os.environ.get("LTHEAN_HEADLESS") == "1":
            raise RuntimeError("challenge still on screen after the browser retry")
        return self._fetch_visible(key, url, parse_fn, progress)

    def close(self):
        try:
            if self._ctx:
                self._ctx.close()
        except Exception:  # noqa: BLE001 — teardown never raises
            pass
        self._ctx = None
        self._vpage = None
        self._window_open = False
        try:
            if self._headless:
                self._headless.close()
        except Exception:  # noqa: BLE001
            pass
        self._headless = None
        self._hpage = None
        try:
            if self._pw:
                self._pw.stop()
        except Exception:  # noqa: BLE001
            pass

    # -- internals --------------------------------------------------------------
    def _skip_reason(self, key: str) -> str:
        if self._window_closed_by_user:
            return ("assist window was closed — browser checks skipped for "
                    "this scan (run the scan again to retry)")
        return (f"{key}: user assist already attempted this scan — skipping "
                f"(a free Custom Search key avoids google's wall)"
                if key == "google" else
                f"{key}: user assist already attempted this scan — skipping")

    def _headless_page(self):
        if self._hpage is None:
            from playwright.sync_api import sync_playwright
            from .brokers_browser import _launch, browser_available
            from .browser import user_agent
            ok, why = browser_available()
            if not ok:
                raise RuntimeError(f"browser engine not ready: {why[:60]}")
            self._pw = sync_playwright().start()
            self._headless = _launch(self._pw, headless=True)
            # the app's configured browser identity — a human-like UA, not
            # "HeadlessChrome" (owner directive: always look human)
            self._hpage = self._headless.new_page(user_agent=user_agent())
        return self._hpage

    def _open_visible(self):
        from playwright.sync_api import sync_playwright
        from .brokers_browser import _launch_persistent, browser_available
        from .browser import user_agent
        ok, why = browser_available()
        if not ok:
            raise RuntimeError(f"browser engine not ready: {why[:60]}")
        if self._pw is None:
            self._pw = sync_playwright().start()
        data_dir = os.environ.get("LTHEAN_DATA_DIR") or "lethean-data"
        profile = os.path.join(data_dir, "browsers", "assist")
        os.makedirs(profile, exist_ok=True)
        # one process may hold a profile at a time — drop any stale context first
        if self._ctx:
            try:
                self._ctx.close()
            except Exception:  # noqa: BLE001
                pass
            self._ctx = None
        self._ctx = _launch_persistent(self._pw, profile, user_agent=user_agent())
        self._vpage = self._ctx.pages[0] if self._ctx.pages else self._ctx.new_page()
        self._window_open = True

    def _fetch_visible(self, key: str, url: str, parse_fn, progress=None) -> list:
        fuse = _assist_fuse()
        if key in self._failed_engines or self._window_closed_by_user:
            raise RuntimeError(self._skip_reason(key))
        if self._vpage is None or not self._window_open:
            if progress:
                progress(f"{key}: still blocked — opening a visible window; "
                         f"complete the check there (waiting up to {fuse}s)")
            self._open_visible()
        page = self._vpage
        try:
            resp = page.goto(url, timeout=30_000, wait_until="domcontentloaded")
            status = getattr(resp, "status", None)
            page.wait_for_timeout(2000)
            cur_url, html = page.url, page.content()
        except Exception as e:  # noqa: BLE001
            if page.is_closed():
                self._window_closed_by_user = True
                self._window_open = False
                raise RuntimeError("assist window was closed") from e
            raise RuntimeError(f"navigation failed: {type(e).__name__}") from e
        if not is_wall(cur_url, html, status):
            return parse_fn(html, cur_url)
        # walled: poll for the user's clear. NAVIGATION-TOLERANT (round 62's
        # bug: after the user clears, the page redirects and content() raises
        # transiently — giving up there missed the successful clear).
        # Round 64: pages with NO interactive challenge (Cloudflare's
        # non-interactive "Just a moment..." spinner) get a short cap — waiting
        # the full fuse on a page with nothing to clear is waste. If a real
        # challenge appears (checkbox/captcha/turnstile), the cap extends to the
        # full fuse so the user still gets their 120 s.
        cap = fuse if _INTERACTIVE_RE.search(html) else min(fuse, _NO_INTERACTION_CAP_S)
        waited = 0
        while waited < cap:
            time.sleep(_ASSIST_POLL_S)
            waited += _ASSIST_POLL_S
            try:
                if page.is_closed():
                    self._window_closed_by_user = True
                    self._window_open = False
                    raise _WindowClosed()
                cur_url, html = page.url, page.content()
            except _WindowClosed:
                raise RuntimeError("assist window was closed before the check "
                                   "was completed")
            except Exception:  # noqa: BLE001 — mid-redirect: keep polling
                continue
            self._debug_dump(key, cur_url, html, f"poll-{waited}")
            if _INTERACTIVE_RE.search(html) and cap < fuse:
                cap = fuse  # a real challenge appeared — full fuse from now on
            if not is_wall(cur_url, html):
                # Round 64 (owner live scan): the clear JUST landed and the SERP
                # renders via JS — the first read after clear had ONE external
                # link (a script). Settle, re-read, and only then hand off; a
                # re-challenge after settle keeps the loop waiting.
                try:
                    page.wait_for_timeout(_SETTLE_MS)
                    u2, h2 = page.url, page.content()
                    if is_wall(u2, h2):
                        continue
                    cur_url, html = u2, h2
                except Exception:  # noqa: BLE001 — settle read failed: use what we have
                    pass
                if progress:
                    progress(f"{key}: check cleared — continuing")
                return parse_fn(html, cur_url)
        # timeout: this engine is done FOR THIS SCAN; the window stays open so
        # other engines can still use it (closed at scan end by close()).
        self._failed_engines.add(key)
        self._debug_dump(key, cur_url, html, "timeout")
        raise RuntimeError(f"check not completed within {cap}s"
                           + (" — no interactive challenge on the page; this "
                              "block may not be clearable by hand"
                              if cap < fuse else "")
                           + (" — the free Custom Search key (SE settings) "
                              "avoids this wall" if key == "google" else ""))

    def _debug_dump(self, key: str, url: str, html: str, phase: str):
        if os.environ.get("LTHEAN_ASSIST_DEBUG") != "1":
            return
        try:
            os.makedirs(_DEBUG_DIR, exist_ok=True)
            import datetime as _dt
            stamp = _dt.datetime.now().strftime("%H%M%S")
            safe = re.sub(r"[^a-z0-9]+", "-", key.lower())[:20]
            path = os.path.join(_DEBUG_DIR, f"{safe}-{stamp}-{phase}.html")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(f"<!-- url: {url} -->\n<!-- phase: {phase} -->\n")
                fh.write(html or "")
        except Exception:  # noqa: BLE001 — debugging must never break a scan
            pass


def _assist_fuse() -> int:
    try:
        return int(os.environ.get("LTHEAN_ASSIST_WAIT", "120"))
    except ValueError:
        return 120

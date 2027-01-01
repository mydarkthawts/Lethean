"""Web-flow connectors — sites with no public API, automated like a logged-in browser.

Owner directive 2026-12-24 (scrape-and-automate roadmap, wave 1): frictionless
consolidated cleanup means a site without an official API gets a browser-driven
connector, not a guidance card. The pattern:

  1. paste the session cookie header from a real browser (include cf_clearance
     when the site is Cloudflare-challenged — the Quora connector's rule);
  2. ``status()`` probes the account page over httpx with those cookies;
  3. ``delete_item()`` drives a headless browser (``brokers_browser._launch``:
     chromium -> system chrome -> firefox) through the site's own deletion UI —
     the same clicks a human makes — and verifies the site's own success marker.

Safety rails: a destructive click is never retried; a Cloudflare challenge or a
changed selector degrades to an honest ``FlowError`` naming site and step, never
a silent success. Flows are tested against a local mock server
(``tools/regression_webflow.py``); the battery never touches a live site.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone

from .brokers_browser import _launch
from .platforms.base import Connector, Item

CHALLENGE_RE = re.compile(
    # Cloudflare/Turnstile markers plus the hCaptcha splash eBay puts in front of
    # its privacy portal (vetted 2026-12-24, round 22: a real logged-out browser
    # GET of ocswf.ebay.com/data-deletion lands on /splashui/captcha with an
    # hCaptcha widget — the wall must be named as a challenge, not mislabelled
    # "not logged in").
    r"cf_chl|just a moment|verify you are human|challenge-platform|cdn-cgi/challenge"
    r"|please verify yourself|hcaptcha|splashui/captcha",
    re.I)


def challenge_detail(text: str) -> str:
    """Name the wall actually in front of us (vetted 2026-12-24, round 22).

    eBay's privacy portal sits behind an hCaptcha splash even for a real
    logged-out browser; a Cloudflare wall is a different fix (cf_clearance
    cookie), so the detail must not blame the wrong one."""
    t = (text or "")[:20000].lower()
    if "hcaptcha" in t or "please verify yourself" in t or "splashui/captcha" in t:
        return ("human-verification challenge (hCaptcha) — paste cookies from a "
                "browser session that already passed it")
    return ("Cloudflare challenge — paste cookies that include cf_clearance "
            "from a browser that passed it")


class FlowError(RuntimeError):
    """Honest, user-facing flow failure (challenge wall, changed selector, ...)."""


# -- flow-step factories: pure page actions, testable against a mock server ----

def goto(url: str):
    def step(page):
        page.goto(url, wait_until="domcontentloaded", timeout=30000)
        body = page.content()[:20000]
        if CHALLENGE_RE.search(body):
            raise FlowError(challenge_detail(body))
    return step


def click(pattern: str):
    """Click the first visible control whose accessible name/text matches."""
    def step(page):
        rx = re.compile(pattern, re.I)
        for role in ("button", "link"):
            loc = page.get_by_role(role, name=rx).first
            try:
                if loc.is_visible():
                    loc.click(timeout=10000)
                    return
            except Exception:  # noqa: BLE001 — fall through to the text locator
                pass
        page.locator("a,button", has_text=rx).first.click(timeout=10000)
    return step


def check(pattern: str):
    """Tick the checkbox whose accessible name matches (label text included)."""
    def step(page):
        rx = re.compile(pattern, re.I)
        box = page.get_by_role("checkbox", name=rx).first
        try:
            if box.is_visible():
                box.check(timeout=10000)
                return
        except Exception:  # noqa: BLE001 — fall back to clicking the label text
            pass
        page.locator("label", has_text=rx).first.click(timeout=10000)
        try:
            if not box.is_checked():
                raise FlowError(f"consent control did not tick for {pattern!r}")
        except FlowError:
            raise
        except Exception:  # noqa: BLE001 — no accessible box to verify against
            pass
    return step


def scroll_bottom():
    def step(page):
        page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
    return step


def wait_url(pattern: str):
    def step(page):
        page.wait_for_url(re.compile(pattern, re.I), timeout=20000)
    return step


def wait_text(pattern: str):
    def step(page):
        page.get_by_text(re.compile(pattern, re.I)).first.wait_for(timeout=20000)
    return step


class WebFlowConnector(Connector):
    """Base for cookie-auth, browser-driven deletion flows.

    ``site`` is overridable per test via ``LTHEAN_WF_<NAME>_BASE`` so the
    regression suite can point a connector at a local mock server.
    """

    site = ""
    kinds = ["account"]
    login_hint = ("Log into the site normally, then paste the session cookie header "
                  "(DevTools -> Network -> any request -> Request Headers -> cookie).")
    auth_fields = [("cookie", "Full cookie header (paste from DevTools)")]

    def __init__(self, store, account: str = "default"):
        super().__init__(store, account)
        env = f"LTHEAN_WF_{self.name.upper()}_BASE"
        self.site = (os.environ.get(env) or "").strip().rstrip("/") or type(self).site

    # -- auth probe (httpx; no browser) ---------------------------------------
    def _headers(self) -> dict:
        from .browser import user_agent
        h = {"User-Agent": user_agent(), "Accept-Language": "en-US,en;q=0.9"}
        cookie = (self.config().get("cookie") or "").strip()
        if cookie:
            h["Cookie"] = cookie
        return h

    def _browser_cookies(self) -> list:
        out = []
        for part in (self.config().get("cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out.append({"name": k.strip(), "value": v.strip(), "url": self.site,
                            "secure": True, "sameSite": "Lax"})
        return out

    def status(self) -> dict:
        import httpx
        # Round 48: never-connected webflow connectors don’t touch the network.
        # With no captured cookie the probe can only ever answer “not logged
        # in” — and on a throttled network that answer costs up to the 20 s
        # timeout per site, which dragged /api/platforms out to 2 m 41 s and
        # left Accounts at 0/empty for minutes on every load (owner report).
        # The round-44 live check stays exactly where it matters: a connector
        # WITH captured cookies is still probed, so an expired session keeps
        # reporting honestly instead of false-connecting.
        if not (self.config().get("cookie") or "").strip():
            return {"authenticated": False, "who": "",
                    "detail": "not connected — no cookies captured yet"}
        try:
            with httpx.Client(headers=self._headers(), follow_redirects=True,
                              timeout=20) as c:
                r = c.get(self.account_url())
        except Exception as e:  # noqa: BLE001 — honest degradation, never a crash
            return {"authenticated": False, "who": "",
                    "detail": f"probe failed: {type(e).__name__}"}
        if CHALLENGE_RE.search(r.text[:20000]):
            return {"authenticated": False, "who": "",
                    "detail": challenge_detail(r.text)}
        if not self._logged_in(r):
            return {"authenticated": False, "who": "",
                    "detail": "not logged in — site redirected to its login page"}
        return {"authenticated": True, "who": self.who(r), "detail": ""}

    # -- site hooks -----------------------------------------------------------
    def account_url(self) -> str:
        return self.site + "/"

    def _logged_in(self, r) -> bool:
        raise NotImplementedError

    def who(self, r) -> str:
        return self.display_name

    def list_flow(self) -> dict | None:
        """Round 49: connectors whose deletable items are real content (not the
        whole account) override this with {"url": ..., "js": ...}; the base then
        scrapes the logged-in page in a real headless browser instead of yielding
        the single account item. js runs in-page and returns a list of dicts with
        id/text/url (+ optional created_utc epoch)."""
        return None

    def _scrape_rows(self, lf: dict) -> list:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = _launch(pw, headless=True)
            try:
                ctx = browser.new_context(locale="en-US")
                cookies = self._browser_cookies()
                if cookies:
                    ctx.add_cookies(cookies)
                page = ctx.new_page()
                page.goto(lf["url"], wait_until="domcontentloaded", timeout=30000)
                body = page.content()[:20000]
                if CHALLENGE_RE.search(body):
                    raise FlowError(challenge_detail(body))
                return page.evaluate(lf["js"]) or []
            finally:
                browser.close()

    def list_items(self, f, progress=None):
        lf = self.list_flow()
        if lf:
            emitted = 0
            for row in self._scrape_rows(lf):
                ts = row.get("created_utc")
                item = Item(
                    id=str(row.get("id", "")), platform=self.name,
                    kind=row.get("kind") or (self.kinds[0] if self.kinds else "item"),
                    text=(row.get("text") or "").strip()[:1000],
                    created_at=(datetime.fromtimestamp(float(ts), tz=timezone.utc)
                                if ts else datetime.now(timezone.utc)),
                    url=row.get("url") or self.account_url(),
                    extra=row.get("extra") or {},
                )
                if not item.id:
                    continue
                if f is None or f.matches(item):
                    emitted += 1
                    yield item
                    if progress:
                        progress(emitted)
                    if f.max_items and emitted >= f.max_items:
                        return
            return
        if not self.status()["authenticated"]:
            return
        yield Item(id="account", platform=self.name, kind="account",
                   text=(f"{self.display_name} account — deletion closes the account "
                         "through the site's own UI"),
                   created_at=datetime.now(timezone.utc), url=self.account_url(),
                   extra={"note": "account closure via the site's own deletion UI"})

    # -- browser flow -----------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = _launch(pw, headless=True)
            try:
                ctx = browser.new_context(locale="en-US")
                cookies = self._browser_cookies()
                if cookies:
                    ctx.add_cookies(cookies)
                page = ctx.new_page()
                for label, fn in self.flow_steps(item):
                    try:
                        fn(page)
                    except FlowError:
                        raise
                    except Exception as e:  # noqa: BLE001 — honest step failure
                        raise FlowError(f"{self.display_name}: step '{label}' failed — "
                                        f"{type(e).__name__}: {str(e)[:120]}") from e
            finally:
                browser.close()

    def flow_steps(self, item: Item = None) -> list:
        raise NotImplementedError

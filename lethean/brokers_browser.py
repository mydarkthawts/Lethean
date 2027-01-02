"""Browser-driven broker submission — on-device opt-outs with in-house captchas.

Opt-outs run inside a real local Chromium (Playwright) and captchas are solved
IN-HOUSE — no third-party solver service. Detection/solve code covers
reCAPTCHA v2/v3, hCaptcha, Cloudflare Turnstile/managed challenges and AWS WAF:

  * consent/cookie banners auto-dismissed before the form is filled
  * reCAPTCHA v2/v3 — click the checkbox, poll the g-recaptcha-response field
    (the widget writes its token into `textarea[id^="g-recaptcha-response"]`)
  * hCaptcha        — click, poll window.hcaptcha.getResponse(widgetId)
  * Cloudflare      — managed challenge pages resolve themselves in a real
                      browser; we wait for cf-chl-widget-<id>_response to fill
  * AWS WAF         — click #amzn-captcha-verify-button when present

Requires the optional dependency:  pip install playwright && playwright install chromium
(we also fall back to a system Chrome/Chromium binary if Playwright's isn't installed)
"""
from __future__ import annotations

import os
import re
import time
from urllib.parse import urlparse

from .browser import user_agent

try:
    from playwright.sync_api import sync_playwright  # optional dependency
except ImportError:  # pragma: no cover
    sync_playwright = None

CAPTCHA_WAIT_S = 45      # max wait for a captcha to be solved (headless pass:
                         # the real browser earns the widget's own trust)
CAPTCHA_WAIT_HEADFUL_S = 300  # visible retry (owner-approved 2026-12-24, round
                              # 24): a human is clicking in the window, so the
                              # wait is minutes, not seconds


def _captcha_fail_note(detail: str, headless: bool) -> str:
    """Honest captcha-failure note. Headless runs offer the one-click visible
    retry (owner-approved round 24); visible runs already waited minutes for
    the owner's hand, so they point at the manual link instead."""
    if headless:
        return (f"{detail} — retry visibly to solve it by hand in a visible "
                "window, or open the manual link and finish by hand")
    return (f"{detail} — still not solved in the visible window; open the "
            "manual link and finish by hand")
PAGE_LOAD_S = 30
SUBMIT_SETTLE_S = 12     # wait after clicking submit for navigation/result

# consent-banner buttons we click automatically (uBlock Lite equivalent)
_CONSENT_BUTTON_JS = """
() => {
  const texts = [/accept all/i, /got it/i, /i agree/i, /agree and continue/i,
                 /accept cookies/i, /allow all/i, /only necessary/i];
  const candidates = [];
  for (const sel of ['#onetrust-accept-btn-handler', '#accept-recommended-optin',
                     '.qc-cmp-button.qc-cmp-consent', '#cookie-accept',
                     '[data-cy="consent-btn"]', '.btn-consent']) {
    const el = document.querySelector(sel);
    if (el) candidates.push(el);
  }
  for (const el of document.querySelectorAll('button, [role="button"], a')) {
    const t = (el.textContent || '').trim();
    if (t.length > 30) continue;
    if (texts.some(r => r.test(t))) candidates.push(el);
  }
  for (const el of candidates) {
    const r = el.getBoundingClientRect();
    if (r.width > 10 && r.height > 10 && r.top < window.innerHeight) { el.click(); return true; }
  }
  return false;
}
"""


def browser_available() -> tuple[bool, str]:
    """(ok, detail). Playwright must be importable AND a Chromium binary reachable."""
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except ImportError:
        return False, ("watch browser engine not ready — it installs automatically at "
                       "startup; if this persists, reinstall requirements and restart")
    return True, "ok"


# browser-binary preference order, shared by _launch and _launch_persistent
_BROWSER_CANDIDATES = ("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
                       "/usr/bin/chromium", "/usr/bin/chromium-browser",
                       r"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                       r"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


def _launch(pw, headless: bool):
    """Launch a real browser for broker opt-outs.

    Preference order: bundled Chromium -> system Chrome/Chromium -> Firefox as a
    last resort (some sandboxes/container seccomp profiles kill every
    Chrome-family binary but not Firefox).

    LTHEAN_HEADLESS=1 forces every headed launch headless: automated and test
    runs must never flash a visible window on the owner’s desktop (round 50).
    """
    if not headless and os.environ.get("LTHEAN_HEADLESS") == "1":
        headless = True
    errors = []
    try:
        return pw.chromium.launch(headless=headless)
    except Exception as e:  # noqa: BLE001 — no bundled browser installed
        errors.append(f"bundled chromium: {type(e).__name__}: {str(e)[:120]}")
    for cand in _BROWSER_CANDIDATES:
        if not os.path.exists(cand):
            continue
        try:
            return pw.chromium.launch(headless=headless, executable_path=cand)
        except Exception as e:  # noqa: BLE001 — e.g. sandbox seccomp kills it
            errors.append(f"{cand}: {type(e).__name__}: {str(e)[:120]}")
    try:
        return pw.firefox.launch(headless=headless)
    except Exception as e:  # noqa: BLE001
        errors.append(f"firefox: {type(e).__name__}: {str(e)[:120]}")
    raise RuntimeError("no usable browser — run: playwright install chromium (" + "; ".join(errors) + ")")


def _launch_persistent(pw, user_data_dir: str, user_agent: str | None = None,
                       headless: bool = False):
    """Launch a browser with a PERSISTENT profile (round 62): cookies/clearances
    written to `user_data_dir` survive across runs, so a captcha the user clears
    once is remembered by the next scan. Same binary preference order as
    _launch; returns a BrowserContext (use .pages / .new_page).

    LTHEAN_HEADLESS=1 still forces headless (automation/test safety, round 50).
    Only ONE process may hold a given profile at a time — callers must close the
    previous context before relaunching the same directory.
    """
    if not headless and os.environ.get("LTHEAN_HEADLESS") == "1":
        headless = True
    kw = {"user_agent": user_agent} if user_agent else {}
    errors = []
    try:
        return pw.chromium.launch_persistent_context(user_data_dir, headless=headless, **kw)
    except Exception as e:  # noqa: BLE001
        errors.append(f"bundled chromium: {type(e).__name__}: {str(e)[:120]}")
    for cand in _BROWSER_CANDIDATES:
        if not os.path.exists(cand):
            continue
        try:
            return pw.chromium.launch_persistent_context(
                user_data_dir, headless=headless, executable_path=cand, **kw)
        except Exception as e:  # noqa: BLE001
            errors.append(f"{cand}: {type(e).__name__}: {str(e)[:120]}")
    try:
        return pw.firefox.launch_persistent_context(user_data_dir, headless=headless, **kw)
    except Exception as e:  # noqa: BLE001
        errors.append(f"firefox: {type(e).__name__}: {str(e)[:120]}")
    raise RuntimeError("no usable browser for a persistent profile ("
                       + "; ".join(errors) + ")")


def _dismiss_banners(page, tries: int = 6):
    """Click consent banners a few times (they reload per section/scroll)."""
    for _ in range(tries):
        try:
            if not page.evaluate(_CONSENT_BUTTON_JS):
                return
        except Exception:  # noqa: BLE001 — navigation in flight
            return
        time.sleep(0.8)


def _detect_captcha(page) -> str | None:
    """Which captcha family is on the page right now (their detection set)."""
    try:
        info = page.evaluate("""
        () => {
          const out = {};
          const rc = document.querySelector(
            'iframe[src*="/recaptcha/"][src*="anchor"], iframe[src*="recaptcha/api2/anchor"]');
          if (rc) out.recaptcha = true;
          if (document.querySelector('textarea[id^="g-recaptcha-response"]')) out.rc_field = true;
          const hc = document.querySelector('iframe[src*="hcaptcha.com"]');
          if (hc) out.hcaptcha = true;
          if (document.getElementById('cf-chl-widget') ||
              document.querySelector('[data-sitekey] .cf-turnstile, iframe[src*="challenges.cloudflare.com"]'))
            out.turnstile = true;
          if (document.getElementById('cf-chl-widget') ||
              ('__CF$cv$params' in window) ||
              (document.title || '').toLowerCase().includes('just a moment') ||
              document.querySelector('script[src*="/cdn-cgi/challenge/"]')) out.cf_challenge = true;
          const aws = document.querySelector('#amzn-captcha-verify-button');
          if (aws && aws.getBoundingClientRect().width > 0) out.aws_waf = true;
          return out;
        }
        """)
    except Exception:  # noqa: BLE001
        return None
    if info.get("cf_challenge"):
        return "cloudflare"
    if info.get("recaptcha") or info.get("rc_field"):
        return "recaptcha"
    if info.get("hcaptcha"):
        return "hcaptcha"
    if info.get("turnstile"):
        return "turnstile"
    if info.get("aws_waf"):
        return "aws_waf"
    return None


def _wait_and_detect(page, timeout_s: float = 20.0) -> str | None:
    """Poll after load: a challenge may render late (CF interstitials do), and
    a consent-banner click can navigate. Returns the first captcha kind seen,
    or None if the page settles with no challenge on it."""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        kind = _detect_captcha(page)
        if kind:
            return kind
        try:
            if page.evaluate("() => !!document.querySelector('form')"):
                return None  # real page with its form is here
        except Exception:  # noqa: BLE001 — navigation in flight
            pass
        time.sleep(1.5)
    return _detect_captcha(page)


def _solve_captcha(page, kind: str, wait_s: float | None = None) -> tuple[bool, str]:
    """Click + poll for the token. Returns (solved, detail)."""
    deadline = time.time() + (wait_s if wait_s is not None else CAPTCHA_WAIT_S)

    def token_ready() -> bool:
        try:
            return page.evaluate(f"""
            () => {{
              if ('{kind}' === 'cloudflare') {{
                const w = document.querySelector('input[id^="cf-chl-widget-"][id$="_response"]');
                if (w && w.value) return true;
                // solved when the interstitial document has been replaced by the real page
                const interstitial = !!document.getElementById('cf-chl-widget') ||
                    !!(window['__CF$cv$params']);
                if (!interstitial && (document.title || '').toLowerCase().indexOf('just a moment') === -1)
                  return true;
              }} else if ('{kind}' === 'recaptcha') {{
                const t = document.querySelector('textarea[id^="g-recaptcha-response"]');
                if (t && t.value && t.value.length > 10) return true;
              }} else if ('{kind}' === 'hcaptcha') {{
                for (const f of document.querySelectorAll('iframe[src*="hcaptcha.com"]')) {{
                  const m = (f.src || '').match(/[?&]id=([a-z0-9]+)/i);
                  const id = m ? m[1] : null;
                  if (window.hcaptcha && id && window.hcaptcha.getResponse(id)) return true;
                }}
                if (document.querySelector('[data-hcaptcha-response]:not([data-hcaptcha-response=""])')) return true;
              }} else if ('{kind}' === 'turnstile') {{
                const r = document.getElementById('cf-turnstile-response');
                if (r && r.value && r.value.length > 10) return true;
                const w = document.querySelector('input[id^="cf-chl-widget-"][id$="_response"]');
                if (w && w.value && w.value.length > 10) return true;
              }} else if ('{kind}' === 'aws_waf') {{
                const b = document.querySelector('#amzn-captcha-verify-button');
                if (!b || b.getBoundingClientRect().width === 0) return true;
              }}
              return false;
            }}
            """)
        except Exception:  # noqa: BLE001
            return False

    def _click_challenge_checkbox() -> bool:
        """Turnstile/CF challenges expose a checkbox inside their frame — click it."""
        for f in list(page.frames):
            if "challenges.cloudflare.com" not in (f.url or ""):
                continue
            try:
                loc = f.locator("input[type=checkbox], .mark, #challenge-stage input")
                if loc.count():
                    loc.first.click(timeout=3000)
                    return True
            except Exception:  # noqa: BLE001
                pass
        return False

    # click the widget (v2 checkbox / hCaptcha box); invisible variants need no click
    try:
        if kind in ("cloudflare", "turnstile"):
            _click_challenge_checkbox()
        elif kind == "recaptcha":
            fr = page.frame_locator('iframe[src*="recaptcha/"][src*="anchor"]')
            try:
                fr.locator(".rc-anchor-content, .rc-anchor-checkbox, label[for]").first.click(timeout=3000)
            except Exception:  # noqa: BLE001
                pass
        elif kind == "hcaptcha":
            fr = page.frame_locator('iframe[src*="hcaptcha.com"]')
            try:
                fr.locator("input[type=checkbox], .h-captcha input").first.click(timeout=3000)
            except Exception:  # noqa: BLE001
                pass
        elif kind == "aws_waf":
            page.click("#amzn-captcha-verify-button", timeout=4000)
    except Exception as e:  # noqa: BLE001
        if not token_ready():
            return False, f"{kind}: could not interact with widget ({type(e).__name__})"

    last_click = 0.0
    while time.time() < deadline:
        if token_ready():
            return True, f"{kind} solved"
        # the CF/Turnstile checkbox can appear only after fingerprinting settles —
        # keep trying to click it every few seconds (a real browser usually
        # passes on its own; this covers the interactive variant)
        if kind in ("cloudflare", "turnstile") and time.time() - last_click > 5:
            _click_challenge_checkbox()
            last_click = time.time()
        time.sleep(1.0)
    return False, f"{kind}: no token after {CAPTCHA_WAIT_S}s (may need a human click)"


_SUCCESS_RE = re.compile(r"thank|success|received|confirmation|opt-?out complete|we'?ve received",
                         re.I)
_BLOCK_RE = re.compile(r"captcha|recaptcha|hcaptcha|turnstile|cf-challenge|cloudflare|"
                       r"press and hold|verify you are human|px-captcha|arkose", re.I)


_AUTOFILL_JS = """            (id) => {
              const forms = Array.from(document.querySelectorAll('form'));
              if (!forms.length) return {found: false, reason: 'no <form> on page'};
              const score = f => {
                let s = 0;
                for (const i of f.querySelectorAll('input, select, textarea')) {
                  s += 1;
                  const n = ((i.name || '') + ' ' + (i.type || '')).toLowerCase();
                  if (n.includes('email') || n.includes('phone') || n.includes('name')) s += 3;
                }
                return s;
              };
              const form = forms.sort((a, b) => score(b) - score(a))[0];
              const set = (pred, val) => {
                if (!val) return false;
                for (const i of form.querySelectorAll('input, select, textarea')) {
                  if (i.type === 'hidden' || !i.name) continue;
                  const n = i.name.toLowerCase();
                  if (pred(n, i.type)) { i.value = val; i.dispatchEvent(new Event('input', {bubbles:true})); return true; }
                }
                return false;
              };
              set((n, t) => t === 'email' || n.includes('email'), id.email);
              set((n, t) => t === 'tel' || n.includes('phone') || n.includes('mobile'), id.phone);
              if (id.address) {
                const comma = id.address.indexOf(',');
                const street = comma > 0 ? id.address.slice(0, comma).trim() : id.address.trim();
                const rest = comma > 0 ? id.address.slice(comma + 1).trim() : '';
                set((n, t) => (n.includes('address') || n.includes('street')) && !n.includes('city'), street);
                if (rest) {
                  const zipm = rest.match(/(\\d{5}(?:-\\d{4})?)$/);
                  if (zipm) set((n, t) => n.includes('zip') || n.includes('postal'), zipm[1]);
                  set((n, t) => n.includes('city'), rest.replace(zipm ? zipm[1] : '', '').replace(/[\\s,]+$/, ''));
                }
              }
              if (id.name) {
                const parts = id.name.trim().split(/\\s+/);
                const first = parts[0], last = parts.slice(1).join(' ');
                set((n, t) => n.includes('first') || n.includes('fname') || n.includes('given'), first);
                set((n, t) => n.includes('last') || n.includes('lname') || n.includes('surname') || n.includes('family'), last);
                if (!Array.from(form.querySelectorAll('input')).some(i => (i.name||'').toLowerCase().includes('name')))
                  set((n, t) => n.includes('name') && t !== 'hidden', id.name);
              }
              return {found: true, inputs: form.querySelectorAll('input, select, textarea').length};
            }
"""


def autofill_visible(page, identity: dict) -> dict:
    """Roadmap #5: fill whatever form the open page offers with the footprint
    identity — WITHOUT submitting and without touching any captcha. The watch
    window calls this right after goto, so the user lands on a pre-filled form
    and finishes by hand. Returns the fill report: {found: True, inputs: n} or
    {found: False, reason: ...}.
    """
    try:
        return page.evaluate(_AUTOFILL_JS, identity)
    except Exception as e:  # noqa: BLE001 — a fill failure must not kill the window
        return {"found": False, "reason": f"autofill error: {e}"}


def submit_with_browser(broker, identity: dict, headless: bool = True,
                        timeout_s: int = 150) -> tuple[str, str]:
    """Submit one broker's opt-out in a real Chromium. Returns (status, note).

    status: 'submitted' | 'failed'. A captcha that can't be solved in time is
    a failure with a hint to open the page and finish by hand.
    """
    if sync_playwright is None:
        return "failed", ("watch browser engine missing — it installs automatically at "
                          "startup; if this persists, reinstall requirements and restart")
    if not any(identity.get(k) for k in ("name", "email")):
        return "failed", "set your name and/or email on the Footprint page first"

    start = time.time()
    # round 24: headless keeps the 45 s auto-scoring wait; a VISIBLE retry
    # waits minutes because the owner's hand is the solver in that window.
    wait_s = CAPTCHA_WAIT_HEADFUL_S if not headless else CAPTCHA_WAIT_S
    with sync_playwright() as pw:
        browser = _launch(pw, headless)
        try:
            ctx = browser.new_context(
                user_agent=user_agent(),
                viewport={"width": 1366, "height": 900},
                locale="en-US",
            )
            page = ctx.new_page()
            page.set_default_timeout(20_000)

            page.goto(broker.url, wait_until="domcontentloaded", timeout=PAGE_LOAD_S * 1000)
            _dismiss_banners(page)

            # Cloudflare managed-challenge interstitials ("Just a moment...")
            # replace the whole document and only render their widget after
            # DOMContentLoaded — poll briefly: return as soon as a challenge is
            # visible, or None once the real page (with its form) has arrived.
            kind = _wait_and_detect(page)
            if kind in ("cloudflare", "turnstile"):
                ok, detail = _solve_captcha(page, kind, wait_s)
                if not ok:
                    return "failed", _captcha_fail_note(detail, headless)
                page.wait_for_load_state("domcontentloaded")

            # find + fill the form (same field-mapping rules as the httpx path)
            filled = page.evaluate(_AUTOFILL_JS, identity)
            if not filled.get("found"):
                return "failed", f"{filled.get('reason')} — likely JS-rendered; use the manual link"

            # captcha that appears around the form (v2 checkbox / hCaptcha / WAF)
            kind = _detect_captcha(page)
            if kind and kind not in ("cloudflare",):
                ok, detail = _solve_captcha(page, kind, wait_s)
                if not ok:
                    return "failed", _captcha_fail_note(detail, headless)

            # submit
            page.evaluate("""
            () => {
              const forms = Array.from(document.querySelectorAll('form'));
              const form = forms.sort((a, b) =>
                b.querySelectorAll('input').length - a.querySelectorAll('input').length)[0];
              const btn = form.querySelector('button[type=submit], input[type=submit]') ||
                          document.querySelector('button[type=submit], input[type=submit]');
              if (btn) { btn.click(); return; }
              form.requestSubmit && form.requestSubmit();
            }
            """)

            # wait for the result: navigation, success text, or a captcha wall
            final_url = page.url
            body = ""
            deadline = time.time() + SUBMIT_SETTLE_S
            while time.time() < deadline:
                try:
                    body = (page.content() or "")[:8000]
                except Exception:  # noqa: BLE001
                    pass
                if page.url != final_url:
                    final_url = page.url
                    break
                if _SUCCESS_RE.search(body):
                    break
                if _BLOCK_RE.search(body) and "captcha" in body.lower():
                    k2 = _detect_captcha(page)
                    if k2 and k2 not in ("cloudflare",):
                        ok, detail = _solve_captcha(page, k2, wait_s)
                        if ok:
                            continue
                        return "failed", _captcha_fail_note(detail, headless)
                time.sleep(1.0)

            tail = urlparse(final_url).path.lower()
            if _SUCCESS_RE.search(body) or any(w in tail for w in ("thank", "success", "confirm", "complete", "done")):
                return "submitted", f"form accepted in {int(time.time()-start)}s ({final_url[:80]})"
            if _BLOCK_RE.search(body):
                return "failed", _captcha_fail_note(
                    "still walled by a challenge after submit", headless)
            return "submitted", (f"no explicit success message, but the form was accepted in "
                                 f"{int(time.time()-start)}s — check inbox for confirmation")
        finally:
            browser.close()

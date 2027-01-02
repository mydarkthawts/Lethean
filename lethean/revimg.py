"""Reverse image search, stage 2 (v0.4.28): in-app results via the watch browser.

Stage 1 (v0.2.0) opened an engine in the user's own browser and copied the
image to the clipboard for pasting. Stage 2 keeps the same honesty rules as
the Mojeek leg (M1, v0.4.25): the engine work happens in a HEADED Chromium
page the server owns, the user can click any captcha in it, and we poll for
parseable results — rows the moment they parse, an honest [] when the settled
real page has zero matches, and a RuntimeError only when a wall never clears.

Design notes (the M1 case-study lesson: reuse, don't rebuild):
- The banner-dismiss and launch helpers come from brokers_browser.
- The parsers are PURE functions over HTML, so they are testable without a
  browser and survive markup tweaks: a result card is "an anchor that wraps
  an <img>", plus a data-h/h fallback for Bing-style click-handler cards.
- Per-engine facts (where to navigate, whether an upload box is needed, which
  domains are the engine's own navigation) live in the ENGINES registry —
  adding an engine is one registry entry, nothing else.

Live-probe context (datacenter IP, 2026-12): plain HTTP gets TinEye a 403,
Lens a wall redirect, Bing a marketing landing page and Yandex a JS shell —
which is exactly why this runs through the human window instead of httpx.
"""
import html as _html
import re
import time
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import quote, urlparse

# --------------------------------------------------------------------------- engines
@dataclass(frozen=True)
class Engine:
    key: str
    name: str
    home: str                      # where to navigate when there is no search_url
    needs_file: bool               # True = upload the image bytes via a file input
    own_hosts: tuple               # engine-owned domains — never results (nav/footer)
    search_url: Optional[Callable[[str], str]] = None  # direct results URL (no upload)


ENGINES = {
    "tineye": Engine(
        "tineye", "TinEye", "https://tineye.com/", False, ("tineye.com",),
        # TinEye indexes by URL — no upload needed, the results page IS the search
        search_url=lambda u: "https://tineye.com/search?url=" + quote(u, safe="")),
    "lens": Engine("lens", "Google Lens", "https://lens.google.com/", True,
                   ("google.com", "gstatic.com", "googleusercontent.com")),
    "bing": Engine("bing", "Bing Visual Search", "https://www.bing.com/visualsearch",
                   True, ("bing.com", "microsoft.com", "microsoftonline.com")),
    "yandex": Engine("yandex", "Yandex Images", "https://yandex.com/images/", True,
                     ("yandex.com", "yandex.net", "yandex.by", "ya.ru", "yastatic.net")),
}

# a 200 that is an anti-bot interstitial, not results (superset of the Mojeek wall)
WALL_RE = re.compile(
    r"captcha|are you a robot|unusual traffic|verify (?:you are|that you.?re) human"
    r"|human verification|just a moment|checking your browser|enable javascript"
    r"|access denied|cf-chl", re.I)

_ANCHOR_RE = re.compile(r"<a\b([^>]*)>(.*?)</a>", re.S)
_HREF_RE = re.compile(r'href="([^"]+)"')
# Bing-style click-handler cards carry the real target in h="..." / data-h="..."
_DATAH_RE = re.compile(r'(?:\s|^)data-h="([^"]+)"|(?:\s|^)h="([^"]+)"')
_IMG_SRC_RE = re.compile(r'<img\b[^>]*?(?:data-src|src)="([^"]+)"')
_TAG_RE = re.compile(r"<[^>]+>")

_RESULT_LIMIT = 25


def _clean_text(s: str) -> str:
    s = _TAG_RE.sub(" ", s)
    return re.sub(r"\s+", " ", _html.unescape(s)).strip()


def _on_own_host(host: str, own: tuple) -> bool:
    return any(host == d or host.endswith("." + d) for d in own)


def parse_rows(html_text: str, engine_key: str) -> list:
    """Extract result rows from an engine's results page. PURE — no browser.

    A "result" is an anchor with an absolute http(s) target that either wraps
    an <img> (a result card) or carries a title long enough to not be nav/
    footer boilerplate. Engine-owned hosts, javascript:/mailto:/relative links
    are never results. Rows are deduped by (host, path) and capped."""
    eng = ENGINES[engine_key]
    out, seen = [], set()
    for attrs, inner in _ANCHOR_RE.findall(html_text):
        m = _HREF_RE.search(attrs)
        href = _html.unescape(m.group(1)) if m else ""
        if not href.startswith(("http://", "https://")):
            # Bing-style card: recover the target from data-h="..." / h="..."
            dm = _DATAH_RE.search(attrs)
            href = _html.unescape((dm.group(1) or dm.group(2))) if dm else ""
            if not href.startswith(("http://", "https://")):
                continue
        host = (urlparse(href).netloc or "").lower()
        if not host or _on_own_host(host, eng.own_hosts):
            continue
        has_img = bool(re.search(r"<img\b", inner, re.I))
        title = _clean_text(inner)
        if not has_img and len(title) < 12:
            continue  # nav / footer / social boilerplate
        dedup = (host, urlparse(href).path.rstrip("/"))
        if dedup in seen:
            continue
        seen.add(dedup)
        tm = _IMG_SRC_RE.search(inner)
        thumb = tm.group(1) if tm else ""
        out.append({"engine": engine_key, "title": title[:140] or host,
                    "url": href, "host": host, "thumb": thumb, "snippet": ""})
        if len(out) >= _RESULT_LIMIT:
            break
    return out


# --------------------------------------------------------------------------- poll loop
def poll_results(page, parse, *, engine="engine", settle=12.0, deadline=90.0,
                 sleep=time.sleep, clock=time.monotonic) -> list:
    """Poll an open page until it yields rows, proves a settled zero, or a wall
    never clears (then raise — unfinished is not the same as clean). Mirrors
    _mojeek_search_browser, plus a settle window: JS-heavy engines render an
    empty shell for a while, so 'no wall, no rows' only counts as an honest
    zero after `settle` seconds of a quiet page."""
    t0 = clock()
    last = "the page never finished rendering"
    while clock() - t0 < deadline:
        try:
            html_text = page.content()
        except Exception:  # noqa: BLE001 — navigating/closed mid-poll
            sleep(1.0)
            continue
        rows = parse(html_text)
        if rows:
            return rows
        if WALL_RE.search(html_text):
            last = "the bot wall"
        elif clock() - t0 > settle:
            return []  # settled real page, genuinely nothing — honest empty
        sleep(1.5)
    raise RuntimeError(f"{engine}: {last} never cleared after {deadline:.0f}s")


# --------------------------------------------------------------------------- upload
_FILE_INPUT = 'input[type="file"]'
# Yandex & friends hide the input behind a camera/"search by image" affordance
_POKE_SELECTORS = ('[class*="camera" i], [aria-label*="image" i], '
                   '[aria-label*="Image" i], [title*="image" i], [title*="Image" i]')


def upload_image(page, path, *, sleep=time.sleep, tries=30) -> bool:
    """Wait for a file input (poking the camera affordance a few times), then
    set the image on it. False = the engine changed its layout; the caller
    surfaces that honestly instead of pretending zero results."""
    for i in range(tries):
        try:
            if page.query_selector(_FILE_INPUT):
                page.set_input_files(_FILE_INPUT, path)
                return True
            if i in (2, 10, 20):
                page.click(_POKE_SELECTORS, timeout=1500)
        except Exception:  # noqa: BLE001 — navigation in flight
            pass
        sleep(0.5)
    return False


# --------------------------------------------------------------------------- entry
def run(engine_key: str, image_url: str, image_path: Optional[str], page, **pollkw) -> list:
    """One in-app reverse image search on an already-open Playwright page
    (headed — the server owns the lifecycle, the user owns any captcha).
    Returns rows; raises RuntimeError when a wall never clears or the upload
    box is gone."""
    from .brokers_browser import _dismiss_banners  # same banner logic as opt-outs
    eng = ENGINES[engine_key]
    target = eng.search_url(image_url) if eng.search_url else eng.home
    page.goto(target, timeout=30_000)
    try:
        _dismiss_banners(page)
    except Exception:  # noqa: BLE001 — a banner hiccup must not kill the search
        pass
    if eng.needs_file:
        if not upload_image(page, image_path):
            raise RuntimeError(f"{eng.name}: no upload box found — the engine "
                               "changed its layout; use the manual button instead")
    return poll_results(page, lambda h: parse_rows(h, engine_key),
                        engine=eng.name, **pollkw)

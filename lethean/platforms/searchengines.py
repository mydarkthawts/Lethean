"""Search Engines connector — remove *results about you* from the big indexes.

Scanning queries each enabled engine with your identity terms (full name,
email, phone and handles — pulled from the Footprint identity form, plus any
extra terms you add) and stores every result page that mentions you as an
item. Deletion then works per engine:

  * Bing, DuckDuckGo, Ecosia, Yandex (+ Seznam/Naver via the same protocol) —
    one IndexNow notification to api.indexnow.org. DuckDuckGo mirrors Bing's
    index for traditional results, so a Bing removal drops DDG too (per
    DuckDuckGo's own help pages).
  * Google — no public removal API exists; matched URLs are queued into a
    local batch file you submit once through Google's official personal-
    content-removal form (link in the login dialog). Optionally, paste a
    Custom Search JSON API key + engine id and scanning uses that instead of
    scraping (free 100 queries/day — more reliable on VPN/datacenter IPs).
  * AOL — its search now redirects to Yahoo; removal is likewise a one-time
    batch file for Yahoo's support form.

IndexNow asks for a key (8-128 hex chars). We auto-generate one if you don't
supply one; engines return 202 "validation pending" until they can verify it.
For guaranteed re-crawls of pages on a domain you control, host the key in a
file named `<key>.txt` at that domain's root (IndexNow spec).
"""
from __future__ import annotations

import hashlib
import os
import random
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, quote_plus, unquote, urlparse
from ..assist_browser import BrowserAssist, is_wall  # round 63: app-wide ladder
from ..identity_match import name_matches, fold_accents  # round 65: shared name matcher

import httpx
import json

from ..browser import api_headers, page_headers  # shared browser identity for outbound requests
from ..httpguard import guard_encoding, read_capped  # F-028-gen: shared untrusted-response guards
from ..filters import Filter
from .base import Connector, Item

INDEXNOW_ENDPOINT = "https://api.indexnow.org/indexnow"

# F-028-gen: scrape pages and API JSON are small; the caps are generous but hard
# (a hostile or hijacked endpoint must not be able to grow the response forever).
_MAX_HTML_BYTES = 5_000_000
_MAX_JSON_BYTES = 1_000_000
IDENTITY_KEY = "__identity"  # same key the Footprint page saves to

# engines whose results we can delete via IndexNow (they all participate in,
# or mirror an index of, a participating engine)
INDEXNOW_ENGINES = {"bing", "duckduckgo", "ecosia", "yandex"}
# engines with no API: matched URLs queue into a local batch file for their
# official web form (one submission covers the whole batch)
MANUAL_FORMS = {
    "google": ("https://support.google.com/websearch/contact/content_removal_form",
               "Google personal-content removal form"),
    "aol": ("https://help.yahoo.com/kb/SLN4530.html",  # AOL search is Yahoo-powered
            "Yahoo/AOL removal support page (PII request)"),
}
DEFAULT_ENGINES = ["google", "bing", "duckduckgo", "aol"]
KNOWN_ENGINES = {"google", "bing", "duckduckgo", "aol", "ecosia", "yandex",
                 "brave", "startpage", "mojeek"}

_WEB_PAUSE_S = 1.5  # human-ish pacing between result-page fetches

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def _strip_html(s: str) -> str:
    import html as htmllib
    s = htmllib.unescape(_TAG_RE.sub(" ", s or ""))
    return _WS_RE.sub(" ", s).strip()


def _domain(url: str) -> str:
    try:
        return (urlparse(url).netloc or "").lower().removeprefix("www.")
    except Exception:  # noqa: BLE001
        return ""


def _ddg_unwrap(href: str) -> str:
    """DuckDuckGo wraps results in /l/?uddg=<encoded> redirects — unwrap them."""
    if href.startswith("//"):
        href = "https:" + href
    p = urlparse(href)
    q = parse_qs(p.query)
    if "uddg" in q:
        return unquote(q["uddg"][0])
    return href


def _bing_unwrap(href: str) -> str:
    """Bing wraps results in /ck/a?! tracking redirects; the real URL is
    base64-encoded in the u=a1... query parameter."""
    import base64
    import html as htmllib
    href = unquote(htmllib.unescape(href))  # &amp; entities first, then %XX
    if "bing.com/ck/a" not in href:
        return href
    q = parse_qs(urlparse(href).query)
    u = (q.get("u") or [""])[0]
    if u.startswith("a1"):
        payload = u[2:]
        try:
            return base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode()
        except Exception:  # noqa: BLE001 — fall through to the raw href
            pass
    return href


# --------------------------------------------------------------------------- bot-wall contingency (round 60)
# Owner directive (recurring since the 0.x human-likeness ask): when an engine
# pushes back, the app must NOT look like a naive bot — it retries the same
# query in a real browser (the built-in engine: chromium -> system chrome ->
# firefox, the app's own browser identity, human pacing) and the results flow
# through the normal item pipeline. Headless by design: scans must never flash
# a window on the owner's desktop (round-50 rule); the real browser's
# fingerprint + JS execution is what earns past JS-only walls and most
# challenges on its own.

# search URLs for the browser path — same endpoints as the httpx scrapers
_BROWSER_URLS = {
    "google": "https://www.google.com/search?q=",
    "bing": "https://www.bing.com/search?q=",
    "duckduckgo": "https://html.duckduckgo.com/html/?q=",
    "aol": "https://www.aol.com/search?q=",
    "ecosia": "https://www.ecosia.org/search?q=",
    "yandex": "https://yandex.com/search/?q=",
    # round 63 (owner directive: "utilizing a real browser when hitting these
    # ip blockers"): engines whose plain-HTTP path walls get the full ladder —
    # headless browser first, visible persistent-profile assist when still
    # walled. Brave/Startpage have no scrapeable httpx path at all (429/JS
    # shell — round 61 survey), so they are BROWSER-ONLY: list_items routes
    # them straight to the ladder.
    "brave": "https://search.brave.com/search?q=",
    "startpage": "https://www.startpage.com/sp/search?query=",
    "mojeek": "https://www.mojeek.com/search?q=",
}

# error-text patterns that mean "bot check", not "broken query": the wall
# errors the httpx scrapers raise. The CSE API path has no page to render —
# an API error there never triggers the browser fallback.
_WALL_RE = re.compile(
    r"captcha|challenge|unusual traffic|js-only|access denied|blocked|"
    r"HTTP 40[13]\b|HTTP 429\b|HTTP 503\b", re.I)

# challenge markers in a rendered page (after the browser goto): specific
# widget/redirect signatures, not generic words — a result about captchas
# must not read as a wall.

# the engines' own domains — never results, always navigation
_OWN_DOMAINS = ("google.com", "googleusercontent.com", "gstatic.com", "googleapis.com",
                "bing.com", "microsoft.com", "microsoftonline.com", "duckduckgo.com",
                "ddg.co", "ecosia.org", "aol.com", "yahoo.com", "yimg.com",
                "yandex.com", "yandex.st", "indexnow.org")


def _is_bot_wall(err: str) -> bool:
    """Does this scraper error mean a bot check? (CSE API errors never do.)"""
    if "google cse" in err.lower():
        return False
    return bool(_WALL_RE.search(err))


def _unwrap_any(href: str) -> str:
    """Normalize any SERP tracking redirect: google /url?q=, bing /ck/a, ddg /l/."""
    if "google.com/url" in href:
        q = parse_qs(urlparse(href).query)
        if q.get("q"):
            return unquote(q["q"][0])
    return _ddg_unwrap(_bing_unwrap(href))


def _parse_browser_results(html: str) -> list[dict]:
    """Engine-agnostic result extraction from a rendered SERP: every external
    link with a real-looking title, engine domains filtered out. The needle
    filter downstream is the quality gate, so loose extraction is fine.

    Round 63 (owner note: engines now render an AI-summary blob above the
    results): this parser is POSITION-INDEPENDENT — it scans the whole document
    for external links, so organic results below an AI Overview / b_ans block
    are ALWAYS captured; no container scraping to break. The blob's citation
    links may also parse: when a citation matches the searched identity it is
    a genuine third-party exposure (the cited page carries the identity) and
    surfaces as one; non-matching citations die in the needle filter. Stripping
    AI containers would risk eating real results — worse than the noise."""
    out: list[dict] = []
    seen: set[str] = set()
    for href, text in re.findall(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', html, re.S):
        url = _unwrap_any(href)
        if not url.startswith("http") or url in seen:
            continue
        title = _strip_html(text)
        if len(title) < 10:
            continue
        host = _domain(url)
        if any(host == d or host.endswith("." + d) for d in _OWN_DOMAINS):
            continue
        seen.add(url)
        out.append({"url": url, "title": title[:300]})
    return out


def _needle_hit(needle: str, haystack: str) -> bool:
    """Round 59: does this result mention the searched identity?

    ``haystack`` is the pre-lowercased url+title (the list_items contract).
    Exact substring first — the original rule. Name-shaped needles (2+ words of
    letters/hyphens/apostrophes) fall back to the SHARED order-independent matcher
    (identity_match.name_matches), which is accent-folded, hyphen/apostrophe-
    tolerant, and ignores sub-3-char tokens (initials/suffixes). Search titles
    render names "Last, First Middle" (court records: "Texas v. Baizer, Nicholas
    Scott"), which never contains the consecutive "first middle last" substring —
    the exact-only filter discarded every genuine hit (owner report 2027-01-02).

    Round 65 (owner audit: "nothing is missed — kinda like the name-format
    issue"): the old guard was ``all(p.isalpha() for p in parts)``, which rejected
    "Smith-Jones"/"O'Brien" (hyphen/apostrophe) and required EVERY whitespace
    token (so "Nicholas S. Baizer" never matched "Nicholas Scott Baizer" — the
    initial blocked it). name_matches fixes all three AND keeps footprint's
    echo_in in lockstep (one implementation — the round-61 drift lesson). A page
    missing any SIGNIFICANT name token still doesn't match, so the "isn't yours to
    remove" guarantee holds. Non-name needles (email/phone/handle/custom queries
    with punctuation or digits) keep exact-substring matching only.
    """
    if needle in haystack:
        return True
    folded = fold_accents(needle).lower()  # accented names must pass the guard too
    parts = folded.split()
    # name-shaped = 2+ words of letters / hyphens / apostrophes / periods / spaces
    # (periods let initials through: "Nicholas S. Baizer" must reach name_matches,
    # which drops the sub-3-char "s" — the round-65 audit found the old
    # all-isalpha guard rejecting "Smith-Jones" AND initials blocking matches).
    if len(parts) < 2 or not re.fullmatch(r"[a-z'. -]+", folded):
        return False  # email/phone/handle/single-token/custom: exact substring only
    return name_matches(needle, haystack)


# --------------------------------------------------------------------------- per-engine scrapers
def _search_google(term: str, cse_id: str = "", cse_key: str = "") -> list[dict]:
    """Google results — via the Custom Search JSON API when configured
    (reliable everywhere), else by scraping with a consent cookie."""
    if cse_id and cse_key:
        with httpx.Client(timeout=25) as client:
            with client.stream("GET", "https://www.googleapis.com/customsearch/v1",
                               params={"key": cse_key, "cx": cse_id, "q": term, "num": 20},
                               headers=api_headers()) as r:
                if r.status_code != 200:
                    raise RuntimeError(f"Google CSE returned HTTP {r.status_code}")
                guard_encoding(r.headers)
                body = read_capped(r, _MAX_JSON_BYTES).decode("utf-8", "replace")
        items = (json.loads(body).get("items") or [])
        return [{"url": it["link"], "title": (it.get("title") or "")[:300]} for it in items]
    with httpx.Client(timeout=25, follow_redirects=True) as client:
        with client.stream("GET", "https://www.google.com/search",
                           params={"q": term, "num": 20, "hl": "en", "gl": "us"},
                           headers={**page_headers(),
                                    # SOCS cookie = "accept all" on the EU consent screen
                                    "Cookie": "SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg"}) as r:
            if r.status_code != 200:
                raise RuntimeError(f"Google returned HTTP {r.status_code}")
            guard_encoding(r.headers)
            html = read_capped(r, _MAX_HTML_BYTES).decode("utf-8", "replace")
    low = html.lower()
    if "unusual traffic" in low or "recaptcha" in low or "detected unusual" in low:
        raise RuntimeError("Google showed a CAPTCHA — retry later or from another network")
    out: list[dict] = []
    seen: set[str] = set()
    for m in re.finditer(
            r'<a[^>]+href="(https?://(?:www\.)?google\.com/url\?q=([^"&]+)[^"]*)"[^>]*>(.*?)</a>',
            html, re.S):
        url = unquote(m.group(2))
        title = _strip_html(m.group(3))
        if not url.startswith("http") or not title or url in seen:
            continue
        seen.add(url)
        out.append({"url": url, "title": title[:300]})
    if not out and ("enablejs" in low or "js-only" in low):
        raise RuntimeError("Google served a JS-only page (common on VPN/datacenter IPs) — "
                           "set the Custom Search API fields or retry from home")
    return out


def _search_bing(term: str) -> list[dict]:
    with httpx.Client(timeout=25, follow_redirects=True) as client:
        with client.stream("GET", "https://www.bing.com/search",
                           params={"q": term, "count": 20, "setlang": "en-US"},
                           headers=page_headers()) as r:
            if r.status_code != 200:
                raise RuntimeError(f"Bing returned HTTP {r.status_code}")
            guard_encoding(r.headers)
            html = read_capped(r, _MAX_HTML_BYTES).decode("utf-8", "replace")
    if "challenge-hcaptcha" in html or ("b_algo" not in html and "No results" not in html):
        raise RuntimeError("Bing showed a challenge page — retry later")
    out: list[dict] = []
    seen: set[str] = set()
    for block in re.findall(r'<li class="b_algo".*?</li>', html, re.S):
        a = re.search(r'<h2[^>]*>\s*<a[^>]+href="(http[^"]+)"[^>]*>(.*?)</a>', block, re.S)
        if not a:
            continue
        url = _bing_unwrap(a.group(1))
        title = _strip_html(a.group(2))
        snip_m = re.search(r'<p[^>]*>(.*?)</p>', block, re.S)
        snippet = _strip_html(snip_m.group(1)) if snip_m else ""
        if not title or url in seen:
            continue
        seen.add(url)
        out.append({"url": url, "title": title[:300],
                    "snippet": (f"{title} — {snippet}" if snippet else title)[:400]})
    return out


def _search_duckduckgo(term: str) -> list[dict]:
    with httpx.Client(timeout=25, follow_redirects=True) as client:
        with client.stream("POST", "https://html.duckduckgo.com/html/", data={"q": term},
                           headers=page_headers()) as r:
            if r.status_code != 200:
                raise RuntimeError(f"DuckDuckGo returned HTTP {r.status_code}")
            guard_encoding(r.headers)
            html = read_capped(r, _MAX_HTML_BYTES).decode("utf-8", "replace")
    out: list[dict] = []
    seen: set[str] = set()
    for href, title in re.findall(
            r'<a[^>]+class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', html, re.S):
        url = _ddg_unwrap(href)
        title = _strip_html(title)
        if not url.startswith("http") or not title or url in seen:
            continue
        seen.add(url)
        out.append({"url": url, "title": title[:300]})
    return out


def _search_generic(term: str, base_url: str, own_domains: tuple[str, ...]) -> list[dict]:
    """Fallback scraper for engines with no stable markup (AOL, Ecosia, Yandex):
    any external link with a real-looking title is treated as a result."""
    with httpx.Client(timeout=25, follow_redirects=True) as client:
        with client.stream("GET", base_url, params={"q": term},
                           headers=page_headers()) as r:
            if r.status_code != 200:
                raise RuntimeError(f"{base_url} returned HTTP {r.status_code}")
            guard_encoding(r.headers)
            html = read_capped(r, _MAX_HTML_BYTES).decode("utf-8", "replace")
    out: list[dict] = []
    seen: set[str] = set()
    for href, text in re.findall(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', html, re.S):
        url = unquote(href)
        title = _strip_html(text)
        host = _domain(url)
        if len(title) < 15 or url in seen:
            continue
        if any(host == d or host.endswith("." + d) for d in own_domains):
            continue
        seen.add(url)
        out.append({"url": url, "title": title[:300]})
    return out


def make_searchers(cfg: dict) -> dict:
    cse_id = (cfg.get("cse_id") or "").strip()
    cse_key = (cfg.get("cse_key") or "").strip()
    return {
        "google": lambda t: _search_google(t, cse_id, cse_key),
        "bing": lambda t: _search_bing(t),
        "duckduckgo": lambda t: _search_duckduckgo(t),
        # AOL's search redirects to Yahoo; Ecosia is Bing-powered (403s some
        # datacenter IPs); Yandex is CAPTCHA-prone. All best-effort.
        "aol": lambda t: _search_generic(t, "https://www.aol.com/search",
                                         ("aol.com", "yahoo.com", "yimg.com", "bing.com")),
        "ecosia": lambda t: _search_generic(t, "https://www.ecosia.org/search",
                                            ("ecosia.org", "bing.com")),
        "yandex": lambda t: _search_generic(t, "https://yandex.com/search/",
                                            ("yandex.com", "yastatic.net")),
    }


class SearchEnginesConnector(Connector):
    name = "searchengines"
    display_name = "Search Engines"
    kinds = ["result"]
    batch_size = 50        # IndexNow accepts up to 10k URLs per call — batch big
    delete_delay = 1.0     # between IndexNow host-batches (spam guard)
    login_hint = (
        "Scans the engines you enable with your Footprint identity terms (name, email, phone, "
        "handles) plus any extra search terms here. Removal: Bing/DuckDuckGo/AOL/Ecosia/Yandex go "
        "through one IndexNow notification; Google URLs are queued to a local batch file you submit "
        "once via Google's official removal form (link below). Date filters don't apply — search "
        "results have no publish date."
    )
    auth_fields = [
        ("queries", "Extra search terms (comma-separated; blank = use Footprint identity)"),
        ("engines", "Engines to scan (default: google,bing,duckduckgo,aol)"),
        ("cse_id", "Google Custom Search engine id (optional — reliable Google scans)"),
        ("cse_key", "Google Custom Search API key (optional; free 100 queries/day)"),
        ("indexnow_key", "IndexNow key (blank = auto-generate one)"),
    ]

    # -- config helpers -------------------------------------------------------------
    def _cfg(self) -> dict:
        return self.config()

    def _engines(self) -> list[str]:
        raw = (self._cfg().get("engines") or "").replace(";", ",")
        if not raw.strip():
            return list(DEFAULT_ENGINES)
        out = []
        for part in raw.split(","):
            e = part.strip().lower()
            if e in KNOWN_ENGINES and e not in out:
                out.append(e)
        return out or list(DEFAULT_ENGINES)

    def _terms(self) -> list[tuple[str, str]]:
        """(search query, matching needle) pairs — identity first, extras after."""
        ident = self.store.get_config(IDENTITY_KEY, self.account) or {}
        pairs: list[tuple[str, str]] = []

        def add(query: str, needle: str):
            q, n = query.strip(), (needle or query).strip().lower()
            if q and (q, n) not in pairs:
                pairs.append((q, n))

        name = (ident.get("name") or "").strip()
        if len(name.split()) >= 2:          # single words are too noisy
            add(f'"{name}"', name)
        for key in ("email", "phone"):
            v = (ident.get(key) or "").strip()
            if v:
                add(v, v)
        for h in re.split(r"[,\s]+", ident.get("handles") or ""):
            h = h.strip().lstrip("@")
            if h:
                add(h, h)
        for q in (self._cfg().get("queries") or "").split(","):
            q = q.strip()
            if q:
                add(q, q)
        return pairs

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        engines = self._engines()
        terms = self._terms()
        if not terms:
            return {"authenticated": False, "who": "",
                    "detail": "Add search terms here or fill the Footprint identity form first"}
        who = f"{len(engines)} engines"
        detail = f"{len(terms)} search term(s) · removal via IndexNow + Google form"
        if not (self._cfg().get("indexnow_key") or "").strip():
            detail += " · IndexNow key will be auto-generated on first delete"
        return {"authenticated": True, "who": who, "detail": detail}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if "result" not in (f.types or {"result"}):
            return
        terms = self._terms()
        engines = self._engines()
        needles = [n for _, n in terms]
        searchers = make_searchers(self._cfg())
        now = datetime.now(timezone.utc)
        seen: set[tuple[str, str]] = set()  # (engine, url) — one term may find the same page twice
        found = 0
        # round 63: the app-wide assist ladder (assist_browser.BrowserAssist) —
        # headless browser retry, then a VISIBLE persistent-profile window the
        # user can clear. One instance per scan; the visible browser is reused
        # across engines so clearances carry.
        assist = BrowserAssist()

        def _serp(engine_name, query):
            """One query through the ladder; parse_fn adapts to our row shape."""
            return assist.fetch(_BROWSER_URLS[engine_name] + quote_plus(query),
                                lambda html, _url: _parse_browser_results(html),
                                engine=engine_name, progress=progress)

        try:
            for engine in engines:
                searcher = searchers.get(engine)
                browser_only = engine in _BROWSER_URLS and searcher is None
                if not searcher and not browser_only:
                    continue
                for query, needle in terms:
                    try:
                        if browser_only:
                            # round 63: browser-only engines (brave/startpage/
                            # mojeek — no scrapeable plain-HTTP path) go
                            # straight to the ladder
                            if progress:
                                progress(f"{engine}: searching in a real browser")
                            results = _serp(engine, query)
                        else:
                            results = searcher(query)
                    except Exception as e:  # noqa: BLE001 — one flaky engine shouldn't kill the scan
                        err = str(e)
                        if _is_bot_wall(err) and engine in _BROWSER_URLS:
                            # round 60 bot-wall contingency: the same query in a
                            # real browser — results flow through the normal pipeline.
                            # Round 63: the ladder escalates to a VISIBLE window
                            # (per-engine one-shot budget) when the headless
                            # retry is still walled.
                            if progress:
                                progress(f"{engine}: bot check — retrying in a real browser")
                            try:
                                results = _serp(engine, query)
                                if progress:
                                    progress(f"{engine} (real browser): {len(results)} result(s)")
                            except Exception as e2:  # noqa: BLE001 — honest degradation
                                if progress:
                                    note = f"{engine} ({query!r}): {str(e2)[:90]}"
                                    if engine == "google":
                                        # google's IP-reputation wall (/sorry/) survives
                                        # even a real browser — point at the real remedy
                                        note += (" — the free Custom Search key (SE settings) "
                                                 "avoids this wall")
                                    progress(note)
                                time.sleep(_WEB_PAUSE_S)
                                continue
                        else:
                            if progress:
                                progress(f"{engine} ({query!r}): {err[:90]}")
                            time.sleep(_WEB_PAUSE_S)
                            continue
                    for res in results:
                        key = (engine, res["url"])
                        if key in seen:
                            continue
                        haystack = (res["url"] + " \n" + res.get("title", "")).lower()
                        if not any(_needle_hit(n, haystack) for n in needles):
                            continue  # a result that doesn't mention you isn't yours to remove
                        seen.add(key)
                        rid = hashlib.sha1(f"{engine}|{res['url']}".encode()).hexdigest()[:24]
                        item = Item(
                            id=rid,
                            platform=self.name,
                            kind="result",
                            text=f"[{engine}] {res.get('title', '')} — matched '{query}'"[:500],
                            created_at=now,
                            url=res["url"],
                            extra={"engine": engine, "query": query,
                                   "title": res.get("title", "")[:300]},
                        )
                        if not f.matches(item):
                            continue
                        found += 1
                        yield item
                        if progress:
                            progress(f"{engine}: +1 (total {found})")
                    time.sleep(_WEB_PAUSE_S + random.uniform(0, 1.0))
        finally:
            assist.close()  # scan end: the visible assist window closes here

    # -- deletion ------------------------------------------------------------------
    def _indexnow_key(self) -> str:
        cfg = self._cfg()
        key = (cfg.get("indexnow_key") or "").strip()
        if not key:
            key = uuid.uuid4().hex  # 32 hex chars — within IndexNow's 8-128 range
            cfg["indexnow_key"] = key
            self.save_config(cfg)
        return key

    def _indexnow(self, urls: list[str]) -> None:
        """One IndexNow POST per distinct host (the payload carries a single host)."""
        by_host: dict[str, list[str]] = {}
        for u in urls:
            host = urlparse(u).netloc
            if host:
                by_host.setdefault(host, []).append(u)
        for i, (host, ulist) in enumerate(by_host.items()):
            if i:
                time.sleep(self.delete_delay)
            payload = {"host": host, "key": self._indexnow_key(), "urlList": ulist[:10000]}
            r = httpx.post(INDEXNOW_ENDPOINT, json=payload,
                           headers=api_headers(), timeout=30)
            if r.status_code not in (200, 202):
                raise RuntimeError(f"IndexNow HTTP {r.status_code} for host {host}: {r.text[:120]}")

    def _queue_manual(self, engine: str, items: list[Item]) -> None:
        form_url, form_name = MANUAL_FORMS[engine]
        base = Path(getattr(self.store, "db_path", ".")).parent
        p = base / f"{engine}_removal_batch.txt"
        new = not p.exists()
        with p.open("a", encoding="utf-8") as fh:
            if new:
                fh.write(f"# {form_name} — submit via {form_url}\n")
                fh.write("# One URL per line; the search term that found it follows each one.\n")
            for it in items:
                fh.write(f"{it.url}\n# found via: {it.extra.get('query', '')}\n")

    def delete_item(self, item: Item) -> None:
        engine = item.extra.get("engine", "")
        if engine in INDEXNOW_ENGINES:
            self._indexnow([item.url])
        elif engine in MANUAL_FORMS:
            self._queue_manual(engine, [item])
        else:
            raise RuntimeError(f"No removal path for engine {engine!r}")

    def delete_batch(self, items: list[Item]) -> list[bool]:
        """Group the batch: one IndexNow call per host + one append per manual-form engine."""
        indexnow_urls: list[str] = []
        manual: dict[str, list[Item]] = {}
        for it in items:
            engine = it.extra.get("engine", "")
            if engine in INDEXNOW_ENGINES:
                indexnow_urls.append(it.url)
            elif engine in MANUAL_FORMS:
                manual.setdefault(engine, []).append(it)
        try:
            if indexnow_urls:
                self._indexnow(indexnow_urls)
            for engine, its in manual.items():
                self._queue_manual(engine, its)
            return [True] * len(items)
        except Exception:  # noqa: BLE001 — fall back to one-at-a-time
            out: list[bool] = []
            for it in items:
                try:
                    self.delete_item(it)
                    out.append(True)
                except Exception:  # noqa: BLE001
                    out.append(False)
            return out

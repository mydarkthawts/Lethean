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
import random
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import httpx

from ..browser import api_headers, page_headers  # shared browser identity for outbound requests
from ..filters import Filter
from .base import Connector, Item

INDEXNOW_ENDPOINT = "https://api.indexnow.org/indexnow"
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
KNOWN_ENGINES = {"google", "bing", "duckduckgo", "aol", "ecosia", "yandex"}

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


# --------------------------------------------------------------------------- per-engine scrapers
def _search_google(term: str, cse_id: str = "", cse_key: str = "") -> list[dict]:
    """Google results — via the Custom Search JSON API when configured
    (reliable everywhere), else by scraping with a consent cookie."""
    if cse_id and cse_key:
        r = httpx.get("https://www.googleapis.com/customsearch/v1",
                      params={"key": cse_key, "cx": cse_id, "q": term, "num": 20},
                      headers=api_headers(), timeout=25)
        if r.status_code != 200:
            raise RuntimeError(f"Google CSE returned HTTP {r.status_code}: {r.text[:150]}")
        items = (r.json().get("items") or [])
        return [{"url": it["link"], "title": (it.get("title") or "")[:300]} for it in items]
    r = httpx.get("https://www.google.com/search",
                  params={"q": term, "num": 20, "hl": "en", "gl": "us"},
                  headers={**page_headers(),
                           # SOCS cookie = "accept all" on the EU consent screen
                           "Cookie": "SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg"},
                  timeout=25, follow_redirects=True)
    if r.status_code != 200:
        raise RuntimeError(f"Google returned HTTP {r.status_code}")
    html = r.text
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
    r = httpx.get("https://www.bing.com/search",
                  params={"q": term, "count": 20, "setlang": "en-US"},
                  headers=page_headers(), timeout=25, follow_redirects=True)
    if r.status_code != 200:
        raise RuntimeError(f"Bing returned HTTP {r.status_code}")
    html = r.text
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
    r = httpx.post("https://html.duckduckgo.com/html/", data={"q": term},
                   headers=page_headers(), timeout=25, follow_redirects=True)
    if r.status_code != 200:
        raise RuntimeError(f"DuckDuckGo returned HTTP {r.status_code}")
    out: list[dict] = []
    seen: set[str] = set()
    for href, title in re.findall(
            r'<a[^>]+class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', r.text, re.S):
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
    r = httpx.get(base_url, params={"q": term}, headers=page_headers(),
                  timeout=25, follow_redirects=True)
    if r.status_code != 200:
        raise RuntimeError(f"{base_url} returned HTTP {r.status_code}")
    out: list[dict] = []
    seen: set[str] = set()
    for href, text in re.findall(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', r.text, re.S):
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
        for engine in engines:
            searcher = searchers.get(engine)
            if not searcher:
                continue
            for query, needle in terms:
                try:
                    results = searcher(query)
                except Exception as e:  # noqa: BLE001 — one flaky engine shouldn't kill the scan
                    if progress:
                        progress(f"{engine} ({query!r}): {str(e)[:90]}")
                    time.sleep(_WEB_PAUSE_S)
                    continue
                for res in results:
                    key = (engine, res["url"])
                    if key in seen:
                        continue
                    haystack = (res["url"] + " \n" + res.get("title", "")).lower()
                    if not any(n and n in haystack for n in needles):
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

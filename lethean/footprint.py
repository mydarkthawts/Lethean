"""Public footprint scan — "what the web knows about you."

Given your name, email and handles, where do they show up on the open web?
We run four local checks (no cloud in the content loop):

  * HIBP        — Have I Been Pwned v3 breach lookup for your email
                  (needs a free HIBP API key; k-anonymity isn't available for
                  email lookups, so without a key this source is skipped)
  * Gravatar    — every email gets a global avatar profile; we check whether
                  yours exists (MD5 of the address, no request to their servers
                  with your raw email beyond the hash — same as any site does)
  * GitHub      — public user lookup for each handle you list
  * web         — DuckDuckGo HTML + Bing search for name / email / phone, using
                  the shared browser identity and human pacing between queries
  * operators   — targeted OSINT operator queries (paste-site leaks, public
                  cloud buckets, leaked documents — the inteltechniques P1
                  recipes) run through the same engines
  * EmailRep    — email reputation lookup (emailrep.io; free API key, optional)

Every hit is stored in the `footprint` table with first-seen / last-seen
timestamps. Re-scans diff against it: things that disappear flip to
`removed`, so you can watch your exposure shrink over time.
"""
from __future__ import annotations

import base64
import hashlib
import html as _html
import re
import time
from urllib.parse import parse_qs, quote, quote_plus, unquote, urlparse

import httpx

from . import LETHEAN_UA
from .browser import page_headers
from .identity_match import name_matches  # round 65: shared name matcher (no cycle)
from .storage import identity_entries  # v1.7.0 multi-identity normalization (no cycle: storage imports neither footprint nor server)

WEB_PAUSE_S = 1.5      # human-ish pause between web queries
MAX_WEB_HITS_PER_QUERY = 15
# Engines we can scrape without an API key. Google/Yandex/StartPage hard-block
# datacenter IPs (documented in platforms/searchengines.py) so they are left to
# the Search-Engines connector, which users can arm with a CSE key.
# Mojeek (v0.4.25) joins only via the real-browser path — its bot wall blocks
# plain httpx from datacenter IPs, but a headed Playwright window (the same one
# the broker opt-outs use, with the "watch" CAPTCHA affordance) passes it.
#
# Round 61 live survey (owner's network, 2027-01-02) of the Wikipedia
# "List of search engines" candidates: Brave (429 httpx; JS-only Svelte shell
# even in a real browser), Startpage (200 but JS shell), Ecosia (403), Qwant
# (403, API-key), Yandex (captcha), MetaGer (wall), SearXNG public instances
# (wall), Presearch (530 down), Yahoo (200 but Bing backend — redundant with
# the bing leg). None adds index coverage that ddg+bing(+mojeek-browser)
# lack FROM THIS NETWORK; adding dead engines would only add latency and
# "blocked" noise. When more engines become scrapeable (residential IP, wall
# clearance via the visible-retry tier), the roster grows here — the per-engine
# failure isolation in web_search already keeps one walled engine from killing
# the scan.
ENGINES = ("ddg", "bing")


def _domain(url: str) -> str:
    try:
        return (urlparse(url).netloc or "").lower().removeprefix("www.")
    except Exception:  # noqa: BLE001
        return ""


# --------------------------------------------------------------------------- HIBP
# Audit F-027 (round A, 2027-01): hibp_optout() was REMOVED. It POSTed to
# /api/v3/optout/{email} — an endpoint that does not exist in HIBP's API (every
# call 404'd, so the advertised "one-click opt-out" never worked). HIBP's real
# opt-out CANNOT be automated: the /OptOut website form is Cloudflare-Turnstile-
# gated and the server rejects submissions without a browser-solved token (probed
# live 2027-01-02: HTTP 400 "TurnstileValidation: Turnstile response not found"),
# and completion requires clicking a verification link sent to the user's inbox.
# The UI links to https://haveibeenpwned.com/OptOut instead (hygiene.EXPOSURE
# exp_hibp.optout_url).


def hibp_breaches(email: str, api_key: str) -> list[dict]:
    # B8: percent-encode ALL special chars (+, %, @ …) — unquoted addresses
    # produced wrong paths (silent "no breaches" on 404).
    # Audit F-027 (round A): the path was /breaches/{email} — NOT a documented
    # route; HIBP 404s it, and the 404-means-clean mapping below then reported
    # "no breaches" for EVERYONE, silently. The documented account-search route
    # is /breachedaccount/{account}; full breach models (Domain/Title/
    # DataClasses) need ?truncateResponse=false. HIBP also asks for an accurate,
    # app-identifying User-Agent — a spoofed browser UA is the opposite of what
    # their API terms request and is blockable. 404 on the CORRECT path genuinely
    # means "no breaches for this account".
    url = ("https://haveibeenpwned.com/api/v3/breachedaccount/"
           f"{quote(email, safe='')}?truncateResponse=false")
    ua = LETHEAN_UA
    r = httpx.get(url, headers={"hibp-api-key": api_key, "User-Agent": ua}, timeout=20)
    if r.status_code == 404:
        return []
    if r.status_code in (401, 403):
        raise RuntimeError("HIBP rejected the API key — check it on the Footprint page")
    if r.status_code != 200:
        raise RuntimeError(f"HIBP returned HTTP {r.status_code} ({r.text[:120]})")
    out = []
    for b in r.json():
        out.append({
            "source": "hibp",
            "query": email,
            "url": f"https://haveibeenpwned.com/#{b.get('Domain') or 'breach'}",
            "title": b.get("Title") or b.get("Name", "breach"),
            "snippet": f"{b.get('BreachDate', '?')} · {', '.join(b.get('DataClasses', []))[:200]}",
            # v0.6.13: what the breach actually leaked, structured — the UI
            # renders these as chips instead of burying them in the snippet
            "data_classes": list(b.get("DataClasses") or []),
            "domain": (b.get("Domain") or "haveibeenpwned.com").lower(),
        })
    return out


# --------------------------------------------------------------------------- Gravatar
def matched_kind(row: dict, identity: dict) -> str:
    """Which identity element this exposure was found by: email / phone /
    handle / name / address, or "" when nothing matches. Pure derivation from
    the row's stored `query` string and the saved identity — no new probing,
    nothing invented, and old rows classify too because the inputs are already
    stored.

    v1.7.0: identity may carry MULTIPLE entries — the first entry with a match
    wins (the legacy flat shape normalizes to a single entry, so old callers
    and old rows behave exactly as before)."""
    for e in identity_entries(identity):
        k = _matched_kind_one(row, e)
        if k:
            return k
    return ""


def matched_label(row: dict, identity: dict) -> str:
    """Multi-identity attribution (v1.7.0): the LABEL of the first identity
    entry whose values match this row — “found by identity Work”. "" when
    nothing matches, or when the matching entry carries no label."""
    for e in identity_entries(identity):
        if _matched_kind_one(row, e):
            return str(e.get("label") or "").strip()
    return ""


def _matched_kind_one(row: dict, identity: dict) -> str:
    """Single-entry matcher (the pre-v1.7.0 matched_kind body). Exact matches
    win; then containment for the composed queries (web searches run the raw
    value, operator recipes embed it quoted), phone compared on digits so
    formatting differences don't hide the match."""
    q = (row.get("query") or "").strip().lower()
    if not q:
        return ""
    email = (identity.get("email") or "").strip().lower()
    name = (identity.get("name") or "").strip().lower()
    phone_d = re.sub(r"\D", "", identity.get("phone") or "")
    q_d = re.sub(r"\D", "", q)
    addr = (identity.get("address") or "").strip().lower()
    handles = [h.lstrip("@").strip().lower()
               for h in re.split(r"[,\s]+", identity.get("handles") or "") if h.strip()]
    # exact matches first
    if email and q == email:
        return "email"
    if name and q == name:
        return "name"
    if addr and q == addr:
        return "address"
    if q in handles or q == "@" + next((h for h in handles if h), "\x00"):
        return "handle"
    if phone_d and q_d == phone_d:
        return "phone"
    # composed queries: web searches run the raw value (covered above),
    # operator recipes embed it inside a quoted term — containment says so
    if email and email in q:
        return "email"
    if name and len(name) > 2 and name in q:
        return "name"
    if phone_d and len(phone_d) >= 7 and phone_d in q_d:
        return "phone"
    return ""


def gravatar_hash(email: str) -> str:
    """Gravatar's canonical hash: NFKD-normalized, trimmed, lowercased MD5 —
    the same transform every Gravatar-enabled site applies to an address."""
    import unicodedata
    return hashlib.md5(unicodedata.normalize("NFKD", email.strip().lower()).encode()).hexdigest()


def gravatar_check(email: str) -> list[dict]:
    h = gravatar_hash(email)
    r = httpx.get(f"https://www.gravatar.com/avatar/{h}?d=404", headers=page_headers(), timeout=15)
    if r.status_code == 200 and (r.headers.get("content-type", "").startswith("image/")):
        return [{"source": "gravatar", "query": email,
                 "url": f"https://gravatar.com/{h}",
                 "title": "Gravatar profile image exists",
                 "snippet": "Anyone with your email can see this avatar on forums & sites that use Gravatar.",
                 "domain": "gravatar.com"}]
    return []


# --------------------------------------------------------------------------- GitHub
def github_check(handle: str) -> list[dict]:
    h = handle.strip().lstrip("@")
    if not h:
        return []
    # B8 audit: h is a user-supplied handle — quote it so spaces/?/& can't alter
    # the API path. (gravatar_check's h is a hex digest — inherently URL-safe.)
    r = httpx.get(f"https://api.github.com/users/{quote(h, safe='')}", headers=page_headers(), timeout=15)
    if r.status_code == 200:
        d = r.json()
        return [{"source": "github", "query": handle,
                 "url": f"https://github.com/{d.get('login', h)}",
                 "title": f"GitHub user @{d.get('login', h)}",
                 "snippet": (d.get("name") or "no display name") + " · public profile",
                 "domain": "github.com"}]
    return []


# ------------------------------------------------- username enumeration (v0.4.26, roadmap #3)
# "Where else does @handle exist?" — the inteltechniques Username category, rebuilt
# around what actually answers from a server without a bot wall (probed live
# 2026-12): public JSON APIs where they exist, og:title discrimination where they
# don't. Reddit/Medium/npm/Twitter block datacenter IPs entirely and are left to
# the DDG/Bing/mojeek search legs + the watch browser instead.

_UA_HANDLE_RE = re.compile(r"^[A-Za-z0-9_.\-]{2,56}$")


def _valid_handle(h: str) -> str:
    """Normalized handle or '' when it can't be a username anywhere (protects
    every URL builder below from injection AND from pointless 404 round-trips)."""
    h = (h or "").strip().lstrip("@")
    return h if _UA_HANDLE_RE.match(h) else ""


def _ua_row(platform: str, handle: str, url: str, title: str, snippet: str) -> dict:
    return {"source": "username", "query": handle, "url": url,
            "title": f"{title} — @{handle}", "snippet": snippet,
            "domain": _domain(url) or platform}


def username_checks(handle: str) -> list[dict]:
    """One handle across the platforms that answer server-side. Each checker is
    independent: one platform's wall/5xx never affects the others (caller gets
    whatever landed). Returns [] for invalid handles.

    Round 61: added Reddit, Pinterest, Tumblr, Vimeo, SoundCloud, Dev.to,
    Medium and Linktree (status-code + exact-marker discriminators)."""
    h = _valid_handle(handle)
    if not h:
        return []
    rows: list[dict] = []

    def hit(platform, url, title, snippet=""):
        rows.append(_ua_row(platform, h, url, title, snippet))

    def get(url, **kw):
        return httpx.get(url, headers=page_headers(), timeout=15, follow_redirects=True, **kw)

    # -- JSON APIs: status code IS the answer --------------------------------
    try:  # GitLab (public users search; 200 + [] means "no such user")
        d = get(f"https://gitlab.com/api/v4/users?username={quote(h, safe='')}").json()
        if isinstance(d, list) and d:
            u = d[0]
            hit("GitLab", f"https://gitlab.com/{u.get('username', h)}",
                f"GitLab user @{u.get('username', h)}",
                (u.get("name") or "") + (" · public profile" if u.get("name") else ""))
    except Exception:  # noqa: BLE001
        pass
    try:  # Docker Hub (404 = absent, 200 = profile)
        r = get(f"https://hub.docker.com/v2/users/{quote(h, safe='')}/")
        if r.status_code == 200:
            d = r.json()
            hit("Docker Hub", f"https://hub.docker.com/u/{h}", f"Docker Hub user @{h}",
                f"{d.get('full_name') or ''} · {d.get('profile_url', '')}".strip(" ·"))
    except Exception:  # noqa: BLE001
        pass
    try:  # Mastodon (global-ish: mastodon.social; 404 = absent)
        r = get(f"https://mastodon.social/api/v1/accounts/lookup?acct={quote(h, safe='')}")
        if r.status_code == 200:
            d = r.json()
            hit("Mastodon", f"https://mastodon.social/@{d.get('acct', h)}",
                f"Mastodon @{d.get('acct', h)}",
                (d.get("display_name") or "") + " · public profile")
    except Exception:  # noqa: BLE001
        pass
    try:  # Keybase (always 200; them:[null] = absent, them:[{...}] = exists)
        d = get(f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={quote(h, safe='')}").json()
        them = (d or {}).get("them") or []
        if them and them[0]:
            profile = them[0].get("profile") or {}
            hit("Keybase", f"https://keybase.io/{h}", f"Keybase user @{h}",
                (profile.get("full_name") or "") + " · public profile")
    except Exception:  # noqa: BLE001
        pass
    try:  # Hacker News (Algolia: any story/comment by that author)
        d = get(f"https://hn.algolia.com/api/v1/search?query={quote(h, safe='')}&tags=author_{quote(h, safe='')}&hitsPerPage=1").json()
        n = (d or {}).get("nbHits") or 0
        if n:
            hit("Hacker News", f"https://news.ycombinator.com/threads?id={h}",
                f"Hacker News user @{h}", f"{n} public submission(s)/comment(s) indexed")
    except Exception:  # noqa: BLE001
        pass

    # -- HTML pages: og:title discriminates real profile vs generic shell ------
    try:  # Twitch ("<name> - Twitch" = exists; bare "Twitch" = 404 shell)
        r = get(f"https://www.twitch.tv/{quote(h, safe='')}")
        m = re.search(r'property="og:title"\s+content="([^"]*)"', r.text)
        if m and m.group(1).strip().lower() != "twitch":
            hit("Twitch", f"https://www.twitch.tv/{h}", f"Twitch channel @{h}", m.group(1)[:120])
    except Exception:  # noqa: BLE001
        pass
    try:  # Telegram public channel/user page (t.me/s/<handle>)
        r = get(f"https://t.me/s/{quote(h, safe='')}")
        m = re.search(r'property="og:title"\s+content="([^"]*)"', r.text)
        # absent handles answer "Telegram: Contact @<handle>"; real ones show the channel name
        if m and m.group(1).strip().lower() != f"telegram: contact @{h.lower()}":
            hit("Telegram", f"https://t.me/{h}", f"Telegram @{h}", m.group(1)[:120])
    except Exception:  # noqa: BLE001
        pass

    # Round 61: more platforms. Discriminators are status codes + exact
    # markers — NOT "title lacks the platform name": real profiles of Medium/
    # Pinterest/Vimeo/SoundCloud carry the platform name IN their og:title.
    try:  # Reddit (about.json: 404 = absent; data.name = the real handle)
        r = get(f"https://www.reddit.com/user/{quote(h, safe='')}/about.json")
        if r.status_code == 200:
            data = (r.json() or {}).get("data") or {}
            if data.get("name"):
                hit("Reddit", f"https://www.reddit.com/user/{data['name']}",
                    f"Reddit u/{data['name']}",
                    f"{data.get('link_karma', 0)} link karma · {data.get('created_utc', '')}")
    except Exception:  # noqa: BLE001
        pass
    try:  # Pinterest (canonical link is pinterest.com/<username>/ — exact)
        r = get(f"https://www.pinterest.com/{quote(h, safe='')}/")
        m = re.search(r'<link rel="canonical" href="https://www\.pinterest\.com/([^/"]+)/"', r.text)
        if r.status_code == 200 and m and m.group(1).lower() == h.lower():
            t = re.search(r'property="og:title"\s+content="([^"]*)"', r.text)
            hit("Pinterest", f"https://www.pinterest.com/{h}/", f"Pinterest @{h}",
                (t.group(1) if t else "")[:120])
    except Exception:  # noqa: BLE001
        pass
    try:  # Tumblr (200 + og:title that isn't the bare handle)
        r = get(f"https://{quote(h, safe='')}.tumblr.com/")
        m = re.search(r'property="og:title"\s+content="([^"]*)"', r.text)
        if (r.status_code == 200 and m and m.group(1).strip()
                and m.group(1).strip().lower() != h.lower()):
            hit("Tumblr", f"https://{h}.tumblr.com/", f"Tumblr @{h}", m.group(1)[:120])
    except Exception:  # noqa: BLE001
        pass
    try:  # Vimeo (404 = absent; og:title = the display name)
        r = get(f"https://vimeo.com/{quote(h, safe='')}")
        m = re.search(r'property="og:title"\s+content="([^"]*)"', r.text)
        if r.status_code == 200 and m and m.group(1).strip():
            hit("Vimeo", f"https://vimeo.com/{h}", f"Vimeo @{h}", m.group(1)[:120])
    except Exception:  # noqa: BLE001
        pass
    try:  # SoundCloud (404 = absent)
        r = get(f"https://soundcloud.com/{quote(h, safe='')}")
        m = re.search(r'property="og:title"\s+content="([^"]*)"', r.text)
        if r.status_code == 200 and m and m.group(1).strip():
            hit("SoundCloud", f"https://soundcloud.com/{h}", f"SoundCloud @{h}", m.group(1)[:120])
    except Exception:  # noqa: BLE001
        pass
    try:  # Dev.to (API: 404 = absent)
        r = get(f"https://dev.to/api/users/by_username?url={quote(h, safe='')}")
        if r.status_code == 200:
            d = r.json() or {}
            if d.get("username"):
                hit("Dev.to", f"https://dev.to/{d['username']}", f"Dev.to @{d['username']}",
                    f"{d.get('name') or ''} · {(d.get('summary') or '')[:80]}".strip(" ·"))
    except Exception:  # noqa: BLE001
        pass
    try:  # Medium (og:title "<Name> – Medium" = real profile; the shell lacks it)
        r = get(f"https://medium.com/@{quote(h, safe='')}")
        m = re.search(r'property="og:title"\s+content="([^"]*)"', r.text)
        if r.status_code == 200 and m and ("– Medium" in m.group(1) or "- Medium" in m.group(1)):
            hit("Medium", f"https://medium.com/@{h}", f"Medium @{h}", m.group(1)[:120])
    except Exception:  # noqa: BLE001
        pass
    try:  # Linktree (404 = absent)
        r = get(f"https://linktr.ee/{quote(h, safe='')}")
        m = re.search(r'property="og:title"\s+content="([^"]*)"', r.text)
        if r.status_code == 200 and m and m.group(1).strip():
            hit("Linktree", f"https://linktr.ee/{h}", f"Linktree @{h}", m.group(1)[:120])
    except Exception:  # noqa: BLE001
        pass

    return rows


# --------------------------------------------------------------------------- DuckDuckGo web search
_DDG_RESULT_RE = re.compile(
    r'<a[^>]+class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.S)


def _ddg_url(href: str) -> str:
    """DuckDuckGo wraps results in /l/?uddg=<encoded> redirects — unwrap them."""
    if href.startswith("//"):
        href = "https:" + href
    p = urlparse(href)
    q = parse_qs(p.query)
    if "uddg" in q:
        return unquote(q["uddg"][0])
    return href


_DDG_SNIPPET_RE = re.compile(
    r'<a[^>]+class="result__snippet"[^>]*>(.*?)</a>', re.S)


def _ddg_search(query: str) -> list[dict]:
    r = httpx.post("https://html.duckduckgo.com/html/", data={"q": query},
                   headers=page_headers(), timeout=25, follow_redirects=True)
    if r.status_code != 200:
        raise RuntimeError(f"DuckDuckGo returned HTTP {r.status_code}")
    out = []
    # v0.6.16: capture the result snippet too — the evidence pipeline checks
    # title+snippet for the identity element before a hit becomes an exposure.
    # Results and snippets appear in document order, one snippet per result.
    res = list(_DDG_RESULT_RE.finditer(r.text))
    snips = [re.sub(r"<[^>]+>", "", s).strip()
             for s in _DDG_SNIPPET_RE.findall(r.text)]
    for idx, m in enumerate(res):
        href, title = m.group(1), m.group(2)
        url = _ddg_url(href)
        if not url.startswith("http"):
            continue
        title = re.sub(r"<[^>]+>", "", title).strip()
        out.append({"source": "web", "query": query, "url": url,
                    "title": title[:300], "snippet": (snips[idx][:300] if idx < len(snips) else ""),
                    "domain": _domain(url)})
        if len(out) >= MAX_WEB_HITS_PER_QUERY:
            break
    return out


# --------------------------------------------------------------------------- Bing (v0.4.24, P1)
_BING_RESULT_RE = re.compile(
    r'<li class="b_algo".*?<h2[^>]*><a[^>]+href="([^"]+)"[^>]*>(.*?)</a>'
    r'.*?<p[^>]*>(.*?)</p>', re.S)


def _bing_unwrap(href: str) -> str:
    """Bing wraps organic results in /ck/a?...&u=a1<base64url>&... redirects.
    The u= param is 'a1' + unpadded base64url of the real URL — decode it."""
    href = _html.unescape(href)
    q = parse_qs(urlparse(href).query)
    u = (q.get("u") or [""])[0]
    if u.startswith("a1"):
        u = u[2:]
        try:
            return base64.urlsafe_b64decode(u + "=" * (-len(u) % 4)).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001 — a malformed wrap is just not a result
            return ""
    return href


def _bing_search(query: str) -> list[dict]:
    r = httpx.get("https://www.bing.com/search", params={"q": query},
                  headers=page_headers(), timeout=25, follow_redirects=True)
    if r.status_code != 200:
        raise RuntimeError(f"Bing returned HTTP {r.status_code}")
    out = []
    for href, title, snip in _BING_RESULT_RE.findall(r.text):
        url = _bing_unwrap(href)
        if not url.startswith("http"):
            continue
        title = re.sub(r"<[^>]+>", "", title).strip()
        snip = re.sub(r"<[^>]+>", "", snip).strip()
        out.append({"source": "web", "query": query, "url": url,
                    "title": title[:300], "snippet": snip[:300],
                    "domain": _domain(url)})
        if len(out) >= MAX_WEB_HITS_PER_QUERY:
            break
    return out


# -- round 63: the app-wide assist ladder (assist_browser.BrowserAssist) --------
# When an engine's plain-HTTP path hits a bot wall, the same query goes through
# the shared two-phase ladder: headless real-browser retry, then a VISIBLE
# persistent-profile window the user can clear (owner directive: "utilizing a
# real browser when hitting these ip blockers" — app-wide, no silent headless
# failures). The engine ROSTER stays ddg+bing (round 61 survey: everything else
# walls from this network); the ladder is what makes the roster survivable.
_ASSIST_URLS = {
    "ddg": "https://html.duckduckgo.com/html/?q=",
    "bing": "https://www.bing.com/search?q=",
}
_ASSIST_OWN_DOMAINS = ("duckduckgo.com", "ddg.co", "bing.com", "microsoft.com",
                       "microsoftonline.com", "google.com", "googleusercontent.com")

_ASSIST: object = None  # lazy module-level BrowserAssist (one browser per scan)


def _assist_serp_rows(html: str, query: str, source: str) -> list[dict]:
    """footprint rows from a real-browser SERP. Title-only rows are fine — the
    evidence pipeline echoes on title+snippet (the round-61 Instagram fix rode
    exactly that path)."""
    out: list[dict] = []
    seen: set[str] = set()
    for href, text in re.findall(r'<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', html, re.S):
        if href.startswith("//"):
            href = "https:" + href
        if "duckduckgo.com/l/" in href:
            url = _ddg_url(href)
        elif "/ck/a?" in href:
            url = _bing_unwrap(href)
        else:
            url = href
        if not url.startswith("http") or url in seen:
            continue
        dom = _domain(url)
        if dom and any(dom == o or dom.endswith("." + o) for o in _ASSIST_OWN_DOMAINS):
            continue
        title = re.sub(r"<[^>]+>", "", text).strip()
        if len(title) < 10:
            continue
        seen.add(url)
        out.append({"source": source, "query": query, "url": url,
                    "title": title[:300], "snippet": "", "domain": dom})
        if len(out) >= MAX_WEB_HITS_PER_QUERY:
            break
    return out


def _assist_fetch(engine: str, query: str, source: str) -> list[dict]:
    from .assist_browser import BrowserAssist
    global _ASSIST
    if _ASSIST is None:
        _ASSIST = BrowserAssist()
    url = _ASSIST_URLS[engine] + quote_plus(query)
    return _ASSIST.fetch(url, lambda h, _u: _assist_serp_rows(h, query, source),
                         engine=engine)


def _close_assist():
    """Scan-end teardown: the visible assist window closes here (owner report
    round 62: windows must not linger). Safe to call when none exists."""
    global _ASSIST
    if _ASSIST is not None:
        try:
            _ASSIST.close()  # type: ignore[union-attr]
        except Exception:  # noqa: BLE001
            pass
        _ASSIST = None


def web_search(query: str, source: str = "web", browser=None) -> list[dict]:
    """Query every scrape-friendly engine for one term (P1 multi-engine).
    One failing engine never kills the other; if ALL fail the first error is
    re-raised so the caller can report it in the scan progress.

    `browser` is an OPEN Playwright page handle (v0.4.25). When given, Mojeek
    runs through it — the same real-browser door the broker opt-outs use, so
    its bot wall / any captcha gets the human window + "watch" click path
    instead of being lost. None (default) keeps the scan fully headless.

    Round 63: a bot-walled engine falls back to the app-wide assist ladder
    (assist_browser) — headless browser, then a visible window the user can
    clear. Footprint scans no longer silently lose walled engines."""
    out: list[dict] = []
    errors: list[Exception] = []
    engines = list(ENGINES) + (["mojeek"] if browser is not None else [])
    for engine in engines:
        try:
            if engine == "ddg":
                hits = _ddg_search(query)
            elif engine == "bing":
                hits = _bing_search(query)
            else:
                hits = _mojeek_search_browser(query, browser)
            for row in hits:
                row = dict(row)
                row["source"] = source  # operator queries label themselves
                out.append(row)
        except Exception as e:  # noqa: BLE001
            # round 63: bot wall -> the shared ladder before giving up
            from .assist_browser import is_wall_error
            if is_wall_error(str(e)) and engine in _ASSIST_URLS:
                try:
                    out.extend(_assist_fetch(engine, query, source))
                    continue
                except Exception as e2:  # noqa: BLE001 — ladder failed too
                    errors.append(e2)
                    continue
            errors.append(e)
    if not out and errors:
        raise errors[0]
    return out


# --------------------------------------------------------------------------- Mojeek via real browser (v0.4.25)
_MOJEEK_RESULT_RE = re.compile(
    r'<a class="ob"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S)
# a 200 that is actually the anti-bot interstitial, not results
_MOJEEK_WALL_RE = re.compile(r"captcha|verify you are human|are you a robot|"
                             r"enable javascript|access denied", re.I)


def _mojeek_rows(html_text: str, query: str) -> list[dict]:
    out = []
    for href, title in _MOJEEK_RESULT_RE.findall(html_text):
        url = href.strip()
        if not url.startswith("http"):
            continue
        title = re.sub(r"<[^>]+>", "", title).strip()
        out.append({"source": "web", "query": query, "url": url,
                    "title": title[:300], "snippet": "",
                    "domain": _domain(url)})
        if len(out) >= MAX_WEB_HITS_PER_QUERY:
            break
    return out


def _mojeek_search_browser(query: str, page) -> list[dict]:
    """Mojeek search inside an already-open Playwright page (headed when the
    user picked 'watch'). If the bot wall appears, the user solves it in the
    window (same affordance as broker opt-outs); we poll for the real results
    and parse them. Raises RuntimeError when the wall never clears."""
    from .brokers_browser import _dismiss_banners  # same banner logic as opt-outs
    page.goto("https://www.mojeek.com/search", timeout=30_000)
    try:
        _dismiss_banners(page)
    except Exception:  # noqa: BLE001 — a banner hiccup must not kill the query
        pass
    deadline = time.time() + 90  # generous: the human may be reading the window
    last = ""
    while time.time() < deadline:
        try:
            html_text = page.content()
        except Exception:  # noqa: BLE001 — page navigating/closed mid-poll
            time.sleep(1.0)
            continue
        rows = _mojeek_rows(html_text, query)
        if rows:
            return rows
        if not _MOJEEK_WALL_RE.search(html_text):
            # real page, genuinely zero results — honest empty, don't wait more
            return []
        last = "wall"
        time.sleep(1.5)
    raise RuntimeError(f"Mojeek: {last} never cleared after {90}s")


# --------------------------------------------------------------------------- operator queries (P1)
def operator_queries(email: str, name: str, phone: str = "",
                     handles: list[str] | None = None) -> list[tuple[str, str, str, str]]:
    """Targeted OSINT operator recipes (inteltechniques P1): paste-site leaks,
    forgotten public cloud buckets and leaked office documents.
    
    Round 55 batch 2 item 9: now also runs for phone numbers (when set), not just
    email/name. Round 55 batch 3: handles join the paste-site sweep (first 3 only;
    paste sites are where handles leak — a quoted handle in bucket/document
    searches would match noise). Returns (source, query, matched_kind,
    matched_value) tuples so the caller can label rows correctly."""
    out = []
    # email/name sweep (existing behaviour)
    term = f'"{email}"' if email else (f'"{name}"' if name and len(name.split()) > 1 else "")
    kind = "email" if email else "name"
    val = email if email else name
    if term:
        out.extend([
            ("paste", f"{term} (site:pastebin.com OR site:pastebin.co OR site:paste2.org"
                      f" OR site:justpaste.it OR site:ghostbin.com OR site:renbom.com)", kind, val),
            ("bucket", f"{term} (site:amazonaws.com OR site:storage.googleapis.com"
                       f" OR site:blob.core.windows.net OR site:drive.google.com)", kind, val),
            ("documents", f"{term} (ext:pdf OR ext:doc OR ext:docx OR ext:xls"
                          f" OR ext:xlsx OR ext:ppt OR ext:csv)", kind, val),
        ])
    # phone sweep (new in round 55)
    # Round 61: raw + digits-only. Round 65 (owner directive): EVERY canonical
    # format — quoted search is literal, so "(802) 595-4202", "802-595-4202",
    # "8025954202" and country-code forms are each queried separately
    # (_phone_query_variants dedupes; evidence matching is digit-based).
    if phone:
        for pvar in _phone_query_variants(phone):
            pq = f'"{pvar}"'
            out.extend([
                ("paste", f"{pq} (site:pastebin.com OR site:pastebin.co OR site:paste2.org"
                          f" OR site:justpaste.it OR site:ghostbin.com OR site:renbom.com)", "phone", pvar),
                ("bucket", f"{pq} (site:amazonaws.com OR site:storage.googleapis.com"
                           f" OR site:blob.core.windows.net OR site:drive.google.com)", "phone", pvar),
                ("documents", f"{pq} (ext:pdf OR ext:doc OR ext:docx OR ext:xls"
                              f" OR ext:xlsx OR ext:ppt OR ext:csv)", "phone", pvar),
            ])
    # handle sweep (round 55 batch 3): paste sites only, capped at 3 handles
    for h in (handles or [])[:3]:
        h = (h or "").strip().lstrip("@")
        if not h:
            continue
        h_q = f'"{h}"'
        out.append(
            ("paste", f"{h_q} (site:pastebin.com OR site:pastebin.co OR site:paste2.org"
                      f" OR site:justpaste.it OR site:ghostbin.com OR site:renbom.com)", "username", h),
        )
    return out


# --------------------------------------------------------------------------- EmailRep (P1)
def emailrep_check(email: str, api_key: str) -> list[dict]:
    """emailrep.io reputation lookup. The unauthenticated API is disabled
    (verified 2026-12), so this runs only when the user supplied a free key —
    same pattern as the HIBP check. One row per scan, summary in the snippet."""
    r = httpx.get(f"https://emailrep.io/{quote(email, safe='')}",
                  headers={**page_headers(), "Key": api_key, "Accept": "application/json"},
                  timeout=20)
    if r.status_code == 404:
        return []
    if r.status_code != 200:
        raise RuntimeError(f"EmailRep returned HTTP {r.status_code}")
    try:
        d = r.json()
    except Exception:  # noqa: BLE001
        raise RuntimeError("EmailRep returned a non-JSON body")
    if not isinstance(d, dict) or not d:
        return []
    bits = []
    for k, label in (("reputation", "reputation"), ("references", "references"),
                     ("suspicious_references", "suspicious refs"),
                     ("malicious_activity", "malicious activity"),
                     ("credentials_compromised", "credentials compromised"),
                     ("blacklisted", "blacklisted")):
        if d.get(k) is not None:
            bits.append(f"{label}: {d[k]}")
    profs = sorted((d.get("profiles") or {}).keys())
    snippet = " · ".join(bits)[:300]
    if profs:
        snippet = (snippet + " · profiles: " + ", ".join(profs))[:500]
    if not snippet:
        snippet = "EmailRep has a record for this address"
    return [{"source": "emailrep", "query": email,
             "url": f"https://emailrep.io/{email}",
             "title": f"EmailRep — {d.get('reputation') or 'record found'} reputation",
             "snippet": snippet, "domain": "emailrep.io"}]


# --------------------------------------------------------------------------- the scan itself
# ---------------------------------------------------------------------------
# v0.6.16: the evidence pipeline. A search engine returning a URL for your
# query is a LEAD, not proof: engines match loosely (a phone number brought
# back car-forum threads; an email brought back Google's own login shells).
# So a search hit only becomes an exposure once the page itself carries the
# identity element: first checked in the engine's own title+snippet, then in
# the fetched body (capped read, status+snippet classification only, discarded
# — the same honesty pattern as the adults probes). Blocked fetches count as
# 'unverifiable', never as absence and never as exposure.
VERIFY_FETCH_CAP = 30
_VERIFY_BYTES = 131072


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s or "")


def _phone_query_variants(phone_raw: str) -> list[str]:
    """Canonical query formats for a phone number (round 65, owner directive).

    Quoted search is LITERAL — engines index "(802) 595-4202" and "8025954202"
    as different text — so every formatting a listing might use must be queried
    separately. Covers the owner's list: "(802) 595-4202", "802-595-4202",
    "8025954202", and country-code forms (US 1/011/00 prefixes normalise to the
    10-digit core + a "+1" variant; a bare US number still gets the "+1" bonus
    since international-format listings index it too). Deduped, as-typed first.
    Evidence matching is digit-based (echo_in), so any variant's rows verify
    against any other variant's formatting."""
    raw = (phone_raw or "").strip()
    if not raw:
        return []
    digits = _digits(raw)
    variants: list[str] = []
    seen: set[str] = set()

    def add(v: str):
        v = v.strip()
        if v and v not in seen:
            seen.add(v)
            variants.append(v)

    add(raw)                        # exactly as typed
    core, cc = digits, ""
    if len(digits) == 11 and digits.startswith("1"):
        cc, core = "1", digits[1:]              # 18025954202 -> +1 8025954202
    elif len(digits) > 11 and digits.startswith(("011", "00")):
        rest = re.sub(r"^(?:011|00)", "", digits)   # international access prefix
        if rest.startswith("1") and len(rest) == 11:
            cc, core = "1", rest[1:]
        elif len(rest) >= 10:
            core = rest[-10:]                   # unknown cc: search the local core
    add(core)                        # digits-only core (8025954202)
    if cc:
        add(f"+{cc}{core}")          # +18025954202
    if len(core) == 10:
        add(f"({core[:3]}) {core[3:6]}-{core[6:]}")   # (802) 595-4202
        add(f"{core[:3]}-{core[3:6]}-{core[6:]}")     # 802-595-4202
        if not cc:
            add(f"+1{core}")          # bare US number: the intl form is indexed
    return variants


def echo_in(kind: str, value: str, text: str) -> bool:
    """Does `text` actually carry the identity element of type `kind`?"""
    if not text or not value:
        return False
    low = text.lower()
    if kind == "email":
        return value.strip().lower() in low
    if kind == "phone":
        d = _digits(value)
        if len(d) < 7:
            return False
        # separators optional so "(512) 555-0142" matches 5125550142 too
        if re.search(r"\D*".join(re.escape(c) for c in d), text):
            return True
        return d[-7:] in _digits(text)
    if kind == "name":
        # round 65: shared matcher (identity_match.name_matches) — order-
        # independent, accent-folded, hyphen/apostrophe-tolerant, and it no
        # longer discards a lone two-letter name. Previously this was substring
        # matching that split only on whitespace, so "Smith-Jones" never matched
        # a "Smith Jones" page and a one-token name returned False (dropping
        # every row).
        return name_matches(value, text)
    if kind in ("handle", "username"):  # round 61: callers pass BOTH kind names
        # (scan_identity's handle leg + operator_queries say "username", the
        # identity form says "handle") — an unrecognized kind fell through to
        # `return False` and silently dropped EVERY handle row: the engine
        # found instagram.com/<handle> and the verifier threw it away. That was
        # the owner-reported "known Instagram handles never show up" bug.
        return value.strip().lstrip("@").lower() in low
    if kind == "address":
        v = value.strip().lower()
        if v in low:
            return True
        zipm = re.search(r"\b\d{5}(?:-\d{4})?\b", value)
        house = re.match(r"\s*(\d+)", value)
        return bool(zipm and zipm.group(0) in text
                    and house and re.search(r"\b" + house.group(1) + r"\b", text))
    return False


def _fetch_echo(url: str, kind: str, value: str) -> tuple[bool, str]:
    """(echoed?, state). state: body = page carries the element, nomatch =
    readable page without it, blocked = we could not read it at all."""
    try:
        r = httpx.get(url, headers=page_headers(), timeout=15,
                      follow_redirects=True)
    except Exception:  # noqa: BLE001 — unreachable is unverifiable, not absent
        return False, "blocked"
    if r.status_code != 200:
        return False, "blocked"
    ct = r.headers.get("content-type", "")
    if ct and not ct.startswith("text"):
        return False, "blocked"  # pdf/image/binary: not evidence we can read
    ok = echo_in(kind, value, r.content[:_VERIFY_BYTES].decode("utf-8", "replace"))
    return ok, ("body" if ok else "nomatch")


def _verify_rows(rows: list[dict], kind: str, value: str, stats: dict,
                 fetcher=None) -> list[dict]:
    fetch = fetcher or _fetch_echo
    keep = []
    for row in rows:
        if echo_in(kind, value, f"{row.get('title') or ''} {row.get('snippet') or ''}"):
            row["verified"] = "echo"
            keep.append(row)
            continue
        if stats["fetches"] >= VERIFY_FETCH_CAP:
            stats["unverifiable"] += 1
            continue
        stats["fetches"] += 1
        ok, state = fetch(row.get("url") or "", kind, value)
        if ok:
            row["verified"] = "body"
            keep.append(row)
        elif state == "blocked":
            stats["unverifiable"] += 1
        else:
            stats["nomatch"] += 1
    return keep


def scan_identity(identity: dict, progress=None, browser_page=None,
                  audit: dict | None = None) -> list[dict]:
    """Run every applicable check for {name, email, phone, handles[], hibp_key}.
    Returns the exposure rows (also what gets persisted by the caller).

    `browser_page` (v0.4.25): an OPEN headed Playwright page — when given, the
    web searches also run Mojeek through it, giving the user a real window to
    click any captcha (same affordance as the broker 'watch' opt-outs).
    Server-owned lifecycle: the caller opens/closes it, we only use it.

    v0.6.22: Optional reverse phone-lookup detection. When the identity dict includes
    `check_phone_lookup: True` AND a phone field is set, this also queries major
    phone-lookup sites to confirm which ones list the number (opt-in consent feature:
    the user knows this enables the sites to log that the number was searched)."""
    rows: list[dict] = []
    _close_assist()  # round 63: fresh ladder per identity scan (drops any stale browser;
    # clearances persist on disk in the assist profile regardless)

    def step(label):
        if progress:
            progress(label)

    email = (identity.get("email") or "").strip()
    name = (identity.get("name") or "").strip()
    phone = (identity.get("phone") or "").strip()
    # v0.6.15 (owner ask): the address used to feed ONLY the broker-form
    # autofill, so "nothing pulled up" for it was by design. "What the open web
    # knows about you" includes address exposure, so it joins the web-search
    # legs when set — optional, like every other identity field.
    address = (identity.get("address") or "").strip()
    # Crypto wallet checks moved OUT of the identity scan into their own feature
    # (lethean/wallets.py + /api/wallets) — wallets are assets to monitor, not an
    # identity attribute, and they get their own page + on-demand check now.
    _h = identity.get("handles") or ""
    if isinstance(_h, list):  # API accepts both a comma string and a list
        _h = ", ".join(str(x) for x in _h)
    # v0.4.26: strip the @ prefix HERE so every per-handle consumer (GitHub,
    # username enumeration, progress labels) sees the bare handle — "@@jordan"
    # in labels and dead lookups for "@jordan" were the tell.
    handles = [h.lstrip("@").strip() for h in re.split(r"[,\s]+", _h) if h.strip().lstrip("@")]
    handles = [h for h in handles if h]

    stats = {"fetches": 0, "unverifiable": 0, "nomatch": 0}
    errors: list[str] = []

    if email and (identity.get("hibp_key") or "").strip():
        step("Checking Have I Been Pwned…")
        try:
            rows.extend(hibp_breaches(email, identity["hibp_key"].strip()))
        except Exception as e:  # noqa: BLE001 — an incomplete scan must say so
            errors.append(f"hibp: {type(e).__name__}")

    if email:
        step("Checking Gravatar…")
        try:
            rows.extend(gravatar_check(email))
        except Exception as e:  # noqa: BLE001
            errors.append(f"gravatar: {type(e).__name__}")

    for h in handles[:10]:
        step(f"Platform probes: where else does @{h} exist? (16 platforms — GitHub, Reddit, Medium, Pinterest, …)")
        rows.extend(github_check(h))
        try:
            rows.extend(username_checks(h))  # v0.4.26 roadmap #3
        except Exception as e:  # noqa: BLE001 — enumeration is best-effort per handle
            if progress:
                progress(f"username checks failed for @{h}: {type(e).__name__}")
        time.sleep(0.5)

    # Round 61 (owner report: "known Instagram handles don't show up"): handles
    # used to reach ONLY the direct platform probes above + the paste-site
    # operator sweep — so a handle living on Instagram/Facebook/X/TikTok (all of
    # which block server-side probes) was invisible unless it happened to be on
    # a paste site. Now every handle (first 5) also gets a general web-search
    # leg: the quoted handle surfaces profile pages the engines index, and the
    # evidence pipeline verifies each hit before it becomes an exposure.
    for h in handles[:5]:
        step(f"Web search for handle @{h} (profile pages the engines index)…")
        try:
            rows.extend(_verify_rows(web_search(f'"{h}"', browser=browser_page),
                                     "username", h, stats))
        except Exception as e:  # noqa: BLE001 — one flaky query must not kill the scan
            errors.append(f"web:handle:{h}: {type(e).__name__}")
            if progress:
                progress(f"handle @{h} web search failed: {type(e).__name__}")
        time.sleep(WEB_PAUSE_S)

    legs = [("name", name), ("email", email), ("phone", phone),
            ("address", address)]
    seen_q = set()
    for kind, q in legs:
        if not q or (kind == "name" and len(q.split()) < 2):
            continue
        if q in seen_q:  # e.g. name and email set to the same string
            continue
        seen_q.add(q)
        # Round 61: for phone numbers, also search the digits-only form.
        # Round 65 (owner directive): every canonical format — "(802) 595-4202",
        # "802-595-4202", "8025954202", country-code variants (_phone_query_variants)
        queries = [q]
        if kind == "phone":
            queries = _phone_query_variants(q) or [q]
        _eng_label = " + ".join(e.upper() for e in ENGINES) + (" + MOJEEK" if browser_page is not None else "")
        for q_variant in queries:
            step(f"Web search ({_eng_label}) for {kind} {q_variant!r}…")
            try:
                rows.extend(_verify_rows(web_search(q_variant, browser=browser_page),
                                         kind, q, stats))
            except Exception as e:  # noqa: BLE001 — one flaky query must not kill the scan
                errors.append(f"web:{kind}: {type(e).__name__}")
                if progress:
                    progress(f"web search failed: {type(e).__name__}")
            time.sleep(WEB_PAUSE_S)

    # v0.4.24 (P1): targeted OSINT operator queries — paste-site leaks,
    # forgotten public cloud buckets, leaked office documents.
    # Round 55 batch 2 item 9: now also sweeps phone numbers (when set).
    # Round 55 batch 3: handles join the paste-site sweep (first 3, username kind).
    # Round 61: human-readable sweep labels (owner: "what does 'operator search'
    # mean?") — say what IS being swept and for what.
    _SRC_LABEL = {"paste": "paste sites", "bucket": "public cloud buckets",
                  "documents": "leaked documents"}
    for src, q, op_kind, op_val in operator_queries(email, name, phone, handles):
        step(f"Targeted leak sweep — {_SRC_LABEL.get(src, src)} for {op_kind} {op_val!r}…")
        try:
            rows.extend(_verify_rows(web_search(q, source=src, browser=browser_page),
                                     op_kind, op_val, stats))
        except Exception as e:  # noqa: BLE001
            errors.append(f"operator:{src}: {type(e).__name__}")
            if progress:
                progress(f"{src} search failed: {type(e).__name__}")
        time.sleep(WEB_PAUSE_S)

    # v0.4.24 (P1): EmailRep reputation — free API key required (their public
    # API is key-only now), same opt-in pattern as the HIBP check.
    if email and (identity.get("emailrep_key") or "").strip():
        step("Checking EmailRep…")
        try:
            rows.extend(emailrep_check(email, identity["emailrep_key"].strip()))
        except Exception as e:  # noqa: BLE001
            errors.append(f"emailrep: {type(e).__name__}")
            if progress:
                progress(f"EmailRep failed: {type(e).__name__}")

    # v0.6.22: Reverse phone-lookup detection (opt-in consent feature).
    # When explicitly enabled AND a phone is set, query major phone-lookup sites.
    if phone and identity.get("check_phone_lookup"):
        from .phone_lookup import check_phone_lookup
        step("Checking reverse phone-lookup sites…")
        try:
            lookup_results = check_phone_lookup(phone, progress=progress)
            # Confirmed listings become footprint rows in the SAME shape as the
            # web-search legs (source/query/url/title/snippet/domain) so the
            # storage upsert, the removed-marking and the matched-kind chip all
            # work unchanged. source carries the site domain after the prefix;
            # query is the digits of the phone so the 📱 chip classifier matches.
            digits = re.sub(r"\D", "", phone)
            for r in lookup_results:
                if r.get("listed") is True:
                    rows.append({
                        "source": f"phone-lookup:{r['domain']}",
                        "query": digits,
                        "url": r["url"],
                        "title": f"{r['site']} lists your number",
                        "snippet": "Confirmed by a direct query to the site (reverse phone-lookup check)",
                        "domain": r["domain"],
                    })
        except Exception as e:  # noqa: BLE001
            errors.append(f"phone-lookup: {type(e).__name__}")
            if progress:
                progress(f"phone-lookup check failed: {type(e).__name__}")

    if audit is not None:
        audit.update(stats)
        audit["errors"] = errors
    _close_assist()  # round 63: scan end — the visible assist window closes here
    return rows

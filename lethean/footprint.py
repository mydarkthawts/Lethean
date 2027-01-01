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
from urllib.parse import parse_qs, quote, unquote, urlparse

import httpx

from .browser import page_headers

WEB_PAUSE_S = 1.5      # human-ish pause between web queries
MAX_WEB_HITS_PER_QUERY = 15
# Engines we can scrape without an API key. Google/Yandex/StartPage hard-block
# datacenter IPs (documented in platforms/searchengines.py) so they are left to
# the Search-Engines connector, which users can arm with a CSE key.
# Mojeek (v0.4.25) joins only via the real-browser path — its bot wall blocks
# plain httpx from datacenter IPs, but a headed Playwright window (the same one
# the broker opt-outs use, with the "watch" CAPTCHA affordance) passes it.
ENGINES = ("ddg", "bing")


def _domain(url: str) -> str:
    try:
        return (urlparse(url).netloc or "").lower().removeprefix("www.")
    except Exception:  # noqa: BLE001
        return ""


# --------------------------------------------------------------------------- HIBP
def hibp_optout(email: str, api_key: str) -> None:
    """Add an email to HIBP's opt-out list (stops it appearing in new breach posts)."""
    url = f"https://haveibeenpwned.com/api/v3/optout/{quote(email)}"
    r = httpx.post(url, headers={"hibp-api-key": api_key,
                                 "User-Agent": page_headers()["User-Agent"]}, timeout=20)
    if r.status_code not in (200, 201):
        raise RuntimeError(f"HIBP opt-out returned HTTP {r.status_code} ({r.text[:120]})")


def hibp_breaches(email: str, api_key: str) -> list[dict]:
    # B8: percent-encode ALL special chars (+, %, @ …) — hibp_optout above already
    # quotes; unquoted addresses produced wrong paths (silent "no breaches" on 404).
    url = f"https://haveibeenpwned.com/api/v3/breaches/{quote(email, safe='')}"
    r = httpx.get(url, headers={"hibp-api-key": api_key, "User-Agent": page_headers()["User-Agent"]}, timeout=20)
    if r.status_code == 404:
        return []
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
    handle / name, or "" when nothing matches. Pure derivation from the row's
    stored `query` string and the saved identity — no new probing, nothing
    invented, and old rows classify too because the inputs are already stored.

    Exact matches win; then containment for the composed queries (web searches
    run the raw value, operator recipes embed it quoted), phone compared on
    digits so formatting differences don't hide the match."""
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
    whatever landed). Returns [] for invalid handles."""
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


def web_search(query: str, source: str = "web", browser=None) -> list[dict]:
    """Query every scrape-friendly engine for one term (P1 multi-engine).
    One failing engine never kills the other; if ALL fail the first error is
    re-raised so the caller can report it in the scan progress.

    `browser` is an OPEN Playwright page handle (v0.4.25). When given, Mojeek
    runs through it — the same real-browser door the broker opt-outs use, so
    its bot wall / any captcha gets the human window + "watch" click path
    instead of being lost. None (default) keeps the scan fully headless."""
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
    if phone:
        phone_q = f'"{phone}"'
        out.extend([
            ("paste", f"{phone_q} (site:pastebin.com OR site:pastebin.co OR site:paste2.org"
                      f" OR site:justpaste.it OR site:ghostbin.com OR site:renbom.com)", "phone", phone),
            ("bucket", f"{phone_q} (site:amazonaws.com OR site:storage.googleapis.com"
                       f" OR site:blob.core.windows.net OR site:drive.google.com)", "phone", phone),
            ("documents", f"{phone_q} (ext:pdf OR ext:doc OR ext:docx OR ext:xls"
                          f" OR ext:xlsx OR ext:ppt OR ext:csv)", "phone", phone),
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
        toks = [t for t in re.split(r"\s+", value.lower()) if len(t) > 2]
        return bool(toks) and all(t in low for t in toks)
    if kind == "handle":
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
    crypto = (identity.get("crypto") or "").strip()  # Round 55 batch 2 item 9 part 2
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
        step(f"Where else does @{h} exist? …")
        rows.extend(github_check(h))
        try:
            rows.extend(username_checks(h))  # v0.4.26 roadmap #3
        except Exception as e:  # noqa: BLE001 — enumeration is best-effort per handle
            if progress:
                progress(f"username checks failed for @{h}: {type(e).__name__}")
        time.sleep(0.5)

    legs = [("name", name), ("email", email), ("phone", phone),
            ("address", address)]
    seen_q = set()
    for kind, q in legs:
        if not q or (kind == "name" and len(q.split()) < 2):
            continue
        if q in seen_q:  # e.g. name and email set to the same string
            continue
        seen_q.add(q)
        step(f"Searching the web for {q!r}…")
        try:
            rows.extend(_verify_rows(web_search(q, browser=browser_page),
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
    for src, q, op_kind, op_val in operator_queries(email, name, phone, handles):
        step(f"Operator search: {src}…")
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

    # Round 55 batch 2 item 9 part 2: crypto wallet address on-chain exposure.
    # Detection-only (the blockchain can't be deleted from) — surfaces whether the
    # address has balance/transactions so the owner can decide what to do about it.
    if crypto:
        step("Checking crypto wallet on-chain…")
        try:
            rows.extend(crypto_check(crypto))
        except Exception as e:  # noqa: BLE001
            errors.append(f"crypto: {type(e).__name__}")
            if progress:
                progress(f"crypto check failed: {type(e).__name__}")

    if audit is not None:
        audit.update(stats)
        audit["errors"] = errors
    return rows


# --------------------------------------------------------------------------- crypto wallet checks (round 55 batch 2, item 9 part 2)
def crypto_check(address: str) -> list[dict]:
    """Crypto wallet address exposure check — blockchain.info balance + transaction count.
    
    This is the crypto-wallet complement to the phone/email/operator sweeps: when the
    identity profile includes a crypto wallet address (Bitcoin, Ethereum, etc.), this
    checks whether the address has been seen on-chain (balance > 0 or any transactions).
    
    The check is detection-only: we're not deleting anything on the blockchain (impossible),
    just surfacing whether the address has on-chain activity. The user can then decide whether
    to disclose it, sweep it to a fresh address, or leave it as-is.
    
    API: blockchain.info's unauthenticated balance endpoint (free, no key required).
    Returns one row per scan with the balance + transaction count in the snippet.
    """
    if not address:
        return []
    try:
        # blockchain.info address API — free, no key required. Returns final_balance (sats),
        # n_tx (transaction count), total_received, total_sent in one call.
        r = httpx.get(f"https://blockchain.info/address/{address}?format=json",
                      headers=page_headers(), timeout=20)
        if r.status_code != 200:
            return []
        d = r.json() or {}
        balance_sats = int(d.get("final_balance") or 0)
        balance_btc = balance_sats / 1e8
        tx_count = int(d.get("n_tx") or 0)
        total_received = int(d.get("total_received") or 0) / 1e8
        
        snippet = f"Balance: {balance_btc:.8f} BTC · Transactions: {tx_count} · Total received: {total_received:.8f} BTC"
        title = f"Crypto wallet — {balance_btc:.8f} BTC on-chain" if balance_btc > 0 else "Crypto wallet — no balance on-chain"
        return [{
            "source": "crypto",
            "query": address,
            "url": f"https://www.blockchain.com/explorer/addresses/btc/{address}",
            "title": title,
            "snippet": snippet,
            "domain": "blockchain.info",
            "matched": "crypto",
        }]
    except Exception:  # noqa: BLE001 — best-effort; one API failure never kills the scan
        return []

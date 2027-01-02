"""Data broker removal.

A data broker is a company that sells dossiers on you (name, address, phone,
relatives) to anyone — lead generators, background-check sites, marketers.
The tedious part is finding each broker's opt-out form and submitting it.
This module does that locally:

  * a catalog of 1,287 brokers (people-search, advertising/data and public-records
    aggregators, the credit/screening entries and the California CPPA-registry
    registrants behind a UI switch) with three methods:
      auto     — plain HTML form we can POST to with httpx
      browser  — submitted in a real Chromium (Playwright) with in-house captcha
                 solving: reCAPTCHA v2/v3, hCaptcha, Cloudflare Turnstile/managed
                 challenges, AWS WAF — no third-party solver service
      manual   — deep link + one-click status tracking for the rest
  * an auto-submitter: fetches the broker's opt-out page, finds the HTML form,
    maps your name/email/phone onto its fields and POSTs it — with the shared
    browser identity so it looks like a normal visit
  * confirmation tracking: brokers confirm by email; we poll the mailboxes you
    already connected (Gmail / Outlook / Proton) for their confirmation messages
    and flip the broker to `confirmed` automatically

State lives in the `brokers` table — one row per catalog entry.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path

from .httpguard import guard_encoding as _guard_encoding, read_capped as _read_capped  # F-028-gen: shared untrusted-response guards
from urllib.parse import urljoin, urlparse

import httpx

from .browser import page_headers

# --------------------------------------------------------------------------- catalog
@dataclass(frozen=True)
class Broker:
    key: str
    name: str
    domain: str          # confirmation-mail domain(s) checked in your inbox
    method: str          # 'auto' | 'browser' | 'manual' | 'email'
    url: str             # opt-out page (form action for auto/browser, deep link manual)
    hint: str = ""       # shown to the user for manual brokers
    category: str = ""   # people_search | advertising | records | credit | screening | employment
    priority: bool = False  # top-priority removals that cascade to smaller sites
    region: str = ""     # 'us' (default) | 'eu' | 'global' — profile-region filter
    # E11: 'email' method + region tagging. EU data brokers honor GDPR
    # Article 17 erasure by EMAIL far more than by form; the app composes a
    # pre-filled mailto (build_gdpr_mailto) instead of submitting a form.
    # region='us' brokers are hidden when the profile's region is 'eu'.
    # v0.6.1 catalog merge:
    email: str = ""              # per-broker privacy address — the preferred
                                 # mailto target (build_gdpr_mailto + the row chip)
    ccpa_registry: bool = False  # California CPPA registry registrant — hidden
                                 # from the consumer-first list behind a UI switch
    ca: bool = False             # California-specific — surfaced on
                                 # Data Hygiene → California (DROP & CCPA tab)


# The full catalog lives in brokers_catalog.json (1,287 entries: people-search
# sites, advertising/data brokers, public-records aggregators, credit/screening
# entries and the CCPA-registry registrants).
# 'auto'  = plain HTML form verified POST-able without a browser
# 'browser' = submitted via Playwright Chromium with in-house captcha solving
# 'manual'  = deep link + status tracking
_CATALOG_PATH = Path(__file__).parent / "brokers_catalog.json"


def _load_catalog() -> list[Broker]:
    try:
        raw = json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = []
    out = [Broker(key=r["key"], name=r["name"], domain=r["domain"], method=r["method"],
                  url=r["url"], hint=r.get("hint", ""), category=r.get("category", ""),
                  priority=bool(r.get("priority", False)),
                  region=(r.get("region") or "us").lower(),
                  email=(r.get("email") or "").strip(),
                  ccpa_registry=bool(r.get("ccpa_registry", False)),
                  ca=bool(r.get("ca", False)))
           for r in raw if isinstance(r, dict) and r.get("key")]
    # dedupe by key, keep first
    seen: set[str] = set()
    deduped = []
    for b in out:
        if b.key in seen:
            continue
        seen.add(b.key)
        deduped.append(b)
    return deduped


catalog: list[Broker] = _load_catalog()
BY_KEY = {b.key: b for b in catalog}

# --------------------------------------------------------------------------- form finding
_SUCCESS_MARKERS = ("thank", "success", "received", "confirmation", "opt-out complete",
                    "your request", "we've received", "we have received")
_BLOCK_MARKERS = ("captcha", "recaptcha", "hcaptcha", "turnstile", "cf-challenge",
                  "cloudflare", "press and hold", "verify you are human", "px-captcha")


class _FormParser(HTMLParser):
    """Collect every <form> on a page: action, method, inputs (incl. hidden)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._stack: list[dict] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._stack.append({"action": a.get("action", ""), "method": (a.get("method") or "get").lower(),
                                "inputs": []})
        elif tag == "input" and self._stack:
            self._stack[-1]["inputs"].append(
                {"name": a.get("name", ""), "type": (a.get("type") or "text").lower(),
                 "value": a.get("value", "")})
        elif tag == "button" and self._stack:
            if a.get("type") == "submit":
                self._stack[-1].setdefault("submit_label", a.get("value") or a.get("name") or "")

    def handle_endtag(self, tag):
        if tag == "form" and self._stack:
            f = self._stack.pop()
            self.forms.append(f)


def _pick_form(forms: list[dict]) -> dict | None:
    """Pick the form most likely to be the opt-out form: prefer one with an
    email-ish field, then the one with the most inputs."""
    if not forms:
        return None
    def score(f):
        names = " ".join(i["name"] for i in f["inputs"]).lower()
        s = len(f["inputs"])
        if "email" in names or any(i["type"] == "email" for i in f["inputs"]):
            s += 10
        return s
    return max(forms, key=score)


def _map_fields(form: dict, identity: dict) -> dict:
    """Map {name,email,phone} onto the form's inputs. Returns POST data."""
    data: dict[str, str] = {}
    used: set[int] = set()
    inputs = form["inputs"]

    def take(pred, value):
        for i, inp in enumerate(inputs):
            if i in used or not inp["name"]:
                continue
            n = inp["name"].lower()
            if pred(n, inp["type"]):
                data[inp["name"]] = value
                used.add(i)
                return True
        return False

    for i, inp in enumerate(inputs):  # carry hidden fields along
        if inp["type"] == "hidden" and inp.get("value"):
            data.setdefault(inp["name"], inp["value"])

    take(lambda n, t: t == "email" or "email" in n or "e-mail" in n, identity.get("email", ""))
    take(lambda n, t: t == "tel" or "phone" in n or "mobile" in n, identity.get("phone", ""))
    if identity.get("name"):
        parts = identity["name"].strip().split()
        first, last = (parts[0], " ".join(parts[1:])) if len(parts) > 1 else (parts[0], "")
        take(lambda n, t: "first" in n or "fname" in n or "given" in n, first)
        take(lambda n, t: "last" in n or "lname" in n or "surname" in n or "family" in n, last)
        if not any("name" in k.lower() for k in data):
            take(lambda n, t: ("name" in n) and t != "hidden", identity["name"])
    return data


def _looks_blocked(html: str) -> bool:
    low = (html or "")[:4000].lower()
    return any(m in low for m in _BLOCK_MARKERS)


def _looks_success(html: str, final_url: str) -> bool:
    low = (html or "")[:6000].lower()
    if any(m in low for m in _SUCCESS_MARKERS):
        return True
    tail = urlparse(final_url).path.lower()
    return any(w in tail for w in ("thank", "success", "confirm", "complete", "done"))


# --------------------------------------------------------------------------- auto submit
def build_gdpr_mailto(broker: Broker, identity: dict) -> str:
    """E11: pre-filled GDPR Article 17 erasure request for an 'email'-method broker.

    Composes a mailto: with the broker's privacy address in the hint (or the
    domain's privacy@ as a fallback), a subject citing Art. 17, and a body that
    asks for erasure + cessation of processing, identifies the data subject by
    name/email/address and invokes GDPR Arts. 15-21. The user sends it from
    their own mail client — nothing is transmitted by the app. Returns '' when
    there's nothing to compose (no identity at all)."""
    import re as _re
    import urllib.parse as _up
    name = (identity.get("name") or "").strip()
    email = (identity.get("email") or "").strip()
    address = (identity.get("address") or "").strip()
    if not (name or email):
        return ""
    # privacy address: the catalog email (v0.6.1 merge), else the first
    # email-looking token in the hint, else privacy@domain
    to = (broker.email or "").strip()
    if not to:
        m = _re.search(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}", broker.hint or "")
        to = m.group(0) if m else f"privacy@{broker.domain}"
    subject = f"GDPR Article 17 erasure request — {name or email}"
    body_lines = [
        "To the Data Protection Officer,",
        "",
        f"I hereby request the erasure of my personal data under GDPR Article 17, "
        f"and the restriction/objection to its processing under GDPR Articles 18 and 21.",
        "",
        "My details:",
    ]
    if name:
        body_lines.append(f"  Name: {name}")
    if email:
        body_lines.append(f"  Email: {email}")
    if address:
        body_lines.append(f"  Address: {address}")
    body_lines += [
        "",
        "Please also confirm what data you hold about me (Article 15 access request) "
        "and delete it unless you can demonstrate compelling legitimate grounds "
        "for continuing to process it (Article 17(3)).",
        "",
        "I would appreciate written confirmation once the erasure is complete.",
        "",
        "Thank you,",
        name or email,
    ]
    return "mailto:" + to + "?subject=" + _up.quote(subject) + "&body=" + _up.quote("\n".join(body_lines))


# Audit F-028 (round A): CVE-2026-142229 mitigation. httpx 0.29.0 (the latest
# release at audit time — NO fixed version exists yet) can be burned by a
# malicious server stacking Content-Encoding layers during decode. Broker pages
# are arbitrary third-party HTML fetched with follow_redirects=True, so the
# redirect target — and therefore the response headers — can be attacker-chosen
# even when the catalog URL is app-authored. Guard: reject absurd encoding
# chains BEFORE the body is read, and cap body size. This requires
# client.stream() — a non-streaming request decodes the body before the caller
# ever sees the headers. F-028-gen: the guards live in lethean/httpguard.py now
# — brokers, the search-engine scrapers and future untrusted fetchers share one
# implementation.
_MAX_PAGE_BYTES = 4_000_000   # opt-out pages are small; 4 MB is generous
_MAX_POST_BYTES = 1_000_000


def submit_auto(broker: Broker, identity: dict, timeout: float = 30.0) -> tuple[str, str]:
    """Submit the broker's opt-out form. Returns (status, note):
    status is 'submitted' | 'failed' — a CAPTCHA-walled page fails with a hint
    to do it manually."""
    headers = page_headers()
    try:
        with httpx.Client(headers=headers, follow_redirects=True, timeout=timeout) as c:
            with c.stream("GET", broker.url) as r:
                if r.status_code >= 400:
                    return "failed", f"opt-out page returned HTTP {r.status_code}"
                _guard_encoding(r.headers)
                page_html = _read_capped(r, _MAX_PAGE_BYTES).decode("utf-8", "replace")
            parser = _FormParser()
            try:
                parser.feed(page_html)
            except Exception:  # noqa: BLE001 — malformed HTML shouldn't kill the run
                pass
            form = _pick_form(parser.forms)
            if not form:
                return "failed", "no <form> found on the page — likely JS-rendered; use the manual link"
            data = _map_fields(form, identity)
            if not any(v for k, v in data.items() if not k.lower().startswith(("_", "utf", "auth", "token"))):
                return "failed", "form fields didn't map to name/email/phone — use the manual link"
            action = urljoin(str(broker.url), form["action"] or str(broker.url))
            if form["method"] == "post":
                with c.stream("POST", action, data=data) as pr:
                    _guard_encoding(pr.headers)
                    body = _read_capped(pr, _MAX_POST_BYTES).decode("utf-8", "replace")[:8000]
                    pr_status, pr_url = pr.status_code, str(pr.url)
            else:
                with c.stream("GET", action, params=data) as pr:
                    _guard_encoding(pr.headers)
                    body = _read_capped(pr, _MAX_POST_BYTES).decode("utf-8", "replace")[:8000]
                    pr_status, pr_url = pr.status_code, str(pr.url)
            if _looks_blocked(body):
                return "failed", "hit a CAPTCHA/challenge wall — open the manual link and finish by hand"
            if pr_status >= 400:
                return "failed", f"form POST returned HTTP {pr_status}"
            if _looks_success(body, pr_url):
                return "submitted", f"form accepted (HTTP {pr_status}) — watch your inbox for confirmation"
            # No explicit success text: many brokers just redirect home. If the
            # request went through cleanly we still count it as submitted.
            return "submitted", "no explicit success message, but the form was accepted — check inbox for confirmation"
    except RuntimeError as e:  # F-028 security guard tripped — honest failure, not a crash
        return "failed", f"security guard: {str(e)[:140]}"
    except httpx.HTTPError as e:
        return "failed", f"network error: {type(e).__name__}: {str(e)[:160]}"


def submit_broker(store, broker: Broker, identity: dict, headless: bool = True) -> tuple[str, str]:
    """Entry point used by the API. Returns (status, note).

    Dispatches on method: auto → httpx form POST; browser → Playwright Chromium
    with in-house captcha solving; manual → deep link only."""
    if not any(identity.get(k) for k in ("name", "email")):
        return "failed", "set your name and/or email on the Footprint page first"
    if broker.method == "email":
        # E11: the app composes the mailto; the USER sends it. Mark submitted
        # with the composed address so the row tracks honestly.
        mailto = build_gdpr_mailto(broker, identity)
        if not mailto:
            return "failed", "set your name and/or email on the Footprint page first"
        return "submitted", f"GDPR erasure email composed for {mailto.split('?')[0][7:]} — send it from your mail client"
    if broker.method == "browser":
        ok, why = browser_available()
        if not ok:
            status, note = "failed", f"needs a real browser: {why}"
        else:
            from .brokers_browser import submit_with_browser
            try:
                status, note = submit_with_browser(broker, identity, headless=headless)
            except RuntimeError as e:
                # A browser that exists but crashes at launch (observed live:
                # SIGTRAP on every Chromium binary on this machine) must land
                # as an honest failed status + note on the row, not a 500.
                status, note = "failed", str(e)[:200]
    elif broker.method == "auto":
        status, note = submit_auto(broker, identity)
    else:  # manual — the API shouldn't be auto-submitting these, but handle it
        status, note = "submitted", "marked as submitted (manual) — confirm from your inbox"
    store.set_broker(broker.key, status=status, identity=identity,
                     last_attempt=datetime.now(timezone.utc).isoformat(timespec="seconds"), note=note)
    return status, note


def browser_available() -> tuple[bool, str]:
    from .brokers_browser import browser_available as _ba
    return _ba()


# --------------------------------------------------------------------------- confirmations
_CONFIRM_RE = re.compile(r"(opt\s?out|opt-out|remov|delet|confirm|request|suppression)", re.I)


def _from_domain(item_text: str) -> str:
    m = re.match(r"From:\s*.*@([\w.-]+)\s", item_text or "")
    return m.group(1).lower() if m else ""


def check_confirmations(store, connectors: dict, days: int = 30) -> list[dict]:
    """Poll connected mailboxes for broker confirmation emails.

    A broker flips to `confirmed` when a recent message either (a) comes from
    the broker's own domain, or (b) its subject names the broker and mentions
    opt-out/removal/confirmation. Returns the list of newly confirmed brokers.
    """
    submitted = [k for k, row in store.broker_states().items()
                 if row["status"] == "submitted" and k in BY_KEY]
    if not submitted:
        return []
    since = (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat()
    from .filters import Filter

    # Fetch each connected mailbox ONCE, then match every pending broker against
    # the collected messages — re-listing a mailbox per broker meant hundreds of
    # full IMAP walks for a few hundred pending brokers.
    mail_msgs: list[tuple[str, str, str, str]] = []  # (mailbox, from_domain, subject, date)
    for name, c in connectors.items():
        if name not in ("gmail", "outlook", "proton"):
            continue
        try:
            st = c.status()
            if not st.get("authenticated"):
                continue
            for it in c.list_items(Filter(since=since)):
                text = it.text or ""
                dom = _from_domain(text)
                m = re.search(r"Subject:\s*(.*)", text)
                subj = m.group(1).strip() if m else ""
                date_s = it.created_at.date().isoformat() if it.created_at else ""
                mail_msgs.append((name, dom, subj, date_s))
        except Exception:  # noqa: BLE001 — a broken mailbox shouldn't block the rest
            continue

    confirmed: list[dict] = []
    for key in submitted:
        b = BY_KEY[key]
        name_nospace = b.name.lower().replace(" ", "")
        hit = None
        for mbox, dom, subj, date_s in mail_msgs:
            name_in_subj = name_nospace in subj.lower().replace(" ", "")
            if dom == b.domain or (name_in_subj and _CONFIRM_RE.search(subj)):
                hit = {"mailbox": mbox, "subject": subj[:200], "from": dom, "date": date_s}
                break
        if hit:
            store.set_broker(key, status="confirmed",
                             note=f"confirmation email in {hit['mailbox']}: {hit['subject'] or '(no subject)'}")
            confirmed.append({"key": key, "name": b.name, **hit})
    return confirmed
